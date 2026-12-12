#pragma once

#include "Common.h"
#include "FrameWork.h"
#include "RpcDispatcher.h"

#ifndef NDIS_WDM
#define NDIS_WDM 1
#endif

#ifndef NDIS630
#define NDIS630 1
#endif

#include <ndis.h>

#define MK_ETH_SERVER_DEFAULT_ETHERTYPE 0x8844
#define MK_ETH_SERVER_MAX_PACKET_SIZE   0x110000      // 1MB + 64KB (对齐 ADR-0021，256 页散列读 100% 命中 DirectOut)
#define MK_ETH_SAFE_MTU_PAYLOAD         1400
#define MK_ETH_SLICE_MAGIC              0x53485445    // 'ETHS'
#define MK_ETH_POOL_TAG                 'MthE'
#define MK_ETH_TX_POOL_COUNT            1024
#define MK_ETH_TX_BITMAP_WORDS          (MK_ETH_TX_POOL_COUNT / 64)
#define MK_ETH_FRAME_BUF_STRIDE         2048
#define MK_ETH_SEND_BATCH_SIZE          32
#define MK_ETH_TX_INFLIGHT_HIGH_WATER   256           // 低于硬件 TX Ring 满阈值，防止无背压直灌丢弃整批 32 帧 NBL
#define MK_ETH_TX_INFLIGHT_LOW_WATER    192           // 滞回唤醒低水位，减少高频 KeSetEvent 开销
#define MK_ETH_RX_SLOTS                 8
#define MK_ETH_RX_LARGE_SLOTS           2
#define MK_ETH_RX_SMALL_SLOT_SIZE       0x10000       // 64KB 请求槽（可容纳 1300+ 页 READSCATTER_REQ）
#define MK_ETH_REPLAY_CACHE_SIZE        16
#define MK_ETH_REPLAY_WINDOW_100NS      5000000ULL    // 500ms 完成帧去重窗口（100ns 单位）
#define MK_ETH_RX_STALE_TIMEOUT_100NS   500000ULL     // 50ms 僵尸槽淘汰窗口（单调 InterruptTime）
#define MK_ETH_IDLE_CONN_TIMEOUT_100NS  30000000ULL   // 3s 无收包自动回落 ActiveConnections

#define MK_ETH_FLAG_REQUEST             0x0001
#define MK_ETH_FLAG_RESPONSE            0x0002

#pragma pack(push, 1)
typedef struct _MK_ETH_FRAME_HDR
{
    UCHAR DstMac[6];
    UCHAR SrcMac[6];
    USHORT EtherType;
} MK_ETH_FRAME_HDR, *PMK_ETH_FRAME_HDR;

typedef struct _MK_ETH_PACKET_HDR
{
    ULONG dwMagic;          // 'ETHS'
    ULONG dwSequence;
    USHORT SliceIndex;
    USHORT TotalSlices;
    ULONG cbOriginalTotal;
    ULONG cbSliceData;
    UCHAR ClientMac[6];
    USHORT Reserved;        // MK_ETH_FLAG_REQUEST (1) / MK_ETH_FLAG_RESPONSE (2)
} MK_ETH_PACKET_HDR, *PMK_ETH_PACKET_HDR;
#pragma pack(pop)

#define MK_ETH_MAX_SLICE_PAYLOAD (MK_ETH_SAFE_MTU_PAYLOAD - sizeof(MK_ETH_PACKET_HDR))
#define MK_ETH_MAX_SLICES        2048

typedef struct _MK_ETH_ADAPTER_BINDING
{
    LIST_ENTRY Link;
    NDIS_HANDLE BindingHandle;
    UCHAR LocalMac[6];
    volatile BOOLEAN fActive;
    volatile LONG RefCount;
    KEVENT ReleaseEvent;
    KEVENT OpenCompleteEvent;
    NDIS_STATUS OpenStatus;
    KEVENT CloseCompleteEvent;
    KEVENT OidCompleteEvent;
    NDIS_STATUS OidStatus;
} MK_ETH_ADAPTER_BINDING, *PMK_ETH_ADAPTER_BINDING;

// 常驻 TX 槽只读元数据（占用状态由 MK_ETH_SERVER.TxFreeBitmap 承担，彻底消除 32B 伪共享）
typedef struct DECLSPEC_CACHEALIGN _MK_ETH_TX_SLOT
{
    ULONG SlotIdx;
    PUCHAR pFrameBuf;
    PMDL pMdl;
    PNET_BUFFER_LIST pNbl;
} MK_ETH_TX_SLOT, *PMK_ETH_TX_SLOT;

#define MK_ETH_RX_SLOT_IDLE       0
#define MK_ETH_RX_SLOT_READY      1
#define MK_ETH_RX_SLOT_PROCESSING 2

typedef struct _MK_ETH_REPLAY_ENTRY
{
    ULONG dwSequence;
    UCHAR ClientMac[6];
    USHORT Valid;
    ULONG64 CompletedTime100ns;
} MK_ETH_REPLAY_ENTRY, *PMK_ETH_REPLAY_ENTRY;

typedef struct _MK_ETH_RX_SLOT
{
    volatile LONG State;
    PUCHAR pBuf;
    ULONG cbBufCap;
    ULONG cbExpectedTotal;
    ULONG cbCurrent;
    ULONG cbSliceStride;
    ULONG dwSequence;
    ULONG64 LastTouchTime100ns;
    ULONG cSlicesReceived;
    USHORT cSlicesExpected;
    UCHAR ClientMac[6];
    PMK_ETH_ADAPTER_BINDING pAdapter;
    ULONG64 SliceBitmap[MK_ETH_MAX_SLICES / 64];
} MK_ETH_RX_SLOT, *PMK_ETH_RX_SLOT;

typedef struct _MK_ETH_SERVER
{
    MACHENIKE_KERNEL_INTERFACE *UserVar;
    volatile BOOLEAN fRunning;
    volatile BOOLEAN fDmInitialized;
    NDIS_HANDLE ProtocolHandle;
    NDIS_HANDLE NblPoolHandle;
    LIST_ENTRY AdapterList;
    KSPIN_LOCK AdapterLock;

    USHORT EtherType;
    UCHAR TargetClientMac[6];
    BOOLEAN fTargetMacLearned;
    PMK_ETH_ADAPTER_BINDING pTargetAdapter;

    KEVENT WorkerExitEvent;
    KEVENT WorkerWakeEvent;
    KEVENT TxDrainEvent;
    KEVENT TxLowWaterEvent;
    PVOID pWorkerThread;

    // 64B 缓存行隔离高频跨核共享热字段（消除 RFO 伪共享）
    DECLSPEC_CACHEALIGN volatile LONG cRxReady;
    DECLSPEC_CACHEALIGN volatile BOOLEAN fWorkerSpinning;
    DECLSPEC_CACHEALIGN volatile LONG ActiveConnections;
    DECLSPEC_CACHEALIGN volatile LONG cTxInFlight;
    DECLSPEC_CACHEALIGN volatile LONG fTxBackpressureWaiters;
    DECLSPEC_CACHEALIGN volatile LONG64 TxFreeBitmap[MK_ETH_TX_BITMAP_WORDS];
    DECLSPEC_CACHEALIGN KSPIN_LOCK RecvLock;

    ULONG64 LastRxActivity100ns;
    MK_ETH_RX_SLOT RxSlots[MK_ETH_RX_SLOTS];
    ULONG RxNextConsumeIdx;
    MK_ETH_REPLAY_ENTRY ReplayCache[MK_ETH_REPLAY_CACHE_SIZE];
    ULONG ReplayCacheCursor;

    PUCHAR pDirectOutBuf;

    ULONG TxBitmapCursor;
    PUCHAR pTxFrameMemory;
    MK_ETH_TX_SLOT TxSlots[MK_ETH_TX_POOL_COUNT];
} MK_ETH_SERVER, *PMK_ETH_SERVER;

extern MK_ETH_SERVER g_EthServer;

/* 通道健康度快照：致命失败后仍可读（信息存放在模块级静态区，不随 EthServer_Stop 清空） */
typedef struct _MK_ETH_CHANNEL_INFO
{
    BOOLEAN fReady;
    BOOLEAN fArmed;
    BOOLEAN fFatal;
    UCHAR Reserved;
    ULONG FailReason;
    ULONG FailStatus;
    ULONG FilterCount;
    ULONG IfIndex;
    LONG TxDirect;
    LONG TxFailed;
    LONG RxStolen;
} MK_ETH_CHANNEL_INFO, *PMK_ETH_CHANNEL_INFO;

#ifdef __cplusplus
extern "C" {
#endif

NTSTATUS EthServer_Init(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ USHORT EtherType, _In_opt_ PCWSTR TargetAdapterName);
VOID EthServer_Stop(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar);
VOID EthServer_GetStatus(_Out_ PBOOLEAN pfRunning, _Out_ PULONG pActiveConnections);
PMK_TRANSPORT_CONTEXT EthServer_GetTransportContext(VOID);
NTSTATUS EthServer_GetChannelInfo(_Out_ PMK_ETH_CHANNEL_INFO pInfo);

#ifdef __cplusplus
}
#endif
