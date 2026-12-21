#include "Common.h"
#include "DriverCore.h"
#include "DrvSecurity.h"
#include "ExceptionReporter.h"
#include "LeechCoreEngine.h"
#include "MachenikeString.h"
#include "RpcDispatcher.h"
#include "TransportManager.h"
#include "Utils.h"
#include "wsk_server.h"

#ifndef BOOL
typedef int BOOL;
typedef int *PBOOL;
#endif

typedef NTSTATUS(NTAPI *PFN_RtlGetCompressionWorkSpaceSize)(_In_ USHORT CompressionFormatAndEngine,
                                                            _Out_ PULONG CompressBufferWorkSpaceSize,
                                                            _Out_ PULONG CompressFragmentWorkSpaceSize);

typedef NTSTATUS(NTAPI *PFN_RtlCompressBuffer)(_In_ USHORT CompressionFormatAndEngine,
                                               _In_reads_bytes_(SourceBufferLength) PUCHAR SourceBuffer, _In_ ULONG SourceBufferLength,
                                               _Out_writes_bytes_to_(DestinationBufferLength, *FinalCompressedSize)
                                                   PUCHAR DestinationBuffer,
                                               _In_ ULONG DestinationBufferLength, _In_ ULONG ChunkSize, _Out_ PULONG FinalCompressedSize,
                                               _In_ PVOID WorkSpace);

typedef NTSTATUS(NTAPI *PFN_RtlDecompressBuffer)(_In_ USHORT CompressionFormatAndEngine,
                                                 _Out_writes_bytes_to_(UncompressedBufferSize, *FinalUncompressedSize)
                                                     PUCHAR UncompressedBuffer,
                                                 _In_ ULONG UncompressedBufferSize,
                                                 _In_reads_bytes_(CompressedBufferSize) PUCHAR CompressedBuffer,
                                                 _In_ ULONG CompressedBufferSize, _Out_ PULONG FinalUncompressedSize);

#define LEECHRPC_COMPRESS_MAXTHREADS 4

typedef struct _LEECHRPC_COMPRESS_SLOT
{
    volatile LONG BusyLock;
    PVOID pbWorkspace;
    PUCHAR pbCompBuffer; // 0x110000 常驻压缩输出缓冲
} LEECHRPC_COMPRESS_SLOT, *PLEECHRPC_COMPRESS_SLOT;

typedef struct _LEECHRPC_COMPRESS_CONTEXT
{
    volatile BOOLEAN fValid;
    volatile LONG iCompress;
    ULONG cbWorkspace;
    PFN_RtlGetCompressionWorkSpaceSize pfnRtlGetCompressionWorkSpaceSize;
    PFN_RtlCompressBuffer pfnRtlCompressBuffer;
    PFN_RtlDecompressBuffer pfnRtlDecompressBuffer;
    LEECHRPC_COMPRESS_SLOT Slots[LEECHRPC_COMPRESS_MAXTHREADS];
} LEECHRPC_COMPRESS_CONTEXT, *PLEECHRPC_COMPRESS_CONTEXT;

static LEECHRPC_COMPRESS_CONTEXT g_CompressCtx = {0};

#define LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS 16
#define LEECHAGENT_CLIENTKEEPALIVE_TIMEOUT_MS (30 * 1000)

typedef struct _LEECHRPC_CLIENT_ENTRY
{
    volatile ULONG dwRpcClientID;
    volatile HANDLE hLC;
    volatile LONG cActiveRequests;
    volatile ULONG64 qwLastTickCount64;
} LEECHRPC_CLIENT_ENTRY, *PLEECHRPC_CLIENT_ENTRY;

typedef struct _LEECHRPC_SERVER_CONTEXT
{
    MACHENIKE_KERNEL_INTERFACE *UserVar;
    BOOLEAN fValid;
    FAST_MUTEX LockClientList;
    LEECHRPC_CLIENT_ENTRY ClientList[LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS];
} LEECHRPC_SERVER_CONTEXT, *PLEECHRPC_SERVER_CONTEXT;
static LEECHRPC_SERVER_CONTEXT ctxLeechRpc = {0};
static MACHENIKE_KERNEL_INTERFACE *g_pRpcUserVar = NULL;
#ifdef ExAcquireFastMutex
#undef ExAcquireFastMutex
#endif
#define ExAcquireFastMutex(m)                                                                                                              \
    do                                                                                                                                     \
    {                                                                                                                                      \
        if (g_pRpcUserVar && g_pRpcUserVar->Func.ExAcquireFastMutex)                                                                       \
            g_pRpcUserVar->Func.ExAcquireFastMutex(m);                                                                                     \
    } while (0)

#ifdef ExReleaseFastMutex
#undef ExReleaseFastMutex
#endif
#define ExReleaseFastMutex(m)                                                                                                              \
    do                                                                                                                                     \
    {                                                                                                                                      \
        if (g_pRpcUserVar && g_pRpcUserVar->Func.ExReleaseFastMutex)                                                                       \
            g_pRpcUserVar->Func.ExReleaseFastMutex(m);                                                                                     \
    } while (0)

#ifdef ExAllocatePoolWithTag
#undef ExAllocatePoolWithTag
#endif
#define ExAllocatePoolWithTag(t, s, tag)                                                                                                   \
    ((g_pRpcUserVar && g_pRpcUserVar->Func.ExAllocatePoolWithTag) ? g_pRpcUserVar->Func.ExAllocatePoolWithTag(t, s, tag) : NULL)

#ifdef ExFreePoolWithTag
#undef ExFreePoolWithTag
#endif
#define ExFreePoolWithTag(p, tag)                                                                                                          \
    do                                                                                                                                     \
    {                                                                                                                                      \
        if (g_pRpcUserVar && g_pRpcUserVar->Func.ExFreePoolWithTag)                                                                        \
        {                                                                                                                                  \
            g_pRpcUserVar->Func.ExFreePoolWithTag(p, tag);                                                                                 \
        }                                                                                                                                  \
    } while (0)

static __forceinline ULONG64 MkGetTickCount64(VOID) { return (SharedUserData->TickCountQuad * SharedUserData->TickCountMultiplier) >> 24; }

static VOID LeechRPC_WaitSlotDrainLocked(_In_ ULONG slotIdx)
{
    // 防御性超时等待未决请求完成（最多等待 200ms），绝不陷入无休止死循环
    ULONG waitAttempts = 0;
    while (ctxLeechRpc.ClientList[slotIdx].cActiveRequests > 0 && waitAttempts < 40)
    {
        ExReleaseFastMutex(&ctxLeechRpc.LockClientList);
        LARGE_INTEGER Delay;
        Delay.QuadPart = -10 * 1000 * 5; // 5ms
        if (ctxLeechRpc.UserVar && ctxLeechRpc.UserVar->Func.KeDelayExecutionThread)
        {
            ctxLeechRpc.UserVar->Func.KeDelayExecutionThread(KernelMode, FALSE, &Delay);
        }
        else
        {
            _mm_pause();
        }
        waitAttempts++;
        ExAcquireFastMutex(&ctxLeechRpc.LockClientList);
    }
}

static HANDLE LeechRPC_LcHandle_LookupEx(_In_ ULONG dwRpcClientID, _Out_opt_ PULONG pSlotIdx)
{
    HANDLE hLC = NULL;
    if (pSlotIdx)
    {
        *pSlotIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
    }
    if (!ctxLeechRpc.fValid || !dwRpcClientID)
    {
        return NULL;
    }
    ExAcquireFastMutex(&ctxLeechRpc.LockClientList);
    for (ULONG i = 0; i < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS; i++)
    {
        if (ctxLeechRpc.ClientList[i].dwRpcClientID == dwRpcClientID && ctxLeechRpc.ClientList[i].hLC)
        {
            _InterlockedIncrement(&ctxLeechRpc.ClientList[i].cActiveRequests);
            ctxLeechRpc.ClientList[i].qwLastTickCount64 = MkGetTickCount64();
            hLC = ctxLeechRpc.ClientList[i].hLC;
            if (pSlotIdx)
            {
                *pSlotIdx = i;
            }
            break;
        }
    }
    ExReleaseFastMutex(&ctxLeechRpc.LockClientList);
    return hLC;
}

static BOOLEAN LeechRPC_LcHandle_New(_In_ ULONG dwRpcClientID, _In_ HANDLE hLC, _Out_opt_ PULONG pSlotIdx, _In_ BOOLEAN fAddRef)
{
    if (pSlotIdx)
    {
        *pSlotIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
    }
    if (!ctxLeechRpc.fValid || !dwRpcClientID || !hLC)
    {
        return FALSE;
    }

    HANDLE hOldToClose = NULL;
    BOOLEAN fOldDrained = TRUE;
    ULONG targetIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
    ULONG64 nowTick = MkGetTickCount64();

    ExAcquireFastMutex(&ctxLeechRpc.LockClientList);

    // 1. 优先检查是否存在相同 dwRpcClientID 的旧残留槽位
    for (ULONG i = 0; i < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS; i++)
    {
        if (ctxLeechRpc.ClientList[i].dwRpcClientID == dwRpcClientID)
        {
            targetIdx = i;
            break;
        }
    }

    // 2. 寻找空闲槽位
    if (targetIdx >= LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS)
    {
        for (ULONG i = 0; i < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS; i++)
        {
            if (!ctxLeechRpc.ClientList[i].dwRpcClientID)
            {
                targetIdx = i;
                break;
            }
        }
    }

    // 3. 若 16 槽位全满，按 LRU 淘汰最久未活跃且无并发请求的槽位
    if (targetIdx >= LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS)
    {
        ULONG64 oldestTick = (ULONG64)-1;
        for (ULONG i = 0; i < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS; i++)
        {
            if (ctxLeechRpc.ClientList[i].cActiveRequests <= 0 && ctxLeechRpc.ClientList[i].qwLastTickCount64 < oldestTick)
            {
                oldestTick = ctxLeechRpc.ClientList[i].qwLastTickCount64;
                targetIdx = i;
            }
        }
    }

    if (targetIdx < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS)
    {
        // 先原子清空旧句柄，令无锁直通快路径立即失效；保留 dwRpcClientID 占位防止排空期间被其他线程抢占
        hOldToClose = (HANDLE)_InterlockedExchangePointer((PVOID volatile *)&ctxLeechRpc.ClientList[targetIdx].hLC, NULL);
        if (hOldToClose || ctxLeechRpc.ClientList[targetIdx].cActiveRequests > 0)
        {
            LeechRPC_WaitSlotDrainLocked(targetIdx);
            if (ctxLeechRpc.ClientList[targetIdx].cActiveRequests > 0)
            {
                fOldDrained = FALSE;
                DBG("[-] LeechRPC_LcHandle_New: Slot %u still has %ld active requests after drain timeout", targetIdx,
                    ctxLeechRpc.ClientList[targetIdx].cActiveRequests);
            }
        }

        if (!fOldDrained)
        {
            ExReleaseFastMutex(&ctxLeechRpc.LockClientList);
            return FALSE;
        }

        // 若排空等待期间有并发同 ClientID 写入，同样收回并排空旧句柄
        HANDLE hRaceOld = (HANDLE)_InterlockedExchangePointer((PVOID volatile *)&ctxLeechRpc.ClientList[targetIdx].hLC, NULL);
        if (hRaceOld && hRaceOld != hLC)
        {
            LeechRPC_WaitSlotDrainLocked(targetIdx);
            if (ctxLeechRpc.ClientList[targetIdx].cActiveRequests > 0)
            {
                ExReleaseFastMutex(&ctxLeechRpc.LockClientList);
                if (hOldToClose && hOldToClose != hLC)
                {
                    LcClose(hOldToClose);
                }
                return FALSE;
            }
            if (!hOldToClose)
            {
                hOldToClose = hRaceOld;
            }
            else if (hRaceOld != hOldToClose)
            {
                ExReleaseFastMutex(&ctxLeechRpc.LockClientList);
                LcClose(hRaceOld);
                ExAcquireFastMutex(&ctxLeechRpc.LockClientList);
            }
        }

        ctxLeechRpc.ClientList[targetIdx].cActiveRequests = fAddRef ? 1 : 0;
        ctxLeechRpc.ClientList[targetIdx].dwRpcClientID = dwRpcClientID;
        ctxLeechRpc.ClientList[targetIdx].qwLastTickCount64 = nowTick;
        _InterlockedExchangePointer((PVOID volatile *)&ctxLeechRpc.ClientList[targetIdx].hLC, hLC);
        if (pSlotIdx)
        {
            *pSlotIdx = targetIdx;
        }
        ExReleaseFastMutex(&ctxLeechRpc.LockClientList);
        if (hOldToClose && hOldToClose != hLC)
        {
            LcClose(hOldToClose);
        }
        return TRUE;
    }

    ExReleaseFastMutex(&ctxLeechRpc.LockClientList);
    return FALSE;
}

VOID LeechRPC_LcHandle_Close(_In_ ULONG dwRpcClientID, _In_ BOOLEAN fReasonTimeout)
{
    if (!ctxLeechRpc.fValid || !dwRpcClientID)
    {
        return; // 引擎未初始化时直接跳过，防止空指针互斥体崩溃
    }

    if (fReasonTimeout)
    {
        DBG("LeechRPC_LcHandle_Close [RpcClientId=0x%08X (%u)]: Handle closed due to inactivity TIMEOUT", dwRpcClientID, dwRpcClientID);
    }
    HANDLE hLC = NULL;
    BOOLEAN fDrained = TRUE;

    ExAcquireFastMutex(&ctxLeechRpc.LockClientList);
    for (ULONG i = 0; i < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS; i++)
    {
        if (ctxLeechRpc.ClientList[i].dwRpcClientID == dwRpcClientID)
        {
            // 先原子清空 hLC 使传输层 Cached_hLC 快路径立即失效，排空期间保留 dwRpcClientID 占位防槽位被并发复写
            hLC = (HANDLE)_InterlockedExchangePointer((PVOID volatile *)&ctxLeechRpc.ClientList[i].hLC, NULL);
            LeechRPC_WaitSlotDrainLocked(i);
            if (ctxLeechRpc.ClientList[i].cActiveRequests > 0)
            {
                fDrained = FALSE;
                DBG("[-] LeechRPC_LcHandle_Close: Slot %u still has %ld active requests after drain timeout", i,
                    ctxLeechRpc.ClientList[i].cActiveRequests);
            }
            else
            {
                ctxLeechRpc.ClientList[i].dwRpcClientID = 0;
                ctxLeechRpc.ClientList[i].qwLastTickCount64 = 0;
                ctxLeechRpc.ClientList[i].cActiveRequests = 0;
            }
            break;
        }
    }
    ExReleaseFastMutex(&ctxLeechRpc.LockClientList);

    if (hLC && fDrained)
    {
        LcClose(hLC);
    }
}

static VOID LeechRPC_LcHandle_CloseAll(VOID)
{
    if (!ctxLeechRpc.fValid)
    {
        return;
    }

    for (ULONG i = 0; i < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS; i++)
    {
        ULONG clientId = ctxLeechRpc.ClientList[i].dwRpcClientID;
        if (clientId)
        {
            LeechRPC_LcHandle_Close(clientId, FALSE);
        }
    }
}

static VOID LeechRPC_CompressCleanup(VOID)
{
    g_CompressCtx.fValid = FALSE;
    _ReadWriteBarrier();
    for (ULONG i = 0; i < LEECHRPC_COMPRESS_MAXTHREADS; i++)
    {
        ULONG waitAttempts = 0;
        while (g_CompressCtx.Slots[i].BusyLock != 0 && waitAttempts < 40)
        {
            LARGE_INTEGER Delay;
            Delay.QuadPart = -10 * 1000 * 5; // 5ms
            if (g_pRpcUserVar && g_pRpcUserVar->Func.KeDelayExecutionThread)
            {
                g_pRpcUserVar->Func.KeDelayExecutionThread(KernelMode, FALSE, &Delay);
            }
            else
            {
                _mm_pause();
            }
            waitAttempts++;
        }
        if (g_CompressCtx.Slots[i].BusyLock != 0)
        {
            DBG("[-] LeechRPC_CompressCleanup: Slot %u BusyLock still held after wait, skip free to avoid UAF", i);
            continue;
        }
        if (g_CompressCtx.Slots[i].pbWorkspace)
        {
            ExFreePoolWithTag(g_CompressCtx.Slots[i].pbWorkspace, LC_POOL_TAG);
            g_CompressCtx.Slots[i].pbWorkspace = NULL;
        }
        if (g_CompressCtx.Slots[i].pbCompBuffer)
        {
            ExFreePoolWithTag(g_CompressCtx.Slots[i].pbCompBuffer, LC_POOL_TAG);
            g_CompressCtx.Slots[i].pbCompBuffer = NULL;
        }
    }
}

static BOOLEAN LeechRPC_CompressInit(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    LeechRPC_CompressCleanup();
    if (!UserVar || !UserVar->Func.RtlGetCompressionWorkSpaceSize ||
        !UserVar->Func.RtlCompressBuffer || !UserVar->Func.RtlDecompressBuffer)
    {
        DBG("[-] LeechRPC_CompressInit: Compression routines not resolved in UserVar");
        return FALSE;
    }

    g_CompressCtx.pfnRtlGetCompressionWorkSpaceSize = UserVar->Func.RtlGetCompressionWorkSpaceSize;
    g_CompressCtx.pfnRtlCompressBuffer = UserVar->Func.RtlCompressBuffer;
    g_CompressCtx.pfnRtlDecompressBuffer = UserVar->Func.RtlDecompressBuffer;

    ULONG cbWorkSpace = 0;
    ULONG cbFragment = 0;
    NTSTATUS status =
        g_CompressCtx.pfnRtlGetCompressionWorkSpaceSize(COMPRESSION_FORMAT_XPRESS | COMPRESSION_ENGINE_STANDARD, &cbWorkSpace, &cbFragment);

    if (!NT_SUCCESS(status) || cbWorkSpace == 0)
    {
        DBG("[-] LeechRPC_CompressInit: RtlGetCompressionWorkSpaceSize failed (status=0x%08X)", status);
        return FALSE;
    }

    g_CompressCtx.cbWorkspace = cbWorkSpace;
    for (ULONG i = 0; i < LEECHRPC_COMPRESS_MAXTHREADS; i++)
    {
        g_CompressCtx.Slots[i].BusyLock = 0;
        g_CompressCtx.Slots[i].pbWorkspace = ExAllocatePoolWithTag(NonPagedPoolNx, cbWorkSpace, LC_POOL_TAG);
        g_CompressCtx.Slots[i].pbCompBuffer = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, 0x110000, LC_POOL_TAG);
        if (!g_CompressCtx.Slots[i].pbWorkspace || !g_CompressCtx.Slots[i].pbCompBuffer)
        {
            DBG("[-] LeechRPC_CompressInit: Failed to allocate workspace or buffer [%u]", i);
            LeechRPC_CompressCleanup();
            return FALSE;
        }
        RtlZeroMemory(g_CompressCtx.Slots[i].pbWorkspace, cbWorkSpace);
    }

    g_CompressCtx.fValid = TRUE;
    DBG("[+] LeechRPC_CompressInit: Initialized successfully with workspace=%lu bytes, slots=%u", cbWorkSpace,
        LEECHRPC_COMPRESS_MAXTHREADS);
    return TRUE;
}

static VOID LeechRPC_CompressMsg(_Inout_ PLEECHRPC_MSG_BIN pMsg, _In_ BOOLEAN fCompressDisable)
{
    if (!g_CompressCtx.fValid || !pMsg || pMsg->cb < 0x4000 || fCompressDisable)
    {
        return;
    }

    // 保护上限：单帧载荷超过 1MB + 64KB (0x110000) 时安全跳过压缩，走原始直传
    if (pMsg->cb > 0x110000)
    {
        return;
    }

    // 多通道无阻塞抢占独占压缩槽位，杜绝跨核/多连接共享压缩缓冲产生竞态数据串扰
    ULONG baseIdx = (ULONG)InterlockedIncrement(&g_CompressCtx.iCompress);
    PLEECHRPC_COMPRESS_SLOT pSlot = NULL;
    for (ULONG probe = 0; probe < LEECHRPC_COMPRESS_MAXTHREADS; probe++)
    {
        ULONG idx = (baseIdx + probe) & (LEECHRPC_COMPRESS_MAXTHREADS - 1);
        if (_InterlockedCompareExchange(&g_CompressCtx.Slots[idx].BusyLock, 1, 0) == 0)
        {
            pSlot = &g_CompressCtx.Slots[idx];
            break;
        }
    }
    if (!pSlot)
    {
        return;
    }
    if (!g_CompressCtx.fValid)
    {
        _InterlockedExchange(&pSlot->BusyLock, 0);
        return;
    }

    if (pSlot->pbCompBuffer && pSlot->pbWorkspace)
    {
        BOOLEAN fSkipFullCompress = FALSE;
        // 中大包 (>= 16KB) 高熵快速采样：跳过 ReadScatter 元数据区从真实页数据区起采 4KB，若不可压缩 (<15% 压缩率) 立即跳过整包压缩
        if (pMsg->cb >= 0x4000)
        {
            ULONG sampleLen = 0x1000;
            ULONG dataStart = 0;
            if (pMsg->tpMsg == LEECHRPC_MSGTYPE_READSCATTER_RSP)
            {
                ULONG64 cMEMs = pMsg->qwData[0];
                if (cMEMs > 0 && cMEMs <= 0x2000)
                {
                    ULONG metaBytes = (ULONG)(cMEMs * sizeof(MEM_SCATTER));
                    if (metaBytes < pMsg->cb)
                    {
                        dataStart = metaBytes;
                    }
                }
            }
            ULONG sampleOff = (dataStart > 0) ? dataStart : ((pMsg->cb >= 0x8000) ? 0x2000 : 0x1000);
            if (sampleOff + sampleLen <= pMsg->cb)
            {
                ULONG cbSampleComp = 0;
                NTSTATUS ntSample = g_CompressCtx.pfnRtlCompressBuffer(
                    COMPRESSION_FORMAT_XPRESS | COMPRESSION_ENGINE_STANDARD,
                    pMsg->pb + sampleOff, sampleLen,
                    pSlot->pbCompBuffer, sampleLen, 4096, &cbSampleComp, pSlot->pbWorkspace);
                if (ntSample != 0x00000117L && (!NT_SUCCESS(ntSample) || cbSampleComp >= (sampleLen - (sampleLen * 15 / 100))))
                {
                    fSkipFullCompress = TRUE;
                }
            }
        }

        if (!fSkipFullCompress)
        {
            ULONG cbCompActual = 0;
            NTSTATUS nt = g_CompressCtx.pfnRtlCompressBuffer(COMPRESSION_FORMAT_XPRESS | COMPRESSION_ENGINE_STANDARD, pMsg->pb, pMsg->cb,
                                                             pSlot->pbCompBuffer, pMsg->cb, 4096, &cbCompActual, pSlot->pbWorkspace);

            // 状态 0x00000117L 为 STATUS_BUFFER_ALL_ZEROS (全零缓冲区被高效压缩)
            if ((NT_SUCCESS(nt) || nt == 0x00000117L) && (cbCompActual > 0) && (cbCompActual < pMsg->cb))
            {
                RtlCopyMemory(pMsg->pb, pSlot->pbCompBuffer, cbCompActual);
                pMsg->cbDecompress = pMsg->cb;
                pMsg->cb = cbCompActual;
                pMsg->cbMsg = sizeof(LEECHRPC_MSG_BIN) + cbCompActual;
                pMsg->flags &= ~LEECHRPC_FLAG_NOCOMPRESS;
            }
        }
    }

    _InterlockedExchange(&pSlot->BusyLock, 0);
}

static BOOLEAN LeechRPC_DecompressMsg(_In_ PLEECHRPC_MSG_BIN pMsgIn, _Out_ PLEECHRPC_MSG_BIN *ppMsgOut)
{
    *ppMsgOut = NULL;
    if (!pMsgIn || !pMsgIn->cbDecompress)
    {
        return FALSE;
    }

    if (!g_CompressCtx.fValid || (pMsgIn->cbDecompress > 0x01000000))
    {
        return FALSE;
    }

    ULONG cbAlloc = sizeof(LEECHRPC_MSG_BIN) + pMsgIn->cbDecompress;
    PLEECHRPC_MSG_BIN pMsgOut = (PLEECHRPC_MSG_BIN)ExAllocatePoolWithTag(NonPagedPoolNx, cbAlloc, LC_POOL_TAG);
    if (!pMsgOut)
    {
        return FALSE;
    }

    RtlCopyMemory(pMsgOut, pMsgIn, sizeof(LEECHRPC_MSG_BIN));

    ULONG cbDecompActual = 0;
    NTSTATUS nt = g_CompressCtx.pfnRtlDecompressBuffer(COMPRESSION_FORMAT_XPRESS, pMsgOut->pb, pMsgIn->cbDecompress, pMsgIn->pb, pMsgIn->cb,
                                                       &cbDecompActual);

    if (!NT_SUCCESS(nt) || cbDecompActual != pMsgIn->cbDecompress)
    {
        ExFreePoolWithTag(pMsgOut, LC_POOL_TAG);
        return FALSE;
    }

    pMsgOut->cb = cbDecompActual;
    pMsgOut->cbMsg = sizeof(LEECHRPC_MSG_BIN) + cbDecompActual;
    pMsgOut->cbDecompress = 0;
    *ppMsgOut = pMsgOut;
    return TRUE;
}

NTSTATUS MkRpc_Init(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    DBG("MkRpc_Init: Initializing RPC dispatch engine...");
    ctxLeechRpc.UserVar = UserVar;
    g_pRpcUserVar = UserVar;

    LeechRPC_CompressInit(UserVar);

    if (!ctxLeechRpc.fValid)
    {
        ctxLeechRpc.LockClientList.Count = 1;
        ctxLeechRpc.LockClientList.Owner = NULL;
        ctxLeechRpc.LockClientList.Contention = 0;
        if (UserVar->Func.KeInitializeEvent)
        {
            UserVar->Func.KeInitializeEvent(&ctxLeechRpc.LockClientList.Event, SynchronizationEvent, FALSE);
        }
        RtlZeroMemory(ctxLeechRpc.ClientList, sizeof(ctxLeechRpc.ClientList));
        ctxLeechRpc.fValid = TRUE;
    }
    NTSTATUS status = LcCore_Initialize(UserVar);
    DBG("MkRpc_Init: Engine init completed with status=0x%08X", status);
    if (!NT_SUCCESS(status))
    {
        DBG("MkRpc_Init: LcCore_Initialize failed, cleaning up RPC resources...");
        MkRpc_Cleanup(UserVar);
        return status;
    }
    return status;
}

VOID MkRpc_Cleanup(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!UserVar)
    {
        UserVar = ctxLeechRpc.UserVar;
    }

    DBG("MkRpc_Cleanup: Cleaning up RPC clients...");
    if (ctxLeechRpc.fValid)
    {
        LeechRPC_LcHandle_CloseAll();
        ctxLeechRpc.fValid = FALSE;
    }
    LeechRPC_CompressCleanup();
    LcCore_Cleanup();
    DBG("MkRpc_Cleanup: Cleaned up successfully");
}

static NTSTATUS MkRpc_HandleHeartbeat(_In_ PLEECHRPC_MSG_HDR pReq, _In_ ULONG cbIn, _Out_ PUCHAR *ppbOut, _Out_ PULONG pcbOut,
                                      _Inout_updates_bytes_opt_(cbDirectOutMax) PUCHAR pbDirectOut, _In_ ULONG cbDirectOutMax)
{
    DBG("MkRpc_HandleHeartbeat: Heartbeat/Ping received from ClientId=%u", pReq->dwRpcClientID);

    // 低频心跳周期中集中执行安全门禁：硬件断点仅上报不熔断；代码自完整性与数学不变量违规即熔断
    DrvSecurity::AuditHardwareBreakpoints();
    if (!DrvSecurity::VerifyTextIntegrity() || !DrvSecurity::VerifyAuthStateInvariant())
    {
        TransportManager::SetSessionCryptKey(0);
        return STATUS_ACCESS_DENIED;
    }

    ULONG64 clientChallenge = 0;
    ULONG64 clientResponse = 0;
    ULONG64 driverChallenge = 0;
    ULONG64 driverResponse = 0;
    BOOLEAN fUseHeartbeatStruct = (cbIn >= sizeof(LEECHRPC_MSG_HEARTBEAT));
#if ENABLE_AUTH
    if (!fUseHeartbeatStruct)
    {
        return STATUS_ACCESS_DENIED;
    }
#endif

    if (fUseHeartbeatStruct)
    {
        PLEECHRPC_MSG_HEARTBEAT pHbIn = (PLEECHRPC_MSG_HEARTBEAT)pReq;
        clientChallenge = pHbIn->qwChallenge;
        clientResponse = pHbIn->qwResponse;
    }

    BOOLEAN fAllowNewHandshake = (pReq->tpMsg == LEECHRPC_MSGTYPE_PING_REQ && clientResponse == 0);
    if (!DrvSecurity::VerifyAndRefreshChallenge(clientChallenge, clientResponse, &driverChallenge, &driverResponse, fAllowNewHandshake))
    {
        ExceptionReporter_ReportFormat("MkRpc_HandleHeartbeat", STATUS_ACCESS_DENIED,
            "Heartbeat challenge failed (ClientId=%u, cbIn=%u)", pReq->dwRpcClientID, cbIn);
        return STATUS_ACCESS_DENIED;
    }

#if !ENABLE_AUTH
    // 免认证调试模式：无论客户端发送何种心跳结构，始终回复标准 24 字节 PING_RSP，
    // 兼容所有历史版本的 LeechCore / VMM 客户端，杜绝客户端由于 cbMsg!=24 判定失败而主动 Close 断开
    ULONG cbRsp = sizeof(LEECHRPC_MSG_HDR);
    fUseHeartbeatStruct = FALSE;
#else
    ULONG cbRsp = fUseHeartbeatStruct ? sizeof(LEECHRPC_MSG_HEARTBEAT) : sizeof(LEECHRPC_MSG_HDR);
#endif
    PLEECHRPC_MSG_HDR pRsp = NULL;
    if (pbDirectOut && cbDirectOutMax >= cbRsp)
    {
        pRsp = (PLEECHRPC_MSG_HDR)pbDirectOut;
    }
    else
    {
        pRsp = (PLEECHRPC_MSG_HDR)ExAllocatePoolWithTag(NonPagedPoolNx, cbRsp, LC_POOL_TAG);
    }
    if (!pRsp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(pRsp, cbRsp);
    pRsp->dwMagic = LEECHRPC_MSGMAGIC;
    pRsp->cbMsg = cbRsp;
    pRsp->tpMsg = (pReq->tpMsg == LEECHRPC_MSGTYPE_PING_REQ) ? LEECHRPC_MSGTYPE_PING_RSP : LEECHRPC_MSGTYPE_KEEPALIVE_RSP;
    pRsp->fMsgResult = TRUE;
    pRsp->dwRpcClientID = pReq->dwRpcClientID;
    pRsp->flags = 0;

    if (fUseHeartbeatStruct)
    {
        PLEECHRPC_MSG_HEARTBEAT pHbRsp = (PLEECHRPC_MSG_HEARTBEAT)pRsp;
        pHbRsp->qwChallenge = driverChallenge;
        pHbRsp->qwResponse = driverResponse;
    }

    *ppbOut = (PUCHAR)pRsp;
    *pcbOut = cbRsp;
    return STATUS_SUCCESS;
}

static NTSTATUS MkRpc_HandleOpen(_In_ PLEECHRPC_MSG_OPEN pReqOpen, _Out_ PUCHAR *ppbOut, _Out_ PULONG pcbOut, _Out_opt_ PHANDLE phLCOut,
                                 _Out_opt_ PULONG pSlotIdxOut)
{
    if (phLCOut)
        *phLCOut = NULL;
    if (pSlotIdxOut)
        *pSlotIdxOut = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;

    DBG("MkRpc_HandleOpen: Open request from ClientId=%u", pReqOpen->dwRpcClientID);
    PLC_CONFIG_ERRORINFO pLcErrorInfo = NULL;
    HANDLE hLC = LcCreateEx(ctxLeechRpc.UserVar, &pReqOpen->cfg, &pLcErrorInfo);
    ULONG slotIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;

    if (hLC && !LeechRPC_LcHandle_New(pReqOpen->dwRpcClientID, hLC, &slotIdx, TRUE))
    {
        DBG("MkRpc_HandleOpen: Failed to register hLC into client list (max clients reached)");
        LcClose(hLC);
        hLC = NULL;
    }
    if (phLCOut)
        *phLCOut = hLC;
    if (pSlotIdxOut)
        *pSlotIdxOut = slotIdx;
    DBG("MkRpc_HandleOpen: ClientId=%u opened with hLC=%p (slot=%u)", pReqOpen->dwRpcClientID, hLC, slotIdx);

    ULONG cbErrorInfo = pLcErrorInfo ? pLcErrorInfo->cbStruct : sizeof(LC_CONFIG_ERRORINFO);
    ULONG cbRsp = sizeof(LEECHRPC_MSG_OPEN) + (cbErrorInfo > sizeof(LC_CONFIG_ERRORINFO) ? cbErrorInfo - sizeof(LC_CONFIG_ERRORINFO) : 0);

    PLEECHRPC_MSG_OPEN pRspOpen = (PLEECHRPC_MSG_OPEN)ExAllocatePoolWithTag(NonPagedPoolNx, cbRsp, LC_POOL_TAG);
    if (!pRspOpen)
    {
        if (slotIdx < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS)
        {
            _InterlockedDecrement(&ctxLeechRpc.ClientList[slotIdx].cActiveRequests);
        }
        if (pLcErrorInfo)
        {
            ExFreePoolWithTag(pLcErrorInfo, LC_POOL_TAG);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(pRspOpen, cbRsp);
    pRspOpen->dwMagic = LEECHRPC_MSGMAGIC;
    pRspOpen->cbMsg = cbRsp;
    pRspOpen->tpMsg = LEECHRPC_MSGTYPE_OPEN_RSP;
    pRspOpen->fMsgResult = TRUE;
    pRspOpen->fValidOpen = (hLC != NULL);
    pRspOpen->dwRpcClientID = pReqOpen->dwRpcClientID;

    if (pRspOpen->fValidOpen)
    {
        PLC_CONTEXT ctxLC = (PLC_CONTEXT)hLC;
        if (ctxLC)
        {
            RtlCopyMemory(&pRspOpen->cfg, &ctxLC->Config, sizeof(LC_CONFIG));
        }
        else
        {
            RtlCopyMemory(&pRspOpen->cfg, &pReqOpen->cfg, sizeof(LC_CONFIG));
        }
        // 允许压缩协商：若服务端 XPRESS 引擎就绪且客户端未显式禁用压缩，则激活下行压缩能力
        if (g_CompressCtx.fValid && !pReqOpen->cfg.fRemoteDisableCompress)
        {
            pRspOpen->cfg.fRemoteDisableCompress = FALSE;
        }
        else
        {
            pRspOpen->cfg.fRemoteDisableCompress = TRUE;
        }
        pRspOpen->flags = LEECHRPC_FLAG_FNEXIST_ReadScatterMEM | LEECHRPC_FLAG_FNEXIST_WriteScatterMEM | LEECHRPC_FLAG_FNEXIST_Close |
                          LEECHRPC_FLAG_FNEXIST_Command | LEECHRPC_FLAG_FNEXIST_GetOption | LEECHRPC_FLAG_FNEXIST_SetOption;
    }
    if (slotIdx < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS)
    {
        _InterlockedDecrement(&ctxLeechRpc.ClientList[slotIdx].cActiveRequests);
    }

    if (pLcErrorInfo)
    {
        RtlCopyMemory(&pRspOpen->errorinfo, pLcErrorInfo, pLcErrorInfo->cbStruct);
        ExFreePoolWithTag(pLcErrorInfo, LC_POOL_TAG);
    }
    else
    {
        pRspOpen->errorinfo.dwVersion = LC_CONFIG_ERRORINFO_VERSION;
        pRspOpen->errorinfo.cbStruct = sizeof(LC_CONFIG_ERRORINFO);
    }

    *ppbOut = (PUCHAR)pRspOpen;
    *pcbOut = cbRsp;
    return STATUS_SUCCESS;
}

static NTSTATUS MkRpc_HandleClose(_In_ PLEECHRPC_MSG_HDR pReq, _Out_ PUCHAR *ppbOut, _Out_ PULONG pcbOut,
                                  _Inout_updates_bytes_opt_(cbDirectOutMax) PUCHAR pbDirectOut, _In_ ULONG cbDirectOutMax)
{
    DBG("MkRpc_HandleClose: Closing ClientId=%u", pReq->dwRpcClientID);
    LeechRPC_LcHandle_Close(pReq->dwRpcClientID, FALSE);
    DrvSecurity::ResetChallengeState();

    PLEECHRPC_MSG_HDR pRsp = NULL;
    if (pbDirectOut && cbDirectOutMax >= sizeof(LEECHRPC_MSG_HDR))
    {
        pRsp = (PLEECHRPC_MSG_HDR)pbDirectOut;
    }
    else
    {
        pRsp = (PLEECHRPC_MSG_HDR)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(LEECHRPC_MSG_HDR), LC_POOL_TAG);
    }
    if (!pRsp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    pRsp->dwMagic = LEECHRPC_MSGMAGIC;
    pRsp->cbMsg = sizeof(LEECHRPC_MSG_HDR);
    pRsp->tpMsg = LEECHRPC_MSGTYPE_CLOSE_RSP;
    pRsp->fMsgResult = TRUE;
    pRsp->dwRpcClientID = pReq->dwRpcClientID;
    pRsp->flags = 0;

    *ppbOut = (PUCHAR)pRsp;
    *pcbOut = sizeof(LEECHRPC_MSG_HDR);
    return STATUS_SUCCESS;
}

static NTSTATUS MkRpc_HandleGetOption(_In_ HANDLE hLC, _In_opt_ PLEECHRPC_MSG_DATA pReqData, _Out_ PUCHAR *ppbOut, _Out_ PULONG pcbOut,
                                      _Inout_updates_bytes_opt_(cbDirectOutMax) PUCHAR pbDirectOut, _In_ ULONG cbDirectOutMax)
{
    PLEECHRPC_MSG_DATA pRspData = NULL;
    if (pbDirectOut && cbDirectOutMax >= sizeof(LEECHRPC_MSG_DATA))
    {
        pRspData = (PLEECHRPC_MSG_DATA)pbDirectOut;
    }
    else
    {
        pRspData = (PLEECHRPC_MSG_DATA)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(LEECHRPC_MSG_DATA), LC_POOL_TAG);
    }
    if (!pRspData)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(pRspData, sizeof(LEECHRPC_MSG_DATA));
    pRspData->dwMagic = LEECHRPC_MSGMAGIC;
    pRspData->cbMsg = sizeof(LEECHRPC_MSG_DATA);
    pRspData->tpMsg = LEECHRPC_MSGTYPE_GETOPTION_RSP;
    pRspData->dwRpcClientID = pReqData ? pReqData->dwRpcClientID : 0;
    pRspData->qwData[0] = 0;
    pRspData->fMsgResult = TRUE;

    if (pReqData && hLC)
    {
        LcGetOption(hLC, pReqData->qwData[0], &pRspData->qwData[0]);
    }

    DBG("MkRpc_HandleGetOption [ClientId=%u]: Option=0x%llX, result=%d, val=0x%llX", pReqData ? pReqData->dwRpcClientID : 0,
        pReqData ? pReqData->qwData[0] : 0, pRspData->fMsgResult, pRspData->qwData[0]);

    *ppbOut = (PUCHAR)pRspData;
    *pcbOut = sizeof(LEECHRPC_MSG_DATA);
    return STATUS_SUCCESS;
}

static NTSTATUS MkRpc_HandleSetOption(_In_ HANDLE hLC, _In_opt_ PLEECHRPC_MSG_DATA pReqData, _Out_ PUCHAR *ppbOut, _Out_ PULONG pcbOut,
                                      _Inout_updates_bytes_opt_(cbDirectOutMax) PUCHAR pbDirectOut, _In_ ULONG cbDirectOutMax)
{
    PLEECHRPC_MSG_HDR pRsp = NULL;
    if (pbDirectOut && cbDirectOutMax >= sizeof(LEECHRPC_MSG_HDR))
    {
        pRsp = (PLEECHRPC_MSG_HDR)pbDirectOut;
    }
    else
    {
        pRsp = (PLEECHRPC_MSG_HDR)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(LEECHRPC_MSG_HDR), LC_POOL_TAG);
    }
    if (!pRsp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(pRsp, sizeof(LEECHRPC_MSG_HDR));
    pRsp->dwMagic = LEECHRPC_MSGMAGIC;
    pRsp->cbMsg = sizeof(LEECHRPC_MSG_HDR);
    pRsp->tpMsg = LEECHRPC_MSGTYPE_SETOPTION_RSP;
    pRsp->dwRpcClientID = pReqData ? pReqData->dwRpcClientID : 0;

    if (pReqData)
    {
        pRsp->fMsgResult = LcSetOption(hLC, pReqData->qwData[0], pReqData->qwData[1]);
    }
    else
    {
        pRsp->fMsgResult = FALSE;
    }

    *ppbOut = (PUCHAR)pRsp;
    *pcbOut = sizeof(LEECHRPC_MSG_HDR);
    return STATUS_SUCCESS;
}

static NTSTATUS MkRpc_HandleReadScatter(_Inout_opt_ PMK_TRANSPORT_CONTEXT pTransCtx, _In_ HANDLE hLC, _In_ PLEECHRPC_MSG_BIN pReqBin,
                                        _Out_ PUCHAR *ppbOut, _Out_ PULONG pcbOut,
                                        _Inout_updates_bytes_opt_(cbDirectOutMax) PUCHAR pbDirectOut, _In_ ULONG cbDirectOutMax,
                                        _In_ BOOLEAN fCompressDisable)
{
    ULONG64 qwMEMs = pReqBin->qwData[0];
    ULONG64 qwMax = pReqBin->qwData[1];

    if (qwMEMs == 0 || qwMEMs > 0x2000 || qwMax > (qwMEMs << 12) || pReqBin->cb != (ULONG)(qwMEMs * sizeof(MEM_SCATTER)))
    {
        DBG("[-] MkRpc: HandleReadScatter invalid param (cb=%lu, cMEMs=%llu, cbMax=%llu)", pReqBin->cb, qwMEMs, qwMax);
        return STATUS_INVALID_PARAMETER;
    }
    ULONG cMEMs = (ULONG)qwMEMs;
    ULONG cbMax = (ULONG)qwMax;

    if (pReqBin->cbDecompress != 0)
    {
        DBG("[-] MkRpc: HandleReadScatter compression not supported (cbDecompress=%lu)", pReqBin->cbDecompress);
        return STATUS_NOT_SUPPORTED;
    }

    ULONG cbMaxRspPayload = cMEMs * sizeof(MEM_SCATTER) + cbMax;
    ULONG cbMaxRspTotal = sizeof(LEECHRPC_MSG_BIN) + cbMaxRspPayload;
    BOOLEAN fDirectOut = (pbDirectOut && cbMaxRspTotal <= cbDirectOutMax);
    PLEECHRPC_MSG_BIN pRspBin = NULL;

    if (fDirectOut)
    {
        pRspBin = (PLEECHRPC_MSG_BIN)pbDirectOut;
    }
    else
    {
        pRspBin = (PLEECHRPC_MSG_BIN)ExAllocatePoolWithTag(NonPagedPoolNx, cbMaxRspTotal, LC_POOL_TAG);
        if (!pRspBin)
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    // cMEMs == 1 快路径下所有字段均在后续显式完整赋值，无需在此全量清零
    if (cMEMs == 1)
    {
        PMEM_SCATTER pReqMEM = (PMEM_SCATTER)pReqBin->pb;
        if (pReqMEM->cb > cbMax)
        {
            if (!fDirectOut)
            {
                ExFreePoolWithTag(pRspBin, LC_POOL_TAG);
            }
            return STATUS_INVALID_PARAMETER;
        }

        PMEM_SCATTER pMEM_Dst = (PMEM_SCATTER)pRspBin->pb;
        // 1. 完整拷贝描述符：必须保留 version (0xc0fe0002)、qwA、cb、iStack、vStack 等全部元数据，
        // 严禁字段漏拷导致客户端 sanity check 校验 version 失败而直接抛弃连接并调用 Close！
        RtlCopyMemory(pMEM_Dst, pReqMEM, sizeof(MEM_SCATTER));
        pMEM_Dst->f = FALSE;

        // ★★★ 极速单散列项物理直读快路径 (Direct System PTE Cache) ★★★
        ULONG64 tRead0 = MK_PERF_RDTSC();
        if (pReqMEM->cb > 0 && !MEM_SCATTER_ADDR_ISINVALID(pReqMEM))
        {
            LARGE_INTEGER pa;
            pa.QuadPart = pReqMEM->qwA;
            PUCHAR pbTargetDst = pRspBin->pb + sizeof(MEM_SCATTER);
            ULONG cbRead = LcPte_ReadPhysicalContiguous(pa, pbTargetDst, pReqMEM->cb);
            if (cbRead == pReqMEM->cb)
            {
                pMEM_Dst->f = TRUE;
            }
        }
        ULONG64 tRead1 = MK_PERF_RDTSC();

        ULONG cbReadTotal = pMEM_Dst->f ? pReqMEM->cb : 0;
        ULONG cbRspPayload = sizeof(MEM_SCATTER) + cbReadTotal;
        ULONG cbRspTotal = sizeof(LEECHRPC_MSG_BIN) + cbRspPayload;

        pRspBin->dwMagic = LEECHRPC_MSGMAGIC;
        pRspBin->tpMsg = LEECHRPC_MSGTYPE_READSCATTER_RSP;
        pRspBin->fMsgResult = TRUE;
        pRspBin->dwRpcClientID = pReqBin->dwRpcClientID;
        pRspBin->flags = LEECHRPC_FLAG_NOCOMPRESS;
        pRspBin->qwData[0] = 1;
        pRspBin->qwData[1] = cbReadTotal;
        pRspBin->cbDecompress = 0;
        pRspBin->cb = cbRspPayload;
        pRspBin->cbMsg = cbRspTotal;

#if ENABLE_TRANSPORT_PERF_TELEMETRY
        if (pTransCtx)
        {
            pTransCtx->Perf.SliceReqs++;
            pTransCtx->Perf.SlicePagesReq += 1;
            if (!pMEM_Dst->f)
            {
                pTransCtx->Perf.SlicePagesFail += 1;
            }
            pTransCtx->Perf.SliceRawReadBytes += cbReadTotal;
            pTransCtx->Perf.SliceReadTsc += (tRead1 - tRead0);
        }
#else
        UNREFERENCED_PARAMETER(pTransCtx);
        UNREFERENCED_PARAMETER(tRead0);
        UNREFERENCED_PARAMETER(tRead1);
#endif

        *ppbOut = (PUCHAR)pRspBin;
        *pcbOut = pRspBin->cbMsg;
        return STATUS_SUCCESS;
    }

    RtlZeroMemory(pRspBin, sizeof(LEECHRPC_MSG_BIN));
    PMEM_SCATTER stack_ppMEMs[32];
    PMEM_SCATTER *ppMEMs = stack_ppMEMs;
    BOOLEAN fFreePpMems = FALSE;
    if (pTransCtx && cMEMs <= 256)
    {
        ppMEMs = pTransCtx->CachedScatterPtrs;
    }
    else if (cMEMs > 32)
    {
        ppMEMs = (PMEM_SCATTER *)ExAllocatePoolWithTag(NonPagedPoolNx, cMEMs * sizeof(PMEM_SCATTER), LC_POOL_TAG);
        if (!ppMEMs)
        {
            if (!fDirectOut)
            {
                ExFreePoolWithTag(pRspBin, LC_POOL_TAG);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        fFreePpMems = TRUE;
    }

    // 1: 直接将请求体中的描述符复制到应答缓冲区头部
    PMEM_SCATTER pMEM_Dst = (PMEM_SCATTER)pRspBin->pb;
    RtlCopyMemory(pMEM_Dst, pReqBin->pb, cMEMs * sizeof(MEM_SCATTER));

    // 2: 零内存池分配 (Zero-Allocation) 原位直读设计：
    // 让每个散列项的 pb 直接指向响应包内部的数据承载区 (pRspBin->pb + cMEMs * sizeof(MEM_SCATTER))
    // 彻底根除每秒数千次动态 ExAllocatePoolWithTag(pbData) 引发的内核内存池全局自旋锁竞争与延迟毛刺！
    PUCHAR pbDataDst = pRspBin->pb + cMEMs * sizeof(MEM_SCATTER);
    ULONG cbDataOffset = 0;

    for (ULONG i = 0; i < cMEMs; i++)
    {
        if (pMEM_Dst[i].cb > PAGE_SIZE || pMEM_Dst[i].cb > (cbMax - cbDataOffset))
        {
            if (fFreePpMems)
            {
                ExFreePoolWithTag(ppMEMs, LC_POOL_TAG);
            }
            if (!fDirectOut)
            {
                ExFreePoolWithTag(pRspBin, LC_POOL_TAG);
            }
            return STATUS_INVALID_PARAMETER;
        }
        pMEM_Dst[i].pb = pbDataDst + cbDataOffset;
        pMEM_Dst[i].f = FALSE; // 防御性清零：杜绝客户端请求包中残留脏 f 导致跳过读取
        ppMEMs[i] = &pMEM_Dst[i];
        cbDataOffset += pMEM_Dst[i].cb;
    }

    // 3: 执行底层物理内存分散读取（数据直接灌入 pRspBin，常态下 100% 零拷贝）
    ULONG64 tRead0 = MK_PERF_RDTSC();
    LcReadScatter(hLC, cMEMs, ppMEMs);
    ULONG64 tRead1 = MK_PERF_RDTSC();

    // 4: 单趟完成统计、罕见空洞就地紧凑对齐（杜绝 Offset Shift）与客户端原始 pb 指针还原（杜绝 KASLR Leak）
    ULONG cbReadTotal = 0;
    ULONG cFailPages = 0;
    BOOLEAN hasHoles = FALSE;
    PUCHAR pWritePtr = pbDataDst;
    PMEM_SCATTER pMEM_Req = (PMEM_SCATTER)pReqBin->pb;
    for (ULONG i = 0; i < cMEMs; i++)
    {
        if (pMEM_Dst[i].f)
        {
            ULONG cbItem = pMEM_Dst[i].cb;
            if (hasHoles && pWritePtr != pMEM_Dst[i].pb)
            {
                RtlMoveMemory(pWritePtr, pMEM_Dst[i].pb, cbItem);
            }
            pWritePtr += cbItem;
            cbReadTotal += cbItem;
        }
        else
        {
            hasHoles = TRUE;
            cFailPages++;
        }
        pMEM_Dst[i].pb = pMEM_Req[i].pb;
    }

    ULONG cbRspPayload = cMEMs * sizeof(MEM_SCATTER) + cbReadTotal;
    ULONG cbRspTotal = sizeof(LEECHRPC_MSG_BIN) + cbRspPayload;

    pRspBin->dwMagic = LEECHRPC_MSGMAGIC;
    pRspBin->tpMsg = LEECHRPC_MSGTYPE_READSCATTER_RSP;
    pRspBin->fMsgResult = TRUE;
    pRspBin->dwRpcClientID = pReqBin->dwRpcClientID;
    pRspBin->flags = LEECHRPC_FLAG_NOCOMPRESS;
    pRspBin->qwData[0] = cMEMs;
    pRspBin->qwData[1] = cbReadTotal;
    pRspBin->cbDecompress = 0;
    pRspBin->cb = cbRspPayload;
    pRspBin->cbMsg = cbRspTotal;

    if (fFreePpMems)
    {
        ExFreePoolWithTag(ppMEMs, LC_POOL_TAG);
    }

    // ★★★ 对齐 R3 服务端：针对 >= 0x4000 (16KB) 的响应启用无锁 XPRESS 压缩 ★★★
    PLC_CONTEXT ctxLC = (PLC_CONTEXT)hLC;
    BOOLEAN fDisableComp = fCompressDisable || (ctxLC && ctxLC->Config.fRemoteDisableCompress);
    if (!fDisableComp && pRspBin->cb >= 0x4000)
    {
        ULONG64 tComp0 = MK_PERF_RDTSC();
        LeechRPC_CompressMsg(pRspBin, FALSE);
#if ENABLE_TRANSPORT_PERF_TELEMETRY
        if (pTransCtx)
        {
            pTransCtx->Perf.SliceCompTsc += (MK_PERF_RDTSC() - tComp0);
        }
#else
        UNREFERENCED_PARAMETER(tComp0);
#endif
    }

#if ENABLE_TRANSPORT_PERF_TELEMETRY
    if (pTransCtx)
    {
        pTransCtx->Perf.SliceReqs++;
        pTransCtx->Perf.SlicePagesReq += cMEMs;
        pTransCtx->Perf.SlicePagesFail += cFailPages;
        pTransCtx->Perf.SliceRawReadBytes += cbReadTotal;
        pTransCtx->Perf.SliceReadTsc += (tRead1 - tRead0);
    }
#else
    UNREFERENCED_PARAMETER(cFailPages);
    UNREFERENCED_PARAMETER(tRead0);
    UNREFERENCED_PARAMETER(tRead1);
#endif

    *ppbOut = (PUCHAR)pRspBin;
    *pcbOut = pRspBin->cbMsg;
    return STATUS_SUCCESS;
}

static NTSTATUS MkRpc_HandleWriteScatter(_Inout_opt_ PMK_TRANSPORT_CONTEXT pTransCtx, _In_ HANDLE hLC, _In_ PLEECHRPC_MSG_BIN pReqBin,
                                         _Out_ PUCHAR *ppbOut, _Out_ PULONG pcbOut,
                                         _Inout_updates_bytes_opt_(cbDirectOutMax) PUCHAR pbDirectOut, _In_ ULONG cbDirectOutMax,
                                         _In_ BOOLEAN fCompressDisable)
{
    UNREFERENCED_PARAMETER(fCompressDisable);
    ULONG64 qwMEMs = pReqBin->qwData[0];
    ULONG64 qwMax = pReqBin->qwData[1];

    if (qwMEMs == 0 || qwMEMs > 0x2000 || qwMax > (qwMEMs << 12) || pReqBin->cb < (ULONG)(qwMEMs * sizeof(MEM_SCATTER)))
    {
        DBG("[-] MkRpc: HandleWriteScatter invalid param (cMEMs=%llu, cbMax=%llu, cb=%lu)", qwMEMs, qwMax, pReqBin->cb);
        return STATUS_INVALID_PARAMETER;
    }
    ULONG cMEMs = (ULONG)qwMEMs;

    if (pReqBin->cbDecompress != 0)
    {
        DBG("[-] MkRpc: HandleWriteScatter compression not supported (cbDecompress=%lu)", pReqBin->cbDecompress);
        return STATUS_NOT_SUPPORTED;
    }

    PMEM_SCATTER stack_ppMEMs[32];
    PMEM_SCATTER *ppMEMs = stack_ppMEMs;
    BOOLEAN fFreePpMems = FALSE;
    if (pTransCtx && cMEMs <= 256)
    {
        ppMEMs = pTransCtx->CachedScatterPtrs;
    }
    else if (cMEMs > 32)
    {
        ppMEMs = (PMEM_SCATTER *)ExAllocatePoolWithTag(NonPagedPoolNx, cMEMs * sizeof(PMEM_SCATTER), LC_POOL_TAG);
        if (!ppMEMs)
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        fFreePpMems = TRUE;
    }

    PMEM_SCATTER pMEMs = (PMEM_SCATTER)pReqBin->pb;
    PUCHAR pbData = pReqBin->pb + cMEMs * sizeof(MEM_SCATTER);
    ULONG cbDataAvail = pReqBin->cb - cMEMs * sizeof(MEM_SCATTER);
    ULONG cbDataOffset = 0;

    for (ULONG i = 0; i < cMEMs; i++)
    {
        PMEM_SCATTER pMEM = &pMEMs[i];
        if (pMEM->cb > PAGE_SIZE || pMEM->cb > (cbDataAvail - cbDataOffset))
        {
            DBG("[-] MkRpc: HandleWriteScatter entry %lu out of bounds (cb=%lu, offset=%lu, avail=%lu)", i, pMEM->cb, cbDataOffset,
                cbDataAvail);
            if (fFreePpMems)
            {
                ExFreePoolWithTag(ppMEMs, LC_POOL_TAG);
            }
            return STATUS_INVALID_PARAMETER;
        }

        pMEM->pb = pbData + cbDataOffset;
        pMEM->f = FALSE; // 防御性清零：杜绝客户端请求包残留脏 f 导致静默跳过写入并谎报成功
        ppMEMs[i] = pMEM;
        cbDataOffset += pMEM->cb;
    }

    // 执行底层物理内存分散写入
    LcWriteScatter(hLC, cMEMs, ppMEMs);

    // 对齐原版协议契约：应答包负载为 BOOL 数组（cMEMs * sizeof(BOOL)），严禁返回 MEM_SCATTER 结构体
    ULONG cbRspPayload = cMEMs * sizeof(BOOL);
    ULONG cbRspTotal = sizeof(LEECHRPC_MSG_BIN) + cbRspPayload;
    PLEECHRPC_MSG_BIN pRspBin = NULL;

    if (pbDirectOut && cbRspTotal <= cbDirectOutMax)
    {
        pRspBin = (PLEECHRPC_MSG_BIN)pbDirectOut;
    }
    else
    {
        pRspBin = (PLEECHRPC_MSG_BIN)ExAllocatePoolWithTag(NonPagedPoolNx, cbRspTotal, LC_POOL_TAG);
    }

    if (!pRspBin)
    {
        if (fFreePpMems)
        {
            ExFreePoolWithTag(ppMEMs, LC_POOL_TAG);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(pRspBin, cbRspTotal);
    pRspBin->dwMagic = LEECHRPC_MSGMAGIC;
    pRspBin->tpMsg = LEECHRPC_MSGTYPE_WRITESCATTER_RSP;
    pRspBin->fMsgResult = TRUE;
    pRspBin->dwRpcClientID = pReqBin->dwRpcClientID;
    pRspBin->flags = LEECHRPC_FLAG_NOCOMPRESS;
    pRspBin->qwData[0] = cMEMs;
    pRspBin->qwData[1] = 0;
    pRspBin->cbDecompress = 0;
    pRspBin->cb = cbRspPayload;
    pRspBin->cbMsg = cbRspTotal;

    PBOOL pfRsp = (PBOOL)pRspBin->pb;
    for (ULONG i = 0; i < cMEMs; i++)
    {
        pfRsp[i] = ppMEMs[i]->f ? TRUE : FALSE;
    }

    if (fFreePpMems)
    {
        ExFreePoolWithTag(ppMEMs, LC_POOL_TAG);
    }

    *ppbOut = (PUCHAR)pRspBin;
    *pcbOut = pRspBin->cbMsg;
    return STATUS_SUCCESS;
}

static NTSTATUS MkRpc_HandleCommand(_In_ HANDLE hLC, _In_ PLEECHRPC_MSG_BIN pReqBin, _Out_ PUCHAR *ppbOut, _Out_ PULONG pcbOut,
                                    _Inout_updates_bytes_opt_(cbDirectOutMax) PUCHAR pbDirectOut, _In_ ULONG cbDirectOutMax,
                                    _In_ BOOLEAN fCompressDisable)
{
    UNREFERENCED_PARAMETER(fCompressDisable);
    ULONG64 fCommand = pReqBin->qwData[0];
    PUCHAR pbDataOut = NULL;
    ULONG cbDataOut = 0;

    BOOLEAN fResult = LcCommand(hLC, fCommand, pReqBin->cb, pReqBin->pb, &pbDataOut, &cbDataOut);
    DBG("MkRpc_HandleCommand [ClientId=%u]: Cmd=0x%llX, result=%d, cbOut=%u", pReqBin->dwRpcClientID, fCommand, fResult, cbDataOut);

    if (cbDataOut > 0x04000000)
    {
        if (pbDataOut)
        {
            ExFreePoolWithTag(pbDataOut, LC_POOL_TAG);
        }
        return STATUS_INVALID_PARAMETER;
    }

    ULONG cbAlloc = sizeof(LEECHRPC_MSG_BIN) + cbDataOut;
    PLEECHRPC_MSG_BIN pRspBin = NULL;
    if (pbDirectOut && cbAlloc <= cbDirectOutMax)
    {
        pRspBin = (PLEECHRPC_MSG_BIN)pbDirectOut;
    }
    else
    {
        pRspBin = (PLEECHRPC_MSG_BIN)ExAllocatePoolWithTag(NonPagedPoolNx, cbAlloc, LC_POOL_TAG);
    }
    if (!pRspBin)
    {
        if (pbDataOut)
        {
            ExFreePoolWithTag(pbDataOut, LC_POOL_TAG);
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(pRspBin, sizeof(LEECHRPC_MSG_BIN));
    pRspBin->dwMagic = LEECHRPC_MSGMAGIC;
    pRspBin->tpMsg = LEECHRPC_MSGTYPE_COMMAND_RSP;
    pRspBin->fMsgResult = fResult ? 1 : 0;
    pRspBin->dwRpcClientID = pReqBin->dwRpcClientID;
    pRspBin->flags = LEECHRPC_FLAG_NOCOMPRESS;
    pRspBin->qwData[0] = fCommand;
    pRspBin->qwData[1] = 0;
    pRspBin->cbDecompress = 0;
    pRspBin->cb = cbDataOut;

    if (cbDataOut > 0 && pbDataOut)
    {
        RtlCopyMemory(pRspBin->pb, pbDataOut, cbDataOut);
        ExFreePoolWithTag(pbDataOut, LC_POOL_TAG);
    }

    pRspBin->cbMsg = sizeof(LEECHRPC_MSG_BIN) + pRspBin->cb;

    *ppbOut = (PUCHAR)pRspBin;
    *pcbOut = pRspBin->cbMsg;
    return STATUS_SUCCESS;
}

NTSTATUS MkRpc_DispatchCommandEx(_In_opt_ PMK_TRANSPORT_CONTEXT pTransportContext, _In_ PUCHAR pbIn, _In_ ULONG cbIn, _Out_ PUCHAR *ppbOut,
                                 _Out_ PULONG pcbOut, _Inout_updates_bytes_opt_(cbDirectOutMax) PUCHAR pbDirectOut,
                                 _In_ ULONG cbDirectOutMax)
{
    PMK_TRANSPORT_CONTEXT pTransCtx = pTransportContext;
    *ppbOut = NULL;
    *pcbOut = 0;
    NTSTATUS Status = STATUS_SUCCESS;
    BOOLEAN fFreeReqBin = FALSE;
    PLEECHRPC_MSG_BIN pReqBin = NULL;

    if (!pbIn || cbIn < sizeof(LEECHRPC_MSG_HDR))
    {
        ExceptionReporter::ReportFormat("MkRpc_DispatchCommand", STATUS_BUFFER_TOO_SMALL,
            "Packet buffer too small: cbIn=%u < sizeof(LEECHRPC_MSG_HDR)", cbIn);
        return STATUS_INVALID_PARAMETER;
    }

    PLEECHRPC_MSG_HDR pHdr = (PLEECHRPC_MSG_HDR)pbIn;
    if (pHdr->dwMagic == LEECHRPC_MSGMAGIC &&
        pHdr->cbMsg >= sizeof(LEECHRPC_MSG_HDR) &&
        pHdr->cbMsg < cbIn)
    {
        cbIn = pHdr->cbMsg;
    }
    if (pHdr->dwMagic != LEECHRPC_MSGMAGIC || pHdr->cbMsg != cbIn)
    {
#if !ENABLE_AUTH
        // 免认证调试模式：若收到带默认密钥 0x8899AABBCCDDEEFF 掩码的报文，原位解密修正整包并放行
        if (pHdr->dwMagic == (LEECHRPC_MSGMAGIC ^ 0xCCDDEEFF) || pHdr->dwMagic == 0x1C87C898)
        {
            DBG("[*] MkRpc_DispatchCommand: NoAuth auto-recovering packet encrypted with default session token (0x8899AABBCCDDEEFF)");
            PULONG64 pQ = (PULONG64)pbIn;
            ULONG cQ = cbIn / 8;
            for (ULONG i = 0; i < cQ; i++)
            {
                pQ[i] ^= 0x8899AABBCCDDEEFFULL;
            }
            PUCHAR pB = (PUCHAR)&pQ[cQ];
            ULONG cB = cbIn % 8;
            for (ULONG i = 0; i < cB; i++)
            {
                pB[i] ^= (UCHAR)(0x8899AABBCCDDEEFFULL >> (i * 8));
            }
        }
        else
        {
            DBG("[*] MkRpc_DispatchCommand: NoAuth bypassing magic/cbMsg check (got magic=0x%08X, cbMsg=%u, cbIn=%u)",
                pHdr->dwMagic, pHdr->cbMsg, cbIn);
        }
#else
        DBG("MkRpc_DispatchCommand: Invalid magic=0x%08X (exp=0x%08X) or cbMsg=%u != cbIn=%u", pHdr->dwMagic, LEECHRPC_MSGMAGIC,
            pHdr->cbMsg, cbIn);
        ExceptionReporter::ReportFormat("MkRpc_DispatchCommand", STATUS_INVALID_IMAGE_FORMAT,
            "Magic mismatch: got 0x%08X (exp 0x%08X), cbMsg=%u, cbIn=%u",
            pHdr->dwMagic, LEECHRPC_MSGMAGIC, pHdr->cbMsg, cbIn);
        return STATUS_INVALID_PARAMETER;
#endif
    }

#if ENABLE_AUTH
    if (TransportManager::GetSessionCryptKey() == 0 || !DrvSecurity::IsLeaseVerified())
    {
        return STATUS_ACCESS_DENIED;
    }
#endif

    if (pHdr->tpMsg == LEECHRPC_MSGTYPE_PING_REQ || pHdr->tpMsg == LEECHRPC_MSGTYPE_KEEPALIVE_REQ)
    {
        NTSTATUS hbStatus = MkRpc_HandleHeartbeat(pHdr, cbIn, ppbOut, pcbOut, pbDirectOut, cbDirectOutMax);
        if (NT_SUCCESS(hbStatus))
        {
            // 仅在 Ping 成功响应后，才触发落地 Loader 粉碎流程（由工作项前置延时 5 秒后执行）
            DriverCore::TriggerPendingHostLoaderCleanup();
        }
        return hbStatus;
    }

    if (pHdr->tpMsg == LEECHRPC_MSGTYPE_OPEN_REQ)
    {
        if (cbIn < sizeof(LEECHRPC_MSG_OPEN))
        {
            DBG("MkRpc_DispatchCommand: OPEN_REQ cbIn=%u < sizeof(LEECHRPC_MSG_OPEN)=%llu", cbIn, (ULONGLONG)sizeof(LEECHRPC_MSG_OPEN));
            ExceptionReporter::ReportFormat("MkRpc_DispatchCommand_Open", STATUS_INFO_LENGTH_MISMATCH,
                "OPEN_REQ cbIn=%u < sizeof(LEECHRPC_MSG_OPEN)", cbIn);
            return STATUS_INVALID_PARAMETER;
        }
        if (pTransCtx)
        {
            if (pTransCtx->Cached_dwRpcClientID != 0 && pTransCtx->Cached_dwRpcClientID != pHdr->dwRpcClientID)
            {
                LeechRPC_LcHandle_Close(pTransCtx->Cached_dwRpcClientID, FALSE);
            }
            pTransCtx->Cached_hLC = NULL;
            pTransCtx->Cached_dwRpcClientID = 0;
            pTransCtx->Cached_SlotIndex = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
        }
        HANDLE hOpenedLC = NULL;
        ULONG openedSlotIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
        NTSTATUS StatusOpen = MkRpc_HandleOpen((PLEECHRPC_MSG_OPEN)pbIn, ppbOut, pcbOut, &hOpenedLC, &openedSlotIdx);
        if (NT_SUCCESS(StatusOpen) && pTransCtx && *ppbOut)
        {
            PLEECHRPC_MSG_OPEN pRspOpen = (PLEECHRPC_MSG_OPEN)*ppbOut;
            if (pRspOpen->fValidOpen && hOpenedLC)
            {
                pTransCtx->Cached_dwRpcClientID = pRspOpen->dwRpcClientID;
                pTransCtx->Cached_hLC = hOpenedLC;
                pTransCtx->Cached_SlotIndex = openedSlotIdx;
            }
        }
        return StatusOpen;
    }
    if (pHdr->tpMsg == LEECHRPC_MSGTYPE_CLOSE_REQ)
    {
        if (pTransCtx)
        {
            pTransCtx->Cached_hLC = NULL;
            pTransCtx->Cached_dwRpcClientID = 0;
            pTransCtx->Cached_SlotIndex = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
        }
        return MkRpc_HandleClose(pHdr, ppbOut, pcbOut, pbDirectOut, cbDirectOutMax);
    }

    HANDLE hLC = NULL;
    ULONG activeSlotIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;

    // ★★★ 传输层通用 hLC 句柄直通缓存 (TCP/UDP/USB 通用)：原子递增引用计数 + 二次核验，根除并发 Close/淘汰 UAF ★★★
    if (pTransCtx && pTransCtx->Cached_dwRpcClientID == pHdr->dwRpcClientID && pTransCtx->Cached_hLC &&
        pTransCtx->Cached_SlotIndex < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS)
    {
        ULONG cachedSlotIdx = pTransCtx->Cached_SlotIndex;
        HANDLE cachedHlc = pTransCtx->Cached_hLC;
        ULONG reqId = pHdr->dwRpcClientID;
        if (ctxLeechRpc.ClientList[cachedSlotIdx].dwRpcClientID == reqId &&
            ctxLeechRpc.ClientList[cachedSlotIdx].hLC == cachedHlc)
        {
            _InterlockedIncrement(&ctxLeechRpc.ClientList[cachedSlotIdx].cActiveRequests);
            if (ctxLeechRpc.ClientList[cachedSlotIdx].hLC == cachedHlc &&
                ctxLeechRpc.ClientList[cachedSlotIdx].dwRpcClientID == reqId)
            {
                PLC_CONTEXT pCheckCtx = (PLC_CONTEXT)cachedHlc;
                if ((ULONG_PTR)pCheckCtx >= 0xFFFF800000000000ULL && pCheckCtx->version == LC_CONTEXT_VERSION)
                {
                    hLC = cachedHlc;
                    activeSlotIdx = cachedSlotIdx;
                    ctxLeechRpc.ClientList[cachedSlotIdx].qwLastTickCount64 = MkGetTickCount64();
                }
                else
                {
                    _InterlockedDecrement(&ctxLeechRpc.ClientList[cachedSlotIdx].cActiveRequests);
                    pTransCtx->Cached_hLC = NULL;
                    pTransCtx->Cached_dwRpcClientID = 0;
                    pTransCtx->Cached_SlotIndex = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
                }
            }
            else
            {
                _InterlockedDecrement(&ctxLeechRpc.ClientList[cachedSlotIdx].cActiveRequests);
                pTransCtx->Cached_hLC = NULL;
                pTransCtx->Cached_dwRpcClientID = 0;
                pTransCtx->Cached_SlotIndex = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
            }
        }
        else
        {
            pTransCtx->Cached_hLC = NULL;
            pTransCtx->Cached_dwRpcClientID = 0;
            pTransCtx->Cached_SlotIndex = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
        }
    }

    if (!hLC)
    {
        ULONG slotIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
        hLC = LeechRPC_LcHandle_LookupEx(pHdr->dwRpcClientID, &slotIdx);
        if (hLC)
        {
            activeSlotIdx = slotIdx;
        }
        if (pTransCtx)
        {
            pTransCtx->Cached_dwRpcClientID = hLC ? pHdr->dwRpcClientID : 0;
            pTransCtx->Cached_hLC = hLC;
            pTransCtx->Cached_SlotIndex = slotIdx;
        }
    }

    if (!hLC && pHdr->dwRpcClientID != 0 && ctxLeechRpc.UserVar)
    {
        // 断线重连无感自愈：若请求已通过会话密钥解密且携带合法 ClientId，自动懒加载重建 hLC 上下文
        LC_CONFIG autoCfg = {0};
        autoCfg.dwVersion = LC_CONFIG_VERSION;
        autoCfg.fRemoteDisableCompress = TRUE;
        ULONG slotIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
        HANDLE hNewLC = LcCreateEx(ctxLeechRpc.UserVar, &autoCfg, NULL);
        if (hNewLC)
        {
            if (LeechRPC_LcHandle_New(pHdr->dwRpcClientID, hNewLC, &slotIdx, TRUE))
            {
                hLC = hNewLC;
                activeSlotIdx = slotIdx;
                if (pTransCtx)
                {
                    pTransCtx->Cached_dwRpcClientID = pHdr->dwRpcClientID;
                    pTransCtx->Cached_hLC = hLC;
                    pTransCtx->Cached_SlotIndex = slotIdx;
                }
                DBG("MkRpc_DispatchCommand: [+] Auto-recovered hLC=%p for ClientId=%u (slot=%u, MsgType=0x%08X)",
                    hLC, pHdr->dwRpcClientID, slotIdx, pHdr->tpMsg);
            }
            else
            {
                LcClose(hNewLC);
            }
        }
    }

    if (!hLC)
    {
        DBG("MkRpc_DispatchCommand: No active hLC found for ClientId=%u, MsgType=0x%08X", pHdr->dwRpcClientID, pHdr->tpMsg);
        ExceptionReporter::ReportFormat("MkRpc_DispatchCommand", STATUS_DEVICE_NOT_CONNECTED,
            "No active hLC found for ClientId=%u, MsgType=0x%08X", pHdr->dwRpcClientID, pHdr->tpMsg);
        Status = STATUS_DEVICE_NOT_CONNECTED;
        goto handle_error_rsp;
    }

    // 1: 处理 BIN 类请求消息的解压缩（对齐原版 leechrpcserver.c 第 3861 行）
    if (pHdr->tpMsg == LEECHRPC_MSGTYPE_READSCATTER_REQ || pHdr->tpMsg == LEECHRPC_MSGTYPE_WRITESCATTER_REQ ||
        pHdr->tpMsg == LEECHRPC_MSGTYPE_COMMAND_REQ)
    {
        if (cbIn < sizeof(LEECHRPC_MSG_BIN))
        {
            Status = STATUS_INVALID_PARAMETER;
            goto handle_error_rsp;
        }

        pReqBin = (PLEECHRPC_MSG_BIN)pbIn;
        if (pReqBin->cb > cbIn - sizeof(LEECHRPC_MSG_BIN))
        {
            Status = STATUS_INVALID_PARAMETER;
            goto handle_error_rsp;
        }
        if (pReqBin->cbDecompress != 0)
        {
            if (!LeechRPC_DecompressMsg(pReqBin, &pReqBin))
            {
                DBG("[-] MkRpc_DispatchCommand: Failed to decompress incoming request (tpMsg=0x%08X, cbDecompress=%lu)", pHdr->tpMsg,
                    ((PLEECHRPC_MSG_BIN)pbIn)->cbDecompress);
                ExceptionReporter::ReportFormat("MkRpc_DispatchCommand", STATUS_INVALID_IMAGE_FORMAT,
                    "Failed to decompress request (tpMsg=0x%08X, cbDecompress=%lu)", pHdr->tpMsg,
                    ((PLEECHRPC_MSG_BIN)pbIn)->cbDecompress);
                Status = STATUS_INVALID_PARAMETER;
                goto handle_error_rsp;
            }
            fFreeReqBin = TRUE;
        }
    }

    BOOLEAN fNoCompress = (pHdr->flags & LEECHRPC_FLAG_NOCOMPRESS) != 0;

    switch (pHdr->tpMsg)
    {
    case LEECHRPC_MSGTYPE_READSCATTER_REQ:
        Status = MkRpc_HandleReadScatter(pTransCtx, hLC, pReqBin, ppbOut, pcbOut, pbDirectOut, cbDirectOutMax, fNoCompress);
        break;

    case LEECHRPC_MSGTYPE_WRITESCATTER_REQ:
        Status = MkRpc_HandleWriteScatter(pTransCtx, hLC, pReqBin, ppbOut, pcbOut, pbDirectOut, cbDirectOutMax, fNoCompress);
        break;

    case LEECHRPC_MSGTYPE_COMMAND_REQ:
        Status = MkRpc_HandleCommand(hLC, pReqBin, ppbOut, pcbOut, pbDirectOut, cbDirectOutMax, fNoCompress);
        break;

    case LEECHRPC_MSGTYPE_GETOPTION_REQ:
        Status = MkRpc_HandleGetOption(hLC, (cbIn >= sizeof(LEECHRPC_MSG_DATA)) ? (PLEECHRPC_MSG_DATA)pbIn : NULL, ppbOut, pcbOut,
                                       pbDirectOut, cbDirectOutMax);
        break;

    case LEECHRPC_MSGTYPE_SETOPTION_REQ:
        Status = MkRpc_HandleSetOption(hLC, (cbIn >= sizeof(LEECHRPC_MSG_DATA)) ? (PLEECHRPC_MSG_DATA)pbIn : NULL, ppbOut, pcbOut,
                                       pbDirectOut, cbDirectOutMax);
        break;

    default:
        DBG("[-] MkRpc_DispatchCommand: Unknown MsgType=0x%08X", pHdr->tpMsg);
        ExceptionReporter::ReportFormat("MkRpc_DispatchCommand", STATUS_NOT_SUPPORTED,
            "Unknown MsgType=0x%08X", pHdr->tpMsg);
        Status = STATUS_NOT_SUPPORTED;
        break;
    }

handle_error_rsp:
    if (activeSlotIdx < LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS)
    {
        _InterlockedDecrement(&ctxLeechRpc.ClientList[activeSlotIdx].cActiveRequests);
        activeSlotIdx = LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS;
    }
    if (fFreeReqBin && pReqBin)
    {
        ExFreePoolWithTag(pReqBin, LC_POOL_TAG);
        pReqBin = NULL;
    }

    // 若处理失败或未能生成应答包，构造标准的负向确认包 (fMsgResult = FALSE)，防止客户端阻塞超时 5 秒
    if ((!NT_SUCCESS(Status) || !*ppbOut || *pcbOut == 0) && pHdr->tpMsg != LEECHRPC_MSGTYPE_CLOSE_REQ)
    {
        if (*ppbOut && *ppbOut != pbDirectOut)
        {
            ExFreePoolWithTag(*ppbOut, LC_POOL_TAG);
            *ppbOut = NULL;
            *pcbOut = 0;
        }
        ULONG cbMinRsp = sizeof(LEECHRPC_MSG_HDR);
        PLEECHRPC_MSG_HDR pErrRsp = NULL;
        if (pbDirectOut && cbDirectOutMax >= cbMinRsp)
        {
            pErrRsp = (PLEECHRPC_MSG_HDR)pbDirectOut;
        }
        else
        {
            pErrRsp = (PLEECHRPC_MSG_HDR)ExAllocatePoolWithTag(NonPagedPoolNx, cbMinRsp, LC_POOL_TAG);
        }
        if (pErrRsp)
        {
            RtlZeroMemory(pErrRsp, cbMinRsp);
            pErrRsp->dwMagic = LEECHRPC_MSGMAGIC;
            pErrRsp->cbMsg = cbMinRsp;
            pErrRsp->tpMsg = (LEECHRPC_MSGTYPE)((pHdr->tpMsg & 1) ? (pHdr->tpMsg + 1) : pHdr->tpMsg);
            pErrRsp->fMsgResult = FALSE;
            pErrRsp->dwRpcClientID = pHdr->dwRpcClientID;
            *ppbOut = (PUCHAR)pErrRsp;
            *pcbOut = cbMinRsp;
            Status = STATUS_SUCCESS;
        }
    }

    return Status;
}

// ============================================================
// 传输层 10 分钟活跃时间片性能统计与瓶颈遥测引擎 (TCP / USB 通用)
// ============================================================
#if ENABLE_TRANSPORT_PERF_TELEMETRY
#define MK_PERF_REPORT_INTERVAL_MS (10ULL * 60ULL * 1000ULL) // 10 分钟上报周期 (600,000 ms)
#define MK_PERF_SLICE_WINDOW_MS 1000ULL                      // 1 秒活跃采样微窗口
#define MK_PERF_IDLE_GAP_CLIP_MS 500ULL                      // >500ms 无包断层直接裁剪为空闲期，不计入有效传输时长

static VOID MkPerf_ResetSlice(_Inout_ PMK_TRANSPORT_PERF pPerf, _In_ ULONG64 nowMs)
{
    pPerf->SliceStartTickMs = nowMs;
    pPerf->SliceWireBytes = 0;
    pPerf->SliceRawReadBytes = 0;
    pPerf->SliceReqs = 0;
    pPerf->SlicePagesReq = 0;
    pPerf->SlicePagesFail = 0;
    pPerf->SliceRecvWaitTsc = 0;
    pPerf->SliceReadTsc = 0;
    pPerf->SliceCompTsc = 0;
    pPerf->SliceSendWaitTsc = 0;
}

static VOID MkPerf_CommitSlice(_Inout_ PMK_TRANSPORT_PERF pPerf, _In_ ULONG64 sliceDurationMs, _In_ ULONG64 nowMs)
{
    if (sliceDurationMs == 0)
    {
        MkPerf_ResetSlice(pPerf, nowMs);
        return;
    }

    ULONG64 sliceRawKBps = (pPerf->SliceRawReadBytes * 1000ULL) / (sliceDurationMs * 1024ULL);
    ULONG64 sliceWireKBps = (pPerf->SliceWireBytes * 1000ULL) / (sliceDurationMs * 1024ULL);

    // ★ 核心活跃门禁：仅当该时间片内原始读取 >= 10 MB/s (10240 KB/s)，或线上流量 >= 5 MB/s (5120 KB/s) 时，
    // 才判定为对局内真实高负载传输秒；大厅轮询、加载界面、切后台及心跳等低流量时段直接丢弃，严禁稀释平均 MB/s 分母！
    BOOLEAN bIsActive = (sliceRawKBps >= (10 * 1024)) || (sliceWireKBps >= (5 * 1024));
    if (bIsActive)
    {
        pPerf->ActiveTimeMs += sliceDurationMs;
        pPerf->ActiveSlices++;
        pPerf->TotalWireBytes += pPerf->SliceWireBytes;
        pPerf->TotalRawReadBytes += pPerf->SliceRawReadBytes;
        pPerf->TotalReqs += pPerf->SliceReqs;
        pPerf->TotalPagesReq += pPerf->SlicePagesReq;
        pPerf->TotalPagesFail += pPerf->SlicePagesFail;
        pPerf->TotalRecvWaitTsc += pPerf->SliceRecvWaitTsc;
        pPerf->TotalReadTsc += pPerf->SliceReadTsc;
        pPerf->TotalCompTsc += pPerf->SliceCompTsc;
        pPerf->TotalSendWaitTsc += pPerf->SliceSendWaitTsc;

        ULONG effKBps = (ULONG)((sliceRawKBps > 0) ? sliceRawKBps : sliceWireKBps);
        if (effKBps > 0 && sliceDurationMs >= 500)
        {
            if (effKBps > pPerf->PeakRawKBps)
            {
                pPerf->PeakRawKBps = effKBps;
            }
            if (pPerf->MinRawKBps == 0 || effKBps < pPerf->MinRawKBps)
            {
                pPerf->MinRawKBps = effKBps;
            }
            if (pPerf->FirstSamplesCount < 5)
            {
                pPerf->FirstSamplesKBpsSum += effKBps;
                pPerf->FirstSamplesCount++;
            }
            pPerf->LastActiveRawKBps =
                (pPerf->LastActiveRawKBps == 0) ? effKBps : (ULONG)(((ULONG64)pPerf->LastActiveRawKBps * 3ULL + effKBps) / 4ULL);
        }
    }
    else
    {
        pPerf->IdleSlices++;
    }

    MkPerf_ResetSlice(pPerf, nowMs);
}

static VOID MkPerf_ResetWindow(_Inout_ PMK_TRANSPORT_PERF pPerf, _In_ ULONG TransportTag, _In_ ULONG64 nowMs)
{
    RtlZeroMemory(pPerf, sizeof(MK_TRANSPORT_PERF));
    pPerf->TransportTag = TransportTag;
    pPerf->WindowStartTickMs = nowMs;
    pPerf->SliceStartTickMs = nowMs;
    pPerf->LastPktTickMs = nowMs;
}

VOID MkRpc_PerfRecordIo(_Inout_opt_ PMK_TRANSPORT_CONTEXT pTransCtx, _In_ ULONG TransportTag, _In_ ULONG cbWireRecv,
                        _In_ ULONG cbWireSend, _In_ ULONG64 tscRecvWait, _In_ ULONG64 tscSendWait, _In_ BOOLEAN fFallback)
{
    if (!pTransCtx)
    {
        return;
    }

    PMK_TRANSPORT_PERF pPerf = &pTransCtx->Perf;
    ULONG64 nowMs = MkGetTickCount64();

    if (pPerf->TransportTag != TransportTag || pPerf->WindowStartTickMs == 0)
    {
        MkPerf_ResetWindow(pPerf, TransportTag, nowMs);
    }

    // 1. 裁剪 >500ms 的包间空闲断层（例如切后台、游戏对局间隙、超时轮询），绝不将空闲等待算入传输时间
    ULONG64 gapMs = (nowMs > pPerf->LastPktTickMs) ? (nowMs - pPerf->LastPktTickMs) : 0;
    if (gapMs > MK_PERF_IDLE_GAP_CLIP_MS)
    {
        ULONG64 prevActiveDurMs =
            (pPerf->LastPktTickMs > pPerf->SliceStartTickMs) ? (pPerf->LastPktTickMs - pPerf->SliceStartTickMs) : 0;
        if (prevActiveDurMs >= 100 && (pPerf->SliceWireBytes > 0 || pPerf->SliceRawReadBytes > 0))
        {
            MkPerf_CommitSlice(pPerf, prevActiveDurMs, nowMs);
        }
        else
        {
            MkPerf_ResetSlice(pPerf, nowMs);
        }
        pPerf->IdleSlices += (ULONG)(gapMs / 1000ULL);
        // 跨空闲断层唤醒的首包，其 Recv 等待属于空闲阻塞而非活跃吞吐瓶颈，予以清零
        tscRecvWait = 0;
    }

    // 2. 累加本次 I/O 批次指标（仅当包间间隔 <= 50ms 处于连续流式传输态时，才统计 RecvWait 往返等待周期）
    if (cbWireRecv > 0 || cbWireSend > 0)
    {
        if (gapMs <= 50)
        {
            pPerf->SliceRecvWaitTsc += tscRecvWait;
        }
        pPerf->SliceSendWaitTsc += tscSendWait;
        pPerf->SliceWireBytes += (ULONG64)cbWireRecv + (ULONG64)cbWireSend;
        if (fFallback)
        {
            pPerf->FallbackCount++;
        }
        pPerf->LastPktTickMs = nowMs;
    }

    // 3. 满 1 秒结算当前活跃采样时间片
    ULONG64 sliceElapsedMs = (nowMs > pPerf->SliceStartTickMs) ? (nowMs - pPerf->SliceStartTickMs) : 0;
    if (sliceElapsedMs >= MK_PERF_SLICE_WINDOW_MS)
    {
        MkPerf_CommitSlice(pPerf, sliceElapsedMs, nowMs);
    }

    // 4. 满 10 分钟 (600,000 ms) 触发遥测上报（要求 10 分钟内至少累计 >= 3 秒真实有效传输，过滤纯挂机空报）
    ULONG64 windowElapsedMs = (nowMs > pPerf->WindowStartTickMs) ? (nowMs - pPerf->WindowStartTickMs) : 0;
    if (windowElapsedMs >= MK_PERF_REPORT_INTERVAL_MS)
    {
        ULONG64 tailSliceMs = (nowMs > pPerf->SliceStartTickMs) ? (nowMs - pPerf->SliceStartTickMs) : 0;
        if (tailSliceMs >= 200 && (pPerf->SliceWireBytes > 0 || pPerf->SliceRawReadBytes > 0))
        {
            MkPerf_CommitSlice(pPerf, tailSliceMs, nowMs);
        }

        if (pPerf->ActiveTimeMs >= 3000)
        {
            ULONG64 actMs = pPerf->ActiveTimeMs;
            ULONG64 rawKBps = (pPerf->TotalRawReadBytes * 1000ULL) / (actMs * 1024ULL);
            ULONG64 wireKBps = (pPerf->TotalWireBytes * 1000ULL) / (actMs * 1024ULL);

            ULONG64 rawMbInt = rawKBps / 1024ULL;
            ULONG64 rawMbDec = ((rawKBps % 1024ULL) * 100ULL) / 1024ULL;
            ULONG64 wireMbInt = wireKBps / 1024ULL;
            ULONG64 wireMbDec = ((wireKBps % 1024ULL) * 100ULL) / 1024ULL;

            ULONG64 firstKBps = (pPerf->FirstSamplesCount > 0) ? (pPerf->FirstSamplesKBpsSum / pPerf->FirstSamplesCount) : rawKBps;
            ULONG64 lastKBps = (pPerf->LastActiveRawKBps > 0) ? pPerf->LastActiveRawKBps : rawKBps;
            ULONG64 peakKBps = (pPerf->PeakRawKBps > 0) ? pPerf->PeakRawKBps : rawKBps;
            ULONG64 minKBps = (pPerf->MinRawKBps > 0) ? pPerf->MinRawKBps : rawKBps;

            ULONG64 qps = (pPerf->TotalReqs * 1000ULL) / actMs;
            ULONG64 pgPerReqX10 = (pPerf->TotalReqs > 0) ? ((pPerf->TotalPagesReq * 10ULL) / pPerf->TotalReqs) : 0;

            ULONG64 holePctX100 = (pPerf->TotalPagesReq > 0) ? ((pPerf->TotalPagesFail * 10000ULL) / pPerf->TotalPagesReq) : 0;

            ULONG64 totalTsc = pPerf->TotalRecvWaitTsc + pPerf->TotalReadTsc + pPerf->TotalCompTsc + pPerf->TotalSendWaitTsc;
            if (totalTsc == 0)
            {
                totalTsc = 1;
            }
            ULONG64 recvPct = (pPerf->TotalRecvWaitTsc * 100ULL) / totalTsc;
            ULONG64 readPct = (pPerf->TotalReadTsc * 100ULL) / totalTsc;
            ULONG64 compPct = (pPerf->TotalCompTsc * 100ULL) / totalTsc;
            ULONG64 sendPct = (pPerf->TotalSendWaitTsc * 100ULL) / totalTsc;

            const char *tagStr = (TransportTag == MK_PERF_TRANSPORT_TCP) ? "TCP" : "USB";
            const char *routineStr =
                (TransportTag == MK_PERF_TRANSPORT_TCP) ? "PerfMonitor::Tcp10Min" : "PerfMonitor::Usb10Min";

            ExceptionReporter::ReportFormat(
                routineStr, STATUS_SUCCESS,
                "%s Perf: Rate=%llu.%02lluMB/s (Wire=%llu.%02lluMB/s, Trend=%llu.%llu->%llu.%lluMB/s, Min=%llu.%llu, Peak=%llu.%llu) "
                "Active=%llus/%llus Reqs=%llu(%llu/s, %llupg/req, Hole=%llu.%02llu%%) CPU(Recv=%llu%%,Read=%llu%%,Comp=%llu%%,Send=%llu%%)",
                tagStr, rawMbInt, rawMbDec, wireMbInt, wireMbDec, firstKBps / 1024ULL, ((firstKBps % 1024ULL) * 10ULL) / 1024ULL,
                lastKBps / 1024ULL, ((lastKBps % 1024ULL) * 10ULL) / 1024ULL, minKBps / 1024ULL,
                ((minKBps % 1024ULL) * 10ULL) / 1024ULL, peakKBps / 1024ULL, ((peakKBps % 1024ULL) * 10ULL) / 1024ULL,
                actMs / 1000ULL, windowElapsedMs / 1000ULL, pPerf->TotalReqs, qps, pgPerReqX10 / 10ULL, holePctX100 / 100ULL,
                holePctX100 % 100ULL, recvPct, readPct, compPct, sendPct);
        }

        MkPerf_ResetWindow(pPerf, TransportTag, nowMs);
    }
}
#endif

// ============================================================
// RpcDispatcher 纯静态类方法实现
// ============================================================
NTSTATUS RpcDispatcher::Init(MACHENIKE_KERNEL_INTERFACE *UserVar) { return MkRpc_Init(UserVar); }
VOID RpcDispatcher::Cleanup(MACHENIKE_KERNEL_INTERFACE *UserVar) { MkRpc_Cleanup(UserVar); }
VOID RpcDispatcher::CloseHandle(ULONG dwRpcClientID, BOOLEAN fReasonTimeout) { LeechRPC_LcHandle_Close(dwRpcClientID, fReasonTimeout); }
NTSTATUS RpcDispatcher::DispatchCommand(PMK_TRANSPORT_CONTEXT pTransportContext, PUCHAR pbIn, ULONG cbIn, PUCHAR *ppbOut, PULONG pcbOut)
{
    return MkRpc_DispatchCommandEx(pTransportContext, pbIn, cbIn, ppbOut, pcbOut, NULL, 0);
}

NTSTATUS RpcDispatcher::DispatchCommandEx(PMK_TRANSPORT_CONTEXT pTransportContext, PUCHAR pbIn, ULONG cbIn, PUCHAR *ppbOut, PULONG pcbOut,
                                          PUCHAR pbDirectOut, ULONG cbDirectOutMax)
{
    return MkRpc_DispatchCommandEx(pTransportContext, pbIn, cbIn, ppbOut, pcbOut, pbDirectOut, cbDirectOutMax);
}