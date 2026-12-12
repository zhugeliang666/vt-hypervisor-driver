#include "eth_server.h"
#include "Common.h"
#include "DbgLog.h"
#include "TransportManager.h"
#include "RpcDispatcher.h"
#include "LeechCoreEngine.h"
#include "DrvSecurity.h"
#include "miniport_direct.h"
#include "ExceptionReporter.h"

// ---------------------------------------------------------------------------
// Zero-IAT 桥接：将所有裸调用重定向至 UserVar->Func / UserVar->Ndis (杜绝静态 IAT)
// ---------------------------------------------------------------------------
#define ETH_USER_VAR (g_EthServer.UserVar ? g_EthServer.UserVar : g_pGlobalUserVar)

#ifdef ExAllocatePoolWithTag
#undef ExAllocatePoolWithTag
#endif
#define ExAllocatePoolWithTag(PoolType, NumberOfBytes, Tag) \
    (ETH_USER_VAR ? (ETH_USER_VAR->Func.ExAllocatePoolWithTag)(PoolType, NumberOfBytes, Tag) : NULL)

#ifdef ExFreePoolWithTag
#undef ExFreePoolWithTag
#endif
#define ExFreePoolWithTag(P, Tag) \
    do { if (ETH_USER_VAR) (ETH_USER_VAR->Func.ExFreePoolWithTag)(P, Tag); } while (0)

#ifdef IoAllocateMdl
#undef IoAllocateMdl
#endif
#define IoAllocateMdl(VirtualAddress, Length, SecondaryBuffer, ChargeQuota, Irp) \
    (ETH_USER_VAR ? (ETH_USER_VAR->Func.IoAllocateMdl)(VirtualAddress, Length, SecondaryBuffer, ChargeQuota, Irp) : NULL)

#ifdef IoFreeMdl
#undef IoFreeMdl
#endif
#define IoFreeMdl(Mdl) \
    do { if (ETH_USER_VAR) (ETH_USER_VAR->Func.IoFreeMdl)(Mdl); } while (0)

#ifdef MmBuildMdlForNonPagedPool
#undef MmBuildMdlForNonPagedPool
#endif
#define MmBuildMdlForNonPagedPool(MemoryDescriptorList) \
    do { if (ETH_USER_VAR) (ETH_USER_VAR->Func.MmBuildMdlForNonPagedPool)(MemoryDescriptorList); } while (0)

#ifdef KeInitializeSpinLock
#undef KeInitializeSpinLock
#endif
#define KeInitializeSpinLock(SpinLock) \
    do { if (ETH_USER_VAR) (ETH_USER_VAR->Func.KeInitializeSpinLock)(SpinLock); } while (0)

#ifdef KeInitializeEvent
#undef KeInitializeEvent
#endif
#define KeInitializeEvent(Event, Type, State) \
    do { if (ETH_USER_VAR) (ETH_USER_VAR->Func.KeInitializeEvent)(Event, Type, State); } while (0)

#ifdef KeSetEvent
#undef KeSetEvent
#endif
#define KeSetEvent(Event, Increment, Wait) \
    (ETH_USER_VAR ? (ETH_USER_VAR->Func.KeSetEvent)(Event, Increment, Wait) : 0)

#ifdef KeClearEvent
#undef KeClearEvent
#endif
#define KeClearEvent(Event) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Func.KeClearEvent) (ETH_USER_VAR->Func.KeClearEvent)(Event); } while (0)

#ifdef KeWaitForSingleObject
#undef KeWaitForSingleObject
#endif
#define KeWaitForSingleObject(Object, WaitReason, WaitMode, Alertable, Timeout) \
    (ETH_USER_VAR ? (ETH_USER_VAR->Func.KeWaitForSingleObject)(Object, WaitReason, WaitMode, Alertable, Timeout) : STATUS_UNSUCCESSFUL)

#ifdef KeWaitForMultipleObjects
#undef KeWaitForMultipleObjects
#endif
#define KeWaitForMultipleObjects(Count, Object, WaitType, WaitReason, WaitMode, Alertable, Timeout, WaitBlockArray) \
    (ETH_USER_VAR && ETH_USER_VAR->Func.KeWaitForMultipleObjects ? (ETH_USER_VAR->Func.KeWaitForMultipleObjects)(Count, (PVOID*)(Object), WaitType, WaitReason, WaitMode, Alertable, Timeout, WaitBlockArray) : STATUS_UNSUCCESSFUL)

#ifdef ObReferenceObjectByHandle
#undef ObReferenceObjectByHandle
#endif
#define ObReferenceObjectByHandle(Handle, DesiredAccess, ObjectType, AccessMode, Object, HandleInformation) \
    (ETH_USER_VAR ? (ETH_USER_VAR->Func.ObReferenceObjectByHandle)(Handle, DesiredAccess, ObjectType, AccessMode, Object, HandleInformation) : STATUS_UNSUCCESSFUL)

#ifdef ObDereferenceObject
#undef ObDereferenceObject
#endif
#define ObDereferenceObject(Object) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Func.ObfDereferenceObject) (ETH_USER_VAR->Func.ObfDereferenceObject)(Object); } while (0)

#ifdef ObfDereferenceObject
#undef ObfDereferenceObject
#endif
#define ObfDereferenceObject(Object) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Func.ObfDereferenceObject) (ETH_USER_VAR->Func.ObfDereferenceObject)(Object); } while (0)

#ifdef PsCreateSystemThread
#undef PsCreateSystemThread
#endif
#define PsCreateSystemThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle, ClientId, StartRoutine, StartContext) \
    (ETH_USER_VAR && ETH_USER_VAR->Func.PsCreateSystemThread ? (ETH_USER_VAR->Func.PsCreateSystemThread)(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle, ClientId, StartRoutine, StartContext) : STATUS_NOT_IMPLEMENTED)

#ifdef ZwUnloadDriver
#undef ZwUnloadDriver
#endif
#define ZwUnloadDriver(DriverServiceName) \
    (ETH_USER_VAR && ETH_USER_VAR->Func.ZwUnloadDriver ? (ETH_USER_VAR->Func.ZwUnloadDriver)(DriverServiceName) : STATUS_NOT_IMPLEMENTED)

#ifdef PsThreadType
#undef PsThreadType
#endif
#define PsThreadType (ETH_USER_VAR && ETH_USER_VAR->Func.pPsThreadType ? ETH_USER_VAR->Func.pPsThreadType : NULL)

#ifdef RtlInitUnicodeString
#undef RtlInitUnicodeString
#endif
#define RtlInitUnicodeString SafeInitUnicodeString

#ifdef ExQueueWorkItem
#undef ExQueueWorkItem
#endif
#define ExQueueWorkItem(w, q) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Func.ExQueueWorkItem) (ETH_USER_VAR->Func.ExQueueWorkItem)(w, q); } while (0)

#ifdef KeAcquireInStackQueuedSpinLock
#undef KeAcquireInStackQueuedSpinLock
#endif
#define KeAcquireInStackQueuedSpinLock(SpinLock, LockHandle) \
    do { \
        (LockHandle)->LockQueue.Lock = (SpinLock); \
        KeAcquireSpinLock((SpinLock), &((LockHandle)->OldIrql)); \
    } while (0)

#ifdef KeReleaseInStackQueuedSpinLock
#undef KeReleaseInStackQueuedSpinLock
#endif
#define KeReleaseInStackQueuedSpinLock(LockHandle) \
    KeReleaseSpinLock((LockHandle)->LockQueue.Lock, (LockHandle)->OldIrql)

#ifdef ExInterlockedInsertTailList
#undef ExInterlockedInsertTailList
#endif
#define ExInterlockedInsertTailList(ListHead, ListEntry, Lock) \
    do { \
        KIRQL _irql; \
        KeAcquireSpinLock((Lock), &_irql); \
        InsertTailList((ListHead), (ListEntry)); \
        KeReleaseSpinLock((Lock), _irql); \
    } while (0)

#ifdef KeSetPriorityThread
#undef KeSetPriorityThread
#endif
#define KeSetPriorityThread(Thread, Priority) \
    ((ETH_USER_VAR && ETH_USER_VAR->Func.KeSetPriorityThread) ? (ETH_USER_VAR->Func.KeSetPriorityThread)(Thread, Priority) : 0)

#ifdef ZwClose
#undef ZwClose
#endif
#define ZwClose(Handle) \
    ((ETH_USER_VAR && ETH_USER_VAR->Func.ZwClose) ? (ETH_USER_VAR->Func.ZwClose)(Handle) : STATUS_SUCCESS)

#ifdef ZwCreateKey
#undef ZwCreateKey
#endif
#define ZwCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions, Disposition) \
    ((ETH_USER_VAR && ETH_USER_VAR->Func.ZwCreateKey) ? (ETH_USER_VAR->Func.ZwCreateKey)(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions, Disposition) : STATUS_NOT_IMPLEMENTED)

#ifdef ZwOpenKey
#undef ZwOpenKey
#endif
#define ZwOpenKey(KeyHandle, DesiredAccess, ObjectAttributes) \
    ((ETH_USER_VAR && ETH_USER_VAR->Func.ZwOpenKey) ? (ETH_USER_VAR->Func.ZwOpenKey)(KeyHandle, DesiredAccess, ObjectAttributes) : STATUS_NOT_IMPLEMENTED)

#ifdef ZwQueryValueKey
#undef ZwQueryValueKey
#endif
#define ZwQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength) \
    ((ETH_USER_VAR && ETH_USER_VAR->Func.ZwQueryValueKey) ? (ETH_USER_VAR->Func.ZwQueryValueKey)(KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength) : STATUS_NOT_IMPLEMENTED)

#ifdef ZwSetValueKey
#undef ZwSetValueKey
#endif
#define ZwSetValueKey(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize) \
    ((ETH_USER_VAR && ETH_USER_VAR->Func.ZwSetValueKey) ? (ETH_USER_VAR->Func.ZwSetValueKey)(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize) : STATUS_NOT_IMPLEMENTED)

// NDIS 函数动态重定向 (Zero-IAT)
#define NdisRegisterProtocolDriver(ProtocolDriverContext, ProtocolCharacteristics, NdisProtocolHandle) \
    (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisRegisterProtocolDriver ? (ETH_USER_VAR->Ndis.NdisRegisterProtocolDriver)(ProtocolDriverContext, ProtocolCharacteristics, NdisProtocolHandle) : NDIS_STATUS_FAILURE)

#define NdisDeregisterProtocolDriver(NdisProtocolHandle) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisDeregisterProtocolDriver) (ETH_USER_VAR->Ndis.NdisDeregisterProtocolDriver)(NdisProtocolHandle); } while (0)

#define NdisOpenAdapterEx(NdisProtocolHandle, ProtocolBindingContext, OpenParameters, BindContext, NdisBindingHandle) \
    (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisOpenAdapterEx ? (ETH_USER_VAR->Ndis.NdisOpenAdapterEx)(NdisProtocolHandle, ProtocolBindingContext, OpenParameters, BindContext, NdisBindingHandle) : NDIS_STATUS_FAILURE)

#define NdisCloseAdapterEx(NdisBindingHandle) \
    (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisCloseAdapterEx ? (ETH_USER_VAR->Ndis.NdisCloseAdapterEx)(NdisBindingHandle) : NDIS_STATUS_FAILURE)

#define NdisAllocateNetBufferListPool(NdisHandle, Parameters) \
    (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisAllocateNetBufferListPool ? (NDIS_HANDLE)(ETH_USER_VAR->Ndis.NdisAllocateNetBufferListPool)(NdisHandle, Parameters) : NULL)

#define NdisFreeNetBufferListPool(PoolHandle) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisFreeNetBufferListPool) (ETH_USER_VAR->Ndis.NdisFreeNetBufferListPool)(PoolHandle); } while (0)

#define NdisAllocateNetBufferAndNetBufferList(PoolHandle, ContextSize, ContextBackFill, MdlChain, DataOffset, DataLength) \
    (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisAllocateNetBufferAndNetBufferList ? (PNET_BUFFER_LIST)(ETH_USER_VAR->Ndis.NdisAllocateNetBufferAndNetBufferList)(PoolHandle, ContextSize, ContextBackFill, MdlChain, DataOffset, DataLength) : NULL)

#define NdisFreeNetBufferList(NetBufferList) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisFreeNetBufferList) (ETH_USER_VAR->Ndis.NdisFreeNetBufferList)(NetBufferList); } while (0)

#define NdisSendNetBufferLists(NdisBindingHandle, NetBufferLists, PortNumber, SendFlags) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisSendNetBufferLists) (ETH_USER_VAR->Ndis.NdisSendNetBufferLists)(NdisBindingHandle, NetBufferLists, PortNumber, SendFlags); } while (0)

#define NdisReturnNetBufferLists(NdisBindingHandle, NetBufferLists, ReturnFlags) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisReturnNetBufferLists) (ETH_USER_VAR->Ndis.NdisReturnNetBufferLists)(NdisBindingHandle, NetBufferLists, ReturnFlags); } while (0)

#define NdisOidRequest(NdisBindingHandle, OidRequest) \
    (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisOidRequest ? ETH_USER_VAR->Ndis.NdisOidRequest(NdisBindingHandle, OidRequest) : NDIS_STATUS_FAILURE)

#define NdisCancelOidRequest(NdisBindingHandle, RequestId) \
    do { if (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisCancelOidRequest) ETH_USER_VAR->Ndis.NdisCancelOidRequest(NdisBindingHandle, RequestId); } while (0)

#define NdisReEnumerateProtocolBindings(NdisProtocolHandle) \
    (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisReEnumerateProtocolBindings ? ETH_USER_VAR->Ndis.NdisReEnumerateProtocolBindings(NdisProtocolHandle) : NDIS_STATUS_FAILURE)

#define NdisGetDataBuffer(NetBuffer, BytesNeeded, Storage, AlignMultiple, AlignOffset) \
    (ETH_USER_VAR && ETH_USER_VAR->Ndis.NdisGetDataBuffer ? ETH_USER_VAR->Ndis.NdisGetDataBuffer(NetBuffer, BytesNeeded, Storage, AlignMultiple, AlignOffset) : NULL)

MK_ETH_SERVER g_EthServer = {0};
static MK_TRANSPORT_CONTEXT g_EthTransportContext = {0};

// 通道致命失败状态：放在文件级，EthServer_Stop 之后依然可读（供 R3 状态查询）
static volatile LONG g_ChannelFatalLatched = 0;
static volatile LONG g_ChannelFailReason = 0;
static volatile LONG g_ChannelFailStatus = 0;
static volatile LONG g_fInitCompleted = 0;
static volatile LONG g_fStopInProgress = 0;

// 卸载/停机排空屏障事件（ADR-0157）：确保并发 EthServer_Stop 与异步 FatalTeardown 100% 排空
static volatile LONG g_fEthGlobalEventsState = 0; // 0=未初始化, 1=初始化中, 2=已初始化
static KEVENT g_StopDoneEvent;
static KEVENT g_FatalTeardownDoneEvent;
static volatile LONG g_fFatalTeardownActive = 0;
static WORK_QUEUE_ITEM g_FatalTeardownItem;

// 绑定阶段诊断计数器（用于在 EthServer_Init 失败时精确上报绑定/接管各环节状态）
static volatile LONG g_DiagBindCalls = 0;
static volatile LONG g_DiagBind8023 = 0;
static volatile LONG g_DiagLastSkipMedia = -1;
static volatile LONG g_DiagLastOpenStatus = 0;
static volatile LONG g_DiagLastDmStatus = 0;
static volatile LONG g_DiagLastFilterStatus = 0;

static VOID EthServer_StopInternal(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ BOOLEAN fFromFatalTeardown);

static BOOLEAN EnsureEthGlobalEventsInit(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (InterlockedCompareExchange(&g_fEthGlobalEventsState, 0, 0) == 2)
    {
        return TRUE;
    }
    PMACHENIKE_KERNEL_INTERFACE pUv = UserVar ? UserVar : ETH_USER_VAR;
    if (!pUv || !pUv->Func.KeInitializeEvent)
    {
        return FALSE;
    }
    if (InterlockedCompareExchange(&g_fEthGlobalEventsState, 1, 0) == 0)
    {
        (pUv->Func.KeInitializeEvent)(&g_StopDoneEvent, NotificationEvent, TRUE);
        (pUv->Func.KeInitializeEvent)(&g_FatalTeardownDoneEvent, NotificationEvent, TRUE);
        InterlockedExchange(&g_fEthGlobalEventsState, 2);
        return TRUE;
    }
    while (InterlockedCompareExchange(&g_fEthGlobalEventsState, 0, 0) == 1)
    {
        _mm_pause();
    }
    return (InterlockedCompareExchange(&g_fEthGlobalEventsState, 0, 0) == 2);
}

static __forceinline BOOLEAN EthAcquireBindingRef(_In_opt_ PMK_ETH_ADAPTER_BINDING pBinding)
{
    if (!pBinding || !pBinding->fActive)
    {
        return FALSE;
    }
    for (;;)
    {
        LONG cur = *(volatile LONG *)&pBinding->RefCount;
        if (cur <= 0 || !pBinding->fActive)
        {
            return FALSE;
        }
        if (InterlockedCompareExchange(&pBinding->RefCount, cur + 1, cur) == cur)
        {
            return TRUE;
        }
        _mm_pause();
    }
}

static __forceinline VOID EthReleaseBindingRef(_In_opt_ PMK_ETH_ADAPTER_BINDING pBinding)
{
    if (!pBinding)
    {
        return;
    }
    if (InterlockedDecrement(&pBinding->RefCount) == 0)
    {
        KeSetEvent(&pBinding->ReleaseEvent, IO_NO_INCREMENT, FALSE);
    }
}

static __forceinline VOID EthReleaseTxSlot(_In_ PMK_ETH_TX_SLOT pSlot)
{
    ULONG idx = pSlot->SlotIdx;
    if (idx < MK_ETH_TX_POOL_COUNT)
    {
        InterlockedOr64(&g_EthServer.TxFreeBitmap[idx >> 6], (LONG64)(1ULL << (idx & 63)));
    }
}

static __forceinline VOID EthTxInFlightDec(VOID)
{
    LONG rem = InterlockedDecrement(&g_EthServer.cTxInFlight);
    if (rem <= MK_ETH_TX_INFLIGHT_LOW_WATER &&
        *(volatile LONG *)&g_EthServer.fTxBackpressureWaiters > 0)
    {
        KeSetEvent(&g_EthServer.TxLowWaterEvent, IO_NO_INCREMENT, FALSE);
    }
    if (rem == 0)
    {
        KeSetEvent(&g_EthServer.TxDrainEvent, IO_NO_INCREMENT, FALSE);
    }
}

// PASSIVE_LEVEL 发送背压流控：将直通 Miniport 的在途 NBL 限制在 HIGH_WATER 以下，防尾批 32 帧静默丢弃
static NTSTATUS EthWaitTxBackpressure(_In_ PMK_ETH_ADAPTER_BINDING pAdapter)
{
    if (*(volatile LONG *)&g_EthServer.cTxInFlight < MK_ETH_TX_INFLIGHT_HIGH_WATER)
    {
        return STATUS_SUCCESS;
    }

    for (ULONG round = 0; round < 20; ++round)
    {
        for (ULONG spin = 0; spin < 256; ++spin)
        {
            if (!g_EthServer.fRunning || !pAdapter->fActive)
            {
                return STATUS_CANCELLED;
            }
            if (*(volatile LONG *)&g_EthServer.cTxInFlight < MK_ETH_TX_INFLIGHT_HIGH_WATER)
            {
                return STATUS_SUCCESS;
            }
            YieldProcessor();
        }

        KeClearEvent(&g_EthServer.TxLowWaterEvent);
        InterlockedIncrement(&g_EthServer.fTxBackpressureWaiters);
        MemoryBarrier();

        if (!g_EthServer.fRunning || !pAdapter->fActive)
        {
            InterlockedDecrement(&g_EthServer.fTxBackpressureWaiters);
            return STATUS_CANCELLED;
        }
        if (*(volatile LONG *)&g_EthServer.cTxInFlight >= MK_ETH_TX_INFLIGHT_HIGH_WATER)
        {
            LARGE_INTEGER wait10ms;
            wait10ms.QuadPart = -100000LL; // 10ms（总上限 200ms）
            KeWaitForSingleObject(&g_EthServer.TxLowWaterEvent, Executive, KernelMode, FALSE, &wait10ms);
        }
        InterlockedDecrement(&g_EthServer.fTxBackpressureWaiters);

        if (*(volatile LONG *)&g_EthServer.cTxInFlight < MK_ETH_TX_INFLIGHT_HIGH_WATER)
        {
            return STATUS_SUCCESS;
        }
    }
    return STATUS_IO_TIMEOUT;
}

// NDIS 6.x 协议回调前置声明
static NDIS_STATUS EthProtocolSetOptions(
    _In_ NDIS_HANDLE NdisDriverHandle,
    _In_ NDIS_HANDLE DriverContext);

static NDIS_STATUS EthProtocolBindAdapterEx(
    _In_ NDIS_HANDLE ProtocolDriverContext,
    _In_ NDIS_HANDLE BindContext,
    _In_ PNDIS_BIND_PARAMETERS BindParameters);

static NDIS_STATUS EthProtocolUnbindAdapterEx(
    _In_ NDIS_HANDLE UnbindContext,
    _In_ NDIS_HANDLE ProtocolBindingContext);

static VOID EthProtocolOpenAdapterCompleteEx(
    _In_ NDIS_HANDLE ProtocolBindingContext,
    _In_ NDIS_STATUS Status);

static VOID EthProtocolCloseAdapterCompleteEx(
    _In_ NDIS_HANDLE ProtocolBindingContext);

static NDIS_STATUS EthProtocolNetPnPEvent(
    _In_ NDIS_HANDLE ProtocolBindingContext,
    _In_ PNET_PNP_EVENT_NOTIFICATION NetPnPEventNotification);

static VOID EthProtocolUninstall(VOID);

static VOID EthProtocolOidRequestComplete(
    _In_ NDIS_HANDLE ProtocolBindingContext,
    _In_ PNDIS_OID_REQUEST OidRequest,
    _In_ NDIS_STATUS Status);

static VOID EthProtocolDirectOidRequestComplete(
    _In_ NDIS_HANDLE ProtocolBindingContext,
    _In_ PNDIS_OID_REQUEST OidRequest,
    _In_ NDIS_STATUS Status);

static VOID EthProtocolReceiveNetBufferLists(
    _In_ NDIS_HANDLE ProtocolBindingContext,
    _In_ PNET_BUFFER_LIST NetBufferLists,
    _In_ NDIS_PORT_NUMBER PortNumber,
    _In_ ULONG NumberOfNetBufferLists,
    _In_ ULONG ReceiveFlags);

static VOID EthProtocolSendNetBufferListsComplete(
    _In_ NDIS_HANDLE ProtocolBindingContext,
    _In_ PNET_BUFFER_LIST NetBufferLists,
    _In_ ULONG SendCompleteFlags);

static VOID EthProtocolStatusEx(
    _In_ NDIS_HANDLE ProtocolBindingContext,
    _In_ PNDIS_STATUS_INDICATION StatusIndication);

static VOID EthWorkerThreadRoutine(_In_ PVOID Context);
static NTSTATUS EthServer_SendReply(_In_ PMK_ETH_ADAPTER_BINDING pAdapter, _In_ PUCHAR pDstMac, _In_ ULONG dwSequence, _In_ PUCHAR pData, _In_ ULONG cbData);

PMK_TRANSPORT_CONTEXT EthServer_GetTransportContext(VOID)
{
    return &g_EthTransportContext;
}

VOID EthServer_GetStatus(_Out_ PBOOLEAN pfRunning, _Out_ PULONG pActiveConnections)
{
    if (pfRunning)
    {
        *pfRunning = g_EthServer.fRunning;
    }
    if (pActiveConnections)
    {
        *pActiveConnections = (ULONG)g_EthServer.ActiveConnections;
    }
}

/*
 * 通道健康度查询：R3 通过 IOCTL_MK_GET_STATUS 读取。
 * 即使通道已判死、传输层已被拆掉，失败原因/状态码仍然可读（模块级静态区）。
 */
NTSTATUS EthServer_GetChannelInfo(_Out_ PMK_ETH_CHANNEL_INFO pInfo)
{
    if (!pInfo)
    {
        return STATUS_INVALID_PARAMETER;
    }

    RtlZeroMemory(pInfo, sizeof(*pInfo));

    MK_DM_STATUS DmStatus;
    RtlZeroMemory(&DmStatus, sizeof(DmStatus));
    MkDm_GetStatus(&DmStatus);

    pInfo->fReady = DmStatus.fReady;
    pInfo->fArmed = DmStatus.fArmed;
    pInfo->fFatal = (InterlockedCompareExchange(&g_ChannelFatalLatched, 0, 0) != 0) ? TRUE : FALSE;
    pInfo->FailReason = (ULONG)InterlockedCompareExchange(&g_ChannelFailReason, 0, 0);
    pInfo->FailStatus = (ULONG)InterlockedCompareExchange(&g_ChannelFailStatus, 0, 0);
    pInfo->FilterCount = DmStatus.FilterCount;
    pInfo->IfIndex = DmStatus.IfIndex;
    pInfo->TxDirect = DmStatus.Stats.TxDirect;
    pInfo->TxFailed = DmStatus.Stats.TxFailed;
    pInfo->RxStolen = DmStatus.Stats.RxStolen;
    return STATUS_SUCCESS;
}

static NDIS_STATUS EthSetPacketFilter(_In_ PMK_ETH_ADAPTER_BINDING pBinding, _In_ ULONG PacketFilter)
{
    NDIS_OID_REQUEST OidReq;
    NDIS_STATUS Status;
    ULONG FilterVal = PacketFilter;

    if (!pBinding || !pBinding->BindingHandle)
    {
        ExceptionReporter::Report("EthSetPacketFilter", NDIS_STATUS_INVALID_PARAMETER, "Null binding or BindingHandle");
        return NDIS_STATUS_INVALID_PARAMETER;
    }

    NdisZeroMemory(&OidReq, sizeof(NDIS_OID_REQUEST));
    OidReq.Header.Type = NDIS_OBJECT_TYPE_OID_REQUEST;
    OidReq.Header.Revision = NDIS_OID_REQUEST_REVISION_1;
    OidReq.Header.Size = NDIS_SIZEOF_OID_REQUEST_REVISION_1;
    OidReq.RequestId = (PVOID)&OidReq;
    OidReq.RequestType = NdisRequestSetInformation;
    OidReq.DATA.SET_INFORMATION.Oid = OID_GEN_CURRENT_PACKET_FILTER;
    OidReq.DATA.SET_INFORMATION.InformationBuffer = &FilterVal;
    OidReq.DATA.SET_INFORMATION.InformationBufferLength = sizeof(ULONG);

    KeClearEvent(&pBinding->OidCompleteEvent);
    Status = NdisOidRequest(pBinding->BindingHandle, &OidReq);
    if (Status == NDIS_STATUS_PENDING)
    {
        LARGE_INTEGER Timeout;
        Timeout.QuadPart = -20000000LL; // 2 秒超时保护，防止异常虚拟网卡挂死绑定线程
        if (KeWaitForSingleObject(&pBinding->OidCompleteEvent, Executive, KernelMode, FALSE, &Timeout) == STATUS_TIMEOUT)
        {
            NdisCancelOidRequest(pBinding->BindingHandle, OidReq.RequestId);
            KeWaitForSingleObject(&pBinding->OidCompleteEvent, Executive, KernelMode, FALSE, NULL);
        }
        Status = pBinding->OidStatus;
    }
    return Status;
}

#define MK_MAX_NS2_IF_BACKUPS 32

typedef struct _MK_NS2_IF_BACKUP
{
    WCHAR KernelKeyPath[192];
    BOOLEAN fModified;
    BOOLEAN fHadProtocolList;
    ULONG OrigType;
    ULONG OrigLen;
    PUCHAR pOrigData;
} MK_NS2_IF_BACKUP, *PMK_NS2_IF_BACKUP;

typedef struct _MK_LINKAGE_BACKUP
{
    BOOLEAN fKeyOpened;
    BOOLEAN fHadValue[3];
    ULONG ValueType[3];
    ULONG ValueLen[3];
    PUCHAR pValueData[3];
    ULONG Ns2Count;
    MK_NS2_IF_BACKUP Ns2Items[MK_MAX_NS2_IF_BACKUPS];
} MK_LINKAGE_BACKUP, *PMK_LINKAGE_BACKUP;

static BOOLEAN EthStrEqualsIgnoreCase(_In_ PCWSTR s1, _In_ PCWSTR s2)
{
    if (!s1 || !s2) return FALSE;
    while (*s1 && *s2)
    {
        WCHAR c1 = *s1++;
        WCHAR c2 = *s2++;
        if (c1 >= L'A' && c1 <= L'Z') c1 += (L'a' - L'A');
        if (c2 >= L'A' && c2 <= L'Z') c2 += (L'a' - L'A');
        if (c1 != c2) return FALSE;
    }
    return (*s1 == L'\0' && *s2 == L'\0');
}

static VOID EthFormatNs2KernelPath(
    _Out_writes_(cchDst) PWCHAR Dst,
    _In_ ULONG cchDst,
    _In_ PCWSTR Prefix,
    _In_reads_(cchGuid) PCWSTR GuidStr,
    _In_ ULONG cchGuid)
{
    static const WCHAR kSuffix[] = L"\\Kernel";
    ULONG pos = 0;
    if (!Dst || cchDst == 0) return;

    for (ULONG i = 0; Prefix[i] != L'\0' && pos + 1 < cchDst; ++i)
    {
        Dst[pos++] = Prefix[i];
    }
    for (ULONG i = 0; i < cchGuid && pos + 1 < cchDst; ++i)
    {
        Dst[pos++] = GuidStr[i];
    }
    for (ULONG i = 0; kSuffix[i] != L'\0' && pos + 1 < cchDst; ++i)
    {
        Dst[pos++] = kSuffix[i];
    }
    Dst[pos] = L'\0';
}

static VOID EthApplyNs2AdapterProtocolList(
    _In_reads_(cchGuid) PCWSTR GuidStr,
    _In_ ULONG cchGuid,
    _In_ PCWSTR ProtoName,
    _Inout_ PMK_LINKAGE_BACKUP pBackup,
    _Inout_ PKEY_VALUE_PARTIAL_INFORMATION pInfo,
    _In_ ULONG cbBuf)
{
    static const PCWSTR s_Ns2Prefixes[2] = {
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\NetworkSetup2\\Interfaces\\",
        L"\\Registry\\Machine\\DEVICES\\Networking\\NetAdapters\\"
    };

    if (!GuidStr || cchGuid < 38 || GuidStr[0] != L'{' || GuidStr[cchGuid - 1] != L'}' || !pBackup)
    {
        return;
    }
    if (pBackup->Ns2Count >= MK_MAX_NS2_IF_BACKUPS)
    {
        return;
    }

    ULONG cchProto = 0;
    while (ProtoName[cchProto] != L'\0') ++cchProto;
    if (cchProto == 0) return;

    UNICODE_STRING uProtoList = RTL_CONSTANT_STRING(L"ProtocolList");

    for (ULONG pfxIdx = 0; pfxIdx < 2; ++pfxIdx)
    {
        if (pBackup->Ns2Count >= MK_MAX_NS2_IF_BACKUPS) break;

        WCHAR keyPath[192];
        EthFormatNs2KernelPath(keyPath, ARRAY_SIZE(keyPath), s_Ns2Prefixes[pfxIdx], GuidStr, cchGuid);

        // 去重检查：避免同一网卡 GUID 在多处 Linkage 中重复处理
        BOOLEAN fAlreadyAdded = FALSE;
        for (ULONG j = 0; j < pBackup->Ns2Count; ++j)
        {
            if (EthStrEqualsIgnoreCase(pBackup->Ns2Items[j].KernelKeyPath, keyPath))
            {
                fAlreadyAdded = TRUE;
                break;
            }
        }
        if (fAlreadyAdded) continue;

        UNICODE_STRING uKey;
        OBJECT_ATTRIBUTES oaKey;
        HANDLE hKey = NULL;
        RtlInitUnicodeString(&uKey, keyPath);
        InitializeObjectAttributes(&oaKey, &uKey, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        if (!NT_SUCCESS(ZwOpenKey(&hKey, KEY_READ | KEY_WRITE, &oaKey)))
        {
            continue;
        }

        PMK_NS2_IF_BACKUP pItem = &pBackup->Ns2Items[pBackup->Ns2Count];
        RtlZeroMemory(pItem, sizeof(*pItem));
        for (ULONG k = 0; k < ARRAY_SIZE(pItem->KernelKeyPath) - 1 && keyPath[k] != L'\0'; ++k)
        {
            pItem->KernelKeyPath[k] = keyPath[k];
        }

        ULONG cbRes = 0;
        NTSTATUS qSt = ZwQueryValueKey(hKey, &uProtoList, KeyValuePartialInformation, pInfo, cbBuf, &cbRes);
        if (NT_SUCCESS(qSt) && pInfo->Type == REG_MULTI_SZ && pInfo->DataLength > 0 && pInfo->DataLength <= cbBuf)
        {
            pItem->pOrigData = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, pInfo->DataLength, MK_ETH_POOL_TAG);
            if (pItem->pOrigData)
            {
                RtlCopyMemory(pItem->pOrigData, pInfo->Data, pInfo->DataLength);
                pItem->OrigType = pInfo->Type;
                pItem->OrigLen = pInfo->DataLength;
                pItem->fHadProtocolList = TRUE;
            }
        }

        // 构造包含原协议列表 + ProtoName 的新 REG_MULTI_SZ
        ULONG cbNewMax = (pItem->fHadProtocolList ? pItem->OrigLen : 0) + (cchProto + 2) * sizeof(WCHAR);
        PWCHAR pNewMulti = (PWCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, cbNewMax, MK_ETH_POOL_TAG);
        if (pNewMulti)
        {
            RtlZeroMemory(pNewMulti, cbNewMax);
            ULONG dstW = 0;
            BOOLEAN fHasProto = FALSE;

            if (pItem->fHadProtocolList && pItem->pOrigData)
            {
                PCWSTR pCur = (PCWSTR)pItem->pOrigData;
                ULONG maxW = pItem->OrigLen / sizeof(WCHAR);
                ULONG idxW = 0;
                while (idxW < maxW && pCur[idxW] != L'\0')
                {
                    PCWSTR sStart = &pCur[idxW];
                    ULONG sLen = 0;
                    while (idxW + sLen < maxW && sStart[sLen] != L'\0')
                    {
                        ++sLen;
                    }
                    if (idxW + sLen >= maxW) break;

                    if (EthStrEqualsIgnoreCase(sStart, ProtoName))
                    {
                        fHasProto = TRUE;
                    }
                    for (ULONG m = 0; m <= sLen; ++m)
                    {
                        pNewMulti[dstW++] = sStart[m];
                    }
                    idxW += sLen + 1;
                }
            }

            if (!fHasProto)
            {
                for (ULONG m = 0; m <= cchProto; ++m)
                {
                    pNewMulti[dstW++] = ProtoName[m];
                }
            }
            pNewMulti[dstW++] = L'\0';

            NTSTATUS setSt = ZwSetValueKey(hKey, &uProtoList, 0, REG_MULTI_SZ, pNewMulti, dstW * sizeof(WCHAR));
            if (NT_SUCCESS(setSt))
            {
                pItem->fModified = TRUE;
                pBackup->Ns2Count++;
            }
            else if (pItem->pOrigData)
            {
                ExFreePoolWithTag(pItem->pOrigData, MK_ETH_POOL_TAG);
                pItem->pOrigData = NULL;
            }

            ExFreePoolWithTag(pNewMulti, MK_ETH_POOL_TAG);
        }
        else if (pItem->pOrigData)
        {
            ExFreePoolWithTag(pItem->pOrigData, MK_ETH_POOL_TAG);
            pItem->pOrigData = NULL;
        }

        ZwClose(hKey);
    }
}

static VOID EthCollectAndApplyNs2FromBindMultiSz(
    _In_reads_bytes_(cbData) const UCHAR *pData,
    _In_ ULONG cbData,
    _In_ PCWSTR ProtoName,
    _Inout_ PMK_LINKAGE_BACKUP pBackup,
    _Inout_ PKEY_VALUE_PARTIAL_INFORMATION pInfo,
    _In_ ULONG cbBuf)
{
    if (!pData || cbData < sizeof(WCHAR)) return;

    PCWSTR pW = (PCWSTR)pData;
    ULONG maxW = cbData / sizeof(WCHAR);
    ULONG idx = 0;

    while (idx < maxW && pW[idx] != L'\0')
    {
        PCWSTR sEntry = &pW[idx];
        ULONG sLen = 0;
        while (idx + sLen < maxW && sEntry[sLen] != L'\0')
        {
            ++sLen;
        }
        if (idx + sLen >= maxW) break;

        // 从 \Device\{GUID} 中提取 {GUID}
        for (ULONG k = 0; k < sLen; ++k)
        {
            if (sEntry[k] == L'{')
            {
                ULONG guidLen = 0;
                while (k + guidLen < sLen && sEntry[k + guidLen] != L'}')
                {
                    ++guidLen;
                }
                if (k + guidLen < sLen && sEntry[k + guidLen] == L'}')
                {
                    ++guidLen;
                    EthApplyNs2AdapterProtocolList(&sEntry[k], guidLen, ProtoName, pBackup, pInfo, cbBuf);
                }
                break;
            }
        }

        idx += sLen + 1;
    }
}

static VOID EthBackupAndApplyProtocolLinkage(
    _In_ PCWSTR TargetProtoName,
    _In_ PCWSTR TargetServiceKeyPath,
    _In_ PCWSTR TargetLinkageKeyPath,
    _Out_ PMK_LINKAGE_BACKUP pBackup)
{
    static const PCWSTR s_ValueNames[3] = { L"Bind", L"Export", L"Route" };
    static const PCWSTR s_BindSources[3] = {
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Tcpip\\Linkage",
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Tcpip6\\Linkage",
        L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Ndisuio\\Linkage"
    };
    UNICODE_STRING uSrcKey = RTL_CONSTANT_STRING(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Tcpip\\Linkage");
    UNICODE_STRING uSvcKey, uDstKey;
    OBJECT_ATTRIBUTES oaSrc, oaSvc, oaDst;
    HANDLE hSrc = NULL, hSvc = NULL, hDst = NULL;

    RtlZeroMemory(pBackup, sizeof(*pBackup));

    if (TargetServiceKeyPath)
    {
        RtlInitUnicodeString(&uSvcKey, TargetServiceKeyPath);
        InitializeObjectAttributes(&oaSvc, &uSvcKey, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwOpenKey(&hSvc, KEY_READ, &oaSvc)))
        {
            ZwClose(hSvc);
        }
        else if (NT_SUCCESS(ZwCreateKey(&hSvc, KEY_ALL_ACCESS, &oaSvc, 0, NULL, REG_OPTION_VOLATILE, NULL)))
        {
            ZwClose(hSvc);
        }
    }

    RtlInitUnicodeString(&uDstKey, TargetLinkageKeyPath);
    InitializeObjectAttributes(&oaSrc, &uSrcKey, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    InitializeObjectAttributes(&oaDst, &uDstKey, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    NTSTATUS OpenKeyStatus = ZwOpenKey(&hSrc, KEY_READ, &oaSrc);
    if (!NT_SUCCESS(OpenKeyStatus))
    {
        ExceptionReporter::ReportFormat("EthEnsureProtocolLinkage", OpenKeyStatus,
                                        "ZwOpenKey(Tcpip\\Linkage) failed: status=0x%08X", OpenKeyStatus);
        return;
    }

    ULONG cbBuf = 16384;
    PKEY_VALUE_PARTIAL_INFORMATION pInfo = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolWithTag(NonPagedPoolNx, cbBuf, MK_ETH_POOL_TAG);

    // 优先打开已有 Linkage 键；若不存在则以 REG_OPTION_VOLATILE 纯内存易失键创建，杜绝磁盘 hive 残留
    NTSTATUS DstStatus = ZwOpenKey(&hDst, KEY_ALL_ACCESS, &oaDst);
    if (!NT_SUCCESS(DstStatus))
    {
        DstStatus = ZwCreateKey(&hDst, KEY_ALL_ACCESS, &oaDst, 0, NULL, REG_OPTION_VOLATILE, NULL);
    }

    if (NT_SUCCESS(DstStatus))
    {
        pBackup->fKeyOpened = TRUE;
        if (pInfo)
        {
            for (ULONG i = 0; i < 3; ++i)
            {
                UNICODE_STRING uVal;
                ULONG cbRes = 0;
                RtlInitUnicodeString(&uVal, s_ValueNames[i]);

                // 1. 先快照备份目标 Linkage 键原有的值
                if (NT_SUCCESS(ZwQueryValueKey(hDst, &uVal, KeyValuePartialInformation, pInfo, cbBuf, &cbRes)) &&
                    pInfo->DataLength > 0 && pInfo->DataLength <= cbBuf)
                {
                    pBackup->pValueData[i] = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, pInfo->DataLength, MK_ETH_POOL_TAG);
                    if (pBackup->pValueData[i])
                    {
                        RtlCopyMemory(pBackup->pValueData[i], pInfo->Data, pInfo->DataLength);
                        pBackup->ValueType[i] = pInfo->Type;
                        pBackup->ValueLen[i] = pInfo->DataLength;
                        pBackup->fHadValue[i] = TRUE;
                    }
                }

                // 2. 临时覆写为 Tcpip\Linkage 的网卡绑定列表
                cbRes = 0;
                if (NT_SUCCESS(ZwQueryValueKey(hSrc, &uVal, KeyValuePartialInformation, pInfo, cbBuf, &cbRes)))
                {
                    ZwSetValueKey(hDst, &uVal, 0, pInfo->Type, pInfo->Data, pInfo->DataLength);
                }
            }
        }
        ZwClose(hDst);
    }
    ZwClose(hSrc);

    // 3. Win10/11 NetworkSetup2 绑定引擎核心：ndisUpdateMiniportBindings 从
    //    NetworkSetup2\Interfaces\{GUID}\Kernel\ProtocolList 读取绑定协议列表。
    //    瞬时将 TargetProtoName (i225v) 追加至各活跃网卡的 ProtocolList，枚举后立即无痕还原。
    if (pInfo && TargetProtoName)
    {
        ULONG cbBindCopyMax = 8192;
        PUCHAR pBindCopy = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, cbBindCopyMax, MK_ETH_POOL_TAG);
        if (pBindCopy)
        {
            UNICODE_STRING uBindVal = RTL_CONSTANT_STRING(L"Bind");
            for (ULONG sIdx = 0; sIdx < ARRAY_SIZE(s_BindSources); ++sIdx)
            {
                UNICODE_STRING uBindKey;
                OBJECT_ATTRIBUTES oaBind;
                HANDLE hBindKey = NULL;
                RtlInitUnicodeString(&uBindKey, s_BindSources[sIdx]);
                InitializeObjectAttributes(&oaBind, &uBindKey, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
                if (NT_SUCCESS(ZwOpenKey(&hBindKey, KEY_READ, &oaBind)))
                {
                    ULONG cbRes = 0;
                    if (NT_SUCCESS(ZwQueryValueKey(hBindKey, &uBindVal, KeyValuePartialInformation, pInfo, cbBuf, &cbRes)) &&
                        pInfo->Type == REG_MULTI_SZ && pInfo->DataLength > 0 && pInfo->DataLength <= cbBindCopyMax)
                    {
                        ULONG cbBindLen = pInfo->DataLength;
                        RtlCopyMemory(pBindCopy, pInfo->Data, cbBindLen);
                        EthCollectAndApplyNs2FromBindMultiSz(pBindCopy, cbBindLen, TargetProtoName, pBackup, pInfo, cbBuf);
                    }
                    ZwClose(hBindKey);
                }
            }
            ExFreePoolWithTag(pBindCopy, MK_ETH_POOL_TAG);
        }
    }

    if (pInfo)
    {
        ExFreePoolWithTag(pInfo, MK_ETH_POOL_TAG);
    }
}

static VOID EthRestoreProtocolLinkage(
    _In_ PCWSTR TargetLinkageKeyPath,
    _Inout_ PMK_LINKAGE_BACKUP pBackup)
{
    static const PCWSTR s_ValueNames[3] = { L"Bind", L"Export", L"Route" };
    static const WCHAR s_EmptyMultiSz[2] = { L'\0', L'\0' };

    if (!pBackup)
    {
        return;
    }

    // 1. 还原 NetworkSetup2\Interfaces\{GUID}\Kernel\ProtocolList
    UNICODE_STRING uProtoList = RTL_CONSTANT_STRING(L"ProtocolList");
    for (ULONG i = 0; i < pBackup->Ns2Count; ++i)
    {
        PMK_NS2_IF_BACKUP pItem = &pBackup->Ns2Items[i];
        if (pItem->fModified && pItem->KernelKeyPath[0] != L'\0')
        {
            UNICODE_STRING uKey;
            OBJECT_ATTRIBUTES oaKey;
            HANDLE hKey = NULL;
            RtlInitUnicodeString(&uKey, pItem->KernelKeyPath);
            InitializeObjectAttributes(&oaKey, &uKey, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
            if (NT_SUCCESS(ZwOpenKey(&hKey, KEY_WRITE, &oaKey)))
            {
                if (pItem->fHadProtocolList && pItem->pOrigData && pItem->OrigLen > 0)
                {
                    ZwSetValueKey(hKey, &uProtoList, 0, pItem->OrigType, pItem->pOrigData, pItem->OrigLen);
                }
                else
                {
                    ZwSetValueKey(hKey, &uProtoList, 0, REG_MULTI_SZ, (PVOID)s_EmptyMultiSz, sizeof(s_EmptyMultiSz));
                }
                ZwClose(hKey);
            }
        }
        if (pItem->pOrigData)
        {
            ExFreePoolWithTag(pItem->pOrigData, MK_ETH_POOL_TAG);
            pItem->pOrigData = NULL;
        }
    }

    // 2. 还原 Services\i225v\Linkage
    if (pBackup->fKeyOpened && TargetLinkageKeyPath)
    {
        UNICODE_STRING uDstKey;
        OBJECT_ATTRIBUTES oaDst;
        HANDLE hDst = NULL;
        RtlInitUnicodeString(&uDstKey, TargetLinkageKeyPath);
        InitializeObjectAttributes(&oaDst, &uDstKey, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwOpenKey(&hDst, KEY_ALL_ACCESS, &oaDst)))
        {
            for (ULONG i = 0; i < 3; ++i)
            {
                UNICODE_STRING uVal;
                RtlInitUnicodeString(&uVal, s_ValueNames[i]);
                if (pBackup->fHadValue[i] && pBackup->pValueData[i])
                {
                    ZwSetValueKey(hDst, &uVal, 0, pBackup->ValueType[i], pBackup->pValueData[i], pBackup->ValueLen[i]);
                }
                else
                {
                    // 若原本为空，写回空 MULTI_SZ，消除绑定列表残留
                    ZwSetValueKey(hDst, &uVal, 0, REG_MULTI_SZ, (PVOID)s_EmptyMultiSz, sizeof(s_EmptyMultiSz));
                }
            }
            ZwClose(hDst);
        }
    }

    for (ULONG i = 0; i < 3; ++i)
    {
        if (pBackup->pValueData[i])
        {
            ExFreePoolWithTag(pBackup->pValueData[i], MK_ETH_POOL_TAG);
            pBackup->pValueData[i] = NULL;
        }
    }
    RtlZeroMemory(pBackup, sizeof(*pBackup));
}

static NDIS_STATUS EthProtocolSetOptions(NDIS_HANDLE NdisDriverHandle, NDIS_HANDLE DriverContext)
{
    UNREFERENCED_PARAMETER(NdisDriverHandle);
    UNREFERENCED_PARAMETER(DriverContext);
    return NDIS_STATUS_SUCCESS;
}

static NDIS_STATUS EthProtocolBindAdapterEx(
    NDIS_HANDLE ProtocolDriverContext,
    NDIS_HANDLE BindContext,
    PNDIS_BIND_PARAMETERS BindParameters)
{
    UNREFERENCED_PARAMETER(ProtocolDriverContext);
    NDIS_STATUS Status = NDIS_STATUS_SUCCESS;
    NDIS_OPEN_PARAMETERS OpenParams;
    NDIS_MEDIUM MediumArray[] = { NdisMedium802_3 };
    UINT SelectedMediumIndex = 0;
    PMK_ETH_ADAPTER_BINDING pBinding = NULL;

    if (!g_EthServer.fRunning)
    {
        ExceptionReporter::Report("EthProtocolBindAdapterEx", NDIS_STATUS_FAILURE,
                                  "BindAdapterEx invoked while EthServer is not running");
        return NDIS_STATUS_FAILURE;
    }

    InterlockedIncrement(&g_DiagBindCalls);

    // 只在 802.3 介质上工作；其它介质（WAN Miniport / 隧道虚拟网卡）在开适配器之前就跳过，
    // 避免"开了又关"的资源浪费与绑定噪音
    if (BindParameters->MediaType != NdisMedium802_3)
    {
        InterlockedExchange(&g_DiagLastSkipMedia, (LONG)BindParameters->MediaType);
        DBG("[EthServer] Skip non-802.3 adapter %wZ (media=%u)", BindParameters->AdapterName,
            (ULONG)BindParameters->MediaType);
        return NDIS_STATUS_NOT_SUPPORTED;
    }

    InterlockedIncrement(&g_DiagBind8023);

    pBinding = (PMK_ETH_ADAPTER_BINDING)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(MK_ETH_ADAPTER_BINDING), MK_ETH_POOL_TAG);
    if (!pBinding)
    {
        ExceptionReporter::Report("EthProtocolBindAdapterEx", NDIS_STATUS_RESOURCES,
                                  "ExAllocatePoolWithTag failed for MK_ETH_ADAPTER_BINDING");
        return NDIS_STATUS_RESOURCES;
    }
    RtlZeroMemory(pBinding, sizeof(MK_ETH_ADAPTER_BINDING));
    InitializeListHead(&pBinding->Link);
    pBinding->RefCount = 1;
    KeInitializeEvent(&pBinding->ReleaseEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&pBinding->OpenCompleteEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&pBinding->CloseCompleteEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&pBinding->OidCompleteEvent, NotificationEvent, FALSE);

    if (BindParameters->MacAddressLength >= 6)
    {
        RtlCopyMemory(pBinding->LocalMac, BindParameters->CurrentMacAddress, 6);
    }

    NdisZeroMemory(&OpenParams, sizeof(NDIS_OPEN_PARAMETERS));
    OpenParams.Header.Type = NDIS_OBJECT_TYPE_OPEN_PARAMETERS;
    OpenParams.Header.Revision = NDIS_OPEN_PARAMETERS_REVISION_1;
    OpenParams.Header.Size = NDIS_SIZEOF_OPEN_PARAMETERS_REVISION_1;
    OpenParams.AdapterName = BindParameters->AdapterName;
    OpenParams.MediumArray = MediumArray;
    OpenParams.MediumArraySize = ARRAYSIZE(MediumArray);
    OpenParams.SelectedMediumIndex = &SelectedMediumIndex;
    OpenParams.FrameTypeArray = NULL;
    OpenParams.FrameTypeArraySize = 0;

    Status = NdisOpenAdapterEx(
        g_EthServer.ProtocolHandle,
        (NDIS_HANDLE)pBinding,
        &OpenParams,
        BindContext,
        &pBinding->BindingHandle);

    if (Status == NDIS_STATUS_PENDING)
    {
        KeWaitForSingleObject(&pBinding->OpenCompleteEvent, Executive, KernelMode, FALSE, NULL);
        Status = pBinding->OpenStatus;
    }
    InterlockedExchange(&g_DiagLastOpenStatus, (LONG)Status);

    if (Status == NDIS_STATUS_SUCCESS)
    {
        pBinding->fActive = TRUE;

        // 先接管 DirectMiniport；虚拟/不兼容适配器在这里静默跳过，避免先下发 OID 过滤器造成误报。
        NTSTATUS DmStatus = MkDm_AttachBinding(pBinding, pBinding->BindingHandle);
        InterlockedExchange(&g_DiagLastDmStatus, (LONG)DmStatus);
        if (!NT_SUCCESS(DmStatus))
        {
            DBG("[x] EthServer: DirectMiniport attach FAILED on %wZ: 0x%08X -> close + fail bind",
                BindParameters->AdapterName, DmStatus);
            ExceptionReporter::ReportFormat("EthProtocolBindAdapterEx_DmAttach", DmStatus,
                                            "MkDm_AttachBinding failed (MAC=%02X:%02X:%02X:%02X:%02X:%02X, status=0x%08X)",
                                            pBinding->LocalMac[0], pBinding->LocalMac[1], pBinding->LocalMac[2],
                                            pBinding->LocalMac[3], pBinding->LocalMac[4], pBinding->LocalMac[5],
                                            DmStatus);

            pBinding->fActive = FALSE;
            KeClearEvent(&pBinding->CloseCompleteEvent);
            NDIS_STATUS CloseStatus = NdisCloseAdapterEx(pBinding->BindingHandle);
            if (CloseStatus == NDIS_STATUS_PENDING)
            {
                KeWaitForSingleObject(&pBinding->CloseCompleteEvent, Executive, KernelMode, FALSE, NULL);
            }
            pBinding->BindingHandle = NULL;
            ExFreePoolWithTag(pBinding, MK_ETH_POOL_TAG);
            return DmStatus;
        }

        // 仅对已确认可接管的目标网卡下发过滤器；中间降级不产生异常上报。
        ULONG ulFilter = NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST | NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_PROMISCUOUS;
        NDIS_STATUS FilterStatus = EthSetPacketFilter(pBinding, ulFilter);
        if (FilterStatus != NDIS_STATUS_SUCCESS)
        {
            ulFilter = NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST | NDIS_PACKET_TYPE_BROADCAST | NDIS_PACKET_TYPE_ALL_LOCAL;
            FilterStatus = EthSetPacketFilter(pBinding, ulFilter);
        }
        if (FilterStatus != NDIS_STATUS_SUCCESS)
        {
            ulFilter = NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST | NDIS_PACKET_TYPE_BROADCAST;
            FilterStatus = EthSetPacketFilter(pBinding, ulFilter);
        }
        InterlockedExchange(&g_DiagLastFilterStatus, (LONG)FilterStatus);

        if (FilterStatus != NDIS_STATUS_SUCCESS)
        {
            DBG("[x] EthServer: packet filter setup failed on %wZ: 0x%08X -> detach + close",
                BindParameters->AdapterName, FilterStatus);
            if (FilterStatus != NDIS_STATUS_NOT_SUPPORTED)
            {
                ExceptionReporter::ReportFormat("EthProtocolBindAdapterEx", FilterStatus,
                                                "OID_GEN_CURRENT_PACKET_FILTER failed after DirectMiniport attach (MAC=%02X:%02X:%02X:%02X:%02X:%02X, status=0x%08X)",
                                                pBinding->LocalMac[0], pBinding->LocalMac[1], pBinding->LocalMac[2],
                                                pBinding->LocalMac[3], pBinding->LocalMac[4], pBinding->LocalMac[5],
                                                FilterStatus);
            }

            MkDm_DetachBinding(pBinding);
            pBinding->fActive = FALSE;
            KeClearEvent(&pBinding->CloseCompleteEvent);
            NDIS_STATUS CloseStatus = NdisCloseAdapterEx(pBinding->BindingHandle);
            if (CloseStatus == NDIS_STATUS_PENDING)
            {
                KeWaitForSingleObject(&pBinding->CloseCompleteEvent, Executive, KernelMode, FALSE, NULL);
            }
            pBinding->BindingHandle = NULL;
            ExFreePoolWithTag(pBinding, MK_ETH_POOL_TAG);
            return FilterStatus;
        }

        ExInterlockedInsertTailList(&g_EthServer.AdapterList, &pBinding->Link, &g_EthServer.AdapterLock);
        DBG("[EthServer] Bound adapter: %wZ (MAC=%02X:%02X:%02X:%02X:%02X:%02X, FilterStatus=0x%08X)",
            BindParameters->AdapterName,
            pBinding->LocalMac[0], pBinding->LocalMac[1], pBinding->LocalMac[2],
            pBinding->LocalMac[3], pBinding->LocalMac[4], pBinding->LocalMac[5],
            FilterStatus);
    }
    else
    {
        DBG("[EthServer] NdisOpenAdapterEx failed on %wZ: 0x%08X", BindParameters->AdapterName, Status);
        ExceptionReporter::ReportFormat("EthProtocolBindAdapterEx", Status,
                                        "NdisOpenAdapterEx failed (MAC=%02X:%02X:%02X:%02X:%02X:%02X, status=0x%08X)",
                                        pBinding->LocalMac[0], pBinding->LocalMac[1], pBinding->LocalMac[2],
                                        pBinding->LocalMac[3], pBinding->LocalMac[4], pBinding->LocalMac[5],
                                        Status);
        ExFreePoolWithTag(pBinding, MK_ETH_POOL_TAG);
    }

    return Status;
}

static VOID EthProtocolOpenAdapterCompleteEx(
    NDIS_HANDLE ProtocolBindingContext,
    NDIS_STATUS Status)
{
    PMK_ETH_ADAPTER_BINDING pBinding = (PMK_ETH_ADAPTER_BINDING)ProtocolBindingContext;
    if (!pBinding) return;

    pBinding->OpenStatus = Status;
    KeSetEvent(&pBinding->OpenCompleteEvent, IO_NO_INCREMENT, FALSE);
}

static NDIS_STATUS EthProtocolUnbindAdapterEx(
    NDIS_HANDLE UnbindContext,
    NDIS_HANDLE ProtocolBindingContext)
{
    UNREFERENCED_PARAMETER(UnbindContext);
    PMK_ETH_ADAPTER_BINDING pBinding = (PMK_ETH_ADAPTER_BINDING)ProtocolBindingContext;
    NDIS_STATUS Status = NDIS_STATUS_SUCCESS;

    if (!pBinding) return NDIS_STATUS_SUCCESS;

    // 先摘除底层指示槽位，避免 unbind 释放后仍有帧流入消费逻辑
    MkDm_DetachBinding(pBinding);

    pBinding->fActive = FALSE;

    KLOCK_QUEUE_HANDLE lockHandle;
    KeAcquireInStackQueuedSpinLock(&g_EthServer.AdapterLock, &lockHandle);
    if (g_EthServer.pTargetAdapter == pBinding)
    {
        g_EthServer.pTargetAdapter = NULL;
    }
    if (pBinding->Link.Flink != NULL && pBinding->Link.Blink != NULL && !IsListEmpty(&pBinding->Link))
    {
        RemoveEntryList(&pBinding->Link);
        InitializeListHead(&pBinding->Link);
    }
    KeReleaseInStackQueuedSpinLock(&lockHandle);

    ULONG cDetachedSlotRefs = 0;
    KLOCK_QUEUE_HANDLE recvLockHandle;
    KeAcquireInStackQueuedSpinLock(&g_EthServer.RecvLock, &recvLockHandle);
    for (ULONG s = 0; s < MK_ETH_RX_SLOTS; ++s)
    {
        if (g_EthServer.RxSlots[s].State == MK_ETH_RX_SLOT_IDLE &&
            g_EthServer.RxSlots[s].pAdapter == pBinding)
        {
            g_EthServer.RxSlots[s].pAdapter = NULL;
            cDetachedSlotRefs++;
        }
    }
    KeReleaseInStackQueuedSpinLock(&recvLockHandle);
    for (ULONG r = 0; r < cDetachedSlotRefs; ++r)
    {
        EthReleaseBindingRef(pBinding);
    }

    // 释放基准引用并等待所有活跃引用（Worker/RX 槽位）归零后再关闭与释放
    EthReleaseBindingRef(pBinding);
    KeWaitForSingleObject(&pBinding->ReleaseEvent, Executive, KernelMode, FALSE, NULL);

    KeClearEvent(&pBinding->CloseCompleteEvent);
    Status = NdisCloseAdapterEx(pBinding->BindingHandle);
    if (Status == NDIS_STATUS_PENDING)
    {
        KeWaitForSingleObject(&pBinding->CloseCompleteEvent, Executive, KernelMode, FALSE, NULL);
    }

    ExFreePoolWithTag(pBinding, MK_ETH_POOL_TAG);
    return NDIS_STATUS_SUCCESS;
}

static VOID EthProtocolCloseAdapterCompleteEx(NDIS_HANDLE ProtocolBindingContext)
{
    PMK_ETH_ADAPTER_BINDING pBinding = (PMK_ETH_ADAPTER_BINDING)ProtocolBindingContext;
    if (pBinding)
    {
        KeSetEvent(&pBinding->CloseCompleteEvent, IO_NO_INCREMENT, FALSE);
    }
}

static NDIS_STATUS EthProtocolNetPnPEvent(
    NDIS_HANDLE ProtocolBindingContext,
    PNET_PNP_EVENT_NOTIFICATION NetPnPEventNotification)
{
    UNREFERENCED_PARAMETER(ProtocolBindingContext);
    if (NetPnPEventNotification && NetPnPEventNotification->NetPnPEvent.NetEvent == NetEventBindsComplete)
    {
        DBG("[EthServer] NetEventBindsComplete received");
    }
    return NDIS_STATUS_SUCCESS;
}

static VOID EthProtocolUninstall(VOID)
{
}

static VOID EthProtocolOidRequestComplete(
    NDIS_HANDLE ProtocolBindingContext,
    PNDIS_OID_REQUEST OidRequest,
    NDIS_STATUS Status)
{
    UNREFERENCED_PARAMETER(OidRequest);
    PMK_ETH_ADAPTER_BINDING pBinding = (PMK_ETH_ADAPTER_BINDING)ProtocolBindingContext;
    if (pBinding)
    {
        pBinding->OidStatus = Status;
        KeSetEvent(&pBinding->OidCompleteEvent, IO_NO_INCREMENT, FALSE);
    }
}

static VOID EthProtocolDirectOidRequestComplete(
    NDIS_HANDLE ProtocolBindingContext,
    PNDIS_OID_REQUEST OidRequest,
    NDIS_STATUS Status)
{
    EthProtocolOidRequestComplete(ProtocolBindingContext, OidRequest, Status);
}

/*
 * 分片重组核心：既被 NDIS 协议上行路径调用，也被 DirectMiniport 的
 * 底层指示节流器（miniport 边界截留）调用，保证两条路径语义一致。
 */
static VOID EthServer_ConsumeFrame(
    _In_ PMK_ETH_ADAPTER_BINDING pBinding,
    _In_reads_bytes_(cbFrame) const UCHAR *pFrame,
    _In_ ULONG cbFrame)
{
    if (!g_EthServer.fRunning || !pBinding || !pBinding->fActive || !pFrame)
    {
        return;
    }
    if (cbFrame < sizeof(MK_ETH_FRAME_HDR) + sizeof(MK_ETH_PACKET_HDR))
    {
        return;
    }

    PMK_ETH_FRAME_HDR pEth = (PMK_ETH_FRAME_HDR)pFrame;
    USHORT ethType = (USHORT)((pEth->EtherType >> 8) | (pEth->EtherType << 8));

    if (ethType != g_EthServer.EtherType || RtlEqualMemory(pEth->SrcMac, pBinding->LocalMac, 6))
    {
        return;
    }

    PMK_ETH_PACKET_HDR pPkt = (PMK_ETH_PACKET_HDR)((PUCHAR)pFrame + sizeof(MK_ETH_FRAME_HDR));
    ULONG cbPayloadRoom = cbFrame - sizeof(MK_ETH_FRAME_HDR) - sizeof(MK_ETH_PACKET_HDR);

    if (pPkt->dwMagic != MK_ETH_SLICE_MAGIC ||
        pPkt->Reserved != MK_ETH_FLAG_REQUEST ||
        pPkt->cbSliceData == 0 ||
        pPkt->cbSliceData > cbPayloadRoom ||
        pPkt->TotalSlices == 0 ||
        pPkt->TotalSlices > MK_ETH_MAX_SLICES ||
        pPkt->SliceIndex >= pPkt->TotalSlices ||
        pPkt->cbOriginalTotal < sizeof(LEECHRPC_MSG_HDR) ||
        pPkt->cbOriginalTotal > MK_ETH_SERVER_MAX_PACKET_SIZE)
    {
        return;
    }

    if (pPkt->TotalSlices == 1 && pPkt->cbSliceData != pPkt->cbOriginalTotal)
    {
        return;
    }
    if (pPkt->TotalSlices > 1 && (pPkt->SliceIndex + 1) < pPkt->TotalSlices &&
        pPkt->cbSliceData > MK_ETH_MAX_SLICE_PAYLOAD)
    {
        return;
    }

    static const UCHAR s_ZeroMac[6] = {0};
    UCHAR effectiveClientMac[6];
    if (!RtlEqualMemory(pEth->SrcMac, s_ZeroMac, 6))
    {
        RtlCopyMemory(effectiveClientMac, pEth->SrcMac, 6);
    }
    else if (!RtlEqualMemory(pPkt->ClientMac, s_ZeroMac, 6))
    {
        RtlCopyMemory(effectiveClientMac, pPkt->ClientMac, 6);
    }
    else
    {
        RtlFillMemory(effectiveClientMac, 6, 0xFF);
    }

    BOOLEAN fNeedWake = FALSE;
    BOOLEAN fOverflowReport = FALSE;
    ULONG overflowDstOffset = 0;
    PMK_ETH_ADAPTER_BINDING pOldAdapterToRelease = NULL;

    KLOCK_QUEUE_HANDLE lockHandle;
    KeAcquireInStackQueuedSpinLock(&g_EthServer.RecvLock, &lockHandle);

    ULONG64 now100ns = KeQueryInterruptTime();

    // 1. 短窗口完成帧与排队帧防重放校验（基于 (ClientMac, dwSequence) 联合键）
    BOOLEAN fDuplicateCompleted = FALSE;
    for (ULONG s = 0; s < MK_ETH_RX_SLOTS; ++s)
    {
        PMK_ETH_RX_SLOT pCand = &g_EthServer.RxSlots[s];
        if (pCand->State != MK_ETH_RX_SLOT_IDLE &&
            pCand->dwSequence == pPkt->dwSequence &&
            RtlEqualMemory(pCand->ClientMac, effectiveClientMac, 6))
        {
            fDuplicateCompleted = TRUE;
            break;
        }
    }
    if (!fDuplicateCompleted)
    {
        for (ULONG r = 0; r < MK_ETH_REPLAY_CACHE_SIZE; ++r)
        {
            PMK_ETH_REPLAY_ENTRY pRep = &g_EthServer.ReplayCache[r];
            if (pRep->Valid &&
                pRep->dwSequence == pPkt->dwSequence &&
                RtlEqualMemory(pRep->ClientMac, effectiveClientMac, 6) &&
                now100ns >= pRep->CompletedTime100ns &&
                (now100ns - pRep->CompletedTime100ns) < MK_ETH_REPLAY_WINDOW_100NS)
            {
                fDuplicateCompleted = TRUE;
                break;
            }
        }
    }
    if (fDuplicateCompleted)
    {
        KeReleaseInStackQueuedSpinLock(&lockHandle);
        return;
    }

    // 2. 8 槽分级并发接收队列：
    //    (a) 优先匹配同 (ClientMac, dwSequence) 正在重组中的 IDLE 槽；
    //    (b) 其次分配干净空槽（小请求优先落小槽，保留大槽给大包）；
    //    (c) 仅在存在超时僵尸槽（>=50ms，单调时钟）时淘汰最老槽，小包优先淘汰小槽。
    PMK_ETH_RX_SLOT pRx = NULL;
    BOOLEAN fMatchedExisting = FALSE;
    for (ULONG s = 0; s < MK_ETH_RX_SLOTS; ++s)
    {
        PMK_ETH_RX_SLOT pCand = &g_EthServer.RxSlots[s];
        if (pCand->State == MK_ETH_RX_SLOT_IDLE &&
            pCand->cSlicesExpected > 0 &&
            pCand->dwSequence == pPkt->dwSequence &&
            RtlEqualMemory(pCand->ClientMac, effectiveClientMac, 6))
        {
            if (pCand->cSlicesExpected == pPkt->TotalSlices &&
                pCand->cbExpectedTotal == pPkt->cbOriginalTotal &&
                pCand->cbBufCap >= pPkt->cbOriginalTotal)
            {
                pRx = pCand;
                fMatchedExisting = TRUE;
            }
            else
            {
                // 同键但元数据冲突：畸形帧，直接丢弃且不破坏正在重组的槽位
                KeReleaseInStackQueuedSpinLock(&lockHandle);
                return;
            }
            break;
        }
    }

    BOOLEAN fSmallReq = (pPkt->cbOriginalTotal <= MK_ETH_RX_SMALL_SLOT_SIZE) ? TRUE : FALSE;

    if (!pRx)
    {
        if (fSmallReq)
        {
            for (ULONG s = MK_ETH_RX_LARGE_SLOTS; s < MK_ETH_RX_SLOTS; ++s)
            {
                PMK_ETH_RX_SLOT pCand = &g_EthServer.RxSlots[s];
                if (pCand->State == MK_ETH_RX_SLOT_IDLE && pCand->cSlicesExpected == 0 && pCand->cbBufCap >= pPkt->cbOriginalTotal)
                {
                    pRx = pCand;
                    break;
                }
            }
        }
        if (!pRx)
        {
            for (ULONG s = 0; s < MK_ETH_RX_SLOTS; ++s)
            {
                PMK_ETH_RX_SLOT pCand = &g_EthServer.RxSlots[s];
                if (pCand->State == MK_ETH_RX_SLOT_IDLE && pCand->cSlicesExpected == 0 && pCand->cbBufCap >= pPkt->cbOriginalTotal)
                {
                    pRx = pCand;
                    break;
                }
            }
        }
    }

    if (!pRx)
    {
        ULONG64 oldestAge = 0;
        if (fSmallReq)
        {
            for (ULONG s = MK_ETH_RX_LARGE_SLOTS; s < MK_ETH_RX_SLOTS; ++s)
            {
                PMK_ETH_RX_SLOT pCand = &g_EthServer.RxSlots[s];
                if (pCand->State == MK_ETH_RX_SLOT_IDLE &&
                    pCand->cbBufCap >= pPkt->cbOriginalTotal &&
                    now100ns > pCand->LastTouchTime100ns)
                {
                    ULONG64 age = now100ns - pCand->LastTouchTime100ns;
                    if (age >= MK_ETH_RX_STALE_TIMEOUT_100NS && age >= oldestAge)
                    {
                        oldestAge = age;
                        pRx = pCand;
                    }
                }
            }
        }
        if (!pRx)
        {
            ULONG maxIdx = fSmallReq ? MK_ETH_RX_LARGE_SLOTS : MK_ETH_RX_SLOTS;
            for (ULONG s = 0; s < maxIdx; ++s)
            {
                PMK_ETH_RX_SLOT pCand = &g_EthServer.RxSlots[s];
                if (pCand->State == MK_ETH_RX_SLOT_IDLE &&
                    pCand->cbBufCap >= pPkt->cbOriginalTotal &&
                    now100ns > pCand->LastTouchTime100ns)
                {
                    ULONG64 age = now100ns - pCand->LastTouchTime100ns;
                    if (age >= MK_ETH_RX_STALE_TIMEOUT_100NS && age >= oldestAge)
                    {
                        oldestAge = age;
                        pRx = pCand;
                    }
                }
            }
        }
    }

    if (pRx && pRx->pBuf)
    {
        // 3. 先完整校验不可变步长、64 位防回绕边界与 SliceBitmap，全部通过后再写状态与拷贝
        ULONG expectedStride = 0;
        if (fMatchedExisting)
        {
            expectedStride = pRx->cbSliceStride ? pRx->cbSliceStride : MK_ETH_MAX_SLICE_PAYLOAD;
            if (pPkt->TotalSlices > 1 && (pPkt->SliceIndex + 1) < pPkt->TotalSlices &&
                pPkt->cbSliceData != expectedStride)
            {
                KeReleaseInStackQueuedSpinLock(&lockHandle);
                return;
            }
        }
        else
        {
            expectedStride = (pPkt->TotalSlices > 1 && (pPkt->SliceIndex + 1) < pPkt->TotalSlices)
                                 ? pPkt->cbSliceData
                                 : MK_ETH_MAX_SLICE_PAYLOAD;
        }

        ULONG64 dstOffset64 = (ULONG64)pPkt->SliceIndex * (ULONG64)expectedStride;
        ULONG64 endOffset64 = dstOffset64 + (ULONG64)pPkt->cbSliceData;
        if (endOffset64 > (ULONG64)pPkt->cbOriginalTotal || endOffset64 > (ULONG64)pRx->cbBufCap)
        {
            if (endOffset64 > (ULONG64)MK_ETH_SERVER_MAX_PACKET_SIZE)
            {
                fOverflowReport = TRUE;
                overflowDstOffset = (dstOffset64 > 0xFFFFFFFFULL) ? 0xFFFFFFFFUL : (ULONG)dstOffset64;
            }
            KeReleaseInStackQueuedSpinLock(&lockHandle);
            if (fOverflowReport)
            {
                ExceptionReporter::ReportFormat("EthServer_ConsumeFrame", STATUS_BUFFER_OVERFLOW,
                                                "Slice reassembly overflow: seq=%u slice=%u/%u dstOffset=%u sliceLen=%u max=%u",
                                                pPkt->dwSequence, (ULONG)pPkt->SliceIndex, (ULONG)pPkt->TotalSlices,
                                                overflowDstOffset, pPkt->cbSliceData, (ULONG)MK_ETH_SERVER_MAX_PACKET_SIZE);
            }
            return;
        }

        USHORT sliceIdx = pPkt->SliceIndex;
        ULONG64 bitMask = 1ULL << (sliceIdx & 63);
        if (fMatchedExisting && pPkt->TotalSlices > 1 && (pRx->SliceBitmap[sliceIdx >> 6] & bitMask) != 0)
        {
            // 重复分片：直接丢弃，严禁覆写已接收有效数据
            KeReleaseInStackQueuedSpinLock(&lockHandle);
            return;
        }

        if (pRx->pAdapter != pBinding)
        {
            if (!EthAcquireBindingRef(pBinding))
            {
                KeReleaseInStackQueuedSpinLock(&lockHandle);
                return;
            }
            pOldAdapterToRelease = pRx->pAdapter;
            pRx->pAdapter = pBinding;
        }

        if (!fMatchedExisting)
        {
            pRx->dwSequence = pPkt->dwSequence;
            pRx->cbExpectedTotal = pPkt->cbOriginalTotal;
            pRx->cbCurrent = 0;
            pRx->cSlicesReceived = 0;
            pRx->cSlicesExpected = pPkt->TotalSlices;
            pRx->cbSliceStride = expectedStride;
            RtlCopyMemory(pRx->ClientMac, effectiveClientMac, 6);
            if (pPkt->TotalSlices > 1)
            {
                RtlZeroMemory(pRx->SliceBitmap, sizeof(pRx->SliceBitmap));
            }
        }

        pRx->LastTouchTime100ns = now100ns;
        RtlCopyMemory(g_EthServer.TargetClientMac, effectiveClientMac, 6);
        g_EthServer.fTargetMacLearned = TRUE;
        g_EthServer.pTargetAdapter = pBinding;

        ULONG copyOffset = sizeof(MK_ETH_FRAME_HDR) + sizeof(MK_ETH_PACKET_HDR);
        RtlCopyMemory(pRx->pBuf + (ULONG)dstOffset64, (PUCHAR)pFrame + copyOffset, pPkt->cbSliceData);

        if (pPkt->TotalSlices == 1)
        {
            pRx->cbCurrent = pPkt->cbSliceData;
            pRx->cSlicesReceived = 1;
        }
        else
        {
            pRx->SliceBitmap[sliceIdx >> 6] |= bitMask;
            pRx->cbCurrent += pPkt->cbSliceData;
            pRx->cSlicesReceived++;
        }

        if (pRx->cSlicesReceived == pRx->cSlicesExpected &&
            pRx->cbCurrent == pRx->cbExpectedTotal &&
            pRx->cbExpectedTotal > 0)
        {
            ULONG repIdx = g_EthServer.ReplayCacheCursor & (MK_ETH_REPLAY_CACHE_SIZE - 1);
            g_EthServer.ReplayCacheCursor++;
            g_EthServer.ReplayCache[repIdx].dwSequence = pRx->dwSequence;
            RtlCopyMemory(g_EthServer.ReplayCache[repIdx].ClientMac, pRx->ClientMac, 6);
            g_EthServer.ReplayCache[repIdx].CompletedTime100ns = now100ns;
            g_EthServer.ReplayCache[repIdx].Valid = 1;

            pRx->State = MK_ETH_RX_SLOT_READY;
            g_EthServer.LastRxActivity100ns = now100ns;
            InterlockedIncrement(&g_EthServer.cRxReady);
            InterlockedExchange(&g_EthServer.ActiveConnections, 1);
            if (!(*(volatile BOOLEAN *)&g_EthServer.fWorkerSpinning))
            {
                fNeedWake = TRUE;
            }
        }
    }

    KeReleaseInStackQueuedSpinLock(&lockHandle);

    if (fNeedWake)
    {
        KeSetEvent(&g_EthServer.WorkerWakeEvent, IO_NETWORK_INCREMENT, FALSE);
    }
    if (pOldAdapterToRelease)
    {
        EthReleaseBindingRef(pOldAdapterToRelease);
    }
}

/*
 * 底层指示节流器回调：在 NDIS Miniport 边界（过滤器链之下）判定帧归属。
 * 返回 TRUE → 本通道已消费，帧不会再上行 → Npcap/Wireshark 全链不可见。
 */
static BOOLEAN EthServer_TapSink(
    _In_reads_bytes_(cbFrame) const UCHAR *pFrame,
    _In_ ULONG cbFrame)
{
    if (!g_EthServer.fRunning || !pFrame || cbFrame < sizeof(MK_ETH_FRAME_HDR) + sizeof(MK_ETH_PACKET_HDR))
    {
        return FALSE;
    }

    PMK_ETH_FRAME_HDR pEth = (PMK_ETH_FRAME_HDR)pFrame;
    USHORT ethType = (USHORT)((pEth->EtherType >> 8) | (pEth->EtherType << 8));
    if (ethType != g_EthServer.EtherType)
    {
        return FALSE;
    }

    PMK_ETH_PACKET_HDR pPkt = (PMK_ETH_PACKET_HDR)((PUCHAR)pFrame + sizeof(MK_ETH_FRAME_HDR));
    if (pPkt->dwMagic != MK_ETH_SLICE_MAGIC || pPkt->Reserved != MK_ETH_FLAG_REQUEST)
    {
        return FALSE;
    }

    PMK_ETH_ADAPTER_BINDING pBinding = NULL;
    KLOCK_QUEUE_HANDLE listLock;
    KeAcquireInStackQueuedSpinLock(&g_EthServer.AdapterLock, &listLock);

    PMK_ETH_ADAPTER_BINDING pHint = (PMK_ETH_ADAPTER_BINDING)MkDm_GetCurrentRxBinding();
    if (pHint && EthAcquireBindingRef(pHint))
    {
        pBinding = pHint;
    }
    if (!pBinding)
    {
        for (PLIST_ENTRY pEntry = g_EthServer.AdapterList.Flink; pEntry != &g_EthServer.AdapterList; pEntry = pEntry->Flink)
        {
            PMK_ETH_ADAPTER_BINDING pCur = CONTAINING_RECORD(pEntry, MK_ETH_ADAPTER_BINDING, Link);
            if (pCur->fActive && RtlEqualMemory(pCur->LocalMac, pEth->DstMac, 6) && EthAcquireBindingRef(pCur))
            {
                pBinding = pCur;
                break;
            }
        }
    }
    if (!pBinding)
    {
        for (PLIST_ENTRY pEntry = g_EthServer.AdapterList.Flink; pEntry != &g_EthServer.AdapterList; pEntry = pEntry->Flink)
        {
            PMK_ETH_ADAPTER_BINDING pCur = CONTAINING_RECORD(pEntry, MK_ETH_ADAPTER_BINDING, Link);
            if (EthAcquireBindingRef(pCur))
            {
                pBinding = pCur;
                break;
            }
        }
    }
    KeReleaseInStackQueuedSpinLock(&listLock);

    if (!pBinding)
    {
        return FALSE;
    }

    EthServer_ConsumeFrame(pBinding, pFrame, cbFrame);
    EthReleaseBindingRef(pBinding);
    return TRUE;
}

// 慢路径：跨 MDL 碎片化帧线性化（下沉 1600B 栈缓冲，严守 ADR-0039 DPC 栈深 <1.5KB 红线）
static __declspec(noinline) VOID EthReceiveLinearizeSlowPath(
    _In_ PMK_ETH_ADAPTER_BINDING pBinding,
    _In_ PNET_BUFFER pNb,
    _In_ ULONG DataLength)
{
    UCHAR FrameBuffer[1600];
    if (DataLength > sizeof(FrameBuffer))
    {
        return;
    }
    PUCHAR pData = (PUCHAR)NdisGetDataBuffer(pNb, DataLength, FrameBuffer, 1, 0);
    if (pData)
    {
        EthServer_ConsumeFrame(pBinding, pData, DataLength);
    }
}

static VOID EthProtocolReceiveNetBufferLists(
    NDIS_HANDLE ProtocolBindingContext,
    PNET_BUFFER_LIST NetBufferLists,
    NDIS_PORT_NUMBER PortNumber,
    ULONG NumberOfNetBufferLists,
    ULONG ReceiveFlags)
{
    UNREFERENCED_PARAMETER(PortNumber);
    UNREFERENCED_PARAMETER(NumberOfNetBufferLists);

    PMK_ETH_ADAPTER_BINDING pBinding = (PMK_ETH_ADAPTER_BINDING)ProtocolBindingContext;

    if (g_EthServer.fRunning && pBinding && pBinding->fActive)
    {
        USHORT targetEtherTypeNet = (USHORT)((g_EthServer.EtherType >> 8) | (g_EthServer.EtherType << 8));
        for (PNET_BUFFER_LIST pCurrNbl = NetBufferLists; pCurrNbl != NULL; pCurrNbl = NET_BUFFER_LIST_NEXT_NBL(pCurrNbl))
        {
            for (PNET_BUFFER pNb = NET_BUFFER_LIST_FIRST_NB(pCurrNbl); pNb != NULL; pNb = NET_BUFFER_NEXT_NB(pNb))
            {
                ULONG DataLength = NET_BUFFER_DATA_LENGTH(pNb);
                if (DataLength >= sizeof(MK_ETH_FRAME_HDR) + sizeof(MK_ETH_PACKET_HDR) && DataLength <= 9216)
                {
                    // 先仅检 14B 以太网头，剔除全系统无关流量，避免整帧线性化拷贝
                    UCHAR ethHdrStorage[sizeof(MK_ETH_FRAME_HDR)];
                    PMK_ETH_FRAME_HDR pEthHdr = (PMK_ETH_FRAME_HDR)NdisGetDataBuffer(pNb, sizeof(MK_ETH_FRAME_HDR), ethHdrStorage, 1, 0);
                    if (!pEthHdr || pEthHdr->EtherType != targetEtherTypeNet ||
                        RtlEqualMemory(pEthHdr->SrcMac, pBinding->LocalMac, 6))
                    {
                        continue;
                    }

                    PUCHAR pData = (PUCHAR)NdisGetDataBuffer(pNb, DataLength, NULL, 1, 0);
                    if (pData)
                    {
                        EthServer_ConsumeFrame(pBinding, pData, DataLength);
                    }
                    else if (DataLength <= 1600)
                    {
                        EthReceiveLinearizeSlowPath(pBinding, pNb, DataLength);
                    }
                }
            }
        }
    }

    if (NDIS_TEST_RECEIVE_CAN_PEND(ReceiveFlags) && pBinding && pBinding->BindingHandle)
    {
        ULONG ReturnFlags = 0;
        if (NDIS_TEST_RECEIVE_AT_DISPATCH_LEVEL(ReceiveFlags))
        {
            NDIS_SET_RETURN_FLAG(ReturnFlags, NDIS_RETURN_FLAGS_DISPATCH_LEVEL);
        }
        NdisReturnNetBufferLists(pBinding->BindingHandle, NetBufferLists, ReturnFlags);
    }
}

static VOID EthProtocolSendNetBufferListsComplete(
    NDIS_HANDLE ProtocolBindingContext,
    PNET_BUFFER_LIST NetBufferLists,
    ULONG SendCompleteFlags)
{
    UNREFERENCED_PARAMETER(ProtocolBindingContext);
    UNREFERENCED_PARAMETER(SendCompleteFlags);

    PNET_BUFFER_LIST pCurr = NetBufferLists;
    while (pCurr != NULL)
    {
        PNET_BUFFER_LIST pNext = NET_BUFFER_LIST_NEXT_NBL(pCurr);
        NET_BUFFER_LIST_NEXT_NBL(pCurr) = NULL;
        PMK_ETH_TX_SLOT pSlot = (PMK_ETH_TX_SLOT)pCurr->ProtocolReserved[0];
        if (pSlot)
        {
            // 常驻预分配 NBL：直接归还位图槽位，零 NdisFreeNetBufferList 开销
            EthReleaseTxSlot(pSlot);
        }
        else
        {
            PMDL pMdl = NET_BUFFER_FIRST_MDL(NET_BUFFER_LIST_FIRST_NB(pCurr));
            if (pMdl)
            {
                PVOID pBuffer = MmGetMdlVirtualAddress(pMdl);
                IoFreeMdl(pMdl);
                if (pBuffer)
                {
                    ExFreePoolWithTag(pBuffer, MK_ETH_POOL_TAG);
                }
            }
            NdisFreeNetBufferList(pCurr);
        }
        EthTxInFlightDec();
        pCurr = pNext;
    }
}

static VOID EthProtocolStatusEx(
    NDIS_HANDLE ProtocolBindingContext,
    PNDIS_STATUS_INDICATION StatusIndication)
{
    UNREFERENCED_PARAMETER(ProtocolBindingContext);
    UNREFERENCED_PARAMETER(StatusIndication);
}

// 16x64b 位图批量抢占常驻 TX 槽位（覆盖全 1024 槽，单次 CAS 可抢占同字多个槽位）
static ULONG EthAcquireTxSlotsBatch(
    _Out_writes_(cWant) PMK_ETH_TX_SLOT *ppOutSlots,
    _In_ ULONG cWant)
{
    if (!g_EthServer.pTxFrameMemory || !ppOutSlots || cWant == 0)
    {
        return 0;
    }

    ULONG cGot = 0;
    for (ULONG retry = 0; retry < 16 && cGot < cWant; ++retry)
    {
        ULONG startWord = g_EthServer.TxBitmapCursor & (MK_ETH_TX_BITMAP_WORDS - 1);
        for (ULONG step = 0; step < MK_ETH_TX_BITMAP_WORDS && cGot < cWant; ++step)
        {
            ULONG w = (startWord + step) & (MK_ETH_TX_BITMAP_WORDS - 1);
            for (;;)
            {
                LONG64 word = *(volatile LONG64 *)&g_EthServer.TxFreeBitmap[w];
                if (word == 0)
                {
                    break;
                }

                ULONG64 rem = (ULONG64)word;
                ULONG64 takeMask = 0;
                ULONG takeIndices[MK_ETH_SEND_BATCH_SIZE];
                ULONG cTake = 0;
                ULONG cNeed = cWant - cGot;
                if (cNeed > MK_ETH_SEND_BATCH_SIZE)
                {
                    cNeed = MK_ETH_SEND_BATCH_SIZE;
                }

                while (rem != 0 && cTake < cNeed)
                {
                    ULONG bitIdx = 0;
                    _BitScanForward64(&bitIdx, rem);
                    ULONG64 bit = 1ULL << bitIdx;
                    rem &= ~bit;
                    takeMask |= bit;
                    takeIndices[cTake++] = (w << 6) | bitIdx;
                }

                if (InterlockedCompareExchange64(&g_EthServer.TxFreeBitmap[w], (LONG64)((ULONG64)word & ~takeMask), word) == word)
                {
                    for (ULONG i = 0; i < cTake; ++i)
                    {
                        ppOutSlots[cGot++] = &g_EthServer.TxSlots[takeIndices[i]];
                    }
                    g_EthServer.TxBitmapCursor = (w + 1) & (MK_ETH_TX_BITMAP_WORDS - 1);
                    break;
                }
                _mm_pause();
            }
        }

        if (cGot >= cWant || !g_EthServer.fRunning)
        {
            break;
        }
        g_EthServer.TxBitmapCursor = (startWord + 1) & (MK_ETH_TX_BITMAP_WORDS - 1);
        for (ULONG p = 0; p < 32; ++p)
        {
            YieldProcessor();
        }
    }
    return cGot;
}

/*
 * 未送达的发送批次回收：直连失败或构造中途失败时回收所有 NBL/MDL/槽位。
 * fDecInFlight=TRUE 表示该批次已计入 cTxInFlight（需同步递减并在归零时触发排空事件）。
 */
static VOID EthServer_ReclaimBatch(_In_opt_ PNET_BUFFER_LIST pBatchHead, _In_ BOOLEAN fDecInFlight)
{
    PNET_BUFFER_LIST pCurr = pBatchHead;
    while (pCurr != NULL)
    {
        PNET_BUFFER_LIST pNext = NET_BUFFER_LIST_NEXT_NBL(pCurr);
        NET_BUFFER_LIST_NEXT_NBL(pCurr) = NULL;

        PMK_ETH_TX_SLOT pSlot = (PMK_ETH_TX_SLOT)pCurr->ProtocolReserved[0];
        if (pSlot)
        {
            EthReleaseTxSlot(pSlot);
        }
        else
        {
            PMDL pMdl = NET_BUFFER_FIRST_MDL(NET_BUFFER_LIST_FIRST_NB(pCurr));
            if (pMdl)
            {
                PVOID pBuffer = MmGetMdlVirtualAddress(pMdl);
                IoFreeMdl(pMdl);
                if (pBuffer)
                {
                    ExFreePoolWithTag(pBuffer, MK_ETH_POOL_TAG);
                }
            }
            NdisFreeNetBufferList(pCurr);
        }
        if (fDecInFlight)
        {
            EthTxInFlightDec();
        }
        pCurr = pNext;
    }
}

/*
 * 通道致命失败的"失败标志 + 通知 R3"实现：
 *   1) 置致命标志与失败原因（模块级静态，EthServer_Stop 之后仍然可读）；
 *   2) 异步拆掉传输通道（停 worker / 解绑 / 回滚槽位），但**保留设备对象**；
 *   3) 不调用 DriverCore::TriggerUnload()，由 loader 读到状态后自己
 *      DeleteService / ControlService(STOP)，卸载时机交给 R3 决定。
 */
static VOID EthServer_FatalTeardownRoutine(_In_ PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    DBG("[*] EthServer: fatal teardown -> stop transport channel, keep device object for R3 status query");
    EthServer_StopInternal(ETH_USER_VAR, TRUE);
    TransportManager::NotifyModeStopped(MK_SERVER_MODE_RAW_ETH);
    InterlockedExchange(&g_fFatalTeardownActive, 0);
    KeSetEvent(&g_FatalTeardownDoneEvent, IO_NO_INCREMENT, FALSE);
    DBG("[*] EthServer: fatal teardown done (device object alive, waiting for loader DeleteService)");
}

static VOID EthServer_DmFatal(_In_ ULONG Reason, _In_ NTSTATUS Status)
{
    // 单次闸门：失败标志与拆链工作项都只允许一次
    if (InterlockedExchange(&g_ChannelFatalLatched, 1) != 0)
    {
        return;
    }

    InterlockedExchange(&g_ChannelFailReason, (LONG)Reason);
    InterlockedExchange(&g_ChannelFailStatus, (LONG)Status);

    DBG("[x] EthServer: DirectMiniport channel FAILED (reason=%u, status=0x%08X) -> fail flag set, R3 must DeleteService",
        Reason, Status);
    ExceptionReporter::ReportFormat("EthServer::DirectMiniportFatal", Status,
                                    "DirectMiniport channel unavailable: reason=%u status=0x%08X; device kept, "
                                    "waiting for loader to delete service",
                                    Reason, Status);

    if (InterlockedCompareExchange(&g_fInitCompleted, 0, 0) != 0 &&
        InterlockedCompareExchange(&g_fStopInProgress, 0, 0) == 0 &&
        EnsureEthGlobalEventsInit(ETH_USER_VAR))
    {
        if (InterlockedCompareExchange(&g_fFatalTeardownActive, 1, 0) == 0)
        {
            KeClearEvent(&g_FatalTeardownDoneEvent);
            if (InterlockedCompareExchange(&g_fStopInProgress, 0, 0) != 0)
            {
                InterlockedExchange(&g_fFatalTeardownActive, 0);
                KeSetEvent(&g_FatalTeardownDoneEvent, IO_NO_INCREMENT, FALSE);
            }
            else
            {
                ExInitializeWorkItem(&g_FatalTeardownItem, EthServer_FatalTeardownRoutine, NULL);
                ExQueueWorkItem(&g_FatalTeardownItem, DelayedWorkQueue);
            }
        }
    }
}

/*
 * 发送批次：走 Miniport 直连发送，发送前先计入 cTxInFlight 统一追踪常驻+动态在途 NBL。
 */
static NTSTATUS EthServer_TransmitBatch(
    _In_ PMK_ETH_ADAPTER_BINDING pAdapter,
    _In_ PNET_BUFFER_LIST pBatchHead,
    _In_ ULONG cBatchCount)
{
    if (!pBatchHead || cBatchCount == 0 || !pAdapter || !pAdapter->BindingHandle)
    {
        ExceptionReporter::ReportFormat("EthServer_TransmitBatch", STATUS_INVALID_PARAMETER,
                                        "Invalid batch parameters (pBatchHead=0x%p, count=%u, pAdapter=0x%p)",
                                        pBatchHead, cBatchCount, pAdapter);
        if (pBatchHead)
        {
            EthServer_ReclaimBatch(pBatchHead, FALSE);
        }
        return STATUS_INVALID_PARAMETER;
    }

    InterlockedExchangeAdd(&g_EthServer.cTxInFlight, (LONG)cBatchCount);

    BOOLEAN fHandled = FALSE;
    NTSTATUS Status = MkDm_Send(pBatchHead, 0, &fHandled);
    if (!NT_SUCCESS(Status) || !fHandled)
    {
        NTSTATUS errSt = NT_SUCCESS(Status) ? STATUS_UNSUCCESSFUL : Status;
        DBG("[x] EthServer: direct send rejected (status=0x%08X, handled=%u) -> reclaim + fatal", Status, fHandled);
        ExceptionReporter::ReportFormat("EthServer_TransmitBatch", errSt,
                                        "MkDm_Send rejected batch (status=0x%08X, handled=%u)",
                                        Status, (ULONG)fHandled);
        EthServer_ReclaimBatch(pBatchHead, TRUE);
        EthServer_DmFatal(MK_DM_FAIL_TX, errSt);
        return errSt;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS EthServer_SendReply(
    _In_ PMK_ETH_ADAPTER_BINDING pAdapter,
    _In_ PUCHAR pDstMac,
    _In_ ULONG dwSequence,
    _In_ PUCHAR pData,
    _In_ ULONG cbData)
{
    if (!pAdapter || !pAdapter->fActive || !pAdapter->BindingHandle ||
        !pDstMac || !pData || cbData == 0 || cbData > MK_ETH_SERVER_MAX_PACKET_SIZE)
    {
        ExceptionReporter::ReportFormat("EthServer_SendReply", STATUS_INVALID_PARAMETER,
                                        "Invalid parameters (pAdapter=0x%p, active=%u, pData=0x%p, cbData=%u)",
                                        pAdapter, pAdapter ? (ULONG)pAdapter->fActive : 0, pData, cbData);
        return STATUS_INVALID_PARAMETER;
    }

    ULONG totalSlices32 = (cbData + MK_ETH_MAX_SLICE_PAYLOAD - 1) / MK_ETH_MAX_SLICE_PAYLOAD;
    if (totalSlices32 == 0 || totalSlices32 > MK_ETH_MAX_SLICES)
    {
        ExceptionReporter::ReportFormat("EthServer_SendReply", STATUS_INVALID_BUFFER_SIZE,
                                        "Slice count out of bounds (cbData=%u, totalSlices=%u, max=%u)",
                                        cbData, totalSlices32, (ULONG)MK_ETH_MAX_SLICES);
        return STATUS_INVALID_BUFFER_SIZE;
    }
    USHORT totalSlices = (USHORT)totalSlices32;

    // 预构造 42B L2+协议头模板，循环内单次拷贝并仅更新 SliceIndex/cbSliceData
    #pragma pack(push, 1)
    struct
    {
        MK_ETH_FRAME_HDR Eth;
        MK_ETH_PACKET_HDR Pkt;
    } hdrTpl;
    #pragma pack(pop)

    USHORT etherTypeNet = (USHORT)((g_EthServer.EtherType >> 8) | (g_EthServer.EtherType << 8));
    RtlCopyMemory(hdrTpl.Eth.DstMac, pDstMac, 6);
    RtlCopyMemory(hdrTpl.Eth.SrcMac, pAdapter->LocalMac, 6);
    hdrTpl.Eth.EtherType = etherTypeNet;
    hdrTpl.Pkt.dwMagic = MK_ETH_SLICE_MAGIC;
    hdrTpl.Pkt.dwSequence = dwSequence;
    hdrTpl.Pkt.SliceIndex = 0;
    hdrTpl.Pkt.TotalSlices = totalSlices;
    hdrTpl.Pkt.cbOriginalTotal = cbData;
    hdrTpl.Pkt.cbSliceData = 0;
    RtlCopyMemory(hdrTpl.Pkt.ClientMac, pDstMac, 6);
    hdrTpl.Pkt.Reserved = MK_ETH_FLAG_RESPONSE;

    ULONG cbRemaining = cbData;
    ULONG cbOffset = 0;
    USHORT sliceIdx = 0;

    while (sliceIdx < totalSlices)
    {
        if (!g_EthServer.fRunning || !pAdapter->fActive)
        {
            return STATUS_CANCELLED;
        }

        NTSTATUS bpStatus = EthWaitTxBackpressure(pAdapter);
        if (!NT_SUCCESS(bpStatus))
        {
            return bpStatus;
        }

        ULONG slicesLeft = (ULONG)(totalSlices - sliceIdx);
        ULONG batchNeed = (slicesLeft > MK_ETH_SEND_BATCH_SIZE) ? MK_ETH_SEND_BATCH_SIZE : slicesLeft;

        PMK_ETH_TX_SLOT batchSlots[MK_ETH_SEND_BATCH_SIZE];
        ULONG cAcquired = EthAcquireTxSlotsBatch(batchSlots, batchNeed);

        PNET_BUFFER_LIST pBatchHead = NULL;
        PNET_BUFFER_LIST pBatchTail = NULL;
        ULONG cBatchCount = 0;
        NTSTATUS batchBuildStatus = STATUS_SUCCESS;

        for (ULONG b = 0; b < batchNeed; ++b)
        {
            ULONG cbSlice = (cbRemaining > MK_ETH_MAX_SLICE_PAYLOAD) ? MK_ETH_MAX_SLICE_PAYLOAD : cbRemaining;
            ULONG cbRawLen = sizeof(MK_ETH_FRAME_HDR) + sizeof(MK_ETH_PACKET_HDR) + cbSlice;
            ULONG cbFrameTotal = (cbRawLen < 60) ? 60 : cbRawLen;

            PUCHAR pFrameBuf = NULL;
            PNET_BUFFER_LIST pNbl = NULL;
            PMK_ETH_TX_SLOT pSlot = (b < cAcquired) ? batchSlots[b] : NULL;

            if (pSlot)
            {
                // 复用常驻预分配 NBL/NB/MDL：清空 NblFlags/Status 防止前次发送残留污染
                pFrameBuf = pSlot->pFrameBuf;
                pNbl = pSlot->pNbl;
                NET_BUFFER_LIST_NEXT_NBL(pNbl) = NULL;
                pNbl->NblFlags = 0;
                pNbl->Status = NDIS_STATUS_SUCCESS;
                pNbl->ProtocolReserved[0] = pSlot;
                PNET_BUFFER pNb = NET_BUFFER_LIST_FIRST_NB(pNbl);
                NET_BUFFER_FIRST_MDL(pNb) = pSlot->pMdl;
                NET_BUFFER_CURRENT_MDL(pNb) = pSlot->pMdl;
                NET_BUFFER_CURRENT_MDL_OFFSET(pNb) = 0;
                NET_BUFFER_DATA_OFFSET(pNb) = 0;
                NET_BUFFER_DATA_LENGTH(pNb) = cbFrameTotal;
            }
            else
            {
                pFrameBuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, cbFrameTotal, MK_ETH_POOL_TAG);
                if (!pFrameBuf)
                {
                    ExceptionReporter::ReportFormat("EthServer_SendReply", STATUS_INSUFFICIENT_RESOURCES,
                                                    "ExAllocatePoolWithTag failed for fallback TX frame (slice=%u/%u, cbFrameTotal=%u)",
                                                    (ULONG)sliceIdx, (ULONG)totalSlices, cbFrameTotal);
                    batchBuildStatus = STATUS_INSUFFICIENT_RESOURCES;
                    break;
                }
                PMDL pMdl = IoAllocateMdl(pFrameBuf, cbFrameTotal, FALSE, FALSE, NULL);
                if (!pMdl)
                {
                    ExceptionReporter::ReportFormat("EthServer_SendReply", STATUS_INSUFFICIENT_RESOURCES,
                                                    "IoAllocateMdl failed for fallback TX frame (slice=%u/%u, cbFrameTotal=%u)",
                                                    (ULONG)sliceIdx, (ULONG)totalSlices, cbFrameTotal);
                    ExFreePoolWithTag(pFrameBuf, MK_ETH_POOL_TAG);
                    batchBuildStatus = STATUS_INSUFFICIENT_RESOURCES;
                    break;
                }
                MmBuildMdlForNonPagedPool(pMdl);

                pNbl = NdisAllocateNetBufferAndNetBufferList(
                    g_EthServer.NblPoolHandle,
                    0,
                    0,
                    pMdl,
                    0,
                    cbFrameTotal);
                if (!pNbl)
                {
                    ExceptionReporter::ReportFormat("EthServer_SendReply", STATUS_INSUFFICIENT_RESOURCES,
                                                    "NdisAllocateNetBufferAndNetBufferList failed (slice=%u/%u, cbFrameTotal=%u)",
                                                    (ULONG)sliceIdx, (ULONG)totalSlices, cbFrameTotal);
                    IoFreeMdl(pMdl);
                    ExFreePoolWithTag(pFrameBuf, MK_ETH_POOL_TAG);
                    batchBuildStatus = STATUS_INSUFFICIENT_RESOURCES;
                    break;
                }
                NET_BUFFER_LIST_NEXT_NBL(pNbl) = NULL;
                pNbl->NblFlags = 0;
                pNbl->Status = NDIS_STATUS_SUCCESS;
                pNbl->ProtocolReserved[0] = NULL;
            }

            if (cbRawLen < 60)
            {
                RtlZeroMemory(pFrameBuf + cbRawLen, 60 - cbRawLen);
            }

            hdrTpl.Pkt.SliceIndex = sliceIdx;
            hdrTpl.Pkt.cbSliceData = cbSlice;
            RtlCopyMemory(pFrameBuf, &hdrTpl, sizeof(hdrTpl));
            RtlCopyMemory(pFrameBuf + sizeof(hdrTpl), pData + cbOffset, cbSlice);

            pNbl->SourceHandle = pAdapter->BindingHandle;
            if (!pBatchHead)
            {
                pBatchHead = pNbl;
                pBatchTail = pNbl;
            }
            else
            {
                NET_BUFFER_LIST_NEXT_NBL(pBatchTail) = pNbl;
                pBatchTail = pNbl;
            }
            cBatchCount++;

            cbRemaining -= cbSlice;
            cbOffset += cbSlice;
            sliceIdx++;
        }

        if (!NT_SUCCESS(batchBuildStatus))
        {
            // 释放尚未入链的预抢占常驻槽位并回收当前残缺批次，严禁发出残包
            for (ULONG remSlot = cBatchCount; remSlot < cAcquired; ++remSlot)
            {
                EthReleaseTxSlot(batchSlots[remSlot]);
            }
            if (pBatchHead)
            {
                EthServer_ReclaimBatch(pBatchHead, FALSE);
            }
            return batchBuildStatus;
        }

        NTSTATUS txStatus = EthServer_TransmitBatch(pAdapter, pBatchHead, cBatchCount);
        if (!NT_SUCCESS(txStatus))
        {
            return txStatus;
        }
    }

    return STATUS_SUCCESS;
}

static VOID EthWorkerThreadRoutine(_In_ PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    PVOID WaitObjects[2];
    WaitObjects[0] = &g_EthServer.WorkerExitEvent;
    WaitObjects[1] = &g_EthServer.WorkerWakeEvent;

    KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);
    DBG("[EthServer] Worker thread entered execution loop");

    while (g_EthServer.fRunning)
    {
        if (*(volatile LONG *)&g_EthServer.cRxReady == 0)
        {
            InterlockedExchange8((volatile CHAR *)&g_EthServer.fWorkerSpinning, TRUE);
            // 基于 RDTSC 的有界短自旋（活跃 120us / 空闲 15us），采用普通 volatile 读消除跨核 RFO 风暴
            ULONG64 maxTsc = (*(volatile LONG *)&g_EthServer.ActiveConnections != 0) ? 360000ULL : 45000ULL;
            ULONG64 tStart = __rdtsc();
            while ((__rdtsc() - tStart) < maxTsc)
            {
                if (*(volatile LONG *)&g_EthServer.cRxReady != 0 || !g_EthServer.fRunning)
                {
                    break;
                }
                YieldProcessor();
            }
            InterlockedExchange8((volatile CHAR *)&g_EthServer.fWorkerSpinning, FALSE);

            if (*(volatile LONG *)&g_EthServer.cRxReady == 0)
            {
                // 空闲超时后自动复位 ActiveConnections，消除粘滞高自旋状态
                if (*(volatile LONG *)&g_EthServer.ActiveConnections != 0)
                {
                    ULONG64 now100ns = KeQueryInterruptTime();
                    ULONG64 lastAct = g_EthServer.LastRxActivity100ns;
                    if (now100ns > lastAct && (now100ns - lastAct) >= MK_ETH_IDLE_CONN_TIMEOUT_100NS)
                    {
                        InterlockedExchange(&g_EthServer.ActiveConnections, 0);
                    }
                }
                MkDm_Refresh();
            }
        }

        if (*(volatile LONG *)&g_EthServer.cRxReady == 0)
        {
            NTSTATUS WaitStatus = KeWaitForMultipleObjects(2, WaitObjects, WaitAny, Executive, KernelMode, FALSE, NULL, NULL);
            if (WaitStatus == STATUS_WAIT_0 || !g_EthServer.fRunning)
            {
                break;
            }
        }

        KLOCK_QUEUE_HANDLE lockHandle;
        KeAcquireInStackQueuedSpinLock(&g_EthServer.RecvLock, &lockHandle);

        PMK_ETH_RX_SLOT pRx = NULL;
        for (ULONG s = 0; s < MK_ETH_RX_SLOTS; ++s)
        {
            ULONG idx = (g_EthServer.RxNextConsumeIdx + s) % MK_ETH_RX_SLOTS;
            if (g_EthServer.RxSlots[idx].State == MK_ETH_RX_SLOT_READY)
            {
                pRx = &g_EthServer.RxSlots[idx];
                pRx->State = MK_ETH_RX_SLOT_PROCESSING;
                g_EthServer.RxNextConsumeIdx = (idx + 1) % MK_ETH_RX_SLOTS;
                InterlockedDecrement(&g_EthServer.cRxReady);
                break;
            }
        }

        if (!pRx)
        {
            KeReleaseInStackQueuedSpinLock(&lockHandle);
            continue;
        }

        ULONG cbIn = pRx->cbExpectedTotal;
        ULONG dwSeq = pRx->dwSequence;
        UCHAR clientMac[6];
        RtlCopyMemory(clientMac, pRx->ClientMac, 6);
        // 移交适配器引用所有权给当前 Worker 局部处理周期
        PMK_ETH_ADAPTER_BINDING pRecvAdapter = pRx->pAdapter;
        pRx->pAdapter = NULL;
        PUCHAR pReqBuf = pRx->pBuf;

        KeReleaseInStackQueuedSpinLock(&lockHandle);

        if (cbIn >= sizeof(LEECHRPC_MSG_HDR) && cbIn <= MK_ETH_SERVER_MAX_PACKET_SIZE && pReqBuf)
        {
            PUCHAR pbOut = NULL;
            ULONG cbOut = 0;

            NTSTATUS RpcStatus = RpcDispatcher::DispatchCommandEx(
                &g_EthTransportContext,
                pReqBuf,
                cbIn,
                &pbOut,
                &cbOut,
                g_EthServer.pDirectOutBuf,
                MK_ETH_SERVER_MAX_PACKET_SIZE);

            // 命令执行完毕，复位当前槽位并归还给 DPC 复用
            RtlZeroMemory(pReqBuf, sizeof(LEECHRPC_MSG_HDR));
            KeAcquireInStackQueuedSpinLock(&g_EthServer.RecvLock, &lockHandle);
            pRx->cbCurrent = 0;
            pRx->cbExpectedTotal = 0;
            pRx->cSlicesReceived = 0;
            pRx->cSlicesExpected = 0;
            pRx->State = MK_ETH_RX_SLOT_IDLE;
            KeReleaseInStackQueuedSpinLock(&lockHandle);

            if (NT_SUCCESS(RpcStatus) && cbOut > 0 && pbOut != NULL)
            {
                PMK_ETH_ADAPTER_BINDING pTargetAdapter = NULL;
                KLOCK_QUEUE_HANDLE listLock;
                KeAcquireInStackQueuedSpinLock(&g_EthServer.AdapterLock, &listLock);

                if (pRecvAdapter && EthAcquireBindingRef(pRecvAdapter))
                {
                    pTargetAdapter = pRecvAdapter;
                }
                else
                {
                    for (PLIST_ENTRY pEntry = g_EthServer.AdapterList.Flink; pEntry != &g_EthServer.AdapterList; pEntry = pEntry->Flink)
                    {
                        PMK_ETH_ADAPTER_BINDING pCur = CONTAINING_RECORD(pEntry, MK_ETH_ADAPTER_BINDING, Link);
                        if (EthAcquireBindingRef(pCur))
                        {
                            pTargetAdapter = pCur;
                            break;
                        }
                    }
                }

                KeReleaseInStackQueuedSpinLock(&listLock);

                if (pTargetAdapter)
                {
                    EthServer_SendReply(pTargetAdapter, clientMac, dwSeq, pbOut, cbOut);
                    EthReleaseBindingRef(pTargetAdapter);
                }
                else
                {
                    ExceptionReporter::ReportFormat("EthWorkerThreadRoutine", STATUS_DEVICE_NOT_CONNECTED,
                                                    "No active target adapter to send RPC reply (seq=%u, cbOut=%u)",
                                                    dwSeq, cbOut);
                }
            }
            else if (NT_SUCCESS(RpcStatus))
            {
                ExceptionReporter::ReportFormat("EthWorkerThreadRoutine", STATUS_UNSUCCESSFUL,
                                                "DispatchCommandEx returned empty reply (status=0x%08X, seq=%u, cbIn=%u, cbOut=%u)",
                                                RpcStatus, dwSeq, cbIn, cbOut);
            }
            else if (RpcStatus != STATUS_INVALID_PARAMETER)
            {
                // STATUS_INVALID_PARAMETER 的协议校验路径已由 RpcDispatcher 上报，禁止父子链路二报。
                ExceptionReporter::ReportFormat("EthWorkerThreadRoutine", RpcStatus,
                                                "DispatchCommandEx failed without validation-report ownership (status=0x%08X, seq=%u, cbIn=%u, cbOut=%u)",
                                                RpcStatus, dwSeq, cbIn, cbOut);
            }

            if (pbOut && pbOut != g_EthServer.pDirectOutBuf)
            {
                ExFreePoolWithTag(pbOut, LC_POOL_TAG);
            }
        }
        else
        {
            KeAcquireInStackQueuedSpinLock(&g_EthServer.RecvLock, &lockHandle);
            pRx->cbCurrent = 0;
            pRx->cbExpectedTotal = 0;
            pRx->cSlicesReceived = 0;
            pRx->cSlicesExpected = 0;
            pRx->State = MK_ETH_RX_SLOT_IDLE;
            KeReleaseInStackQueuedSpinLock(&lockHandle);
        }

        if (pRecvAdapter)
        {
            EthReleaseBindingRef(pRecvAdapter);
        }
    }

    DBG("[EthServer] Worker thread exited successfully");
}

NTSTATUS EthServer_Init(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ USHORT EtherType, _In_opt_ PCWSTR TargetAdapterName)
{
    UNREFERENCED_PARAMETER(TargetAdapterName);
    NDIS_STATUS Status = NDIS_STATUS_SUCCESS;
    NDIS_PROTOCOL_DRIVER_CHARACTERISTICS ProtChars;
    NET_BUFFER_LIST_POOL_PARAMETERS PoolParams;

    if (InterlockedCompareExchange(&g_fStopInProgress, 0, 0) != 0)
    {
        return STATUS_DEVICE_NOT_READY;
    }

    if (g_EthServer.fRunning)
    {
        return STATUS_SUCCESS;
    }

    EnsureEthGlobalEventsInit(UserVar);

    InterlockedExchange(&g_fInitCompleted, 0);
    InterlockedExchange(&g_ChannelFatalLatched, 0);
    InterlockedExchange(&g_ChannelFailReason, 0);
    InterlockedExchange(&g_ChannelFailStatus, 0);
    InterlockedExchange(&g_DiagBindCalls, 0);
    InterlockedExchange(&g_DiagBind8023, 0);
    InterlockedExchange(&g_DiagLastSkipMedia, -1);
    InterlockedExchange(&g_DiagLastOpenStatus, 0);
    InterlockedExchange(&g_DiagLastDmStatus, 0);
    InterlockedExchange(&g_DiagLastFilterStatus, 0);

    RtlZeroMemory(&g_EthTransportContext, sizeof(g_EthTransportContext));
    RtlZeroMemory(&g_EthServer, sizeof(MK_ETH_SERVER));
    g_EthServer.UserVar = UserVar;
    g_EthServer.EtherType = (EtherType == 0) ? MK_ETH_SERVER_DEFAULT_ETHERTYPE : EtherType;
    InitializeListHead(&g_EthServer.AdapterList);
    KeInitializeSpinLock(&g_EthServer.AdapterLock);
    KeInitializeSpinLock(&g_EthServer.RecvLock);
    KeInitializeEvent(&g_EthServer.WorkerExitEvent, NotificationEvent, FALSE);
    KeInitializeEvent(&g_EthServer.WorkerWakeEvent, SynchronizationEvent, FALSE);
    KeInitializeEvent(&g_EthServer.TxDrainEvent, NotificationEvent, TRUE);
    KeInitializeEvent(&g_EthServer.TxLowWaterEvent, NotificationEvent, TRUE);
    g_EthServer.fTxBackpressureWaiters = 0;

    // 方案 B：初始化 NDIS 底层直连模块（ndis.sys 范围/偏移表）。
    // 先置 fDmInitialized 并挂致命回调：Init 早期失败时 EthServer_Stop 绝不跳过 MkDm_Shutdown。
    g_EthServer.fDmInitialized = TRUE;
    MkDm_SetFatalHandler(EthServer_DmFatal);
    NTSTATUS DmInitStatus = MkDm_Init(UserVar);
    if (!NT_SUCCESS(DmInitStatus))
    {
        DBG("[x] EthServer: DirectMiniport init FAILED: 0x%08X (channel unavailable, auto-unload)", DmInitStatus);
        ExceptionReporter::ReportFormat("EthServer_Init", DmInitStatus,
                                        "MkDm_Init failed: status=0x%08X", DmInitStatus);
        EthServer_Stop(UserVar);
        return DmInitStatus;
    }

    for (ULONG s = 0; s < MK_ETH_RX_SLOTS; ++s)
    {
        ULONG slotCap = (s < MK_ETH_RX_LARGE_SLOTS) ? MK_ETH_SERVER_MAX_PACKET_SIZE : MK_ETH_RX_SMALL_SLOT_SIZE;
        g_EthServer.RxSlots[s].pBuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, slotCap, MK_ETH_POOL_TAG);
        g_EthServer.RxSlots[s].cbBufCap = slotCap;
        g_EthServer.RxSlots[s].cbSliceStride = MK_ETH_MAX_SLICE_PAYLOAD;
        g_EthServer.RxSlots[s].State = MK_ETH_RX_SLOT_IDLE;
        if (!g_EthServer.RxSlots[s].pBuf)
        {
            ExceptionReporter::ReportFormat("EthServer_Init", STATUS_INSUFFICIENT_RESOURCES,
                                            "ExAllocatePoolWithTag failed for RxSlots[%u] (size=%u)",
                                            s, slotCap);
            EthServer_Stop(UserVar);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    g_EthServer.pDirectOutBuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, MK_ETH_SERVER_MAX_PACKET_SIZE, MK_ETH_POOL_TAG);
    if (!g_EthServer.pDirectOutBuf)
    {
        ExceptionReporter::ReportFormat("EthServer_Init", STATUS_INSUFFICIENT_RESOURCES,
                                        "ExAllocatePoolWithTag failed for pDirectOutBuf (size=%u)",
                                        (ULONG)MK_ETH_SERVER_MAX_PACKET_SIZE);
        EthServer_Stop(UserVar);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NdisZeroMemory(&PoolParams, sizeof(NET_BUFFER_LIST_POOL_PARAMETERS));
    PoolParams.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    PoolParams.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    PoolParams.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    PoolParams.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    PoolParams.fAllocateNetBuffer = TRUE;
    PoolParams.PoolTag = MK_ETH_POOL_TAG;
    PoolParams.DataSize = 0;

    g_EthServer.NblPoolHandle = NdisAllocateNetBufferListPool(NULL, &PoolParams);
    if (!g_EthServer.NblPoolHandle)
    {
        ExceptionReporter::Report("EthServer_Init", STATUS_INSUFFICIENT_RESOURCES,
                                  "NdisAllocateNetBufferListPool failed");
        EthServer_Stop(UserVar);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    g_EthServer.pTxFrameMemory = (PUCHAR)ExAllocatePoolWithTag(
        NonPagedPoolNx,
        (SIZE_T)MK_ETH_TX_POOL_COUNT * MK_ETH_FRAME_BUF_STRIDE,
        MK_ETH_POOL_TAG);
    if (!g_EthServer.pTxFrameMemory)
    {
        ExceptionReporter::ReportFormat("EthServer_Init", STATUS_INSUFFICIENT_RESOURCES,
                                        "ExAllocatePoolWithTag failed for pTxFrameMemory (count=%u, stride=%u)",
                                        (ULONG)MK_ETH_TX_POOL_COUNT, (ULONG)MK_ETH_FRAME_BUF_STRIDE);
        EthServer_Stop(UserVar);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlZeroMemory(g_EthServer.pTxFrameMemory, (SIZE_T)MK_ETH_TX_POOL_COUNT * MK_ETH_FRAME_BUF_STRIDE);
    for (ULONG w = 0; w < MK_ETH_TX_BITMAP_WORDS; ++w)
    {
        g_EthServer.TxFreeBitmap[w] = 0;
    }
    for (ULONG i = 0; i < MK_ETH_TX_POOL_COUNT; ++i)
    {
        PMK_ETH_TX_SLOT pSlot = &g_EthServer.TxSlots[i];
        pSlot->SlotIdx = i;
        pSlot->pFrameBuf = g_EthServer.pTxFrameMemory + (SIZE_T)i * MK_ETH_FRAME_BUF_STRIDE;
        pSlot->pMdl = IoAllocateMdl(pSlot->pFrameBuf, MK_ETH_FRAME_BUF_STRIDE, FALSE, FALSE, NULL);
        if (!pSlot->pMdl)
        {
            ExceptionReporter::ReportFormat("EthServer_Init", STATUS_INSUFFICIENT_RESOURCES,
                                            "IoAllocateMdl failed for preallocated TX slot %u", i);
            EthServer_Stop(UserVar);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        MmBuildMdlForNonPagedPool(pSlot->pMdl);
        pSlot->pNbl = NdisAllocateNetBufferAndNetBufferList(
            g_EthServer.NblPoolHandle,
            0,
            0,
            pSlot->pMdl,
            0,
            MK_ETH_FRAME_BUF_STRIDE);
        if (!pSlot->pNbl)
        {
            ExceptionReporter::ReportFormat("EthServer_Init", STATUS_INSUFFICIENT_RESOURCES,
                                            "NdisAllocateNetBufferAndNetBufferList failed for preallocated TX slot %u", i);
            EthServer_Stop(UserVar);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        NET_BUFFER_LIST_NEXT_NBL(pSlot->pNbl) = NULL;
        pSlot->pNbl->NblFlags = 0;
        pSlot->pNbl->ProtocolReserved[0] = pSlot;
        g_EthServer.TxFreeBitmap[i >> 6] |= (LONG64)(1ULL << (i & 63));
    }

    NdisZeroMemory(&ProtChars, sizeof(NDIS_PROTOCOL_DRIVER_CHARACTERISTICS));
    ProtChars.Header.Type = NDIS_OBJECT_TYPE_PROTOCOL_DRIVER_CHARACTERISTICS;
    ProtChars.Header.Size = NDIS_SIZEOF_PROTOCOL_DRIVER_CHARACTERISTICS_REVISION_2;
    ProtChars.Header.Revision = NDIS_PROTOCOL_DRIVER_CHARACTERISTICS_REVISION_2;
    ProtChars.MajorNdisVersion = 6;
    ProtChars.MinorNdisVersion = 30;
    ProtChars.MajorDriverVersion = 0;
    ProtChars.MinorDriverVersion = 2;
    ProtChars.Flags = 0x20000000; // NDIS_PROTOCOL_DRIVER_DYNAMIC_BINDING: 促使 NdisReEnumerateProtocolBindings 调用 ndisReEnumerateRefreshBindings

    ProtChars.SetOptionsHandler = EthProtocolSetOptions;
    ProtChars.BindAdapterHandlerEx = EthProtocolBindAdapterEx;
    ProtChars.UnbindAdapterHandlerEx = EthProtocolUnbindAdapterEx;
    ProtChars.OpenAdapterCompleteHandlerEx = EthProtocolOpenAdapterCompleteEx;
    ProtChars.CloseAdapterCompleteHandlerEx = EthProtocolCloseAdapterCompleteEx;
    ProtChars.NetPnPEventHandler = EthProtocolNetPnPEvent;
    ProtChars.UninstallHandler = EthProtocolUninstall;
    ProtChars.OidRequestCompleteHandler = EthProtocolOidRequestComplete;
    ProtChars.StatusHandlerEx = EthProtocolStatusEx;
    ProtChars.ReceiveNetBufferListsHandler = EthProtocolReceiveNetBufferLists;
    ProtChars.SendNetBufferListsCompleteHandler = EthProtocolSendNetBufferListsComplete;
    ProtChars.DirectOidRequestCompleteHandler = EthProtocolDirectOidRequestComplete;

    // 必须在 NdisRegisterProtocolDriver 之前置 fRunning = TRUE，因为 NdisRegisterProtocolDriver 内部可能同步回调 BindAdapterHandlerEx
    g_EthServer.fRunning = TRUE;

    // 注册底层截留判定回调（miniport 边界签名帧消费）
    MkDm_SetRxSink(EthServer_TapSink);

    // 仅使用自身已激活的合法驱动服务名 i225v（完全避免与运行中的系统协议驱动冲突，且复用已存在的 Services\i225v 键，枚举后同一毫秒内立即还原 Linkage 与 NetworkSetup2 ProtocolList）
    static const WCHAR kProtoName[] = L"i225v";
    static const WCHAR kProtoSvcRegPath[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\i225v";
    static const WCHAR kProtoLinkageRegPath[] = L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\i225v\\Linkage";

    PMK_LINKAGE_BACKUP pLinkageBackup = (PMK_LINKAGE_BACKUP)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(MK_LINKAGE_BACKUP), MK_ETH_POOL_TAG);
    if (pLinkageBackup)
    {
        EthBackupAndApplyProtocolLinkage(kProtoName, kProtoSvcRegPath, kProtoLinkageRegPath, pLinkageBackup);
    }

    ProtChars.Name.Buffer = (PWCH)kProtoName;
    ProtChars.Name.Length = sizeof(kProtoName) - sizeof(WCHAR);
    ProtChars.Name.MaximumLength = sizeof(kProtoName);

    Status = NdisRegisterProtocolDriver(
        (NDIS_HANDLE)&g_EthServer,
        &ProtChars,
        &g_EthServer.ProtocolHandle);

    if (Status == NDIS_STATUS_SUCCESS && g_EthServer.ProtocolHandle)
    {
        // 主动触发 NDIS 重新枚举协议绑定，确保所有已就绪网卡立即回调 EthProtocolBindAdapterEx
        NdisReEnumerateProtocolBindings(g_EthServer.ProtocolHandle);
    }

    // 枚举完成后立即还原注册表 Linkage 与 NetworkSetup2 原值，抹除注册表修改痕迹
    if (pLinkageBackup)
    {
        EthRestoreProtocolLinkage(kProtoLinkageRegPath, pLinkageBackup);
        ExFreePoolWithTag(pLinkageBackup, MK_ETH_POOL_TAG);
    }

    if (Status != NDIS_STATUS_SUCCESS || !g_EthServer.ProtocolHandle)
    {
        g_EthServer.fRunning = FALSE;
        DBG("[EthServer] NdisRegisterProtocolDriver(i225v) failed: 0x%08X", Status);
        ExceptionReporter::ReportFormat("EthServer_Init", Status,
                                        "NdisRegisterProtocolDriver(i225v) failed: status=0x%08X",
                                        Status);
        EthServer_Stop(UserVar);
        return Status;
    }

    if (!MkDm_IsReady())
    {
        LONG cBind = InterlockedCompareExchange(&g_DiagBindCalls, 0, 0);
        LONG c8023 = InterlockedCompareExchange(&g_DiagBind8023, 0, 0);
        LONG lastMedia = InterlockedCompareExchange(&g_DiagLastSkipMedia, 0, 0);
        ULONG lastOpenSt = (ULONG)InterlockedCompareExchange(&g_DiagLastOpenStatus, 0, 0);
        ULONG lastDmSt = (ULONG)InterlockedCompareExchange(&g_DiagLastDmStatus, 0, 0);
        ULONG lastFilterSt = (ULONG)InterlockedCompareExchange(&g_DiagLastFilterStatus, 0, 0);

        DBG("[x] EthServer: No 802.3 adapter attached to DirectMiniport (bindCalls=%ld, 8023=%ld, skipMedia=%ld, openSt=0x%08X, dmSt=0x%08X, filterSt=0x%08X)!",
            cBind, c8023, lastMedia, lastOpenSt, lastDmSt, lastFilterSt);
        TransportManager::SetLastErrorFormat(
            "[ETH:Init] Failed to start Ethernet server (0xC00000A3, bindCalls=%ld, 8023=%ld, skipMedia=%ld, openSt=0x%08X, dmSt=0x%08X, filterSt=0x%08X)",
            cBind, c8023, lastMedia, lastOpenSt, lastDmSt, lastFilterSt);
        ExceptionReporter::ReportFormat(
            "EthServer_Init", STATUS_DEVICE_NOT_READY,
            "No 802.3 adapter attached to DirectMiniport (bindCalls=%ld, 8023=%ld, skipMedia=%ld, openSt=0x%08X, dmSt=0x%08X, filterSt=0x%08X)",
            cBind, c8023, lastMedia, lastOpenSt, lastDmSt, lastFilterSt);
        EthServer_DmFatal(MK_DM_FAIL_RESOLVE, STATUS_DEVICE_NOT_READY);
        EthServer_Stop(UserVar);
        return STATUS_DEVICE_NOT_READY;
    }

    HANDLE hThread = NULL;
    NTSTATUS ThreadStatus = PsCreateSystemThread(
        &hThread,
        THREAD_ALL_ACCESS,
        NULL,
        NULL,
        NULL,
        EthWorkerThreadRoutine,
        NULL);

    if (NT_SUCCESS(ThreadStatus))
    {
        POBJECT_TYPE pThreadType = (PsThreadType != NULL) ? *PsThreadType : NULL;
        NTSTATUS RefStatus = ObReferenceObjectByHandle(
            hThread,
            THREAD_ALL_ACCESS,
            pThreadType,
            KernelMode,
            &g_EthServer.pWorkerThread,
            NULL);
        ZwClose(hThread);
        if (!NT_SUCCESS(RefStatus) || !g_EthServer.pWorkerThread)
        {
            DBG("[EthServer] ObReferenceObjectByHandle(WorkerThread) failed: 0x%08X", RefStatus);
            ExceptionReporter::ReportFormat("EthServer_Init", RefStatus,
                                            "ObReferenceObjectByHandle(WorkerThread) failed: status=0x%08X", RefStatus);
            EthServer_Stop(UserVar);
            return NT_SUCCESS(RefStatus) ? STATUS_UNSUCCESSFUL : RefStatus;
        }
    }
    else
    {
        DBG("[EthServer] Failed to create worker thread: 0x%08X", ThreadStatus);
        ExceptionReporter::ReportFormat("EthServer_Init", ThreadStatus,
                                        "PsCreateSystemThread failed: status=0x%08X", ThreadStatus);
        EthServer_Stop(UserVar);
        return ThreadStatus;
    }

    InterlockedExchange(&g_fInitCompleted, 1);
    DBG("[EthServer] Ethernet Server started successfully (EtherType=0x%04X)", g_EthServer.EtherType);
    return STATUS_SUCCESS;
}

static VOID EthServer_StopInternal(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ BOOLEAN fFromFatalTeardown)
{
    PMACHENIKE_KERNEL_INTERFACE pUv = UserVar ? UserVar : ETH_USER_VAR;
    BOOLEAN fHasGlobalEvents = EnsureEthGlobalEventsInit(pUv);

    if (InterlockedCompareExchange(&g_fStopInProgress, 1, 0) != 0)
    {
        // 并发调用绝不早退：必须阻塞等待正在执行的停机与异步拆链彻底排空（ADR-0157）
        if (fHasGlobalEvents)
        {
            KeWaitForSingleObject(&g_StopDoneEvent, Executive, KernelMode, FALSE, NULL);
            if (!fFromFatalTeardown)
            {
                KeWaitForSingleObject(&g_FatalTeardownDoneEvent, Executive, KernelMode, FALSE, NULL);
            }
        }
        return;
    }

    if (fHasGlobalEvents)
    {
        KeClearEvent(&g_StopDoneEvent);
    }

    InterlockedExchange(&g_fInitCompleted, 0);

    if (!g_EthServer.fRunning && !g_EthServer.fDmInitialized && !g_EthServer.ProtocolHandle &&
        !g_EthServer.NblPoolHandle && !g_EthServer.pTxFrameMemory &&
        !g_EthServer.RxSlots[0].pBuf && !g_EthServer.RxSlots[1].pBuf && !g_EthServer.pDirectOutBuf)
    {
        InterlockedExchange(&g_fStopInProgress, 0);
        if (fHasGlobalEvents)
        {
            KeSetEvent(&g_StopDoneEvent, IO_NO_INCREMENT, FALSE);
            if (!fFromFatalTeardown)
            {
                KeWaitForSingleObject(&g_FatalTeardownDoneEvent, Executive, KernelMode, FALSE, NULL);
            }
        }
        return;
    }

    g_EthServer.fRunning = FALSE;

    MkDm_SetRxSink(NULL);
    KeSetEvent(&g_EthServer.WorkerExitEvent, IO_NO_INCREMENT, FALSE);
    KeSetEvent(&g_EthServer.TxLowWaterEvent, IO_NO_INCREMENT, FALSE);
    PVOID pWorkerThread = InterlockedExchangePointer(&g_EthServer.pWorkerThread, NULL);
    if (pWorkerThread)
    {
        KeWaitForSingleObject(pWorkerThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(pWorkerThread);
    }

    // 短暂等待在途 TX 自然完成（最多 200ms），随后由 MkDm_Shutdown + NdisDeregisterProtocolDriver 强刷全部在途包
    if (*(volatile LONG *)&g_EthServer.cTxInFlight > 0)
    {
        KeClearEvent(&g_EthServer.TxDrainEvent);
        if (*(volatile LONG *)&g_EthServer.cTxInFlight > 0)
        {
            LARGE_INTEGER preWait;
            preWait.QuadPart = -2000000LL; // 200ms
            KeWaitForSingleObject(&g_EthServer.TxDrainEvent, Executive, KernelMode, FALSE, &preWait);
        }
    }

    if (g_EthServer.fDmInitialized)
    {
        MkDm_SetFatalHandler(NULL);
        MkDm_Shutdown(pUv);
        g_EthServer.fDmInitialized = FALSE;
    }

    NDIS_HANDLE hProtocol = (NDIS_HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_EthServer.ProtocolHandle, NULL);
    if (hProtocol)
    {
        NdisDeregisterProtocolDriver(hProtocol);
    }

    // 严格排空全部常驻 + 动态 TX NBL（cTxInFlight == 0）后才允许释放 NBL/MDL/TxFrameMemory/NblPool
    while (InterlockedCompareExchange(&g_EthServer.cTxInFlight, 0, 0) > 0)
    {
        KeClearEvent(&g_EthServer.TxDrainEvent);
        if (InterlockedCompareExchange(&g_EthServer.cTxInFlight, 0, 0) == 0)
        {
            break;
        }
        LARGE_INTEGER drainWait;
        drainWait.QuadPart = -1000000LL; // 100ms
        KeWaitForSingleObject(&g_EthServer.TxDrainEvent, Executive, KernelMode, FALSE, &drainWait);
    }

    // 释放 RxSlots 中可能残留的绑定引用与缓冲区
    for (ULONG s = 0; s < MK_ETH_RX_SLOTS; ++s)
    {
        PMK_ETH_ADAPTER_BINDING pSlotAdapter = (PMK_ETH_ADAPTER_BINDING)InterlockedExchangePointer(
            (PVOID volatile *)&g_EthServer.RxSlots[s].pAdapter, NULL);
        if (pSlotAdapter)
        {
            EthReleaseBindingRef(pSlotAdapter);
        }
        PUCHAR pRecvBuf = (PUCHAR)InterlockedExchangePointer((PVOID volatile *)&g_EthServer.RxSlots[s].pBuf, NULL);
        if (pRecvBuf)
        {
            ExFreePoolWithTag(pRecvBuf, MK_ETH_POOL_TAG);
        }
        g_EthServer.RxSlots[s].State = MK_ETH_RX_SLOT_IDLE;
        g_EthServer.RxSlots[s].cSlicesExpected = 0;
        g_EthServer.RxSlots[s].cSlicesReceived = 0;
        g_EthServer.RxSlots[s].cbCurrent = 0;
        g_EthServer.RxSlots[s].cbExpectedTotal = 0;
    }

    KLOCK_QUEUE_HANDLE lockHandle;
    KeAcquireInStackQueuedSpinLock(&g_EthServer.AdapterLock, &lockHandle);
    while (!IsListEmpty(&g_EthServer.AdapterList))
    {
        PLIST_ENTRY pEntry = RemoveHeadList(&g_EthServer.AdapterList);
        InitializeListHead(pEntry);
        PMK_ETH_ADAPTER_BINDING pBinding = CONTAINING_RECORD(pEntry, MK_ETH_ADAPTER_BINDING, Link);
        ExFreePoolWithTag(pBinding, MK_ETH_POOL_TAG);
    }
    g_EthServer.pTargetAdapter = NULL;
    KeReleaseInStackQueuedSpinLock(&lockHandle);

    for (ULONG w = 0; w < MK_ETH_TX_BITMAP_WORDS; ++w)
    {
        g_EthServer.TxFreeBitmap[w] = 0;
    }
    for (ULONG i = 0; i < MK_ETH_TX_POOL_COUNT; ++i)
    {
        PNET_BUFFER_LIST pNbl = (PNET_BUFFER_LIST)InterlockedExchangePointer((PVOID volatile *)&g_EthServer.TxSlots[i].pNbl, NULL);
        if (pNbl)
        {
            pNbl->ProtocolReserved[0] = NULL;
            NdisFreeNetBufferList(pNbl);
        }
        g_EthServer.TxSlots[i].pFrameBuf = NULL;
        PMDL pMdl = (PMDL)InterlockedExchangePointer((PVOID volatile *)&g_EthServer.TxSlots[i].pMdl, NULL);
        if (pMdl)
        {
            IoFreeMdl(pMdl);
        }
    }

    PUCHAR pTxMem = (PUCHAR)InterlockedExchangePointer((PVOID volatile *)&g_EthServer.pTxFrameMemory, NULL);
    if (pTxMem)
    {
        ExFreePoolWithTag(pTxMem, MK_ETH_POOL_TAG);
    }

    NDIS_HANDLE hNblPool = (NDIS_HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_EthServer.NblPoolHandle, NULL);
    if (hNblPool)
    {
        NdisFreeNetBufferListPool(hNblPool);
    }

    PUCHAR pOutBuf = (PUCHAR)InterlockedExchangePointer((PVOID volatile *)&g_EthServer.pDirectOutBuf, NULL);
    if (pOutBuf)
    {
        ExFreePoolWithTag(pOutBuf, MK_ETH_POOL_TAG);
    }

    InterlockedExchange(&g_EthServer.ActiveConnections, 0);
    RtlZeroMemory(&g_EthTransportContext, sizeof(g_EthTransportContext));

    InterlockedExchange(&g_fStopInProgress, 0);
    if (fHasGlobalEvents)
    {
        KeSetEvent(&g_StopDoneEvent, IO_NO_INCREMENT, FALSE);
        if (!fFromFatalTeardown)
        {
            KeWaitForSingleObject(&g_FatalTeardownDoneEvent, Executive, KernelMode, FALSE, NULL);
        }
    }
    DBG("[EthServer] Ethernet Server stopped and cleaned up");
}

VOID EthServer_Stop(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    EthServer_StopInternal(UserVar, FALSE);
}
