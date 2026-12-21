#include "Common.h"
#include "ExceptionReporter.h"
#include "LeechCoreEngine.h"
#include "RpcDispatcher.h"
#include "wsk_server.h"

#if ENABLE_TRANSPORT_MODES
MK_WSK_SERVER g_WskServer = {0};
static const WSK_CLIENT_DISPATCH g_WskClientDispatch = {MAKE_WSK_VERSION(1, 0), 0, NULL};
static NTSTATUS WskSyncCompletionRoutine(_In_ PDEVICE_OBJECT Reserved, _In_ PIRP Irp, _In_ PVOID Context)
{
    UNREFERENCED_PARAMETER(Reserved);
    UNREFERENCED_PARAMETER(Irp);
    PWSK_SYNC_CONTEXT pSync = (PWSK_SYNC_CONTEXT)Context;
    if (pSync)
    {
        MACHENIKE_KERNEL_INTERFACE *UserVar = pSync->UserVar;
        PKEVENT pEvent = pSync->pEvent;
        if (UserVar && pEvent && UserVar->Func.KeSetEvent)
        {
            UserVar->Func.KeSetEvent(pEvent, IO_NETWORK_INCREMENT, FALSE);
        }
        // Release 语义：必须在 KeSetEvent 之后最后置位，确保等待方自旋退出销毁栈帧前完成例程不再访问 pSync
        InterlockedExchange(&pSync->Completed, 1);
    }
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static PIRP WskAllocateSyncIrp(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Out_ PWSK_SYNC_CONTEXT pSync)
{
    if (!UserVar || !pSync)
    {
        return NULL;
    }
    pSync->UserVar = UserVar;
    pSync->pEvent = &pSync->LocalEvent;
    pSync->Completed = 0;
    UserVar->Func.KeInitializeEvent(&pSync->LocalEvent, SynchronizationEvent, FALSE);
    PIRP Irp = UserVar->Func.IoAllocateIrp(4, FALSE);
    if (!Irp)
    {
        return NULL;
    }
    IoSetCompletionRoutine(Irp, WskSyncCompletionRoutine, pSync, TRUE, TRUE, TRUE);
    return Irp;
}

static NTSTATUS WskWaitForIrp(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ PIRP Irp, _Inout_ PWSK_SYNC_CONTEXT pSync,
                              _In_ NTSTATUS Status, _Out_opt_ PULONG_PTR pInformation)
{
    if (Status == STATUS_PENDING && UserVar && pSync && pSync->pEvent)
    {
        UserVar->Func.KeWaitForSingleObject(pSync->pEvent, Executive, KernelMode, FALSE, NULL);
        while (InterlockedCompareExchange(&pSync->Completed, 0, 0) == 0)
        {
            YieldProcessor();
        }
        Status = Irp->IoStatus.Status;
    }
    if (pInformation)
    {
        *pInformation = NT_SUCCESS(Status) ? Irp->IoStatus.Information : 0;
    }
    if (UserVar && Irp)
    {
        UserVar->Func.IoFreeIrp(Irp);
    }
    return Status;
}

static PIRP WskPreparePersistentIrp(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ PIRP Irp, _In_ PKEVENT pEvent,
                                    _Out_ PWSK_SYNC_CONTEXT pSync)
{
    if (!UserVar || !Irp || !pEvent || !pSync)
    {
        return NULL;
    }
    pSync->UserVar = UserVar;
    pSync->pEvent = pEvent;
    pSync->Completed = 0;
    if (UserVar->Func.KeClearEvent)
    {
        UserVar->Func.KeClearEvent(pEvent);
    }
    else
    {
        UserVar->Func.KeInitializeEvent(pEvent, SynchronizationEvent, FALSE);
    }
    UserVar->Func.IoReuseIrp(Irp, STATUS_SUCCESS);
    IoSetCompletionRoutine(Irp, WskSyncCompletionRoutine, pSync, TRUE, TRUE, TRUE);
    return Irp;
}

static NTSTATUS WskSyncSocket(_In_ PMK_WSK_SERVER Server, _In_ ADDRESS_FAMILY AddressFamily, _In_ USHORT SocketType, _In_ ULONG Protocol,
                              _In_ ULONG Flags, _Out_ PWSK_SOCKET *ppSocket)
{
    *ppSocket = NULL;
    if (!Server || !Server->UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    WSK_SYNC_CONTEXT Sync;
    PIRP Irp = WskAllocateSyncIrp(Server->UserVar, &Sync);
    if (!Irp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS Status =
        ((PWSK_PROVIDER_DISPATCH)Server->ProviderNpi.Dispatch)
            ->WskSocket(Server->ProviderNpi.Client, AddressFamily, SocketType, Protocol, Flags, NULL, NULL, NULL, NULL, NULL, Irp);

    ULONG_PTR Information = 0;
    Status = WskWaitForIrp(Server->UserVar, Irp, &Sync, Status, &Information);
    if (NT_SUCCESS(Status))
    {
        *ppSocket = (PWSK_SOCKET)Information;
        if (!*ppSocket)
        {
            Status = STATUS_UNSUCCESSFUL;
        }
    }
    return Status;
}

static NTSTATUS WskSyncCloseSocket(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ PWSK_SOCKET Socket)
{
    if (!Socket)
    {
        return STATUS_SUCCESS;
    }
    if (!UserVar)
    {
        UserVar = g_WskServer.UserVar;
    }
    if (!UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    WSK_SYNC_CONTEXT Sync;
    PIRP Irp = WskAllocateSyncIrp(UserVar, &Sync);
    if (!Irp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS Status = ((PWSK_PROVIDER_BASIC_DISPATCH)Socket->Dispatch)->WskCloseSocket(Socket, Irp);

    return WskWaitForIrp(UserVar, Irp, &Sync, Status, NULL);
}

static NTSTATUS WskSyncSetTcpNoDelay(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ PWSK_SOCKET Socket)
{
    if (!Socket || !Socket->Dispatch || !UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    WSK_SYNC_CONTEXT Sync;
    PIRP Irp = WskAllocateSyncIrp(UserVar, &Sync);
    if (!Irp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ULONG NoDelay = 1;
    NTSTATUS Status = ((PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch)
                          ->WskControlSocket(Socket, WskSetOption, 1, 6, sizeof(ULONG), &NoDelay, 0, NULL, NULL, Irp);

    Status = WskWaitForIrp(UserVar, Irp, &Sync, Status, NULL);
    DBG("WskSyncSetTcpNoDelay: Status=0x%08X", Status);
    return Status;
}

static VOID WskSyncSetSocketBuffers(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ PWSK_SOCKET Socket, _In_ ULONG BufferSize)
{
    if (!Socket || !Socket->Dispatch || !UserVar)
    {
        return;
    }

    WSK_SYNC_CONTEXT Sync;
    PIRP Irp = WskAllocateSyncIrp(UserVar, &Sync);
    if (Irp)
    {
        NTSTATUS Status =
            ((PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch)
                ->WskControlSocket(Socket, WskSetOption, SO_RCVBUF, SOL_SOCKET, sizeof(BufferSize), &BufferSize, 0, NULL, NULL, Irp);
        Status = WskWaitForIrp(UserVar, Irp, &Sync, Status, NULL);
        DBG("WskSyncSetSocketBuffers [SO_RCVBUF]: Status=0x%08X", Status);
    }

    Irp = WskAllocateSyncIrp(UserVar, &Sync);
    if (Irp)
    {
        NTSTATUS Status =
            ((PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch)
                ->WskControlSocket(Socket, WskSetOption, SO_SNDBUF, SOL_SOCKET, sizeof(BufferSize), &BufferSize, 0, NULL, NULL, Irp);
        Status = WskWaitForIrp(UserVar, Irp, &Sync, Status, NULL);
        DBG("WskSyncSetSocketBuffers [SO_SNDBUF]: Status=0x%08X", Status);
    }
}

static NTSTATUS WskSyncBind(_In_ PMK_WSK_SERVER Server, _In_ PWSK_SOCKET Socket, _In_ PSOCKADDR LocalAddress)
{
    if (!Socket || !Socket->Dispatch || !Server || !Server->UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    WSK_SYNC_CONTEXT Sync;
    PIRP Irp = WskAllocateSyncIrp(Server->UserVar, &Sync);
    if (!Irp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS Status = ((PWSK_PROVIDER_LISTEN_DISPATCH)Socket->Dispatch)->WskBind(Socket, LocalAddress, 0, Irp);

    return WskWaitForIrp(Server->UserVar, Irp, &Sync, Status, NULL);
}

static NTSTATUS WskSyncAccept(_In_ PMK_WSK_SERVER Server, _In_ PWSK_SOCKET ListenSocket, _Out_ PWSK_SOCKET *ppAcceptSocket,
                              _Out_opt_ PSOCKADDR LocalAddress, _Out_opt_ PSOCKADDR RemoteAddress)
{
    *ppAcceptSocket = NULL;
    if (!ListenSocket || !ListenSocket->Dispatch || !Server || !Server->UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    WSK_SYNC_CONTEXT Sync;
    PIRP Irp = WskAllocateSyncIrp(Server->UserVar, &Sync);
    if (!Irp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    NTSTATUS Status =
        ((PWSK_PROVIDER_LISTEN_DISPATCH)ListenSocket->Dispatch)->WskAccept(ListenSocket, 0, NULL, NULL, LocalAddress, RemoteAddress, Irp);

    ULONG_PTR Information = 0;
    Status = WskWaitForIrp(Server->UserVar, Irp, &Sync, Status, &Information);
    if (NT_SUCCESS(Status))
    {
        *ppAcceptSocket = (PWSK_SOCKET)Information;
        if (!*ppAcceptSocket)
        {
            Status = STATUS_UNSUCCESSFUL;
        }
    }
    return Status;
}

static NTSTATUS WskSyncReceiveTimed(_In_ PMK_WSK_CLIENT pClient, _In_ PWSK_SOCKET Socket, _Out_writes_bytes_(Length) PVOID Buffer,
                                    _In_ ULONG Length, _Out_ PULONG pBytesReceived, _In_opt_ PLARGE_INTEGER pTimeout)
{
    *pBytesReceived = 0;
    if (Length == 0)
    {
        return STATUS_SUCCESS;
    }
    if (!Socket || !Socket->Dispatch || !pClient || !pClient->Server || !pClient->Server->UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    MACHENIKE_KERNEL_INTERFACE *UserVar = pClient->Server->UserVar;

    BOOLEAN fPersistentIrp = FALSE;
    WSK_SYNC_CONTEXT Sync;
    PIRP Irp = NULL;

    if (pClient->pRecvIrp)
    {
        Irp = WskPreparePersistentIrp(UserVar, pClient->pRecvIrp, &pClient->RecvEvent, &Sync);
        fPersistentIrp = TRUE;
    }
    else
    {
        Irp = WskAllocateSyncIrp(UserVar, &Sync);
    }
    if (!Irp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    WSK_BUF WskBuf;
    BOOLEAN fCustomMdl = FALSE;
    if (pClient->pFastRecvMdl && (PUCHAR)Buffer >= pClient->FastRecvBuf &&
        (PUCHAR)Buffer + Length <= pClient->FastRecvBuf + sizeof(pClient->FastRecvBuf))
    {
        WskBuf.Offset = (ULONG)((PUCHAR)Buffer - pClient->FastRecvBuf);
        WskBuf.Length = Length;
        WskBuf.Mdl = pClient->pFastRecvMdl;
    }
    else
    {
        WskBuf.Offset = 0;
        WskBuf.Length = Length;
        WskBuf.Mdl = UserVar->Func.IoAllocateMdl(Buffer, Length, FALSE, FALSE, NULL);
        if (!WskBuf.Mdl)
        {
            if (!fPersistentIrp)
            {
                UserVar->Func.IoFreeIrp(Irp);
            }
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        UserVar->Func.MmBuildMdlForNonPagedPool(WskBuf.Mdl);
        fCustomMdl = TRUE;
    }

    NTSTATUS Status = ((PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch)->WskReceive(Socket, &WskBuf, 0, Irp);

    if (Status == STATUS_PENDING && UserVar && Sync.pEvent)
    {
        BOOLEAN fSpunComplete = FALSE;
        ULONG64 nowTsc = MK_PERF_RDTSC();
        if (pClient->LastActiveTsc != 0 && (nowTsc - pClient->LastActiveTsc) < 30000000ULL)
        {
            // 活跃突发窗口 (~10ms) 内执行有界短自旋 (~20us)，命中则绕过内核睡眠与调度器上下文切换
            ULONG64 spinDeadline = nowTsc + 60000ULL;
            while (MK_PERF_RDTSC() < spinDeadline)
            {
                if (InterlockedCompareExchange(&Sync.Completed, 0, 0) != 0)
                {
                    fSpunComplete = TRUE;
                    break;
                }
                YieldProcessor();
            }
        }

        if (fSpunComplete)
        {
            Status = Irp->IoStatus.Status;
        }
        else
        {
            NTSTATUS WaitStatus = UserVar->Func.KeWaitForSingleObject(Sync.pEvent, Executive, KernelMode, FALSE, pTimeout);
            if (pTimeout && WaitStatus == STATUS_TIMEOUT)
            {
                // 超时取消探测 IRP 并等待完成例程退出（确保常驻 IRP 完全回收所有权后再复用）
                UserVar->Func.IoCancelIrp(Irp);
                UserVar->Func.KeWaitForSingleObject(Sync.pEvent, Executive, KernelMode, FALSE, NULL);
                // 防御性校验：若取消瞬间底层恰好接收完成，则保留成功状态与接收长度，杜绝数据静默丢失
                if (NT_SUCCESS(Irp->IoStatus.Status) && Irp->IoStatus.Information > 0)
                {
                    Status = STATUS_SUCCESS;
                }
                else
                {
                    Status = STATUS_TIMEOUT;
                }
            }
            else
            {
                Status = Irp->IoStatus.Status;
            }
            // 等待完成例程写完 Completed，彻底杜绝栈变量 Sync 销毁竞态
            while (InterlockedCompareExchange(&Sync.Completed, 0, 0) == 0)
            {
                YieldProcessor();
            }
        }
    }

    if (NT_SUCCESS(Status) && Status != STATUS_TIMEOUT)
    {
        *pBytesReceived = (ULONG)Irp->IoStatus.Information;
        if (*pBytesReceived > 0)
        {
            pClient->LastActiveTsc = MK_PERF_RDTSC();
        }
    }

    if (!fPersistentIrp && UserVar && Irp)
    {
        UserVar->Func.IoFreeIrp(Irp);
    }

    if (fCustomMdl)
    {
        UserVar->Func.IoFreeMdl(WskBuf.Mdl);
    }
    return Status;
}

static __forceinline NTSTATUS WskSyncReceive(_In_ PMK_WSK_CLIENT pClient, _In_ PWSK_SOCKET Socket, _Out_writes_bytes_(Length) PVOID Buffer,
                                             _In_ ULONG Length, _Out_ PULONG pBytesReceived)
{
    return WskSyncReceiveTimed(pClient, Socket, Buffer, Length, pBytesReceived, NULL);
}

static NTSTATUS WskSyncReceiveExact(_In_ PMK_WSK_CLIENT pClient, _In_ PWSK_SOCKET Socket, _Out_writes_bytes_(Length) PVOID Buffer,
                                    _In_ ULONG Length)
{
    ULONG BytesTotal = 0;
    PUCHAR pCur = (PUCHAR)Buffer;

    while (BytesTotal < Length)
    {
        ULONG BytesRecv = 0;
        ULONG BytesToRecv = Length - BytesTotal;
        LARGE_INTEGER Timeout;
        Timeout.QuadPart = -100000000LL; // 10秒超时
        NTSTATUS Status = WskSyncReceiveTimed(pClient, Socket, pCur + BytesTotal, BytesToRecv, &BytesRecv, &Timeout);
        if (!NT_SUCCESS(Status))
        {
            return Status;
        }
        if (BytesRecv == 0)
        {
            return STATUS_CONNECTION_DISCONNECTED;
        }
        BytesTotal += BytesRecv;
    }
    return STATUS_SUCCESS;
}

static __forceinline NTSTATUS WskDrainPendingSend(_In_ PMK_WSK_CLIENT pClient, _In_ ULONG SlotIdx)
{
    if (!pClient || SlotIdx >= MK_WSK_SEND_PIPELINE_SLOTS)
    {
        return STATUS_INVALID_PARAMETER;
    }
    if (!pClient->fSendInFlight[SlotIdx])
    {
        return STATUS_SUCCESS;
    }
    MACHENIKE_KERNEL_INTERFACE *UserVar = pClient->Server ? pClient->Server->UserVar : g_WskServer.UserVar;
    if (UserVar)
    {
        LARGE_INTEGER DrainTimeout;
        DrainTimeout.QuadPart = -50000000LL; // 5秒防御性超时
        NTSTATUS WaitStatus =
            UserVar->Func.KeWaitForSingleObject(&pClient->SendEvent[SlotIdx], Executive, KernelMode, FALSE, &DrainTimeout);
        if (WaitStatus == STATUS_TIMEOUT)
        {
            DBG("WskDrainPendingSend: Slot %u wait timed out, cancelling IRP", SlotIdx);
            UserVar->Func.IoCancelIrp(pClient->pSendIrp[SlotIdx]);
            UserVar->Func.KeWaitForSingleObject(&pClient->SendEvent[SlotIdx], Executive, KernelMode, FALSE, NULL);
        }
    }
    NTSTATUS Status = pClient->pSendIrp[SlotIdx]->IoStatus.Status;
    pClient->fSendInFlight[SlotIdx] = FALSE;
    return Status;
}

static __forceinline NTSTATUS WskAsyncSendSlot(_In_ PMK_WSK_CLIENT pClient, _In_ PWSK_SOCKET Socket, _In_ ULONG SlotIdx, _In_ ULONG Length)
{
    if (!Socket || !Socket->Dispatch || (ULONG_PTR)Socket < 0xFFFF800000000000ULL || (ULONG_PTR)Socket->Dispatch < 0xFFFF800000000000ULL ||
        !pClient || !pClient->Server || !pClient->Server->UserVar || SlotIdx >= MK_WSK_SEND_PIPELINE_SLOTS)
    {
        return STATUS_INVALID_PARAMETER;
    }

    MACHENIKE_KERNEL_INTERFACE *UserVar = pClient->Server->UserVar;
    PIRP Irp = pClient->pSendIrp[SlotIdx];
    PKEVENT pEvent = &pClient->SendEvent[SlotIdx];

    // 防御性：若此槽位仍在飞行中，等待其完成
    if (pClient->fSendInFlight[SlotIdx])
    {
        UserVar->Func.KeWaitForSingleObject(pEvent, Executive, KernelMode, FALSE, NULL);
        pClient->fSendInFlight[SlotIdx] = FALSE;
    }

    PWSK_SYNC_CONTEXT pSync = &pClient->SendSync[SlotIdx];
    pSync->UserVar = UserVar;
    pSync->pEvent = pEvent;
    pSync->Completed = 0;
    if (UserVar->Func.KeClearEvent)
    {
        UserVar->Func.KeClearEvent(pEvent);
    }
    else
    {
        UserVar->Func.KeInitializeEvent(pEvent, SynchronizationEvent, FALSE);
    }

    UserVar->Func.IoReuseIrp(Irp, STATUS_SUCCESS);
    IoSetCompletionRoutine(Irp, WskSyncCompletionRoutine, pSync, TRUE, TRUE, TRUE);

    WSK_BUF WskBuf;
    WskBuf.Offset = 0;
    WskBuf.Length = Length;
    WskBuf.Mdl = pClient->pFastSendMdl[SlotIdx];

    // 关键优化：显式指定 WSK_FLAG_NODELAY，消灭协议栈小包延迟
    NTSTATUS Status = ((PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch)->WskSend(Socket, &WskBuf, WSK_FLAG_NODELAY, Irp);

    if (Status == STATUS_PENDING)
    {
        // 核心突破：异步发出，主线程不调用 KeWaitForSingleObject 睡眠！直接放行并标记飞行中！
        pClient->fSendInFlight[SlotIdx] = TRUE;
        return STATUS_SUCCESS;
    }
    else
    {
        // 同步完成
        pClient->fSendInFlight[SlotIdx] = FALSE;
        return Status;
    }
}

static NTSTATUS WskSyncSendAll(_In_ PMK_WSK_CLIENT pClient, _In_ PWSK_SOCKET Socket, _In_reads_bytes_(Length) PVOID Buffer,
                               _In_ ULONG Length)
{
    if (!Socket || !Socket->Dispatch || !pClient || !pClient->Server || !pClient->Server->UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    MACHENIKE_KERNEL_INTERFACE *UserVar = pClient->Server->UserVar;
    ULONG BytesTotal = 0;
    PUCHAR pCur = (PUCHAR)Buffer;

    while (BytesTotal < Length)
    {
        ULONG BytesToSend = Length - BytesTotal;

        WSK_SYNC_CONTEXT Sync;
        PIRP Irp = WskAllocateSyncIrp(UserVar, &Sync);
        if (!Irp)
        {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        WSK_BUF WskBuf;
        WskBuf.Offset = 0;
        WskBuf.Length = BytesToSend;
        WskBuf.Mdl = UserVar->Func.IoAllocateMdl(pCur + BytesTotal, BytesToSend, FALSE, FALSE, NULL);
        if (!WskBuf.Mdl)
        {
            UserVar->Func.IoFreeIrp(Irp);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        UserVar->Func.MmBuildMdlForNonPagedPool(WskBuf.Mdl);

        NTSTATUS Status = ((PWSK_PROVIDER_CONNECTION_DISPATCH)Socket->Dispatch)->WskSend(Socket, &WskBuf, WSK_FLAG_NODELAY, Irp);

        ULONG_PTR Information = 0;
        Status = WskWaitForIrp(UserVar, Irp, &Sync, Status, &Information);

        ULONG SentThisTime = (ULONG)Information;
        UserVar->Func.IoFreeMdl(WskBuf.Mdl);

        if (!NT_SUCCESS(Status) || SentThisTime == 0)
        {
            return NT_SUCCESS(Status) ? STATUS_CONNECTION_DISCONNECTED : Status;
        }
        BytesTotal += SentThisTime;
    }
    return STATUS_SUCCESS;
}
// Zero static key
#define WskSwapU64(Val) RtlUlonglongByteSwap(Val)
extern ULONG64 Transport_GetSessionCryptKey(VOID);
static VOID WskNngFastCrypt(_Inout_updates_bytes_(cbData) PUCHAR pbData, _In_ ULONG cbData, _In_ ULONG64 qwNonce)
{
    if (!pbData || !cbData)
    {
        return;
    }
    ULONG64 cryptBase = Transport_GetSessionCryptKey();
#if !ENABLE_AUTH
    if (cryptBase == 0)
    {
        cryptBase = 0x8899AABBCCDDEEFFULL;
    }
#endif
    /* 去分支化抗 Patch: 即使 cryptBase 为 0 亦无条件执行异或变换，未合法鉴权将导致全链路数据错乱并静默瘫痪 */
    /* 纯整数 4 路展开 64 位 XOR（零 FPU/XMM 状态依赖，充分释放 CPU 乱序执行吞吐） */
    ULONG64 key = cryptBase ^ qwNonce;
    PULONG64 pQ = (PULONG64)pbData;
    ULONG cQ = cbData >> 3;
    ULONG i = 0;
    for (; i + 4 <= cQ; i += 4)
    {
        pQ[i + 0] ^= key;
        pQ[i + 1] ^= key;
        pQ[i + 2] ^= key;
        pQ[i + 3] ^= key;
    }
    for (; i < cQ; i++)
    {
        pQ[i] ^= key;
    }
    PUCHAR pB = (PUCHAR)&pQ[cQ];
    ULONG cB = cbData & 7;
    for (ULONG j = 0; j < cB; j++)
    {
        pB[j] ^= (UCHAR)(key >> (j * 8));
    }
}

static BOOLEAN WskClient_InitPersistentResources(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Inout_ PMK_WSK_CLIENT pClient)
{
    if (!UserVar || !pClient)
        return FALSE;

    pClient->pFastRecvMdl = UserVar->Func.IoAllocateMdl(pClient->FastRecvBuf, sizeof(pClient->FastRecvBuf), FALSE, FALSE, NULL);
    if (pClient->pFastRecvMdl)
    {
        UserVar->Func.MmBuildMdlForNonPagedPool(pClient->pFastRecvMdl);
    }
    pClient->pRecvIrp = UserVar->Func.IoAllocateIrp(4, FALSE);
    if (pClient->pRecvIrp)
    {
        UserVar->Func.KeInitializeEvent(&pClient->RecvEvent, SynchronizationEvent, FALSE);
    }

    for (ULONG i = 0; i < MK_WSK_SEND_PIPELINE_SLOTS; i++)
    {
        pClient->pFastSendMdl[i] =
            UserVar->Func.IoAllocateMdl(pClient->FastSendBuf[i], sizeof(pClient->FastSendBuf[i]), FALSE, FALSE, NULL);
        if (pClient->pFastSendMdl[i])
        {
            UserVar->Func.MmBuildMdlForNonPagedPool(pClient->pFastSendMdl[i]);
        }
        pClient->pSendIrp[i] = UserVar->Func.IoAllocateIrp(4, FALSE);
        if (pClient->pSendIrp[i])
        {
            UserVar->Func.KeInitializeEvent(&pClient->SendEvent[i], SynchronizationEvent, FALSE);
        }
        pClient->SendSync[i].UserVar = UserVar;
        pClient->SendSync[i].pEvent = &pClient->SendEvent[i];
        pClient->fSendInFlight[i] = FALSE;
    }

    return (pClient->pFastRecvMdl && pClient->pRecvIrp) ? TRUE : FALSE;
}

static VOID WskProcessClientSession(_In_ PMK_WSK_CLIENT pClient)
{
    if (!pClient || !pClient->Server || !pClient->Server->UserVar)
    {
        return;
    }

    MACHENIKE_KERNEL_INTERFACE *UserVar = pClient->Server->UserVar;
    PUCHAR pbReq = NULL;
    PUCHAR pbRsp = NULL;
    ULONG cbRsp = 0;
    NTSTATUS Status = STATUS_SUCCESS;
    BOOLEAN fIsNng = FALSE;

    DBG("WskProcessClientSession: Started for ClientId=%u", pClient->ClientId);

    pClient->ActiveSendIdx = 0;
    pClient->cbRecvHead = 0;
    pClient->cbRecvTail = 0;
    pClient->LastActiveTsc = 0;
    pClient->Cached_hLC = NULL;
    pClient->Cached_dwRpcClientID = 0;
    for (ULONG i = 0; i < MK_WSK_SEND_PIPELINE_SLOTS; i++)
    {
        pClient->fSendInFlight[i] = FALSE;
    }
    WskSyncSetTcpNoDelay(UserVar, pClient->Socket);
    WskSyncSetSocketBuffers(UserVar, pClient->Socket, 4 * 1024 * 1024);
    UCHAR InitBuf[8] = {0};
    Status = WskSyncReceiveExact(pClient, pClient->Socket, InitBuf, sizeof(InitBuf));
    if (!NT_SUCCESS(Status))
    {
        DBG("WskClientWorkerThread [ClientId=%u]: Initial handshake recv failed, status=0x%08X", pClient->ClientId, Status);
        ExceptionReporter_ReportFormat("WskProcessClientSession_HandshakeRecv", Status,
            "Initial 8B handshake recv failed (ClientId=%u, IP=%u.%u.%u.%u:%u, Status=0x%08X)",
            pClient->ClientId,
            ((PUCHAR)&pClient->RemoteAddr.sin_addr.s_addr)[0], ((PUCHAR)&pClient->RemoteAddr.sin_addr.s_addr)[1],
            ((PUCHAR)&pClient->RemoteAddr.sin_addr.s_addr)[2], ((PUCHAR)&pClient->RemoteAddr.sin_addr.s_addr)[3],
            RtlUshortByteSwap(pClient->RemoteAddr.sin_port), Status);
        goto Cleanup;
    }

    if (InitBuf[0] == 0x00 && InitBuf[1] == 'S' && InitBuf[2] == 'P' && InitBuf[3] == 0x00)
    {
        fIsNng = TRUE;

        UCHAR RepHandshake[8] = {0x00, 'S', 'P', 0x00, 0x00, 0x31, 0x00, 0x00};
        Status = WskSyncSendAll(pClient, pClient->Socket, RepHandshake, sizeof(RepHandshake));
        if (!NT_SUCCESS(Status))
        {
            DBG("WskClientWorkerThread [ClientId=%u]: Send NNG REP handshake failed, status=0x%08X", pClient->ClientId, Status);
            ExceptionReporter_ReportFormat("WskProcessClientSession_HandshakeSend", Status,
                "NNG REP handshake send failed (ClientId=%u, Status=0x%08X)", pClient->ClientId, Status);
            goto Cleanup;
        }
        DBG("WskClientWorkerThread [ClientId=%u]: NNG SP Handshake completed successfully (Pipeline Batching Mode)!", pClient->ClientId);
    }
    else
    {
        DBG("WskClientWorkerThread [ClientId=%u]: Non-NNG connection, falling back to raw TCP", pClient->ClientId);
        ExceptionReporter_ReportFormat("WskProcessClientSession_NonNng", STATUS_INVALID_NETWORK_RESPONSE,
            "Non-NNG initial 8B=%02X %02X %02X %02X %02X %02X %02X %02X (ClientId=%u, IP=%u.%u.%u.%u:%u)",
            InitBuf[0], InitBuf[1], InitBuf[2], InitBuf[3], InitBuf[4], InitBuf[5], InitBuf[6], InitBuf[7],
            pClient->ClientId,
            ((PUCHAR)&pClient->RemoteAddr.sin_addr.s_addr)[0], ((PUCHAR)&pClient->RemoteAddr.sin_addr.s_addr)[1],
            ((PUCHAR)&pClient->RemoteAddr.sin_addr.s_addr)[2], ((PUCHAR)&pClient->RemoteAddr.sin_addr.s_addr)[3],
            RtlUshortByteSwap(pClient->RemoteAddr.sin_port));
#if ENABLE_AUTH
        Status = STATUS_ACCESS_DENIED;
        goto Cleanup;
#endif
    }

    while (g_WskServer.fRunning && pClient->fActive)
    {
        ULONG64 tscRecvWait = 0;
        ULONG64 tscSendWait = 0;
        ULONG cbBatchWireSend = 0;
        BOOLEAN fBatchFallback = FALSE;

        if (fIsNng)
        {
            // 步骤 0: ★★★ 双指针滑动窗口前置归一化：若游标重合则立即归零；若尾部剩余窗口不足 256KB，无条件将未消费残片搬移至首部，彻底根除
            // >=12B 半包绕过 Step 1 导致的尾部空间枯竭与细碎拆包 ★★★
            if (pClient->cbRecvHead == pClient->cbRecvTail)
            {
                pClient->cbRecvHead = 0;
                pClient->cbRecvTail = 0;
            }
            else if ((sizeof(pClient->FastRecvBuf) - pClient->cbRecvTail) < (256 * 1024))
            {
                ULONG cbValid = pClient->cbRecvTail - pClient->cbRecvHead;
                if (pClient->cbRecvHead > 0)
                {
                    UserVar->Func.memmove(pClient->FastRecvBuf, pClient->FastRecvBuf + pClient->cbRecvHead, cbValid);
                    pClient->cbRecvHead = 0;
                    pClient->cbRecvTail = cbValid;
                }
            }

            // 步骤 1: 确保至少接收到 12 字节的 NNG 帧头
            while ((pClient->cbRecvTail - pClient->cbRecvHead) < 12)
            {
                // 双指针空间管理：若尾部可用空间不足 256KB，执行一次极速归一化搬移
                ULONG cbAvail = (ULONG)(sizeof(pClient->FastRecvBuf) - pClient->cbRecvTail);
                if (cbAvail < (256 * 1024))
                {
                    ULONG cbValid = pClient->cbRecvTail - pClient->cbRecvHead;
                    if (cbValid > 0 && pClient->cbRecvHead > 0)
                    {
                        UserVar->Func.memmove(pClient->FastRecvBuf, pClient->FastRecvBuf + pClient->cbRecvHead, cbValid);
                    }
                    pClient->cbRecvHead = 0;
                    pClient->cbRecvTail = cbValid;
                    cbAvail = (ULONG)(sizeof(pClient->FastRecvBuf) - pClient->cbRecvTail);
                }

                ULONG cbRecvThisTime = 0;
                LARGE_INTEGER HdrTimeout;
                // 半包 10s 防残帧死锁；空闲 45s（3 倍 15s 心跳周期）防副机硬重启/断电导致死 Socket 永久占坑
                HdrTimeout.QuadPart = ((pClient->cbRecvTail - pClient->cbRecvHead) > 0) ? -100000000LL : -450000000LL;
                ULONG64 tRecv0 = MK_PERF_RDTSC();
                Status = WskSyncReceiveTimed(pClient, pClient->Socket, pClient->FastRecvBuf + pClient->cbRecvTail, cbAvail, &cbRecvThisTime,
                                             &HdrTimeout);
                tscRecvWait += (MK_PERF_RDTSC() - tRecv0);
                if (!NT_SUCCESS(Status) || Status == STATUS_TIMEOUT || cbRecvThisTime == 0)
                {
                    DBG("WskClientWorkerThread [ClientId=%u]: Header Recv failed/timeout/closed (Status=0x%08X, cbRecv=%u, Line=%d)",
                        pClient->ClientId, Status, cbRecvThisTime, __LINE__);
                    goto Cleanup;
                }
                pClient->cbRecvTail += cbRecvThisTime;
            }

            PUCHAR pCurFrame = pClient->FastRecvBuf + pClient->cbRecvHead;
            ULONG64 TotalLen = WskSwapU64(*(PULONG64)(pCurFrame + 0));
            if (TotalLen < 4 || TotalLen > (64 * 1024 * 1024))
            {
                DBG("WskClientWorkerThread [ClientId=%u]: Invalid NNG total length (%llu, Line=%d)", pClient->ClientId, TotalLen, __LINE__);
                break;
            }

            ULONG RequestId = *(PULONG)(pCurFrame + 8);
            ULONG cbPayload = (ULONG)(TotalLen - 4);
            ULONG64 FrameSize = 8 + TotalLen;

            // 步骤 2: 确保至少第 1 个帧完整收全
            if (FrameSize <= sizeof(pClient->FastRecvBuf))
            {
                while ((pClient->cbRecvTail - pClient->cbRecvHead) < FrameSize)
                {
                    ULONG cbAvail = (ULONG)(sizeof(pClient->FastRecvBuf) - pClient->cbRecvTail);
                    if (cbAvail < (256 * 1024) || cbAvail < (FrameSize - (pClient->cbRecvTail - pClient->cbRecvHead)))
                    {
                        ULONG cbValid = pClient->cbRecvTail - pClient->cbRecvHead;
                        if (cbValid > 0 && pClient->cbRecvHead > 0)
                        {
                            UserVar->Func.memmove(pClient->FastRecvBuf, pClient->FastRecvBuf + pClient->cbRecvHead, cbValid);
                        }
                        pClient->cbRecvHead = 0;
                        pClient->cbRecvTail = cbValid;
                        cbAvail = (ULONG)(sizeof(pClient->FastRecvBuf) - pClient->cbRecvTail);
                    }

                    ULONG cbRecvThisTime = 0;
                    LARGE_INTEGER BodyTimeout;
                    BodyTimeout.QuadPart = -100000000LL; // 10秒超时
                    ULONG64 tRecv0 = MK_PERF_RDTSC();
                    Status = WskSyncReceiveTimed(pClient, pClient->Socket, pClient->FastRecvBuf + pClient->cbRecvTail, cbAvail,
                                                 &cbRecvThisTime, &BodyTimeout);
                    tscRecvWait += (MK_PERF_RDTSC() - tRecv0);
                    if (!NT_SUCCESS(Status) || cbRecvThisTime == 0)
                    {
                        DBG("WskClientWorkerThread [ClientId=%u]: Body Recv failed/closed (Status=0x%08X, cbRecv=%u, Line=%d)",
                            pClient->ClientId, Status, cbRecvThisTime, __LINE__);
                        goto Cleanup;
                    }
                    pClient->cbRecvTail += cbRecvThisTime;
                }
            }
            else
            {
                // 超大包 (> 1MB) 独立动态分配接收处理
                PUCHAR pbLargeFrame = (PUCHAR)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, (SIZE_T)FrameSize, MK_WSK_POOL_TAG);
                if (!pbLargeFrame)
                {
                    DBG("WskClientWorkerThread [ClientId=%u]: Failed to allocate large frame (%llu bytes)", pClient->ClientId, FrameSize);
                    ExceptionReporter_ReportFormat("WskClient_LargeFrame", STATUS_INSUFFICIENT_RESOURCES,
                        "Failed to allocate %llu bytes large frame for Client %u", FrameSize, pClient->ClientId);
                    break;
                }
                ULONG cbCurValid = pClient->cbRecvTail - pClient->cbRecvHead;
                UserVar->Func.memcpy(pbLargeFrame, pClient->FastRecvBuf + pClient->cbRecvHead, cbCurValid);
                ULONG cbCurLarge = cbCurValid;
                while (cbCurLarge < FrameSize)
                {
                    ULONG cbRecvThisTime = 0;
                    LARGE_INTEGER LargeTimeout;
                    LargeTimeout.QuadPart = -100000000LL; // 10秒超时
                    ULONG64 tRecv0 = MK_PERF_RDTSC();
                    Status = WskSyncReceiveTimed(pClient, pClient->Socket, pbLargeFrame + cbCurLarge, (ULONG)(FrameSize - cbCurLarge),
                                                 &cbRecvThisTime, &LargeTimeout);
                    tscRecvWait += (MK_PERF_RDTSC() - tRecv0);
                    if (!NT_SUCCESS(Status) || cbRecvThisTime == 0)
                    {
                        DBG("WskClientWorkerThread [ClientId=%u]: Large Body Recv failed (Status=0x%08X, cbRecv=%u)", pClient->ClientId,
                            Status, cbRecvThisTime);
                        ExceptionReporter_ReportFormat("WskClient_LargeBodyRecv", Status,
                            "Large body recv failed (cbRecv=%u) for Client %u (Status=0x%08X)", cbRecvThisTime, pClient->ClientId, Status);
                        UserVar->Func.ExFreePoolWithTag(pbLargeFrame, MK_WSK_POOL_TAG);
                        goto Cleanup;
                    }
                    cbCurLarge += cbRecvThisTime;
                }

                // 处理大包单帧并发送
                if (cbPayload > 8)
                {
#if ENABLE_AUTH
                    if (Transport_GetSessionCryptKey() == 0)
                    {
                        UserVar->Func.ExFreePoolWithTag(pbLargeFrame, MK_WSK_POOL_TAG);
                        Status = STATUS_ACCESS_DENIED;
                        goto Cleanup;
                    }
#endif
                    ULONG64 qwNonce = *(PULONG64)(pbLargeFrame + 12);
                    PUCHAR pbRpcDataRaw = pbLargeFrame + 20;
                    ULONG cbRpcDataRaw = cbPayload - 8;
                    WskNngFastCrypt(pbRpcDataRaw, cbRpcDataRaw, qwNonce);

                    PUCHAR pbRspOut = NULL;
                    ULONG cbRspOut = 0;
                    Status = MkRpc_DispatchCommand(&pClient->TransportCtx, pbRpcDataRaw, cbRpcDataRaw, &pbRspOut, &cbRspOut);
                    if (NT_SUCCESS(Status) && pbRspOut && cbRspOut > 0)
                    {
                        ULONG cbTotalSend = 20 + cbRspOut;
                        PUCHAR pbSendLarge = (PUCHAR)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, cbTotalSend, MK_WSK_POOL_TAG);
                        if (pbSendLarge)
                        {
                            *(PULONG64)(pbSendLarge + 0) = WskSwapU64((ULONG64)(4 + 8 + cbRspOut));
                            *(PULONG)(pbSendLarge + 8) = RequestId;
                            *(PULONG64)(pbSendLarge + 12) = qwNonce;
                            UserVar->Func.memcpy(pbSendLarge + 20, pbRspOut, cbRspOut);
                            WskNngFastCrypt(pbSendLarge + 20, cbRspOut, qwNonce);

                            ULONG64 tSend0 = MK_PERF_RDTSC();
                            // 排空所有流水线中的异步发送槽位，确保时序严格有序
                            for (ULONG s = 0; s < MK_WSK_SEND_PIPELINE_SLOTS; s++)
                            {
                                if (pClient->fSendInFlight[s])
                                {
                                    WskDrainPendingSend(pClient, s);
                                }
                            }
                            Status = WskSyncSendAll(pClient, pClient->Socket, pbSendLarge, cbTotalSend);
                            tscSendWait += (MK_PERF_RDTSC() - tSend0);
                            cbBatchWireSend += cbTotalSend;
                            UserVar->Func.ExFreePoolWithTag(pbSendLarge, MK_WSK_POOL_TAG);
                        }
                        UserVar->Func.ExFreePoolWithTag(pbRspOut, LC_POOL_TAG);
                    }
                }
                MkRpc_PerfRecordIo(&pClient->TransportCtx, MK_PERF_TRANSPORT_TCP, (ULONG)FrameSize, cbBatchWireSend, tscRecvWait,
                                   tscSendWait, TRUE);
                UserVar->Func.ExFreePoolWithTag(pbLargeFrame, MK_WSK_POOL_TAG);
                pClient->cbRecvHead = 0;
                pClient->cbRecvTail = 0;
                continue;
            }

            // 步骤 3: ★★★ 全双工异步流水线 —— 连续收割并原位直写当前活跃槽位 ★★★
            ULONG SlotIdx = pClient->ActiveSendIdx;
            ULONG64 tDrain0 = MK_PERF_RDTSC();
            Status = WskDrainPendingSend(pClient, SlotIdx);
            tscSendWait += (MK_PERF_RDTSC() - tDrain0);
            if (!NT_SUCCESS(Status))
            {
                DBG("WskClientWorkerThread [ClientId=%u]: DrainPendingSend failed (Status=0x%08X)", pClient->ClientId, Status);
                ExceptionReporter_ReportFormat("WskClient_DrainSend", Status,
                    "DrainPendingSend failed for Client %u (Slot=%u, Status=0x%08X)", pClient->ClientId, SlotIdx, Status);
                goto Cleanup;
            }
            PUCHAR pCurrentSendBuf = pClient->FastSendBuf[SlotIdx];
            ULONG cbSendBufSize = sizeof(pClient->FastSendBuf[SlotIdx]);

            ULONG cbOffsetStart = pClient->cbRecvHead;
            ULONG cbOffset = cbOffsetStart;
            ULONG cbSendTotal = 0;

            while ((pClient->cbRecvTail - cbOffset) >= 12)
            {
                ULONG64 CurTotalLen = WskSwapU64(*(PULONG64)(pClient->FastRecvBuf + cbOffset + 0));
                if (CurTotalLen < 4 || CurTotalLen > (64 * 1024 * 1024))
                {
                    break;
                }
                ULONG64 CurFrameSize = 8 + CurTotalLen;
                if ((pClient->cbRecvTail - cbOffset) < CurFrameSize)
                {
                    // 当前尾部帧尚未完整到达，退出批处理，留至下一轮接收
                    break;
                }

                ULONG CurRequestId = *(PULONG)(pClient->FastRecvBuf + cbOffset + 8);
                ULONG CurPayload = (ULONG)(CurTotalLen - 4);
                PUCHAR pbPayloadRaw = pClient->FastRecvBuf + cbOffset + 12;

                if (CurPayload == 0 || CurPayload <= 8)
                {
                    if (cbSendTotal + 12 <= cbSendBufSize)
                    {
                        PUCHAR pRsp = pCurrentSendBuf + cbSendTotal;
                        *(PULONG64)pRsp = WskSwapU64(4);
                        *(PULONG)(pRsp + 8) = CurRequestId;
                        cbSendTotal += 12;
                    }
                }
                else
                {
#if ENABLE_AUTH
                    if (Transport_GetSessionCryptKey() == 0)
                    {
                        Status = STATUS_ACCESS_DENIED;
                        goto Cleanup;
                    }
#endif
                    ULONG64 qwNonce = *(PULONG64)pbPayloadRaw;
                    PUCHAR pbRpcDataRaw = pbPayloadRaw + 8;
                    ULONG cbRpcDataRaw = CurPayload - 8;

                    // 原位解密载荷
                    WskNngFastCrypt(pbRpcDataRaw, cbRpcDataRaw, qwNonce);

                    // 步骤 3.1: 智能预估当前请求最大应答体积 (动态 DirectOut 槽位对齐)
                    ULONG cbEstNeeded = 256;
                    if (cbRpcDataRaw >= sizeof(LEECHRPC_MSG_BIN))
                    {
                        PLEECHRPC_MSG_BIN pBinPeek = (PLEECHRPC_MSG_BIN)pbRpcDataRaw;
                        if (pBinPeek->dwMagic == LEECHRPC_MSGMAGIC && pBinPeek->tpMsg == LEECHRPC_MSGTYPE_READSCATTER_REQ)
                        {
                            ULONG cMEMs = (ULONG)pBinPeek->qwData[0];
                            ULONG cbMax = (ULONG)pBinPeek->qwData[1];
                            if (cMEMs <= 0x2000 && cbMax <= (cMEMs << 12))
                            {
                                cbEstNeeded = sizeof(LEECHRPC_MSG_BIN) + cMEMs * sizeof(MEM_SCATTER) + cbMax + 32;
                            }
                        }
                    }

                    // 关键前置冲刷：若当前槽位已累积数据且剩余空间不足以 DirectOut 容纳当前请求，
                    // 立即将已累积数据送入全双工异步发送，并推进至下一个干净的 1MB 槽位！
                    // ★★★ 确保 100% 命中 DirectOut 直写，从微架构根源消灭大池分配与二次 memcpy ★★★
                    if (cbSendTotal > 0 && (cbSendTotal + 20 + cbEstNeeded > cbSendBufSize))
                    {
                        ULONG64 tSend0 = MK_PERF_RDTSC();
                        Status = WskAsyncSendSlot(pClient, pClient->Socket, SlotIdx, cbSendTotal);
                        if (!NT_SUCCESS(Status))
                        {
                            goto Cleanup;
                        }
                        cbBatchWireSend += cbSendTotal;
                        SlotIdx = (SlotIdx + 1) % MK_WSK_SEND_PIPELINE_SLOTS;
                        pClient->ActiveSendIdx = SlotIdx;
                        Status = WskDrainPendingSend(pClient, SlotIdx);
                        tscSendWait += (MK_PERF_RDTSC() - tSend0);
                        if (!NT_SUCCESS(Status))
                        {
                            goto Cleanup;
                        }
                        pCurrentSendBuf = pClient->FastSendBuf[SlotIdx];
                        cbSendBufSize = sizeof(pClient->FastSendBuf[SlotIdx]);
                        cbSendTotal = 0;
                    }

                    // 计算当前发送槽位剩余可用空间 (DirectOut 零拷贝通道)
                    ULONG cbDirectAvail = 0;
                    PUCHAR pbDirectTarget = NULL;
                    if (cbSendTotal + 20 < cbSendBufSize)
                    {
                        pbDirectTarget = pCurrentSendBuf + cbSendTotal + 20;
                        cbDirectAvail = (ULONG)(cbSendBufSize - (cbSendTotal + 20));
                    }

                    PUCHAR pbRspOut = NULL;
                    ULONG cbRspOut = 0;
                    Status =
                        MkRpc_DispatchCommandEx(&pClient->TransportCtx, pbRpcDataRaw, cbRpcDataRaw, &pbRspOut, &cbRspOut,
                                                (cbDirectAvail >= 256) ? pbDirectTarget : NULL, (cbDirectAvail >= 256) ? cbDirectAvail : 0);

                    if (NT_SUCCESS(Status) && pbRspOut && cbRspOut > 0)
                    {
                        ULONG RspFrameSize = 20 + cbRspOut;

                        if (pbRspOut == pbDirectTarget)
                        {
                            // ★★★ 命中 DirectOut 原位直写：零内存池分配、零内存拷贝 ★★★
                            PUCHAR pRsp = pCurrentSendBuf + cbSendTotal;
                            *(PULONG64)(pRsp + 0) = WskSwapU64((ULONG64)(4 + 8 + cbRspOut));
                            *(PULONG)(pRsp + 8) = CurRequestId;
                            *(PULONG64)(pRsp + 12) = qwNonce;
                            WskNngFastCrypt(pbDirectTarget, cbRspOut, qwNonce);
                            cbSendTotal += RspFrameSize;
                        }
                        else
                        {
                            fBatchFallback = TRUE;
                            // Fallback：未命中 DirectOut (如大包或剩余空间不足时由分发器独立分配的非分页内存)
                            if (cbSendTotal + RspFrameSize <= cbSendBufSize)
                            {
                                PUCHAR pRsp = pCurrentSendBuf + cbSendTotal;
                                *(PULONG64)(pRsp + 0) = WskSwapU64((ULONG64)(4 + 8 + cbRspOut));
                                *(PULONG)(pRsp + 8) = CurRequestId;
                                *(PULONG64)(pRsp + 12) = qwNonce;
                                UserVar->Func.memcpy(pRsp + 20, pbRspOut, cbRspOut);
                                WskNngFastCrypt(pRsp + 20, cbRspOut, qwNonce);
                                cbSendTotal += RspFrameSize;
                            }
                            else
                            {
                                // 若当前批处理槽位已满，异步发送已积攒的批次数据，切换至另一槽位继续
                                if (cbSendTotal > 0)
                                {
                                    ULONG64 tSend0 = MK_PERF_RDTSC();
                                    Status = WskAsyncSendSlot(pClient, pClient->Socket, SlotIdx, cbSendTotal);
                                    if (!NT_SUCCESS(Status))
                                    {
                                        UserVar->Func.ExFreePoolWithTag(pbRspOut, LC_POOL_TAG);
                                        goto Cleanup;
                                    }
                                    cbBatchWireSend += cbSendTotal;
                                    SlotIdx = (SlotIdx + 1) % MK_WSK_SEND_PIPELINE_SLOTS;
                                    pClient->ActiveSendIdx = SlotIdx;
                                    Status = WskDrainPendingSend(pClient, SlotIdx);
                                    tscSendWait += (MK_PERF_RDTSC() - tSend0);
                                    if (!NT_SUCCESS(Status))
                                    {
                                        UserVar->Func.ExFreePoolWithTag(pbRspOut, LC_POOL_TAG);
                                        goto Cleanup;
                                    }
                                    pCurrentSendBuf = pClient->FastSendBuf[SlotIdx];
                                    cbSendBufSize = sizeof(pClient->FastSendBuf[SlotIdx]);
                                    cbSendTotal = 0;
                                }

                                if (RspFrameSize <= cbSendBufSize)
                                {
                                    PUCHAR pRsp = pCurrentSendBuf;
                                    *(PULONG64)(pRsp + 0) = WskSwapU64((ULONG64)(4 + 8 + cbRspOut));
                                    *(PULONG)(pRsp + 8) = CurRequestId;
                                    *(PULONG64)(pRsp + 12) = qwNonce;
                                    UserVar->Func.memcpy(pRsp + 20, pbRspOut, cbRspOut);
                                    WskNngFastCrypt(pRsp + 20, cbRspOut, qwNonce);
                                    cbSendTotal = RspFrameSize;
                                }
                                else
                                {
                                    // 仅当单帧体积超过 1MB 物理上限时，独立分配大包并单独发送
                                    PUCHAR pbSendLarge =
                                        (PUCHAR)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, RspFrameSize, MK_WSK_POOL_TAG);
                                    if (pbSendLarge)
                                    {
                                        *(PULONG64)(pbSendLarge + 0) = WskSwapU64((ULONG64)(4 + 8 + cbRspOut));
                                        *(PULONG)(pbSendLarge + 8) = CurRequestId;
                                        *(PULONG64)(pbSendLarge + 12) = qwNonce;
                                        UserVar->Func.memcpy(pbSendLarge + 20, pbRspOut, cbRspOut);
                                        WskNngFastCrypt(pbSendLarge + 20, cbRspOut, qwNonce);
                                        ULONG64 tSend0 = MK_PERF_RDTSC();
                                        // 排空所有流水线中的异步发送槽位，确保时序严格有序
                                        for (ULONG s = 0; s < MK_WSK_SEND_PIPELINE_SLOTS; s++)
                                        {
                                            if (pClient->fSendInFlight[s])
                                            {
                                                WskDrainPendingSend(pClient, s);
                                            }
                                        }
                                        Status = WskSyncSendAll(pClient, pClient->Socket, pbSendLarge, RspFrameSize);
                                        tscSendWait += (MK_PERF_RDTSC() - tSend0);
                                        cbBatchWireSend += RspFrameSize;
                                        UserVar->Func.ExFreePoolWithTag(pbSendLarge, MK_WSK_POOL_TAG);
                                        if (!NT_SUCCESS(Status))
                                        {
                                            UserVar->Func.ExFreePoolWithTag(pbRspOut, LC_POOL_TAG);
                                            goto Cleanup;
                                        }
                                    }
                                }
                            }

                            UserVar->Func.ExFreePoolWithTag(pbRspOut, LC_POOL_TAG);
                        }
                    }
                    else
                    {
                        if (cbSendTotal + 12 <= cbSendBufSize)
                        {
                            PUCHAR pRsp = pCurrentSendBuf + cbSendTotal;
                            *(PULONG64)pRsp = WskSwapU64(4);
                            *(PULONG)(pRsp + 8) = CurRequestId;
                            cbSendTotal += 12;
                        }
                    }
                }

                cbOffset += (ULONG)CurFrameSize;
            }

            // 步骤 4: ★★★ 全双工异步冲刷：将已累积的全部响应帧异步发出，不阻塞主线程！ ★★★
            if (cbSendTotal > 0)
            {
                ULONG64 tSend0 = MK_PERF_RDTSC();
                Status = WskAsyncSendSlot(pClient, pClient->Socket, SlotIdx, cbSendTotal);
                tscSendWait += (MK_PERF_RDTSC() - tSend0);
                if (!NT_SUCCESS(Status))
                {
                    DBG("WskClientWorkerThread [ClientId=%u]: Async Send failed (Status=0x%08X)", pClient->ClientId, Status);
                    ExceptionReporter_ReportFormat("WskClient_AsyncSend", Status,
                        "Async send failed for Client %u (cbTotal=%u, Status=0x%08X)", pClient->ClientId, cbSendTotal, Status);
                    goto Cleanup;
                }
                cbBatchWireSend += cbSendTotal;
                // 翻转槽位供下一次 DirectOut 写入，当前槽位在底层网卡 DMA 异步出网
                pClient->ActiveSendIdx = (SlotIdx + 1) % MK_WSK_SEND_PIPELINE_SLOTS;
            }

            MkRpc_PerfRecordIo(&pClient->TransportCtx, MK_PERF_TRANSPORT_TCP,
                               (cbOffset > cbOffsetStart) ? (cbOffset - cbOffsetStart) : 0, cbBatchWireSend, tscRecvWait, tscSendWait,
                               fBatchFallback);

            // 步骤 5: ★★★ 双指针滑动接收游标推进：消灭 99.99% memmove 拷贝与缓存污染 ★★★
            pClient->cbRecvHead = cbOffset;
            if (pClient->cbRecvHead == pClient->cbRecvTail)
            {
                pClient->cbRecvHead = 0;
                pClient->cbRecvTail = 0;
            }
        }
        else
        {
            LEECHRPC_MSG_HDR Hdr;
            UserVar->Func.RtlZeroMemory(&Hdr, sizeof(Hdr));
            ULONG64 tRecv0 = MK_PERF_RDTSC();
            Status = WskSyncReceiveExact(pClient, pClient->Socket, &Hdr, sizeof(Hdr));
            tscRecvWait += (MK_PERF_RDTSC() - tRecv0);
            if (!NT_SUCCESS(Status))
            {
                break;
            }
            if (Hdr.dwMagic != LEECHRPC_MSGMAGIC || Hdr.cbMsg < sizeof(Hdr) || Hdr.cbMsg > (64 * 1024 * 1024))
            {
                ExceptionReporter_ReportFormat("WskClient_ClassicHdr", STATUS_INVALID_IMAGE_FORMAT,
                    "Invalid Magic=0x%08X (exp 0x%08X) or cbMsg=%u for Client %u", Hdr.dwMagic, LEECHRPC_MSGMAGIC, Hdr.cbMsg, pClient->ClientId);
                break;
            }
            pbReq = (PUCHAR)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, Hdr.cbMsg, MK_WSK_POOL_TAG);
            if (!pbReq)
            {
                break;
            }
            UserVar->Func.RtlCopyMemory(pbReq, &Hdr, sizeof(Hdr));
            ULONG cbRemaining = Hdr.cbMsg - sizeof(Hdr);
            if (cbRemaining > 0)
            {
                tRecv0 = MK_PERF_RDTSC();
                Status = WskSyncReceiveExact(pClient, pClient->Socket, pbReq + sizeof(Hdr), cbRemaining);
                tscRecvWait += (MK_PERF_RDTSC() - tRecv0);
                if (!NT_SUCCESS(Status))
                {
                    UserVar->Func.ExFreePoolWithTag(pbReq, MK_WSK_POOL_TAG);
                    break;
                }
            }

            pbRsp = NULL;
            cbRsp = 0;
            Status = MkRpc_DispatchCommand(&pClient->TransportCtx, pbReq, Hdr.cbMsg, &pbRsp, &cbRsp);
            UserVar->Func.ExFreePoolWithTag(pbReq, MK_WSK_POOL_TAG);

            if (!NT_SUCCESS(Status) || !pbRsp || cbRsp == 0)
            {
                if (pbRsp)
                {
                    UserVar->Func.ExFreePoolWithTag(pbRsp, MK_WSK_POOL_TAG);
                }
                break;
            }

            ULONG64 tSend0 = MK_PERF_RDTSC();
            Status = WskSyncSendAll(pClient, pClient->Socket, pbRsp, cbRsp);
            tscSendWait += (MK_PERF_RDTSC() - tSend0);
            UserVar->Func.ExFreePoolWithTag(pbRsp, MK_WSK_POOL_TAG);
            if (!NT_SUCCESS(Status))
            {
                break;
            }
            MkRpc_PerfRecordIo(&pClient->TransportCtx, MK_PERF_TRANSPORT_TCP, Hdr.cbMsg, cbRsp, tscRecvWait, tscSendWait, FALSE);
        }
    }

Cleanup:
    DBG("WskProcessClientSession: Exiting for ClientId=%u, final Status=0x%08X", pClient->ClientId, Status);

    if (!NT_SUCCESS(Status) && Status != STATUS_CONNECTION_DISCONNECTED && Status != STATUS_CONNECTION_RESET && Status != STATUS_CANCELLED)
    {
        ExceptionReporter_ReportFormat("WskProcessClientSession", Status,
            "Client %u session terminated unexpectedly (Status=0x%08X)", pClient->ClientId, Status);
    }

    pClient->fActive = FALSE;

    // NNG (nng_req0) 在瞬时网络抖动时会自动断开并透明重连新 TCP Socket，上层客户端不会重发 OPEN_REQ。
    // 因此仅清空当前连接局部缓存，保留 ctxLeechRpc.ClientList 中的全局 hLC 供重连后无缝复用（仅在显式 CLOSE_REQ、LRU 淘汰或卸载时销毁）。
    pClient->Cached_dwRpcClientID = 0;
    pClient->Cached_hLC = NULL;
    pClient->Cached_SlotIndex = 0;

    // ★★★ 核心修复 Bug 4：必须先关闭 Socket 触发底层协议栈取消所有未决 IRP，再排空槽位 ★★★
    PWSK_SOCKET SocketToClose = (PWSK_SOCKET)InterlockedExchangePointer((PVOID *)&pClient->Socket, NULL);
    if (SocketToClose)
    {
        WskSyncCloseSocket(UserVar, SocketToClose);
    }

    for (ULONG i = 0; i < MK_WSK_SEND_PIPELINE_SLOTS; i++)
    {
        if (pClient->fSendInFlight[i])
        {
            WskDrainPendingSend(pClient, i);
        }
    }

    PMK_WSK_SERVER Server = pClient->Server ? pClient->Server : &g_WskServer;
    InterlockedDecrement(&Server->ActiveClientCount);
    return;
}
// ================================================================
// WskServerThread: 常驻单通信引擎线程 (零额外创建系统线程 / 零链表)
// 满足 ADR-0009 铁律：驱动全生命周期仅存在此单一线程，彻底规避反作弊线程创建审计
// ================================================================
static VOID WskServerThread(_In_ PVOID Context)
{
    PMK_WSK_SERVER Server = (PMK_WSK_SERVER)Context;
    if (!Server || !Server->UserVar || !Server->pClient)
    {
        return;
    }
    MACHENIKE_KERNEL_INTERFACE *UserVar = Server->UserVar;
    static ULONG s_ClientIdGen = 1000;

    // ★★★ 在 System (PID=4) 线程上下文中完成 WSK 注册、Socket 创建与端口绑定，彻底杜绝 R3 加载器进程 PID 污染 TCP 端点表 ★★★
    WSK_CLIENT_NPI ClientNpi;
    ClientNpi.ClientContext = NULL;
    ClientNpi.Dispatch = &g_WskClientDispatch;

    NTSTATUS InitStatus = UserVar->Func.WskRegister(&ClientNpi, &Server->Registration);
    if (!NT_SUCCESS(InitStatus))
    {
        DBG("WskServerThread: WskRegister failed, status=0x%08X", InitStatus);
        Transport_SetLastErrorFormat("[TCP:WskRegister] WskRegister failed (status=0x%08X)", InitStatus);
        ExceptionReporter_ReportFormat("WskServerThread_WskRegister", InitStatus, "WskRegister failed (status=0x%08X)", InitStatus);
        Server->InitStatus = InitStatus;
        Server->fRunning = FALSE;
        UserVar->Func.KeSetEvent(&Server->InitEvent, IO_NO_INCREMENT, FALSE);
        UserVar->Func.KeSetEvent(&Server->WorkerExitEvent, IO_NO_INCREMENT, FALSE);
        return;
    }
    Server->fRegistered = TRUE;

    InitStatus = UserVar->Func.WskCaptureProviderNPI(&Server->Registration, WSK_INFINITE_WAIT, &Server->ProviderNpi);
    if (!NT_SUCCESS(InitStatus))
    {
        DBG("WskServerThread: WskCaptureProviderNPI failed, status=0x%08X", InitStatus);
        Transport_SetLastErrorFormat("[TCP:WskNpi] WskCaptureProviderNPI failed (status=0x%08X)", InitStatus);
        ExceptionReporter_ReportFormat("WskServerThread_WskCaptureNPI", InitStatus, "WskCaptureProviderNPI failed (status=0x%08X)", InitStatus);
        Server->InitStatus = InitStatus;
        Server->fRunning = FALSE;
        UserVar->Func.KeSetEvent(&Server->InitEvent, IO_NO_INCREMENT, FALSE);
        UserVar->Func.KeSetEvent(&Server->WorkerExitEvent, IO_NO_INCREMENT, FALSE);
        return;
    }
    Server->fCapturedNpi = TRUE;

    InitStatus = WskSyncSocket(Server, AF_INET, SOCK_STREAM, IPPROTO_TCP, WSK_FLAG_LISTEN_SOCKET, &Server->ListenSocket);
    if (!NT_SUCCESS(InitStatus))
    {
        DBG("WskServerThread: WskSyncSocket (Listen) failed, status=0x%08X", InitStatus);
        Transport_SetLastErrorFormat("[TCP:Socket] WskSyncSocket failed (status=0x%08X)", InitStatus);
        ExceptionReporter_ReportFormat("WskServerThread_WskSocket", InitStatus, "WskSyncSocket(Listen) failed on port %u (status=0x%08X)", Server->Port, InitStatus);
        Server->InitStatus = InitStatus;
        Server->fRunning = FALSE;
        UserVar->Func.KeSetEvent(&Server->InitEvent, IO_NO_INCREMENT, FALSE);
        UserVar->Func.KeSetEvent(&Server->WorkerExitEvent, IO_NO_INCREMENT, FALSE);
        return;
    }

    SOCKADDR_IN BindAddr = {0};
    BindAddr.sin_family = AF_INET;
    BindAddr.sin_addr.s_addr = INADDR_ANY;
    BindAddr.sin_port = RtlUshortByteSwap(Server->Port);

    InitStatus = WskSyncBind(Server, Server->ListenSocket, (PSOCKADDR)&BindAddr);
    if (!NT_SUCCESS(InitStatus))
    {
        DBG("WskServerThread: WskSyncBind to port %u failed, status=0x%08X", Server->Port, InitStatus);
        Transport_SetLastErrorFormat("[TCP:WskBind] WskSyncBind to port %u failed (status=0x%08X)", Server->Port, InitStatus);
        ExceptionReporter_ReportFormat("WskServerThread_WskBind", InitStatus, "WskSyncBind to port %u failed (status=0x%08X)", Server->Port, InitStatus);
        Server->InitStatus = InitStatus;
        Server->fRunning = FALSE;
        UserVar->Func.KeSetEvent(&Server->InitEvent, IO_NO_INCREMENT, FALSE);
        UserVar->Func.KeSetEvent(&Server->WorkerExitEvent, IO_NO_INCREMENT, FALSE);
        return;
    }

    Server->InitStatus = STATUS_SUCCESS;
    UserVar->Func.KeSetEvent(&Server->InitEvent, IO_NO_INCREMENT, FALSE);

    if (UserVar->Func.KeSetPriorityThread)
    {
        UserVar->Func.KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);
    }

    DBG("WskServerThread: Permanent server thread running (System PID=%u)",
        UserVar->Func.PsGetCurrentProcessId ? HandleToULong(UserVar->Func.PsGetCurrentProcessId()) : 4);

    while (Server->fRunning)
    {
        PWSK_SOCKET ClientSocket = NULL;
        SOCKADDR_IN RemoteAddr = {0};

        NTSTATUS Status = WskSyncAccept(Server, Server->ListenSocket, &ClientSocket, NULL, (PSOCKADDR)&RemoteAddr);

        if (!NT_SUCCESS(Status) || !ClientSocket)
        {
            if (!Server->fRunning)
            {
                break;
            }

            if (Status != STATUS_CANCELLED)
            {
                ExceptionReporter_ReportFormat("WskServerThread_Accept", Status,
                    "WskSyncAccept failed on port %u (Status=0x%08X)", Server->Port, Status);
            }

            LARGE_INTEGER Timeout;
            Timeout.QuadPart = -10 * 1000 * 100; // 100ms
            UserVar->Func.KeDelayExecutionThread(KernelMode, FALSE, &Timeout);
            continue;
        }

        PMK_WSK_CLIENT pClient = Server->pClient;
        pClient->Socket = ClientSocket;
        pClient->RemoteAddr = RemoteAddr;
        pClient->fActive = TRUE;
        pClient->ClientId = InterlockedIncrement((volatile LONG *)&s_ClientIdGen);
        pClient->Server = Server;

        InterlockedIncrement(&Server->ActiveClientCount);

        DBG("WskServerThread: Accepted client %u from %u.%u.%u.%u:%u, processing session...", pClient->ClientId,
            ((PUCHAR)&RemoteAddr.sin_addr.s_addr)[0], ((PUCHAR)&RemoteAddr.sin_addr.s_addr)[1], ((PUCHAR)&RemoteAddr.sin_addr.s_addr)[2],
            ((PUCHAR)&RemoteAddr.sin_addr.s_addr)[3], RtlUshortByteSwap(RemoteAddr.sin_port));

        // ★★★ 直接在当前常驻线程中就地运行处理主循环，零额外线程派生，零 LIST_ENTRY 并发 ★★★
        WskProcessClientSession(pClient);

        DBG("WskServerThread: Client %u disconnected, ready for next connection", pClient->ClientId);
    }

    DBG("WskServerThread: Permanent server thread terminating");
    UserVar->Func.KeSetEvent(&Server->WorkerExitEvent, IO_NO_INCREMENT, FALSE);
}

NTSTATUS WskServer_Init(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, USHORT Port)
{
    if (!UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    if (g_WskServer.fRunning)
    {
        DBG("WskServer_Init: WSK TCP server is already running on port %u", g_WskServer.Port);
        return STATUS_ALREADY_COMMITTED;
    }

    NTSTATUS Status;

    UserVar->Func.RtlZeroMemory(&g_WskServer, sizeof(g_WskServer));
    g_WskServer.UserVar = UserVar;
    g_WskServer.Port = (Port == 0) ? MK_WSK_DEFAULT_PORT : Port;

    DBG("WskServer_Init: Initializing WSK on port %u...", g_WskServer.Port);

    // ★★★ 一次性预分配常驻 5.2MB 客户端上下文：消灭运行时大池申请与 LIST_ENTRY 并发竞态 (根除 BSOD 0x139) ★★★
    g_WskServer.pClient = (PMK_WSK_CLIENT)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(MK_WSK_CLIENT), MK_WSK_POOL_TAG);
    if (!g_WskServer.pClient)
    {
        DBG("WskServer_Init: Failed to allocate persistent MK_WSK_CLIENT");
        Transport_SetLastErrorDesc("[TCP:Memory] Failed to allocate persistent MK_WSK_CLIENT (5.2MB NonPagedPool)");
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    UserVar->Func.RtlZeroMemory(g_WskServer.pClient, sizeof(MK_WSK_CLIENT));

    if (!WskClient_InitPersistentResources(UserVar, g_WskServer.pClient))
    {
        DBG("WskServer_Init: WskClient_InitPersistentResources failed");
        Transport_SetLastErrorDesc("[TCP:Memory] WskClient_InitPersistentResources failed (MDL/IRP allocation)");
        WskServer_Stop(UserVar);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    if (!UserVar->Func.WskRegister || !UserVar->Func.WskCaptureProviderNPI)
    {
        DBG("WskServer_Init: WskRegister or WskCaptureProviderNPI function pointer is NULL");
        Transport_SetLastErrorDesc("[TCP:WskInit] WskRegister or WskCaptureProviderNPI function pointer is NULL");
        WskServer_Stop(UserVar);
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    if (!UserVar->Func.ExQueueWorkItem)
    {
        Transport_SetLastErrorDesc("[TCP:Thread] ExQueueWorkItem is NULL");
        WskServer_Stop(UserVar);
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    UserVar->Func.KeInitializeEvent(&g_WskServer.InitEvent, NotificationEvent, FALSE);
    UserVar->Func.KeInitializeEvent(&g_WskServer.WorkerExitEvent, NotificationEvent, FALSE);
    g_WskServer.InitStatus = STATUS_PENDING;
    g_WskServer.fRunning = TRUE;
    g_WskServer.ServerWorkItem.List.Flink = NULL;
    g_WskServer.ServerWorkItem.WorkerRoutine = WskServerThread;
    g_WskServer.ServerWorkItem.Parameter = (PVOID)&g_WskServer;
    UserVar->Func.ExQueueWorkItem(&g_WskServer.ServerWorkItem, DelayedWorkQueue);

    UserVar->Func.KeWaitForSingleObject(&g_WskServer.InitEvent, Executive, KernelMode, FALSE, NULL);
    Status = g_WskServer.InitStatus;
    if (!NT_SUCCESS(Status))
    {
        DBG("WskServer_Init: WskServerThread initialization failed, status=0x%08X", Status);
        WskServer_Stop(UserVar);
        return Status;
    }

    DBG("WskServer_Init: WSK Server listening on port %u successfully (Permanent Single Thread, System Context)", g_WskServer.Port);

    return STATUS_SUCCESS;
}

VOID WskServer_Stop(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!UserVar)
    {
        return;
    }

    DBG("WskServer_Stop: Stopping WSK server...");
    g_WskServer.fRunning = FALSE;

    // 1. 关闭监听套接字以打断 Accept 阻塞
    if (g_WskServer.ListenSocket)
    {
        WskSyncCloseSocket(UserVar, g_WskServer.ListenSocket);
        g_WskServer.ListenSocket = NULL;
    }

    // 2. 若当前会话活跃，关闭客户端套接字以打断 Recv 阻塞
    if (g_WskServer.pClient)
    {
        PWSK_SOCKET s = (PWSK_SOCKET)InterlockedExchangePointer((PVOID *)&g_WskServer.pClient->Socket, NULL);
        if (s)
        {
            WskSyncCloseSocket(UserVar, s);
        }
    }

    // 3. 等待服务主线程安全退出并关闭句柄
    if (g_WskServer.ServerWorkItem.WorkerRoutine)
    {
        UserVar->Func.KeWaitForSingleObject(&g_WskServer.WorkerExitEvent, Executive, KernelMode, FALSE, NULL);
        g_WskServer.ServerWorkItem.WorkerRoutine = NULL;
    }

    // 4. 等待活动会话引用计数归零
    ULONG waitLoops = 0;
    while (g_WskServer.ActiveClientCount > 0 && waitLoops < 200)
    {
        LARGE_INTEGER Timeout;
        Timeout.QuadPart = -10 * 1000 * 10; // 10ms
        if (UserVar)
        {
            UserVar->Func.KeDelayExecutionThread(KernelMode, FALSE, &Timeout);
        }
        waitLoops++;
    }

    // 5. 释放常驻客户端资源及 5MB 结构体
    if (g_WskServer.pClient)
    {
        PMK_WSK_CLIENT pClient = g_WskServer.pClient;
        if (pClient->pFastRecvMdl && UserVar->Func.IoFreeMdl)
        {
            UserVar->Func.IoFreeMdl(pClient->pFastRecvMdl);
            pClient->pFastRecvMdl = NULL;
        }
        if (pClient->pRecvIrp && UserVar->Func.IoFreeIrp)
        {
            UserVar->Func.IoFreeIrp(pClient->pRecvIrp);
            pClient->pRecvIrp = NULL;
        }

        for (ULONG i = 0; i < MK_WSK_SEND_PIPELINE_SLOTS; i++)
        {
            if (pClient->pFastSendMdl[i] && UserVar->Func.IoFreeMdl)
            {
                UserVar->Func.IoFreeMdl(pClient->pFastSendMdl[i]);
                pClient->pFastSendMdl[i] = NULL;
            }
            if (pClient->pSendIrp[i] && UserVar->Func.IoFreeIrp)
            {
                UserVar->Func.IoFreeIrp(pClient->pSendIrp[i]);
                pClient->pSendIrp[i] = NULL;
            }
        }

        if (UserVar->Func.ExFreePoolWithTag)
        {
            UserVar->Func.ExFreePoolWithTag(pClient, MK_WSK_POOL_TAG);
        }
        g_WskServer.pClient = NULL;
    }

    // 6. 释放 Provider NPI
    if (g_WskServer.fCapturedNpi)
    {
        if (UserVar && UserVar->Func.WskReleaseProviderNPI)
        {
            UserVar->Func.WskReleaseProviderNPI(&g_WskServer.Registration);
        }
        g_WskServer.fCapturedNpi = FALSE;
    }

    // 7. 注销 WSK
    if (g_WskServer.fRegistered)
    {
        if (UserVar && UserVar->Func.WskDeregister)
        {
            UserVar->Func.WskDeregister(&g_WskServer.Registration);
        }
        g_WskServer.fRegistered = FALSE;
    }

    DBG("WskServer_Stop: WSK server stopped completely");
}
#else
typedef int dummy_wsk_server_translation_unit;
#endif

