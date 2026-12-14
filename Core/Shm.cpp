#include "Shm.h"
#include "Auth.h"
#include "DrvSecurity.h"
#include "KeyboardInput.h"
#include "LeechCoreEngine.h"
#include "MachenikeString.h"
#include "Main.h"
#include "Utils.h"
#include <intrin.h>

#ifndef MdlMappingNoExecute
#define MdlMappingNoExecute 0x40000000UL
#endif

#ifndef OBJ_OPENIF
#define OBJ_OPENIF 0x00000080L
#endif

#ifndef AlignUp8
#define AlignUp8(x) (((x) + 7U) & ~7U)
#endif

enum SHM_CH_STATE : LONG
{
    SHM_CH_FREE    = 0,
    SHM_CH_ACTIVE  = 1,
    SHM_CH_CLOSING = 2,
};

struct MK_SHM_CHANNEL
{
    volatile LONG ActiveState;
    ULONG64       Cookie;
    ULONG         OwnerPid;
    PEPROCESS     OwnerProc;
    PMDL          pMdl;
    PUCHAR        KernelVa;
    ULONG         TotalBytes;
    ULONG         LaneCount;
    MK_SHM_LANE_DESC Lanes[MK_SHM_LANE_COUNT];
    PKEVENT       pWakeEvents[MK_SHM_LANE_COUNT];
    PKEVENT       pDoneEvents[MK_SHM_LANE_COUNT];
    ULONG64       CachedTargetPid;
    PEPROCESS     CachedTargetProc;
};

static MK_SHM_CHANNEL s_Channel = {};
static volatile LONG64 s_NextCookie = 0x53484D0000000100LL;
static ULONG64 s_DriverBootId = 0;

static POBJECT_TYPE *s_pExEventObjectType = NULL;
static FuncTypeDef_PsTerminateSystemThread s_pfnPsTerminateSystemThread = NULL;

// 4KB 引导控制信箱与事件对象 (\BaseNamedObjects\MsNetEp*)
static HANDLE s_CtrlSectionHandle = NULL;
static PVOID s_CtrlSectionObj = NULL;
static MK_SHM_CTRL_MAILBOX *s_pCtrlView = NULL;

static HANDLE s_CtrlReqEvtHandle = NULL;
static PKEVENT s_pCtrlReqEvent = NULL;
static HANDLE s_CtrlAckEvtHandle = NULL;
static PKEVENT s_pCtrlAckEvent = NULL;

// 控制信箱后台服务线程
static PETHREAD s_CtrlThreadObj = NULL;
static KEVENT s_CtrlStopEvent = {};
static volatile LONG s_CtrlStopFlag = 0;
static volatile LONG s_CtrlStarted = 0;

// 4 条独立 Lane 内核 Worker 线程
static PETHREAD s_LaneThreadObjs[MK_SHM_LANE_COUNT] = {};
static KEVENT s_LaneStopEvent = {};
static volatile LONG s_LaneStopFlag = 0;
static ULONG s_ActiveLaneThreadCount = 0;

struct MK_TOPMOST_APC_CTX
{
    KAPC Apc;
    KEVENT DoneEvt;
    PETHREAD TargetThread;
    MK_SET_WINDOW_TOPMOST_REQ Req;
    volatile LONG Done;
    NTSTATUS Status;
};
static MK_TOPMOST_APC_CTX s_TopmostCtx = {};
static volatile LONG s_TopmostBusy = 0;

static __forceinline ULONG64 ReadVolatileU64(const volatile MK_U64 *p)
{
    ULONG64 v = *p;
    MemoryBarrier();
    return v;
}

static __forceinline ULONG64 QueryNow100ns(VOID)
{
    volatile const ULONG *p = (volatile const ULONG *)0xFFFFF78000000008ULL;
    for (;;)
    {
        ULONG h1 = p[1];
        ULONG lo = p[0];
        ULONG h2 = p[2];
        if (h1 == h2)
            return (((ULONG64)h1) << 32) | lo;
        _mm_pause();
    }
}

static __forceinline VOID ShmZeroMem(PVOID dst, SIZE_T len)
{
    if (!dst || len == 0)
        return;
    if (g_pGlobalUserVar && g_pGlobalUserVar->Func.RtlZeroMemory)
    {
        g_pGlobalUserVar->Func.RtlZeroMemory(dst, len);
    }
    else
    {
        PUCHAR p = (PUCHAR)dst;
        for (SIZE_T i = 0; i < len; i++)
            p[i] = 0;
    }
}

static __forceinline VOID ShmCopyMem(PVOID dst, const VOID *src, SIZE_T len)
{
    if (!dst || !src || len == 0)
        return;
    if (g_pGlobalUserVar && g_pGlobalUserVar->Func.RtlCopyMemory)
    {
        g_pGlobalUserVar->Func.RtlCopyMemory(dst, src, len);
    }
    else
    {
        PUCHAR d = (PUCHAR)dst;
        const UCHAR *s = (const UCHAR *)src;
        for (SIZE_T i = 0; i < len; i++)
            d[i] = s[i];
    }
}

static VOID ShmDelayMs(ULONG ms)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !uv->Func.KeDelayExecutionThread || !uv->Func.KeGetCurrentIrql)
        return;
    if (uv->Func.KeGetCurrentIrql() >= DISPATCH_LEVEL)
        return;
    LARGE_INTEGER iv = {};
    iv.QuadPart = -10000LL * (LONGLONG)ms;
    uv->Func.KeDelayExecutionThread(KernelMode, FALSE, &iv);
}

static BOOLEAN BuildAdminSecurityDescriptor(_Out_ PSECURITY_DESCRIPTOR pSd, _Out_writes_bytes_(aclBytes) PUCHAR pAclBuf,
                                            _In_ ULONG aclBytes)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !uv->Func.RtlCreateSecurityDescriptor || !uv->Func.RtlSetDaclSecurityDescriptor ||
        !uv->Func.RtlCreateAcl || !uv->Func.RtlAddAccessAllowedAce || !uv->Func.pSeExports || !*uv->Func.pSeExports)
    {
        return FALSE;
    }

    PSE_EXPORTS se = *uv->Func.pSeExports;
    if (!se->SeLocalSystemSid || !se->SeAliasAdminsSid)
        return FALSE;

    ShmZeroMem(pSd, sizeof(SECURITY_DESCRIPTOR));
    ShmZeroMem(pAclBuf, aclBytes);

    if (!NT_SUCCESS(uv->Func.RtlCreateSecurityDescriptor(pSd, SECURITY_DESCRIPTOR_REVISION)))
        return FALSE;

    PACL pAcl = (PACL)pAclBuf;
    if (!NT_SUCCESS(uv->Func.RtlCreateAcl(pAcl, aclBytes, ACL_REVISION)))
        return FALSE;

    if (!NT_SUCCESS(uv->Func.RtlAddAccessAllowedAce(pAcl, ACL_REVISION, GENERIC_ALL, se->SeLocalSystemSid)))
        return FALSE;

    if (!NT_SUCCESS(uv->Func.RtlAddAccessAllowedAce(pAcl, ACL_REVISION, GENERIC_ALL, se->SeAliasAdminsSid)))
        return FALSE;

    if (!NT_SUCCESS(uv->Func.RtlSetDaclSecurityDescriptor(pSd, TRUE, pAcl, FALSE)))
        return FALSE;

    return TRUE;
}

static ULONG64 ResolveChannelTargetCr3(MK_SHM_CHANNEL *ch, ULONG64 pid, ULONG64 reqCr3, PULONG64 pOutBase)
{
    if (pOutBase)
        *pOutBase = 0;

    if (reqCr3 != 0)
    {
        if (pid != 0 && ch->CachedTargetPid == pid && ch->CachedTargetProc && g_pGlobalUserVar &&
            g_pGlobalUserVar->Func.PsGetProcessExitStatus)
        {
            if (g_pGlobalUserVar->Func.PsGetProcessExitStatus(ch->CachedTargetProc) != STATUS_PENDING)
            {
                LeechCoreEngine::InvalidateCr3Cache(reqCr3);
                return 0;
            }
        }
        return reqCr3;
    }

    if (!pid)
        return 0;

    ULONG64 cr3 = 0;
    DriverMain::ResolveTargetProcessInfo(pid, &cr3, pOutBase);
    return cr3;
}

static VOID UpdateChannelCachedProcess(MK_SHM_CHANNEL *ch, ULONG64 pid)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !uv->Func.PsLookupProcessByProcessId || !uv->Func.ObfDereferenceObject)
        return;
    if (pid == 0 || ch->CachedTargetPid == pid)
        return;

    if (ch->CachedTargetProc)
    {
        uv->Func.ObfDereferenceObject(ch->CachedTargetProc);
        ch->CachedTargetProc = NULL;
    }
    ch->CachedTargetPid = 0;

    PEPROCESS pProc = NULL;
    if (NT_SUCCESS(uv->Func.PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &pProc)) && pProc)
    {
        ch->CachedTargetProc = pProc;
        ch->CachedTargetPid = pid;
    }
}

static VOID NTAPI TopmostApcKernel(
    _In_ PKAPC Apc,
    _Inout_ PVOID *NormalRoutine,
    _Inout_ PVOID *NormalContext,
    _Inout_ PVOID *SystemArgument1,
    _Inout_ PVOID *SystemArgument2)
{
    UNREFERENCED_PARAMETER(Apc);
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
}

static VOID FinishTopmostApc(_Inout_ MK_TOPMOST_APC_CTX *ctx, _In_ NTSTATUS st)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    ctx->Status = st;
    if (ctx->TargetThread && uv && uv->Func.ObfDereferenceObject)
    {
        PETHREAD th = ctx->TargetThread;
        ctx->TargetThread = NULL;
        uv->Func.ObfDereferenceObject(th);
    }
    _ReadWriteBarrier();
    _InterlockedExchange(&ctx->Done, 1);
    if (uv && uv->Func.KeSetEvent)
        uv->Func.KeSetEvent(&ctx->DoneEvt, IO_NO_INCREMENT, FALSE);
    _InterlockedExchange(&s_TopmostBusy, 0);
}

static VOID NTAPI TopmostApcRundown(_In_ PKAPC Apc)
{
    MK_TOPMOST_APC_CTX *ctx = CONTAINING_RECORD(Apc, MK_TOPMOST_APC_CTX, Apc);
    FinishTopmostApc(ctx, STATUS_THREAD_IS_TERMINATING);
}

static VOID NTAPI TopmostApcNormal(
    _In_opt_ PVOID NormalContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2)
{
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);
    MK_TOPMOST_APC_CTX *ctx = (MK_TOPMOST_APC_CTX *)NormalContext;
    if (!ctx)
        return;
    NTSTATUS st = KeyboardInput::SetWindowTopmost(&ctx->Req);
    FinishTopmostApc(ctx, st);
}

static NTSTATUS ExecuteWindowTopmostViaCallerApc(_In_ MK_SHM_CHANNEL *ch, _In_ const MK_SET_WINDOW_TOPMOST_REQ *pReq)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!ch || !ch->OwnerProc || !pReq || pReq->hWnd == 0 || pReq->CallerTid == 0)
        return STATUS_INVALID_PARAMETER;
    if (!uv || !uv->Func.PsLookupThreadByThreadId || !uv->Func.IoThreadToProcess ||
        !uv->Func.PsGetThreadWin32Thread || !uv->Func.KeInitializeApc || !uv->Func.KeInsertQueueApc ||
        !uv->Func.KeInitializeEvent || !uv->Func.KeWaitForMultipleObjects || !uv->Func.ObfDereferenceObject)
    {
        return STATUS_NOT_SUPPORTED;
    }

    if (_InterlockedCompareExchange(&s_TopmostBusy, 1, 0) != 0)
        return STATUS_DEVICE_BUSY;

    PETHREAD pCallerThread = NULL;
    NTSTATUS st = uv->Func.PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)pReq->CallerTid, &pCallerThread);
    if (!NT_SUCCESS(st) || !pCallerThread)
    {
        _InterlockedExchange(&s_TopmostBusy, 0);
        return NT_SUCCESS(st) ? STATUS_INVALID_THREAD : st;
    }

    if (uv->Func.IoThreadToProcess(pCallerThread) != ch->OwnerProc ||
        uv->Func.PsGetThreadWin32Thread(pCallerThread) == NULL)
    {
        uv->Func.ObfDereferenceObject(pCallerThread);
        _InterlockedExchange(&s_TopmostBusy, 0);
        return STATUS_INVALID_THREAD;
    }

    ShmZeroMem(&s_TopmostCtx, sizeof(s_TopmostCtx));
    s_TopmostCtx.TargetThread = pCallerThread;
    s_TopmostCtx.Req = *pReq;
    s_TopmostCtx.Status = STATUS_PENDING;
    s_TopmostCtx.Done = 0;
    uv->Func.KeInitializeEvent(&s_TopmostCtx.DoneEvt, NotificationEvent, FALSE);
    uv->Func.KeInitializeApc(&s_TopmostCtx.Apc, (PKTHREAD)pCallerThread, 0,
                             (PVOID)TopmostApcKernel, (PVOID)TopmostApcRundown, (PVOID)TopmostApcNormal,
                             KernelMode, &s_TopmostCtx);

    if (!uv->Func.KeInsertQueueApc(&s_TopmostCtx.Apc, NULL, NULL, IO_NO_INCREMENT))
    {
        s_TopmostCtx.TargetThread = NULL;
        uv->Func.ObfDereferenceObject(pCallerThread);
        _InterlockedExchange(&s_TopmostBusy, 0);
        return STATUS_UNSUCCESSFUL;
    }

    PVOID objs[2] = {&s_LaneStopEvent, &s_TopmostCtx.DoneEvt};
    LARGE_INTEGER timeout = {};
    timeout.QuadPart = -10000LL * 3000LL;
    uv->Func.KeWaitForMultipleObjects(2, objs, WaitAny, Executive, KernelMode, FALSE, &timeout, NULL);

    if (_InterlockedCompareExchange(&s_TopmostCtx.Done, 1, 1) == 1)
    {
        NTSTATUS res = s_TopmostCtx.Status;
        for (ULONG k = 0; k < 2000 && _InterlockedCompareExchange(&s_TopmostBusy, 0, 0) != 0; k++)
            _mm_pause();
        return res;
    }

    return (_InterlockedCompareExchange(&s_LaneStopFlag, 0, 0) != 0) ? STATUS_CANCELLED : STATUS_TIMEOUT;
}

static VOID FillPoisonNoise(_Out_writes_bytes_all_(len) PUCHAR dst, _In_ ULONG len, _In_ ULONG64 seed)
{
    if (!dst || len == 0)
        return;
    ULONG64 state = seed ? seed : 0x9E3779B97F4A7C15ULL;
    for (ULONG i = 0; i < len; i++)
    {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        dst[i] = (UCHAR)((state * 0x2545F4914F6CDD1DULL) >> 56);
    }
}

static VOID ExecuteLaneRequest(MK_SHM_CHANNEL *ch, ULONG laneIdx)
{
    if (!ch || !ch->KernelVa || laneIdx >= ch->LaneCount)
        return;

    const MK_SHM_LANE_DESC desc = ch->Lanes[laneIdx];
    PUCHAR laneBase = ch->KernelVa + desc.LaneOffset;
    MK_SHM_LANE_CTRL *ctrl = (MK_SHM_LANE_CTRL *)laneBase;
    PUCHAR dataBase = laneBase + desc.DataOffset;
    const ULONG dataCap = desc.DataBytes;

    ULONG64 reqSeq = ReadVolatileU64(&ctrl->Req.ReqSeq);
    if (reqSeq == 0 || reqSeq == ctrl->Rsp.AckSeq)
        return;

    MK_SHM_LANE_REQ localReq = {};
    ShmCopyMem(&localReq, (const VOID *)&ctrl->Req, sizeof(localReq));
    MemoryBarrier();

    ULONG64 t0 = QueryNow100ns();
    NTSTATUS status = STATUS_SUCCESS;
    ULONG outBytes = 0;
    ULONG64 val0 = 0;
    ULONG64 val1 = 0;
    const BOOLEAN bypassCache = (localReq.Flags & MK_SHM_FLAG_BYPASS_CACHE) != 0;
    const ULONG64 authPoison = Auth::GetSilentPoisonMask(ch->OwnerPid, ch->Cookie);

    switch (localReq.Op)
    {
    case MK_SHM_OP_NOP:
        status = STATUS_SUCCESS;
        break;

    case MK_SHM_OP_QUERY_CR3:
    {
        ULONG64 newCr3 = 0;
        ULONG64 newBase = 0;
        DriverMain::ResolveTargetProcessInfo(localReq.Pid, &newCr3, &newBase);
        if (newCr3 != 0)
        {
            if (authPoison == 0ULL)
            {
                if (localReq.Cr3 != 0 && localReq.Cr3 != newCr3)
                    LeechCoreEngine::InvalidateCr3Cache(localReq.Cr3);
                if (laneIdx == 2U)
                    UpdateChannelCachedProcess(ch, localReq.Pid);
            }
            val0 = newCr3 ^ (authPoison & ~0xFFFULL);
            val1 = newBase;
            status = STATUS_SUCCESS;
        }
        else
        {
            status = STATUS_NOT_FOUND;
        }
        break;
    }

    case MK_SHM_OP_READ_VIRT:
    {
        if (localReq.Size == 0 || localReq.Size > dataCap || localReq.Va < 0x10000ULL)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if (authPoison != 0ULL)
        {
            FillPoisonNoise(dataBase, localReq.Size, authPoison ^ localReq.Va ^ reqSeq);
            outBytes = localReq.Size;
            status = STATUS_SUCCESS;
            break;
        }
        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if (LeechCoreEngine::ReadVirtualMemoryEx(cr3, localReq.Va, dataBase, localReq.Size, bypassCache))
        {
            outBytes = localReq.Size;
            status = STATUS_SUCCESS;
        }
        else
        {
            status = STATUS_UNSUCCESSFUL;
        }
        break;
    }

    case MK_SHM_OP_WRITE_VIRT:
    {
        if (localReq.Size == 0 || localReq.Size > dataCap || localReq.Va < 0x10000ULL)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if (authPoison != 0ULL)
        {
            status = STATUS_SUCCESS;
            break;
        }
        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if (LeechCoreEngine::WriteVirtualMemory(cr3, localReq.Va, dataBase, localReq.Size))
        {
            status = STATUS_SUCCESS;
        }
        else
        {
            status = STATUS_UNSUCCESSFUL;
        }
        break;
    }

    case MK_SHM_OP_READ_BATCH:
    {
        const ULONG count = localReq.Size;
        if (count == 0 || count > MK_SHM_MAX_BATCH_ITEMS)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        const ULONG itemsBytes = AlignUp8(count * (ULONG)sizeof(MK_SHM_BATCH_ITEM));
        const ULONG okBytes = count * (ULONG)sizeof(ULONG);
        if (itemsBytes >= dataCap || okBytes > dataCap - itemsBytes)
        {
            status = STATUS_BUFFER_OVERFLOW;
            break;
        }

        ULONG64 cr3 = (authPoison == 0ULL) ? ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL) : 1ULL;
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        ULONG *okArr = (ULONG *)(dataBase + itemsBytes);
        PUCHAR outCur = dataBase + itemsBytes + okBytes;
        ULONG outRemain = dataCap - itemsBytes - okBytes;
        ULONG totalOut = 0;

        for (ULONG baseIdx = 0; baseIdx < count; baseIdx += 64U)
        {
            MK_SHM_BATCH_ITEM items[64];
            ULONG chunk = (count - baseIdx < 64U) ? (count - baseIdx) : 64U;
            ShmCopyMem(items, dataBase + baseIdx * (ULONG)sizeof(MK_SHM_BATCH_ITEM),
                       chunk * (SIZE_T)sizeof(MK_SHM_BATCH_ITEM));

            for (ULONG i = 0; i < chunk; i++)
            {
                const ULONG sz = items[i].Size;
                const ULONG64 va = items[i].Va;
                if (sz == 0 || sz > 4096U || sz > outRemain)
                {
                    status = STATUS_BUFFER_OVERFLOW;
                    break;
                }
                if (authPoison != 0ULL)
                {
                    okArr[baseIdx + i] = 1U;
                    FillPoisonNoise(outCur, sz, authPoison ^ va ^ (ULONG64)(baseIdx + i));
                }
                else if (va >= 0x10000ULL &&
                         LeechCoreEngine::ReadVirtualMemoryEx(cr3, va, outCur, sz, bypassCache))
                {
                    okArr[baseIdx + i] = 1U;
                }
                else
                {
                    okArr[baseIdx + i] = 0U;
                    ShmZeroMem(outCur, sz);
                }
                outCur += sz;
                outRemain -= sz;
                totalOut += sz;
            }
            if (!NT_SUCCESS(status))
                break;
        }

        if (NT_SUCCESS(status))
        {
            outBytes = itemsBytes + okBytes + totalOut;
            val0 = count;
        }
        break;
    }

    case MK_SHM_OP_WALK_LIST_READ:
    {
        MK_SHM_WALK_LIST_DESC walkDesc = {};
        ShmCopyMem(&walkDesc, localReq.Inline, sizeof(walkDesc));

        const ULONG maxNodes = (localReq.Size > 0 && localReq.Size <= MK_SHM_MAX_WALK_NODES)
                                   ? localReq.Size
                                   : MK_SHM_MAX_WALK_NODES;
        if (walkDesc.NodeReadSize < 8U || walkDesc.NodeReadSize > 256U ||
            walkDesc.NextFieldOff + 8U > walkDesc.NodeReadSize ||
            walkDesc.ObjFieldOff + 8U > walkDesc.NodeReadSize ||
            walkDesc.ObjReadSize > 1024U)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        if (authPoison != 0ULL)
        {
            val0 = 0;
            outBytes = 0;
            status = STATUS_SUCCESS;
            break;
        }

        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3 || localReq.Va < 0x10000ULL)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        const ULONG nodeAligned = AlignUp8(walkDesc.NodeReadSize);
        const ULONG objAligned = AlignUp8(walkDesc.ObjReadSize);
        const ULONG entryStride = (ULONG)sizeof(MK_SHM_WALK_ENTRY_HDR) + nodeAligned + objAligned;

        PUCHAR outCur = dataBase;
        ULONG outRemain = dataCap;
        ULONG nodeCount = 0;
        ULONG64 curNode = localReq.Va;

        while (curNode >= 0x10000ULL && nodeCount < maxNodes && outRemain >= entryStride)
        {
            MK_SHM_WALK_ENTRY_HDR *hdr = (MK_SHM_WALK_ENTRY_HDR *)outCur;
            PUCHAR nodeOut = outCur + sizeof(MK_SHM_WALK_ENTRY_HDR);
            PUCHAR objOut = nodeOut + nodeAligned;

            UCHAR localNode[256];
            ULONG64 readAddr = (ULONG64)((LONGLONG)curNode + (LONGLONG)walkDesc.NodeReadOff);
            if (readAddr < 0x10000ULL ||
                !LeechCoreEngine::ReadVirtualMemoryEx(cr3, readAddr, localNode, walkDesc.NodeReadSize, bypassCache))
            {
                break;
            }

            ULONG64 nextRaw = *(const ULONG64 *)(localNode + walkDesc.NextFieldOff);
            ULONG64 objPtr = *(const ULONG64 *)(localNode + walkDesc.ObjFieldOff);

            hdr->NodeVa = curNode;
            hdr->NextRaw = nextRaw;
            hdr->ObjPtr = objPtr;
            hdr->NodeOk = 1U;
            hdr->ObjOk = 0U;
            ShmCopyMem(nodeOut, localNode, walkDesc.NodeReadSize);

            if (walkDesc.ObjReadSize > 0 && objPtr >= 0x10000ULL)
            {
                ULONG64 objReadAddr = (ULONG64)((LONGLONG)objPtr + (LONGLONG)walkDesc.ObjReadOff);
                if (objReadAddr >= 0x10000ULL &&
                    LeechCoreEngine::ReadVirtualMemoryEx(cr3, objReadAddr, objOut, walkDesc.ObjReadSize, bypassCache))
                {
                    hdr->ObjOk = 1U;
                }
                else
                {
                    ShmZeroMem(objOut, walkDesc.ObjReadSize);
                }
            }

            outCur += entryStride;
            outRemain -= entryStride;
            nodeCount++;

            if (nextRaw < 0x10000ULL)
                break;
            ULONG64 nextNode = (ULONG64)((LONGLONG)nextRaw + (LONGLONG)walkDesc.NextAddend);
            if (nextNode == curNode || nextNode < 0x10000ULL)
                break;
            curNode = nextNode;
        }

        val0 = nodeCount;
        outBytes = (ULONG)(outCur - dataBase);
        status = STATUS_SUCCESS;
        break;
    }

    case MK_SHM_OP_READ_CHAIN_BATCH:
    {
        const ULONG count = localReq.Size;
        if (count == 0 || count > MK_SHM_MAX_CHAIN_ITEMS)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        const ULONG itemsBytes = AlignUp8(count * (ULONG)sizeof(MK_SHM_CHAIN_ITEM));
        const ULONG okBytes = count * (ULONG)sizeof(ULONG);
        if (itemsBytes >= dataCap || okBytes > dataCap - itemsBytes)
        {
            status = STATUS_BUFFER_OVERFLOW;
            break;
        }

        ULONG64 cr3 = (authPoison == 0ULL) ? ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL) : 1ULL;
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }

        ULONG *okArr = (ULONG *)(dataBase + itemsBytes);
        PUCHAR outCur = dataBase + itemsBytes + okBytes;
        ULONG outRemain = dataCap - itemsBytes - okBytes;
        ULONG totalOut = 0;

        for (ULONG baseIdx = 0; baseIdx < count; baseIdx += 32U)
        {
            MK_SHM_CHAIN_ITEM items[32];
            ULONG chunk = (count - baseIdx < 32U) ? (count - baseIdx) : 32U;
            ShmCopyMem(items, dataBase + baseIdx * (ULONG)sizeof(MK_SHM_CHAIN_ITEM),
                       chunk * (SIZE_T)sizeof(MK_SHM_CHAIN_ITEM));

            for (ULONG i = 0; i < chunk; i++)
            {
                const USHORT depth = items[i].Depth;
                const USHORT sz = items[i].ReadSize;
                if (depth == 0 || depth > 4 || sz == 0 || sz > 4096U)
                {
                    status = STATUS_INVALID_PARAMETER;
                    break;
                }
                if (sz > outRemain)
                {
                    status = STATUS_BUFFER_OVERFLOW;
                    break;
                }

                if (authPoison != 0ULL)
                {
                    okArr[baseIdx + i] = 1U;
                    FillPoisonNoise(outCur, sz, authPoison ^ items[i].BaseVa ^ (ULONG64)(baseIdx + i));
                    outCur += sz;
                    outRemain -= sz;
                    totalOut += sz;
                    continue;
                }

                ULONG64 ptr = items[i].BaseVa;
                BOOLEAN stepOk = (ptr >= 0x10000ULL);
                for (USHORT d = 0; stepOk && (d + 1U) < depth; d++)
                {
                    ULONG64 addr = (ULONG64)((LONGLONG)ptr + (LONGLONG)items[i].Offsets[d]);
                    ULONG64 nextPtr = 0;
                    if (addr < 0x10000ULL ||
                        !LeechCoreEngine::ReadVirtualMemoryEx(cr3, addr, &nextPtr, sizeof(nextPtr), bypassCache) ||
                        nextPtr < 0x10000ULL)
                    {
                        stepOk = FALSE;
                        break;
                    }
                    ptr = nextPtr;
                }

                if (stepOk)
                {
                    ULONG64 finalAddr = (ULONG64)((LONGLONG)ptr + (LONGLONG)items[i].Offsets[depth - 1U]);
                    if (finalAddr < 0x10000ULL ||
                        !LeechCoreEngine::ReadVirtualMemoryEx(cr3, finalAddr, outCur, sz, bypassCache))
                    {
                        stepOk = FALSE;
                    }
                }

                if (stepOk)
                {
                    okArr[baseIdx + i] = 1U;
                }
                else
                {
                    okArr[baseIdx + i] = 0U;
                    ShmZeroMem(outCur, sz);
                }
                outCur += sz;
                outRemain -= sz;
                totalOut += sz;
            }
            if (!NT_SUCCESS(status))
                break;
        }

        if (NT_SUCCESS(status))
        {
            outBytes = itemsBytes + okBytes + totalOut;
            val0 = count;
        }
        break;
    }

    case MK_SHM_OP_SEND_KEY_NOWAIT:
    {
        MK_KEY_INPUT_REQ kreq = {};
        ShmCopyMem(&kreq, localReq.Inline, sizeof(kreq));
        status = (authPoison == 0ULL) ? KeyboardInput::SendKey(&kreq) : STATUS_SUCCESS;
        break;
    }

    case MK_SHM_OP_SEND_MOUSE_NOWAIT:
    {
        MK_MOUSE_INPUT_REQ mreq = {};
        ShmCopyMem(&mreq, localReq.Inline, sizeof(mreq));
        status = (authPoison == 0ULL) ? KeyboardInput::SendMouse(&mreq) : STATUS_SUCCESS;
        break;
    }

    case MK_SHM_OP_EXEC_VM:
    {
        const ULONG cnt = localReq.Size;
        if (cnt == 0 || cnt > MK_SHM_MAX_VM_INSTRS || (cnt * sizeof(VM_INSTRUCTION)) > dataCap)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if (authPoison != 0ULL)
        {
            val0 = 0;
            val1 = 0;
            status = STATUS_SUCCESS;
            break;
        }
        ULONG64 cr3 = ResolveChannelTargetCr3(ch, localReq.Pid, localReq.Cr3, NULL);
        if (!cr3)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        VM_INSTRUCTION localCode[MK_SHM_MAX_VM_INSTRS];
        ShmCopyMem(localCode, dataBase, cnt * sizeof(VM_INSTRUCTION));
        ULONG64 vmRes = 0;
        ULONG vmErr = 0;
        if (LeechCoreEngine::ExecBytecode(cr3, localCode, cnt, &vmRes, &vmErr))
        {
            val0 = vmRes;
            val1 = vmErr;
            status = STATUS_SUCCESS;
        }
        else
        {
            val0 = vmRes;
            val1 = vmErr;
            status = STATUS_UNSUCCESSFUL;
        }
        break;
    }

    case MK_SHM_OP_AUTH_HEARTBEAT:
    {
        MK_SHM_AUTH_HEARTBEAT_REQ hbReq = {};
        ShmCopyMem(&hbReq, localReq.Inline, sizeof(hbReq));
        MK_U64 drvCh = 0;
        MK_U64 drvRsp = 0;
        MK_U32 authFlags = 0;
        status = Auth::HandleShmHeartbeat(ch->OwnerPid, &hbReq, &drvCh, &drvRsp, &authFlags);
        val0 = drvCh;
        val1 = drvRsp;
        outBytes = authFlags;
        break;
    }

    case MK_SHM_OP_CLOSE_INPUT_DEVICE:
        status = KeyboardInput::CloseDevice();
        break;

    case MK_SHM_OP_SET_WINDOW_TOPMOST:
    {
        MK_SET_WINDOW_TOPMOST_REQ treq = {};
        ShmCopyMem(&treq, localReq.Inline, sizeof(treq));
        status = (authPoison == 0ULL) ? ExecuteWindowTopmostViaCallerApc(ch, &treq) : STATUS_SUCCESS;
        break;
    }

    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    ULONG64 dt100ns = QueryNow100ns() - t0;
    ctrl->Rsp.Status = (MK_I32)status;
    ctrl->Rsp.OutBytes = outBytes;
    ctrl->Rsp.Val0 = val0;
    ctrl->Rsp.Val1 = val1;
    ctrl->Rsp.ProcUs = dt100ns / 10ULL;
    MemoryBarrier();
    ctrl->Rsp.AckSeq = reqSeq;
    MemoryBarrier();

    if (((ctrl->WaiterState != 0) || (localReq.Flags & MK_SHM_FLAG_NEED_DONE_EVT)) && ch->pDoneEvents[laneIdx] &&
        g_pGlobalUserVar && g_pGlobalUserVar->Func.KeSetEvent)
    {
        g_pGlobalUserVar->Func.KeSetEvent(ch->pDoneEvents[laneIdx], IO_NO_INCREMENT, FALSE);
    }
}

static VOID DestroyChannelResources(MK_SHM_CHANNEL *ch)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!ch || !uv)
        return;

    if (ch->KernelVa && ch->pMdl && uv->Func.MmUnmapLockedPages)
    {
        uv->Func.MmUnmapLockedPages(ch->KernelVa, ch->pMdl);
        ch->KernelVa = NULL;
    }
    if (ch->pMdl)
    {
        if (uv->Func.MmUnlockPages)
            uv->Func.MmUnlockPages(ch->pMdl);
        if (uv->Func.IoFreeMdl)
            uv->Func.IoFreeMdl(ch->pMdl);
        ch->pMdl = NULL;
    }
    if (uv->Func.ObfDereferenceObject)
    {
        for (ULONG i = 0; i < MK_SHM_LANE_COUNT; i++)
        {
            if (ch->pWakeEvents[i])
            {
                uv->Func.ObfDereferenceObject(ch->pWakeEvents[i]);
                ch->pWakeEvents[i] = NULL;
            }
            if (ch->pDoneEvents[i])
            {
                uv->Func.ObfDereferenceObject(ch->pDoneEvents[i]);
                ch->pDoneEvents[i] = NULL;
            }
        }
        if (ch->CachedTargetProc)
        {
            uv->Func.ObfDereferenceObject(ch->CachedTargetProc);
            ch->CachedTargetProc = NULL;
        }
        if (ch->OwnerProc)
        {
            uv->Func.ObfDereferenceObject(ch->OwnerProc);
            ch->OwnerProc = NULL;
        }
    }

    ShmZeroMem(ch->Lanes, sizeof(ch->Lanes));
    ch->Cookie = 0;
    ch->OwnerPid = 0;
    ch->TotalBytes = 0;
    ch->LaneCount = 0;
    ch->CachedTargetPid = 0;
    _InterlockedExchange(&ch->ActiveState, SHM_CH_FREE);
}

static VOID LaneWorkerThreadRoutine(PVOID Context)
{
    const ULONG laneIdx = (ULONG)(ULONG_PTR)Context;
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    MK_SHM_CHANNEL *ch = &s_Channel;

    if (laneIdx >= ch->LaneCount || !ch->KernelVa || !ch->pWakeEvents[laneIdx])
    {
        if (s_pfnPsTerminateSystemThread)
            s_pfnPsTerminateSystemThread(STATUS_SUCCESS);
        return;
    }

    MK_SHM_GLOBAL_HEADER *hdr = (MK_SHM_GLOBAL_HEADER *)ch->KernelVa;
    MK_SHM_LANE_CTRL *ctrl = (MK_SHM_LANE_CTRL *)(ch->KernelVa + ch->Lanes[laneIdx].LaneOffset);
    PKEVENT wakeEvt = ch->pWakeEvents[laneIdx];

    ULONG64 lastWork100ns = QueryNow100ns();
    while (_InterlockedCompareExchange(&s_LaneStopFlag, 0, 0) == 0 &&
           _InterlockedCompareExchange(&ch->ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) == SHM_CH_ACTIVE)
    {
        _InterlockedExchange((volatile LONG *)&ctrl->WorkerState, MK_SHM_WORKER_RUNNING);

        BOOLEAN didWork = FALSE;
        if (ReadVolatileU64(&ctrl->Req.ReqSeq) != ctrl->Rsp.AckSeq)
        {
            BOOLEAN lastBurst = (ctrl->Req.Flags & MK_SHM_FLAG_LAST_IN_BURST) != 0;
            ExecuteLaneRequest(ch, laneIdx);
            didWork = TRUE;
            lastWork100ns = lastBurst ? 0ULL : QueryNow100ns();
            continue;
        }

        ULONG spinUs = hdr->SpinBudgetUs;
        if (spinUs > 1000U)
            spinUs = 1000U;
        if (!didWork && spinUs > 0 && lastWork100ns != 0 &&
            (QueryNow100ns() - lastWork100ns) < ((ULONG64)spinUs * 10ULL))
        {
            _mm_pause();
            continue;
        }

        _InterlockedExchange((volatile LONG *)&ctrl->WorkerState, MK_SHM_WORKER_SLEEPING);
        _ReadWriteBarrier();
        if (ReadVolatileU64(&ctrl->Req.ReqSeq) != ctrl->Rsp.AckSeq)
        {
            _InterlockedExchange((volatile LONG *)&ctrl->WorkerState, MK_SHM_WORKER_RUNNING);
            continue;
        }

        if (uv && uv->Func.KeWaitForMultipleObjects)
        {
            PVOID objs[2] = {&s_LaneStopEvent, wakeEvt};
            LARGE_INTEGER waitTimeout = {};
            waitTimeout.QuadPart = -10000LL * 200LL;
            uv->Func.KeWaitForMultipleObjects(2, objs, WaitAny, Executive, KernelMode, FALSE, &waitTimeout, NULL);
        }
        else
        {
            ShmDelayMs(1);
        }
        lastWork100ns = QueryNow100ns();
    }

    _InterlockedExchange((volatile LONG *)&ctrl->WorkerState, MK_SHM_WORKER_STOPPED);
    if (s_pfnPsTerminateSystemThread)
        s_pfnPsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID StopAndDestroyActiveChannel(VOID)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    MK_SHM_CHANNEL *ch = &s_Channel;

    if (ch->KernelVa)
    {
        MK_SHM_GLOBAL_HEADER *hdr = (MK_SHM_GLOBAL_HEADER *)ch->KernelVa;
        _InterlockedExchange((volatile LONG *)&hdr->DriverState, MK_DRV_STATE_STOPPED);
    }

    KeyboardInput::AbortPendingWaits();
    _InterlockedExchange(&s_LaneStopFlag, 1);
    _InterlockedCompareExchange(&ch->ActiveState, SHM_CH_CLOSING, SHM_CH_ACTIVE);

    if (uv && uv->Func.KeSetEvent)
    {
        if (s_ActiveLaneThreadCount > 0 && s_LaneStopEvent.Header.WaitListHead.Flink)
            uv->Func.KeSetEvent(&s_LaneStopEvent, IO_NO_INCREMENT, FALSE);
        for (ULONG l = 0; l < MK_SHM_LANE_COUNT; l++)
        {
            if (ch->pWakeEvents[l])
                uv->Func.KeSetEvent(ch->pWakeEvents[l], IO_NO_INCREMENT, FALSE);
        }
    }

    for (ULONG l = 0; l < s_ActiveLaneThreadCount && l < MK_SHM_LANE_COUNT; l++)
    {
        if (s_LaneThreadObjs[l])
        {
            if (uv && uv->Func.KeWaitForSingleObject)
                uv->Func.KeWaitForSingleObject(s_LaneThreadObjs[l], Executive, KernelMode, FALSE, NULL);
            if (uv && uv->Func.ObfDereferenceObject)
                uv->Func.ObfDereferenceObject(s_LaneThreadObjs[l]);
            s_LaneThreadObjs[l] = NULL;
        }
    }
    s_ActiveLaneThreadCount = 0;

    if (ch->ActiveState != SHM_CH_FREE)
    {
        DestroyChannelResources(ch);
    }
}

static NTSTATUS StartLaneWorkers(_In_ MK_SHM_CHANNEL *ch)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !uv->Func.PsCreateSystemThread || !uv->Func.KeInitializeEvent ||
        !uv->Func.ObReferenceObjectByHandle || !uv->Func.ZwClose || !uv->Func.pPsThreadType)
        return STATUS_NOT_SUPPORTED;

    _InterlockedExchange(&s_LaneStopFlag, 0);
    uv->Func.KeInitializeEvent(&s_LaneStopEvent, NotificationEvent, FALSE);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);

    s_ActiveLaneThreadCount = 0;
    for (ULONG l = 0; l < ch->LaneCount; l++)
    {
        HANDLE hThread = NULL;
        NTSTATUS st = uv->Func.PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, &oa, NULL, NULL,
                                                    LaneWorkerThreadRoutine, (PVOID)(ULONG_PTR)l);
        if (!NT_SUCCESS(st) || !hThread)
        {
            StopAndDestroyActiveChannel();
            return st;
        }
        PVOID pThread = NULL;
        if (NT_SUCCESS(uv->Func.ObReferenceObjectByHandle(hThread, SYNCHRONIZE, *uv->Func.pPsThreadType, KernelMode,
                                                          &pThread, NULL)))
        {
            s_LaneThreadObjs[l] = (PETHREAD)pThread;
        }
        uv->Func.ZwClose(hThread);
        s_ActiveLaneThreadCount = l + 1U;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS HandleMailboxConnect(
    _In_ ULONG clientPid,
    _In_ ULONG devToken,
    _In_ ULONG regFlags,
    _In_ ULONG64 shmAddress,
    _In_ ULONG shmTotalBytes,
    _In_ ULONG reqLaneCount,
    _In_reads_(MK_SHM_LANE_COUNT) const ULONG64 *wakeHandles,
    _In_reads_(MK_SHM_LANE_COUNT) const ULONG64 *doneHandles,
    _Out_ PULONG64 outCookie,
    _Out_ PULONG outLaneCount)
{
    *outCookie = 0;
    *outLaneCount = 0;
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    if (!uv || !uv->Func.PsLookupProcessByProcessId || !uv->Func.PsGetProcessExitStatus ||
        !uv->Func.KeStackAttachProcess || !uv->Func.KeUnstackDetachProcess ||
        !uv->Func.ProbeForWrite || !uv->Func.IoAllocateMdl || !uv->Func.MmProbeAndLockPages ||
        !uv->Func.MmMapLockedPagesSpecifyCache || !uv->Func.MmUnlockPages || !uv->Func.IoFreeMdl ||
        !uv->Func.ObReferenceObjectByHandle || !uv->Func.ObfDereferenceObject)
    {
        return STATUS_DEVICE_NOT_READY;
    }

    if (clientPid == 0 || reqLaneCount == 0 || reqLaneCount > MK_SHM_LANE_COUNT ||
        shmAddress < 0x10000ULL || (shmAddress & 0xFFFULL) != 0 ||
        shmTotalBytes < MK_SHM_MIN_TOTAL_BYTES || shmTotalBytes > MK_SHM_MAX_TOTAL_BYTES ||
        (shmTotalBytes & 0xFFFU) != 0 || shmAddress > (0x00007FFFFFFF0000ULL - shmTotalBytes))
    {
        return STATUS_INVALID_PARAMETER;
    }

    POBJECT_TYPE evtType = (s_pExEventObjectType && *s_pExEventObjectType) ? *s_pExEventObjectType : NULL;
    if (!evtType)
        return STATUS_DEVICE_NOT_READY;

    PEPROCESS pClientProc = NULL;
    NTSTATUS status = uv->Func.PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)clientPid, &pClientProc);
    if (!NT_SUCCESS(status) || !pClientProc)
        return STATUS_NOT_FOUND;

    if (uv->Func.PsGetProcessExitStatus(pClientProc) != STATUS_PENDING)
    {
        uv->Func.ObfDereferenceObject(pClientProc);
        return STATUS_PROCESS_IS_TERMINATING;
    }

    if (!Auth::ValidateDynamicToken(devToken, clientPid))
    {
        uv->Func.ObfDereferenceObject(pClientProc);
        return STATUS_ACCESS_DENIED;
    }

    DRV_BOOT_CONFIG_EX cfgEx = {};
    BOOLEAN hasBootCfg = FALSE;
    PMDL pMdl = NULL;
    PUCHAR kVa = NULL;
    BOOLEAN mdlLocked = FALSE;
    PKEVENT pWake[MK_SHM_LANE_COUNT] = {};
    PKEVENT pDone[MK_SHM_LANE_COUNT] = {};
    BOOLEAN evtOk = TRUE;

    KAPC_STATE apc = {};
    uv->Func.KeStackAttachProcess(pClientProc, &apc);

    PVOID pMatchedAnchor = NULL;
    NTSTATUS payloadSt = DrvSecurity::ScanAndDecryptUserPayload(devToken, &cfgEx, &pMatchedAnchor);
    if (NT_SUCCESS(payloadSt))
    {
        hasBootCfg = TRUE;
        if (pMatchedAnchor)
        {
            __try
            {
                RtlSecureZeroMemory(pMatchedAnchor, sizeof(DRV_USER_PAYLOAD_ANCHOR));
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
            }
        }
    }

#if ENABLE_AUTH
    if (!hasBootCfg)
    {
        uv->Func.KeUnstackDetachProcess(&apc);
        RtlSecureZeroMemory(&cfgEx, sizeof(cfgEx));
        uv->Func.ObfDereferenceObject(pClientProc);
        return STATUS_ACCESS_DENIED;
    }
#endif

    status = STATUS_SUCCESS;
    __try
    {
        uv->Func.ProbeForWrite((PVOID)(ULONG_PTR)shmAddress, shmTotalBytes, PAGE_SIZE);
        pMdl = uv->Func.IoAllocateMdl((PVOID)(ULONG_PTR)shmAddress, shmTotalBytes, FALSE, FALSE, NULL);
        if (!pMdl)
        {
            status = STATUS_INSUFFICIENT_RESOURCES;
        }
        else
        {
            uv->Func.MmProbeAndLockPages(pMdl, UserMode, IoModifyAccess);
            mdlLocked = TRUE;
            kVa = (PUCHAR)uv->Func.MmMapLockedPagesSpecifyCache(pMdl, KernelMode, MmCached, NULL, FALSE,
                                                                 NormalPagePriority | MdlMappingNoExecute);
            if (!kVa)
                status = STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        status = GetExceptionCode();
    }

    if (NT_SUCCESS(status))
    {
        for (ULONG l = 0; l < reqLaneCount; l++)
        {
            if (wakeHandles[l] == 0)
            {
                evtOk = FALSE;
                break;
            }
            PVOID objW = NULL;
            if (!NT_SUCCESS(uv->Func.ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)wakeHandles[l],
                                                               EVENT_MODIFY_STATE | SYNCHRONIZE, evtType, UserMode,
                                                               &objW, NULL)))
            {
                evtOk = FALSE;
                break;
            }
            pWake[l] = (PKEVENT)objW;

            if (doneHandles[l] != 0)
            {
                PVOID objD = NULL;
                if (!NT_SUCCESS(uv->Func.ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)doneHandles[l],
                                                                   EVENT_MODIFY_STATE | SYNCHRONIZE, evtType, UserMode,
                                                                   &objD, NULL)))
                {
                    evtOk = FALSE;
                    break;
                }
                pDone[l] = (PKEVENT)objD;
            }
        }
    }

    uv->Func.KeUnstackDetachProcess(&apc);

    if (!NT_SUCCESS(status) || !kVa || !evtOk)
    {
        if (kVa && pMdl && uv->Func.MmUnmapLockedPages)
            uv->Func.MmUnmapLockedPages(kVa, pMdl);
        if (mdlLocked && pMdl)
            uv->Func.MmUnlockPages(pMdl);
        if (pMdl)
            uv->Func.IoFreeMdl(pMdl);
        for (ULONG l = 0; l < MK_SHM_LANE_COUNT; l++)
        {
            if (pWake[l]) uv->Func.ObfDereferenceObject(pWake[l]);
            if (pDone[l]) uv->Func.ObfDereferenceObject(pDone[l]);
        }
        RtlSecureZeroMemory(&cfgEx, sizeof(cfgEx));
        uv->Func.ObfDereferenceObject(pClientProc);
        return NT_SUCCESS(status) ? STATUS_INVALID_HANDLE : status;
    }

    // 校验 Lane 布局是否满足传入总字节数
    MK_SHM_LANE_DESC tmpLanes[MK_SHM_LANE_COUNT] = {};
    const ULONG desiredData[MK_SHM_LANE_COUNT] = {
        MK_SHM_LANE0_DATA_BYTES,
        MK_SHM_LANE1_DATA_BYTES,
        MK_SHM_LANE2_DATA_BYTES,
        MK_SHM_LANE3_DATA_BYTES,
    };
    ULONG cursor = MK_SHM_PAGE_SIZE;
    ULONG builtLanes = 0;
    for (ULONG l = 0; l < reqLaneCount; l++)
    {
        ULONG rem = (shmTotalBytes > cursor) ? (shmTotalBytes - cursor) : 0;
        if (rem < MK_SHM_PAGE_SIZE * 2U)
            break;
        ULONG dBytes = desiredData[l];
        if (rem - MK_SHM_PAGE_SIZE < dBytes)
            dBytes = (rem - MK_SHM_PAGE_SIZE) & ~0xFFFU;
        if (dBytes < MK_SHM_PAGE_SIZE)
            break;

        tmpLanes[l].LaneOffset = cursor;
        tmpLanes[l].LaneBytes = MK_SHM_PAGE_SIZE + dBytes;
        tmpLanes[l].DataOffset = MK_SHM_PAGE_SIZE;
        tmpLanes[l].DataBytes = dBytes;
        cursor += tmpLanes[l].LaneBytes;
        builtLanes++;
    }

    if (builtLanes != reqLaneCount)
    {
        uv->Func.MmUnmapLockedPages(kVa, pMdl);
        uv->Func.MmUnlockPages(pMdl);
        uv->Func.IoFreeMdl(pMdl);
        for (ULONG l = 0; l < MK_SHM_LANE_COUNT; l++)
        {
            if (pWake[l]) uv->Func.ObfDereferenceObject(pWake[l]);
            if (pDone[l]) uv->Func.ObfDereferenceObject(pDone[l]);
        }
        RtlSecureZeroMemory(&cfgEx, sizeof(cfgEx));
        uv->Func.ObfDereferenceObject(pClientProc);
        return STATUS_BUFFER_TOO_SMALL;
    }

    // 全部就绪后，再安全停止旧通道/关闭旧输入设备/激活新 Session
    StopAndDestroyActiveChannel();
    KeyboardInput::CloseDevice();

    // 若仍有顶置 APC 尚未执行/退场，等待其完成，杜绝 DriverUnload 悬空代码页崩溃
    while (_InterlockedCompareExchange(&s_TopmostBusy, 0, 0) != 0)
        ShmDelayMs(1);
    Auth::Reset();

    ULONG64 seq = (ULONG64)_InterlockedIncrement64(&s_NextCookie);
    ULONG64 seed[4] = {seq, __rdtsc(), (ULONG64)clientPid, (ULONG64)(ULONG_PTR)pClientProc};
    ULONG64 cookie = Utils::SipHash24(g_SipHashKey, (const UCHAR *)seed, sizeof(seed));
    if (cookie == 0)
        cookie = seq;

#if ENABLE_AUTH
    if (!Auth::ActivatePrimarySession(clientPid, cookie, &cfgEx))
    {
        RtlSecureZeroMemory(&cfgEx, sizeof(cfgEx));
        uv->Func.MmUnmapLockedPages(kVa, pMdl);
        uv->Func.MmUnlockPages(pMdl);
        uv->Func.IoFreeMdl(pMdl);
        for (ULONG l = 0; l < MK_SHM_LANE_COUNT; l++)
        {
            if (pWake[l]) uv->Func.ObfDereferenceObject(pWake[l]);
            if (pDone[l]) uv->Func.ObfDereferenceObject(pDone[l]);
        }
        uv->Func.ObfDereferenceObject(pClientProc);
        return STATUS_ACCESS_DENIED;
    }
#else
    if (hasBootCfg)
        (VOID)Auth::ActivatePrimarySession(clientPid, cookie, &cfgEx);
#endif
    RtlSecureZeroMemory(&cfgEx, sizeof(cfgEx));

    ShmZeroMem(kVa, shmTotalBytes);
    MK_SHM_GLOBAL_HEADER *hdr = (MK_SHM_GLOBAL_HEADER *)kVa;
    hdr->Magic = MK_SHM_MAGIC;
    hdr->Version = MK_SHM_VERSION;
    hdr->TotalBytes = shmTotalBytes;
    hdr->LaneCount = builtLanes;
    hdr->SpinBudgetUs = 150U;
    hdr->RegFlags = regFlags;
    hdr->DriverState = MK_DRV_STATE_READY;
    hdr->DriverBootId = s_DriverBootId;
    for (ULONG l = 0; l < builtLanes; l++)
    {
        hdr->Lanes[l] = tmpLanes[l];
        MK_SHM_LANE_CTRL *lc = (MK_SHM_LANE_CTRL *)(kVa + tmpLanes[l].LaneOffset);
        lc->WorkerState = MK_SHM_WORKER_RUNNING;
        lc->WaiterState = 0;
    }

    s_Channel.Cookie = cookie;
    s_Channel.OwnerPid = clientPid;
    s_Channel.OwnerProc = pClientProc;
    s_Channel.pMdl = pMdl;
    s_Channel.KernelVa = kVa;
    s_Channel.TotalBytes = shmTotalBytes;
    s_Channel.LaneCount = builtLanes;
    for (ULONG l = 0; l < builtLanes; l++)
    {
        s_Channel.Lanes[l] = tmpLanes[l];
        s_Channel.pWakeEvents[l] = pWake[l];
        s_Channel.pDoneEvents[l] = pDone[l];
    }
    _InterlockedExchange(&s_Channel.ActiveState, SHM_CH_ACTIVE);

    status = StartLaneWorkers(&s_Channel);
    if (!NT_SUCCESS(status))
    {
        DestroyChannelResources(&s_Channel);
        Auth::Reset();
        return status;
    }

    *outCookie = cookie;
    *outLaneCount = builtLanes;
    return STATUS_SUCCESS;
}

static VOID CtrlWorkerThreadRoutine(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;
    MK_SHM_CTRL_MAILBOX *mb = s_pCtrlView;

    while (_InterlockedCompareExchange(&s_CtrlStopFlag, 0, 0) == 0 && mb != NULL)
    {
        // 自动回收异常退出的 R3 进程所残留的共享通道和输入目标
        if (_InterlockedCompareExchange(&s_Channel.ActiveState, SHM_CH_ACTIVE, SHM_CH_ACTIVE) == SHM_CH_ACTIVE &&
            s_Channel.OwnerProc && uv && uv->Func.PsGetProcessExitStatus)
        {
            if (uv->Func.PsGetProcessExitStatus(s_Channel.OwnerProc) != STATUS_PENDING)
            {
                StopAndDestroyActiveChannel();
                KeyboardInput::CloseDevice();
                Auth::Reset();
            }
        }

        ULONG64 seq = ReadVolatileU64(&mb->CmdSeq);
        if (seq != 0 && seq != mb->AckSeq)
        {
            const ULONG cmd = mb->Cmd;
            const ULONG clientPid = mb->ClientPid;
            const ULONG devToken = mb->DevToken;
            const ULONG regFlags = mb->RegFlags;
            const ULONG64 cookie = mb->ChannelCookie;
            const ULONG64 shmAddr = mb->ShmAddress;
            const ULONG shmBytes = mb->ShmTotalBytes;
            const ULONG laneCnt = mb->LaneCount;
            ULONG64 wakeH[MK_SHM_LANE_COUNT] = {};
            ULONG64 doneH[MK_SHM_LANE_COUNT] = {};
            for (ULONG l = 0; l < MK_SHM_LANE_COUNT; l++)
            {
                wakeH[l] = mb->WakeEventHandles[l];
                doneH[l] = mb->DoneEventHandles[l];
            }
            MemoryBarrier();

            NTSTATUS cmdSt = STATUS_INVALID_PARAMETER;
            ULONG64 outCookie = 0;
            ULONG outLanes = 0;

            if (cmd == MK_CTRL_CMD_PING)
            {
                cmdSt = STATUS_SUCCESS;
                outCookie = s_Channel.Cookie;
                outLanes = MK_SHM_LANE_COUNT;
            }
            else if (cmd == MK_CTRL_CMD_DISCONNECT)
            {
                BOOLEAN ownerDead = (s_Channel.OwnerProc && uv && uv->Func.PsGetProcessExitStatus &&
                                     uv->Func.PsGetProcessExitStatus(s_Channel.OwnerProc) != STATUS_PENDING);
                if (s_Channel.ActiveState == SHM_CH_FREE || cookie == s_Channel.Cookie || ownerDead)
                {
                    StopAndDestroyActiveChannel();
                    KeyboardInput::CloseDevice();
                    Auth::Reset();
                    cmdSt = STATUS_SUCCESS;
                }
                else
                {
                    cmdSt = STATUS_ACCESS_DENIED;
                }
            }
            else if (cmd == MK_CTRL_CMD_CONNECT)
            {
                cmdSt = HandleMailboxConnect(clientPid, devToken, regFlags, shmAddr, shmBytes, laneCnt,
                                             wakeH, doneH, &outCookie, &outLanes);
            }

            mb->Status = (MK_I32)cmdSt;
            mb->OutCookie = outCookie;
            mb->OutLaneCount = outLanes;
            mb->MaxBatchItems = MK_SHM_MAX_BATCH_ITEMS;
            MemoryBarrier();
            mb->AckSeq = seq;
            MemoryBarrier();

            if (s_pCtrlAckEvent && uv && uv->Func.KeSetEvent)
                uv->Func.KeSetEvent(s_pCtrlAckEvent, IO_NO_INCREMENT, FALSE);
            continue;
        }

        if (uv && uv->Func.KeWaitForMultipleObjects && s_pCtrlReqEvent)
        {
            PVOID objs[2] = {&s_CtrlStopEvent, s_pCtrlReqEvent};
            LARGE_INTEGER waitTimeout = {};
            waitTimeout.QuadPart = -10000LL * 500LL;
            uv->Func.KeWaitForMultipleObjects(2, objs, WaitAny, Executive, KernelMode, FALSE, &waitTimeout, NULL);
        }
        else
        {
            ShmDelayMs(5);
        }
    }

    if (s_pfnPsTerminateSystemThread)
        s_pfnPsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS Shm::Initialize(_In_opt_ PDRIVER_OBJECT pDriverObj, _In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    UNREFERENCED_PARAMETER(pDriverObj);
    if (!UserVar)
        return STATUS_INVALID_PARAMETER;

    ShmZeroMem(&s_Channel, sizeof(s_Channel));
    ShmZeroMem(s_LaneThreadObjs, sizeof(s_LaneThreadObjs));
    s_ActiveLaneThreadCount = 0;

    if (UserVar->KernelBase.QuadPart)
    {
        ULONG_PTR evtTypePtr = 0;
        if (Utils::GetModuleExport((ULONG_PTR)UserVar->KernelBase.QuadPart, str_ExEventObjectType, &evtTypePtr) &&
            evtTypePtr)
        {
            s_pExEventObjectType = (POBJECT_TYPE *)evtTypePtr;
        }
        ULONG_PTR termThreadPtr = 0;
        if (Utils::GetModuleExport((ULONG_PTR)UserVar->KernelBase.QuadPart, str_PsTerminateSystemThread,
                                   &termThreadPtr) &&
            termThreadPtr)
        {
            s_pfnPsTerminateSystemThread = (FuncTypeDef_PsTerminateSystemThread)termThreadPtr;
        }
    }

    if (!UserVar->Func.ZwCreateSection || !UserVar->Func.ZwCreateEvent || !UserVar->Func.ZwClose ||
        !UserVar->Func.MmMapViewInSystemSpace || !UserVar->Func.MmUnmapViewInSystemSpace ||
        !UserVar->Func.ObReferenceObjectByHandle || !UserVar->Func.ObfDereferenceObject ||
        !UserVar->Func.PsCreateSystemThread || !UserVar->Func.KeInitializeEvent ||
        !UserVar->Func.pPsThreadType || !s_pExEventObjectType || !*s_pExEventObjectType)
    {
        return STATUS_DEVICE_NOT_READY;
    }

    UserVar->Func.KeInitializeEvent(&s_CtrlStopEvent, NotificationEvent, FALSE);
    UserVar->Func.KeInitializeEvent(&s_LaneStopEvent, NotificationEvent, FALSE);

    SECURITY_DESCRIPTOR sd = {};
    UCHAR aclBuf[256] = {};
    PSECURITY_DESCRIPTOR pSd = BuildAdminSecurityDescriptor(&sd, aclBuf, sizeof(aclBuf)) ? &sd : NULL;
    if (!pSd)
        return STATUS_ACCESS_DENIED;

    auto secNameStack = MK_OBF_WSTR(L"\\BaseNamedObjects\\MsNetEpCtl_7F2A");
    auto reqNameStack = MK_OBF_WSTR(L"\\BaseNamedObjects\\MsNetEpReq_7F2A");
    auto ackNameStack = MK_OBF_WSTR(L"\\BaseNamedObjects\\MsNetEpAck_7F2A");

    UNICODE_STRING uSecName = {}, uReqName = {}, uAckName = {};
    SafeInitUnicodeString(&uSecName, (const WCHAR *)secNameStack);
    SafeInitUnicodeString(&uReqName, (const WCHAR *)reqNameStack);
    SafeInitUnicodeString(&uAckName, (const WCHAR *)ackNameStack);

    OBJECT_ATTRIBUTES oaSec = {}, oaReq = {}, oaAck = {};
    InitializeObjectAttributes(&oaSec, &uSecName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_OPENIF, NULL, pSd);
    InitializeObjectAttributes(&oaReq, &uReqName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_OPENIF, NULL, pSd);
    InitializeObjectAttributes(&oaAck, &uAckName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE | OBJ_OPENIF, NULL, pSd);

    LARGE_INTEGER maxSz = {};
    maxSz.QuadPart = MK_SHM_PAGE_SIZE;
    NTSTATUS st = UserVar->Func.ZwCreateSection(&s_CtrlSectionHandle, SECTION_ALL_ACCESS, &oaSec, &maxSz,
                                                PAGE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(st) || !s_CtrlSectionHandle)
    {
        Shutdown();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }

    st = UserVar->Func.ObReferenceObjectByHandle(s_CtrlSectionHandle, SECTION_ALL_ACCESS, NULL, KernelMode,
                                                 &s_CtrlSectionObj, NULL);
    if (!NT_SUCCESS(st) || !s_CtrlSectionObj)
    {
        Shutdown();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }

    SIZE_T viewSize = MK_SHM_PAGE_SIZE;
    st = UserVar->Func.MmMapViewInSystemSpace(s_CtrlSectionObj, (PVOID *)&s_pCtrlView, &viewSize);
    if (!NT_SUCCESS(st) || !s_pCtrlView)
    {
        Shutdown();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }

    st = UserVar->Func.ZwCreateEvent(&s_CtrlReqEvtHandle, EVENT_ALL_ACCESS, &oaReq, SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(st) || !s_CtrlReqEvtHandle)
    {
        Shutdown();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }
    PVOID reqObj = NULL;
    st = UserVar->Func.ObReferenceObjectByHandle(s_CtrlReqEvtHandle, EVENT_ALL_ACCESS, *s_pExEventObjectType,
                                                 KernelMode, &reqObj, NULL);
    if (!NT_SUCCESS(st) || !reqObj)
    {
        Shutdown();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }
    s_pCtrlReqEvent = (PKEVENT)reqObj;

    st = UserVar->Func.ZwCreateEvent(&s_CtrlAckEvtHandle, EVENT_ALL_ACCESS, &oaAck, SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(st) || !s_CtrlAckEvtHandle)
    {
        Shutdown();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }
    PVOID ackObj = NULL;
    st = UserVar->Func.ObReferenceObjectByHandle(s_CtrlAckEvtHandle, EVENT_ALL_ACCESS, *s_pExEventObjectType,
                                                 KernelMode, &ackObj, NULL);
    if (!NT_SUCCESS(st) || !ackObj)
    {
        Shutdown();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }
    s_pCtrlAckEvent = (PKEVENT)ackObj;

    if (UserVar->Func.KeClearEvent)
    {
        UserVar->Func.KeClearEvent(s_pCtrlReqEvent);
        UserVar->Func.KeClearEvent(s_pCtrlAckEvent);
    }

    s_DriverBootId = __rdtsc() ^ QueryNow100ns() ^ 0x4D4B424F4F543236ULL;
    if (s_DriverBootId == 0)
        s_DriverBootId = 1ULL;

    ShmZeroMem(s_pCtrlView, MK_SHM_PAGE_SIZE);
    s_pCtrlView->Magic = MK_SHM_CTRL_MAGIC;
    s_pCtrlView->Version = MK_SHM_CTRL_VERSION;
    s_pCtrlView->Flags = (ENABLE_AUTH == 0) ? 1U : 0U;
    s_pCtrlView->DriverBootId = s_DriverBootId;
    MemoryBarrier();
    s_pCtrlView->DriverState = MK_DRV_STATE_READY;

    _InterlockedExchange(&s_CtrlStopFlag, 0);
    UserVar->Func.KeInitializeEvent(&s_CtrlStopEvent, NotificationEvent, FALSE);
    OBJECT_ATTRIBUTES oaThr = {};
    InitializeObjectAttributes(&oaThr, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hThread = NULL;
    st = UserVar->Func.PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, &oaThr, NULL, NULL, CtrlWorkerThreadRoutine,
                                            NULL);
    if (!NT_SUCCESS(st) || !hThread)
    {
        Shutdown();
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }

    PVOID pThrObj = NULL;
    if (NT_SUCCESS(UserVar->Func.ObReferenceObjectByHandle(hThread, SYNCHRONIZE, *UserVar->Func.pPsThreadType,
                                                           KernelMode, &pThrObj, NULL)))
    {
        s_CtrlThreadObj = (PETHREAD)pThrObj;
    }
    UserVar->Func.ZwClose(hThread);
    _InterlockedExchange(&s_CtrlStarted, 1);
    return STATUS_SUCCESS;
}

VOID Shm::Shutdown(VOID)
{
    MACHENIKE_KERNEL_INTERFACE *uv = g_pGlobalUserVar;

    if (s_pCtrlView)
    {
        _InterlockedExchange((volatile LONG *)&s_pCtrlView->DriverState, MK_DRV_STATE_STOPPED);
    }
    if (s_pCtrlAckEvent && uv && uv->Func.KeSetEvent)
    {
        uv->Func.KeSetEvent(s_pCtrlAckEvent, IO_NO_INCREMENT, FALSE);
    }

    KeyboardInput::AbortPendingWaits();

    if (_InterlockedCompareExchange(&s_CtrlStarted, 0, 1) == 1)
    {
        _InterlockedExchange(&s_CtrlStopFlag, 1);
        if (uv && uv->Func.KeSetEvent)
        {
            uv->Func.KeSetEvent(&s_CtrlStopEvent, IO_NO_INCREMENT, FALSE);
            if (s_pCtrlReqEvent)
                uv->Func.KeSetEvent(s_pCtrlReqEvent, IO_NO_INCREMENT, FALSE);
        }
        if (s_CtrlThreadObj && uv && uv->Func.KeWaitForSingleObject)
        {
            uv->Func.KeWaitForSingleObject(s_CtrlThreadObj, Executive, KernelMode, FALSE, NULL);
            if (uv->Func.ObfDereferenceObject)
                uv->Func.ObfDereferenceObject(s_CtrlThreadObj);
            s_CtrlThreadObj = NULL;
        }
    }

    StopAndDestroyActiveChannel();
    KeyboardInput::CloseDevice();

    // 若仍有顶置 APC 尚未执行/退场，等待其完成，杜绝 DriverUnload 悬空代码页崩溃
    while (_InterlockedCompareExchange(&s_TopmostBusy, 0, 0) != 0)
        ShmDelayMs(1);

    if (s_pCtrlView && uv && uv->Func.MmUnmapViewInSystemSpace)
    {
        uv->Func.MmUnmapViewInSystemSpace(s_pCtrlView);
        s_pCtrlView = NULL;
    }
    if (s_CtrlSectionObj && uv && uv->Func.ObfDereferenceObject)
    {
        uv->Func.ObfDereferenceObject(s_CtrlSectionObj);
        s_CtrlSectionObj = NULL;
    }
    if (s_pCtrlReqEvent && uv && uv->Func.ObfDereferenceObject)
    {
        uv->Func.ObfDereferenceObject(s_pCtrlReqEvent);
        s_pCtrlReqEvent = NULL;
    }
    if (s_pCtrlAckEvent && uv && uv->Func.ObfDereferenceObject)
    {
        uv->Func.ObfDereferenceObject(s_pCtrlAckEvent);
        s_pCtrlAckEvent = NULL;
    }
    if (uv && uv->Func.ZwClose)
    {
        if (s_CtrlSectionHandle)
        {
            uv->Func.ZwClose(s_CtrlSectionHandle);
            s_CtrlSectionHandle = NULL;
        }
        if (s_CtrlReqEvtHandle)
        {
            uv->Func.ZwClose(s_CtrlReqEvtHandle);
            s_CtrlReqEvtHandle = NULL;
        }
        if (s_CtrlAckEvtHandle)
        {
            uv->Func.ZwClose(s_CtrlAckEvtHandle);
            s_CtrlAckEvtHandle = NULL;
        }
    }
}
