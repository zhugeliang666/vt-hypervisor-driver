#include "Common.h"
#include "ExceptionReporter.h"
#include "LeechCoreEngine.h"
#include "RpcDispatcher.h"
#include "TransportManager.h"
#include "usb_hub.h"
#include "usb_server.h"

#if ENABLE_TRANSPORT_MODES
#ifdef KeGetCurrentIrql
#undef KeGetCurrentIrql
#endif
#define KeGetCurrentIrql() ((KIRQL)__readcr8())
MK_USB_SERVER g_UsbServer = {0};

static PUCHAR UsbServer_AllocHeadlessBuffer(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ SIZE_T cbSize,
                                            _In_ BOOLEAN fZeroInit, _Out_ PMDL *ppPagesMdl)
{
    if (ppPagesMdl)
        *ppPagesMdl = NULL;
    if (!UserVar || cbSize == 0 || !ppPagesMdl || !UserVar->Func.MmAllocatePagesForMdl ||
        !UserVar->Func.MmMapLockedPagesSpecifyCache || !UserVar->Func.MmFreePagesFromMdl || !UserVar->Func.ExFreePoolWithTag)
    {
        return NULL;
    }

    SIZE_T cbAligned = (cbSize + PAGE_SIZE - 1) & ~((SIZE_T)PAGE_SIZE - 1);
    PHYSICAL_ADDRESS lowAddr, highAddr, skipBytes;
    lowAddr.QuadPart = 0;
    highAddr.QuadPart = ~0ULL;
    skipBytes.QuadPart = 0;

    PMDL pMdl = UserVar->Func.MmAllocatePagesForMdl(lowAddr, highAddr, skipBytes, cbAligned);
    if (!pMdl)
        return NULL;

    if (MmGetMdlByteCount(pMdl) < cbAligned)
    {
        UserVar->Func.MmFreePagesFromMdl(pMdl);
        UserVar->Func.ExFreePoolWithTag(pMdl, 0);
        return NULL;
    }

    PUCHAR pVa = (PUCHAR)UserVar->Func.MmMapLockedPagesSpecifyCache(pMdl, KernelMode, MmCached, NULL, FALSE, NormalPagePriority);
    if (!pVa)
    {
        UserVar->Func.MmFreePagesFromMdl(pMdl);
        UserVar->Func.ExFreePoolWithTag(pMdl, 0);
        return NULL;
    }

    if (fZeroInit && UserVar->Func.RtlZeroMemory)
        UserVar->Func.RtlZeroMemory(pVa, cbAligned);

    *ppPagesMdl = pMdl;
    return pVa;
}

static VOID UsbServer_FreeHeadlessBuffer(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_opt_ PVOID pVa, _In_opt_ PMDL pPagesMdl)
{
    if (!UserVar || !pPagesMdl)
        return;
    if (pVa && UserVar->Func.MmUnmapLockedPages)
        UserVar->Func.MmUnmapLockedPages(pVa, pPagesMdl);
    if (UserVar->Func.MmFreePagesFromMdl)
        UserVar->Func.MmFreePagesFromMdl(pPagesMdl);
    if (UserVar->Func.ExFreePoolWithTag)
        UserVar->Func.ExFreePoolWithTag(pPagesMdl, 0);
}

static VOID UsbServer_FreeFastBuffers(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!UserVar)
        return;

    for (ULONG i = 0; i < USBHUB_RECV_SLOT_COUNT; i++)
    {
        if (g_UsbServer.pRecvMdlSlot[i])
        {
            if (UserVar->Func.IoFreeMdl)
                UserVar->Func.IoFreeMdl(g_UsbServer.pRecvMdlSlot[i]);
            g_UsbServer.pRecvMdlSlot[i] = NULL;
        }
        if (g_UsbServer.pRecvPagesMdlSlot[i])
        {
            UsbServer_FreeHeadlessBuffer(UserVar, g_UsbServer.pRecvBufSlot[i], g_UsbServer.pRecvPagesMdlSlot[i]);
            g_UsbServer.pRecvPagesMdlSlot[i] = NULL;
            g_UsbServer.pRecvBufSlot[i] = NULL;
        }
    }

    for (ULONG i = 0; i < USBHUB_SEND_SLOT_COUNT; i++)
    {
        if (g_UsbServer.pSendMdlSlot[i])
        {
            if (UserVar->Func.IoFreeMdl)
                UserVar->Func.IoFreeMdl(g_UsbServer.pSendMdlSlot[i]);
            g_UsbServer.pSendMdlSlot[i] = NULL;
        }
        if (g_UsbServer.pSendPagesMdlSlot[i])
        {
            UsbServer_FreeHeadlessBuffer(UserVar, g_UsbServer.pSendBufSlot[i], g_UsbServer.pSendPagesMdlSlot[i]);
            g_UsbServer.pSendPagesMdlSlot[i] = NULL;
            g_UsbServer.pSendBufSlot[i] = NULL;
        }
    }

    if (g_UsbServer.pRecvStitchPagesMdl)
    {
        UsbServer_FreeHeadlessBuffer(UserVar, g_UsbServer.pRecvStitchBuf, g_UsbServer.pRecvStitchPagesMdl);
        g_UsbServer.pRecvStitchPagesMdl = NULL;
        g_UsbServer.pRecvStitchBuf = NULL;
    }

    g_UsbServer.pFastSendBuf = NULL;
    g_UsbServer.pFastRecvBuf = NULL;
}

static VOID UsbServer_WaitStopOrDelay(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ ULONG DelayMs)
{
    if (!UserVar || !UserVar->Func.KeWaitForSingleObject || DelayMs == 0)
        return;
    LARGE_INTEGER Timeout;
    Timeout.QuadPart = -10LL * 1000LL * (LONGLONG)DelayMs;
    UserVar->Func.KeWaitForSingleObject(&g_UsbServer.StopEvent, Executive, KernelMode, FALSE, &Timeout);
}

static NTSTATUS UsbServer_DrainWriteSlots(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    NTSTATUS firstErr = STATUS_SUCCESS;
    for (ULONG s = 0; s < USBHUB_SEND_SLOT_COUNT; s++)
    {
        NTSTATUS st = UsbHub_WaitWriteSlot(UserVar, s, NULL);
        if (!NT_SUCCESS(st) && NT_SUCCESS(firstErr))
        {
            firstErr = st;
        }
    }
    return firstErr;
}

static VOID UsbServer_RecoverOutPipe(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Inout_ PULONG pConsecWriteErrors)
{
    UsbServer_DrainWriteSlots(UserVar);
    // ADR-0154: 先 FlushPipe (ABORT_PIPE) 再 ResetPipe (SYNC_RESET_PIPE_AND_CLEAR_STALL)
    UsbHub_AbortPipe(UserVar, FALSE);
    UsbHub_ResetPipe(UserVar, FALSE);
    if (pConsecWriteErrors)
    {
        (*pConsecWriteErrors)++;
    }
}

static BOOLEAN UsbServer_FlushSendSlot(
    _In_    MACHENIKE_KERNEL_INTERFACE *UserVar,
    _Inout_ PULONG pCurSlot,
    _Inout_ PUCHAR *ppCurSendBuf,
    _Inout_ PMDL *ppCurSendMdl,
    _Inout_ PULONG pcbSendTotal,
    _Inout_ PULONG pcbBatchWireSend,
    _Inout_ PULONG64 pTscSendWait,
    _Inout_ PBOOLEAN pfBatchFallback,
    _Inout_ PULONG pConsecWriteErrors)
{
    ULONG cbSend = *pcbSendTotal;
    if (cbSend == 0)
        return TRUE;

    PUCHAR pBuf = *ppCurSendBuf;
    PMDL pMdl = *ppCurSendMdl;
    if (!pBuf || !pMdl)
    {
        *pcbSendTotal = 0;
        return FALSE;
    }

    // USB-X-02: 单槽有效上限 USB_SERVER_SLOT_USABLE_SIZE 恒为尾标预留 12B，杜绝满槽漏尾标
    if ((cbSend & 0x1FF) == 0 && (cbSend + USB_SERVER_HEADER_SIZE <= USB_SERVER_SLOT_SIZE))
    {
        *(PULONG64)(pBuf + cbSend + 0) = 0;
        *(PULONG)(pBuf + cbSend + 8) = 0;
        cbSend += USB_SERVER_HEADER_SIZE;
    }

    ULONG64 tSend0 = MK_PERF_RDTSC();
    NTSTATUS status = UsbHub_BulkWriteAsync(UserVar, *pCurSlot, pBuf, pMdl, cbSend);
    if (!NT_SUCCESS(status))
    {
        *pfBatchFallback = TRUE;
        ULONG cbWritten = 0;
        status = UsbHub_BulkWrite(UserVar, pBuf, cbSend, &cbWritten);
    }

    BOOLEAN fOk = TRUE;
    if (NT_SUCCESS(status))
    {
        *pcbBatchWireSend += cbSend;
        if (pConsecWriteErrors)
            *pConsecWriteErrors = 0;
    }
    else
    {
        fOk = FALSE;
        UsbServer_RecoverOutPipe(UserVar, pConsecWriteErrors);
    }

    *pCurSlot = (*pCurSlot + 1) & (USBHUB_SEND_SLOT_COUNT - 1);
    NTSTATUS waitSt = UsbHub_WaitWriteSlot(UserVar, *pCurSlot, NULL);
    if (!NT_SUCCESS(waitSt))
    {
        fOk = FALSE;
        UsbServer_RecoverOutPipe(UserVar, pConsecWriteErrors);
    }

    *ppCurSendBuf = g_UsbServer.pSendBufSlot[*pCurSlot];
    *ppCurSendMdl = g_UsbServer.pSendMdlSlot[*pCurSlot];
    *pcbSendTotal = 0;
    *pTscSendWait += (MK_PERF_RDTSC() - tSend0);
    return fOk;
}

static NTSTATUS UsbServer_AutoDetectDeviceAndPipes(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_opt_ PMK_SERVER_START_PARAMS pParams,
                                                   _Out_ PHANDLE phDevice, _Out_ PFILE_OBJECT *ppFileObj,
                                                   _Out_ PUCHAR pPipeIn, _Out_ PUCHAR pPipeOut,
                                                   _Out_writes_(cchMaxPath) PWSTR pszSelectedPath, _In_ ULONG cchMaxPath,
                                                   _In_ BOOLEAN bQuiet);

static BOOLEAN UsbServer_IsValidFrameHeaderAt(_In_reads_bytes_(cbBuf) const UCHAR *pBuf, _In_ ULONG cbBuf,
                                              _In_ ULONG off, _Out_opt_ PULONG pcbFrameOut)
{
    ULONG cbMinimum = USB_SERVER_HEADER_SIZE + sizeof(LEECHRPC_MSG_HDR);
    if (!pBuf || off > cbBuf || (cbBuf - off) < cbMinimum)
    {
        return FALSE;
    }
    // 优先锚定 32 位 LEECHRPC_MSGMAGIC 加速过滤绝大多数噪声字节
    if (*(const ULONG *)(pBuf + off + USB_SERVER_HEADER_SIZE) != LEECHRPC_MSGMAGIC)
    {
        return FALSE;
    }
    if (*(const ULONG64 *)(pBuf + off) == 0)
    {
        return FALSE;
    }
    ULONG cbPayload = *(const ULONG *)(pBuf + off + 8);
    if (cbPayload < sizeof(LEECHRPC_MSG_HDR) || cbPayload > USB_SERVER_SLOT_USABLE_SIZE)
    {
        return FALSE;
    }
    const LEECHRPC_MSG_HDR *pHdr = (const LEECHRPC_MSG_HDR *)(pBuf + off + USB_SERVER_HEADER_SIZE);
    if (pHdr->cbMsg != cbPayload || pHdr->tpMsg <= LEECHRPC_MSGTYPE_NA || pHdr->tpMsg > LEECHRPC_MSGTYPE_MAX)
    {
        return FALSE;
    }
    if (pcbFrameOut)
    {
        *pcbFrameOut = USB_SERVER_HEADER_SIZE + cbPayload;
    }
    return TRUE;
}

static BOOLEAN UsbServer_HasValidNextBoundary(_In_reads_bytes_(cbBuf) const UCHAR *pBuf, _In_ ULONG cbBuf, _In_ ULONG nextOff)
{
    if (nextOff == cbBuf)
    {
        return TRUE;
    }
    if (!pBuf || nextOff > cbBuf)
    {
        return FALSE;
    }
    while ((cbBuf - nextOff) >= USB_SERVER_HEADER_SIZE &&
           *(const ULONG64 *)(pBuf + nextOff) == 0 &&
           *(const ULONG *)(pBuf + nextOff + 8) == 0)
    {
        nextOff += USB_SERVER_HEADER_SIZE;
    }
    if (nextOff == cbBuf)
    {
        return TRUE;
    }
    ULONG cbRem = cbBuf - nextOff;
    if (cbRem < USB_SERVER_HEADER_SIZE + sizeof(LEECHRPC_MSG_HDR))
    {
        return TRUE;
    }
    return UsbServer_IsValidFrameHeaderAt(pBuf, cbBuf, nextOff, NULL);
}

static BOOLEAN UsbServer_FindResyncFrame(_In_reads_bytes_(cbTail) const UCHAR *pBuf, _In_ ULONG cbTail,
                                         _In_ ULONG cbStart, _Out_ PULONG pFound)
{
    ULONG cbMinimum = USB_SERVER_HEADER_SIZE + sizeof(LEECHRPC_MSG_HDR);
    if (!pBuf || !pFound || cbTail < cbMinimum || cbStart >= cbTail || cbTail - cbStart < cbMinimum)
    {
        return FALSE;
    }

    ULONG cbLastCandidate = cbTail - cbMinimum;
    for (ULONG pos = cbStart; pos <= cbLastCandidate; ++pos)
    {
        ULONG cbFrame = 0;
        if (!UsbServer_IsValidFrameHeaderAt(pBuf, cbTail, pos, &cbFrame))
        {
            continue;
        }
        // ADR-0185: 严格保留完整帧边界校验，防假阳性误同步
        if (cbFrame > cbTail - pos)
        {
            continue;
        }

        *pFound = pos;
        return TRUE;
    }
    return FALSE;
}

static BOOLEAN UsbServer_FindBoundedResyncFrame(_In_reads_bytes_(cbTail) const UCHAR *pBuf, _In_ ULONG cbTail,
                                                _In_ ULONG cbStart, _In_ ULONG cbEndExclusive, _Out_ PULONG pFound)
{
    ULONG scanPos = cbStart;
    while (scanPos < cbEndExclusive)
    {
        ULONG candidate = 0;
        if (!UsbServer_FindResyncFrame(pBuf, cbTail, scanPos, &candidate) || candidate >= cbEndExclusive)
        {
            return FALSE;
        }
        ULONG cbCandFrame = USB_SERVER_HEADER_SIZE + *(const ULONG *)(pBuf + candidate + 8);
        if (candidate <= cbTail && cbCandFrame <= (cbTail - candidate) &&
            UsbServer_HasValidNextBoundary(pBuf, cbTail, candidate + cbCandFrame))
        {
            *pFound = candidate;
            return TRUE;
        }
        scanPos = candidate + 1;
    }
    return FALSE;
}

static VOID UsbServer_WorkerThread(_In_ PVOID Context)
{
    MACHENIKE_KERNEL_INTERFACE *UserVar = (MACHENIKE_KERNEL_INTERFACE *)Context;
    if (!UserVar)
    {
        return;
    }

    // US-P0-1: 入口立判 fRunning，防止停机窗口进入控制 URB 阻塞
    if (!g_UsbServer.fRunning)
    {
        goto worker_exit;
    }

    if (UserVar->Func.KeSetPriorityThread)
    {
        UserVar->Func.KeSetPriorityThread(KeGetCurrentThread(), LOW_REALTIME_PRIORITY);
    }

    DBG("UsbServer_WorkerThread: Worker thread started, listening on PipeIn=0x%02X, PipeOut=0x%02X", g_UsbServer.PipeIn,
        g_UsbServer.PipeOut);

    g_UsbServer.ActiveConnections = 1;

    UCHAR currentIn = g_UsbServer.PipeIn;
    UCHAR currentOut = g_UsbServer.PipeOut;

    // US-P2-5 (ADR-0154): 启动前严格按先 FlushPipe (ABORT_PIPE) 再 ResetPipe (SYNC_RESET_PIPE_AND_CLEAR_STALL) 重置双管
    UsbHub_AbortPipe(UserVar, TRUE);
    UsbHub_AbortPipe(UserVar, FALSE);
    UsbHub_ResetPipe(UserVar, TRUE);
    UsbHub_ResetPipe(UserVar, FALSE);

    ULONG curSlot = 0;
    ULONG curRecvSlot = 0;
    BOOLEAN fRecvSlotPosted[USBHUB_RECV_SLOT_COUNT] = {FALSE, FALSE};
    ULONG cbRemain = 0;
    LARGE_INTEGER qpcFreq = {0};
    if (UserVar->Func.KeQueryPerformanceCounter)
    {
        UserVar->Func.KeQueryPerformanceCounter(&qpcFreq);
    }
    LONGLONG remainTimeoutTicks = (qpcFreq.QuadPart >= 10) ? (qpcFreq.QuadPart / 10) : 0; // 100ms 残片过期阈值
    LONGLONG qpcRemainStart = 0;
    ULONG cbPendingRead = 0;
    ULONG consecErrors = 0;
    ULONG consecWriteErrors = 0;
    ULONG consecZeroReads = 0;
    ULONG consecFrameSyncFailures = 0;

    // 启动后用短超时排空一次硬件 FIFO：有数据则交给同一解析器，不丢弃合法帧
    if (g_UsbServer.fRunning && g_UsbServer.fHubMode && g_UsbServer.pRecvBufSlot[0])
    {
        NTSTATUS drainStatus = UsbHub_BulkRead(UserVar, g_UsbServer.pRecvBufSlot[0], USB_SERVER_SLOT_SIZE, 20, TRUE, &cbPendingRead);
        if (!NT_SUCCESS(drainStatus) && drainStatus != STATUS_TIMEOUT)
        {
            DBG("UsbServer_WorkerThread: initial hub FIFO drain read failed: 0x%08X", drainStatus);
            cbPendingRead = 0;
        }
    }

    // 预挂接首轮异步接收槽后再通知 UsbServer_Init 就绪，确保 ACK 发回副机时 xHCI IN Ring 已有在飞 URB
    if (g_UsbServer.fRunning && g_UsbServer.fHubMode)
    {
        ULONG startSlot = (cbPendingRead > 0) ? 1 : 0;
        for (ULONG idx = startSlot; idx < USBHUB_RECV_SLOT_COUNT; idx++)
        {
            if (!fRecvSlotPosted[idx] && g_UsbServer.pRecvBufSlot[idx] && g_UsbServer.pRecvMdlSlot[idx])
            {
                if (NT_SUCCESS(UsbHub_BulkReadAsync(UserVar, idx, g_UsbServer.pRecvBufSlot[idx],
                                                    g_UsbServer.pRecvMdlSlot[idx], USB_SERVER_SLOT_SIZE)))
                {
                    fRecvSlotPosted[idx] = TRUE;
                }
            }
        }
    }
    if (UserVar->Func.KeSetEvent)
    {
        UserVar->Func.KeSetEvent(&g_UsbServer.ReadyEvent, IO_NO_INCREMENT, FALSE);
    }

    while (g_UsbServer.fRunning)
    {
        // ADR-0198 S1: 2s 节流单目标身份自愈（零 IRP / 零遍历 / 零函数表写入）
        UsbIdentitySpoofer_Tick(UserVar);

        ULONG cbFastRead = 0;
        NTSTATUS status = STATUS_SUCCESS;
        ULONG consumedRecvSlot = 0;
        BOOLEAN fNeedRepostConsumed = FALSE;
        PUCHAR pActiveBuf = g_UsbServer.pRecvBufSlot[0];
        ULONG64 tscRecv0 = MK_PERF_RDTSC();

        if (cbPendingRead > 0)
        {
            cbFastRead = cbPendingRead;
            cbPendingRead = 0;
            pActiveBuf = g_UsbServer.pRecvBufSlot[0];
            consumedRecvSlot = 0;
            fNeedRepostConsumed = TRUE;
            // US-P2-1: 提前预挂接对侧槽 1，进入稳态后恒定双槽在飞
            if (!fRecvSlotPosted[1])
            {
                if (NT_SUCCESS(UsbHub_BulkReadAsync(UserVar, 1, g_UsbServer.pRecvBufSlot[1], g_UsbServer.pRecvMdlSlot[1],
                                                    USB_SERVER_SLOT_SIZE)))
                {
                    fRecvSlotPosted[1] = TRUE;
                }
            }
            curRecvSlot = 1;
        }
        else
        {
            // US-P2-1: 双槽齐挂，确保 xHCI IN Ring 恒定 >= 2 个在飞 URB
            for (ULONG r = 0; r < USBHUB_RECV_SLOT_COUNT; r++)
            {
                ULONG idx = (curRecvSlot + r) & (USBHUB_RECV_SLOT_COUNT - 1);
                if (!fRecvSlotPosted[idx])
                {
                    NTSTATUS postSt = UsbHub_BulkReadAsync(UserVar, idx, g_UsbServer.pRecvBufSlot[idx], g_UsbServer.pRecvMdlSlot[idx],
                                                           USB_SERVER_SLOT_SIZE);
                    if (NT_SUCCESS(postSt))
                    {
                        fRecvSlotPosted[idx] = TRUE;
                    }
                    else if (r == 0)
                    {
                        status = postSt;
                        break;
                    }
                }
            }

            if (NT_SUCCESS(status))
            {
                consumedRecvSlot = curRecvSlot;
                status = UsbHub_WaitReadSlot(UserVar, consumedRecvSlot, &cbFastRead);
                fRecvSlotPosted[consumedRecvSlot] = FALSE;
                if (NT_SUCCESS(status) && g_UsbServer.fRunning)
                {
                    pActiveBuf = g_UsbServer.pRecvBufSlot[consumedRecvSlot];
                    fNeedRepostConsumed = TRUE;
                    curRecvSlot = 1 - consumedRecvSlot;
                }
            }
        }
        ULONG64 tscRecvWait = MK_PERF_RDTSC() - tscRecv0;
        (VOID)tscRecvWait;

        BOOLEAN fForceReconnect = (consecWriteErrors >= 4);
        if (!NT_SUCCESS(status) || fForceReconnect)
        {
            if (!g_UsbServer.fRunning)
            {
                break;
            }

            if (!fForceReconnect && (status == STATUS_IO_TIMEOUT || status == STATUS_TIMEOUT || status == STATUS_CANCELLED))
            {
                MkRpc_PerfRecordIo(&g_UsbServer.TransportCtx, MK_PERF_TRANSPORT_USB, 0, 0, 0, 0, FALSE);
                continue;
            }

            consecErrors++;

            if (!fForceReconnect && status != (NTSTATUS)0xC000000EL && status != STATUS_DEVICE_NOT_CONNECTED &&
                status != STATUS_DELETE_PENDING && status != (NTSTATUS)0xC00002B6L && consecErrors < 16)
            {
                DBG("UsbServer_WorkerThread: ReadPipe on 0x%02X transient error status=0x%08X (usbd=0x%08X, consec=%u), aborting & resetting pipe...",
                    currentIn, status, g_UsbHubLastUsbdStatus, consecErrors);
                UsbHub_CancelReadSlots(UserVar);
                fRecvSlotPosted[0] = FALSE;
                fRecvSlotPosted[1] = FALSE;
                curRecvSlot = 0;
                cbRemain = 0;
                qpcRemainStart = 0;
                // ADR-0154: 先 FlushPipe (ABORT_PIPE) 再 ResetPipe
                UsbHub_AbortPipe(UserVar, TRUE);
                UsbHub_ResetPipe(UserVar, TRUE);
                UsbServer_WaitStopOrDelay(UserVar, 25);
                continue;
            }

            // USB 桥接硬件被拔出、重置或连续写/读失败，进入热插拔重连状态机
            {
                ULONG usbdSt = g_UsbHubLastUsbdStatus;
                DBG("UsbServer_WorkerThread: USB device disconnected on 0x%02X (status=0x%08X, usbd=0x%08X, consec=%u, wErr=%u), awaiting reconnect...",
                    currentIn, status, usbdSt, consecErrors, consecWriteErrors);
                if (!fForceReconnect && status != (NTSTATUS)0xC000000EL && status != STATUS_DEVICE_NOT_CONNECTED &&
                    status != STATUS_DELETE_PENDING && status != (NTSTATUS)0xC00002B6L &&
                    usbdSt != 0xC0000011UL && usbdSt != 0xC0000030UL)
                {
                    ExceptionReporter_ReportFormat("UsbServer_ReadPipe", status,
                        "ReadPipe on 0x%02X failed after %u resets (status=0x%08X, usbd=0x%08X)",
                        currentIn, consecErrors, status, usbdSt);
                }

                // US-P1-7: 重连前完整清空所有脏状态
                fRecvSlotPosted[0] = FALSE;
                fRecvSlotPosted[1] = FALSE;
                curRecvSlot = 0;
                curSlot = 0;
                cbRemain = 0;
                qpcRemainStart = 0;
                cbPendingRead = 0;
                consecErrors = 0;
                consecWriteErrors = 0;
                consecZeroReads = 0;
                consecFrameSyncFailures = 0;
                g_UsbServer.ActiveConnections = 0;
                g_UsbServer.PipeIn = 0;
                g_UsbServer.PipeOut = 0;

                if (g_UsbServer.fHubMode)
                {
                    g_UsbServer.fHubMode = FALSE;
                    UsbHub_Cleanup(UserVar);
                }
                if (g_UsbServer.pFileObj)
                {
                    UserVar->Func.ObfDereferenceObject(g_UsbServer.pFileObj);
                    g_UsbServer.pFileObj = NULL;
                }
                if (g_UsbServer.hDevice)
                {
                    UserVar->Func.ZwClose(g_UsbServer.hDevice);
                    g_UsbServer.hDevice = NULL;
                }

                while (g_UsbServer.fRunning)
                {
                    // US-P3-1: 可被 StopEvent 瞬间中断的 1s 重连探测等待
                    UsbServer_WaitStopOrDelay(UserVar, 1000);
                    if (!g_UsbServer.fRunning)
                    {
                        break;
                    }

                    HANDLE hNewDev = NULL;
                    PFILE_OBJECT pNewFileObj = NULL;
                    UCHAR newIn = 0;
                    UCHAR newOut = 0;
                    NTSTATUS reconnStatus = UsbServer_AutoDetectDeviceAndPipes(
                        UserVar, NULL, &hNewDev, &pNewFileObj, &newIn, &newOut, g_UsbServer.DevicePath, 260, TRUE);
                    if (NT_SUCCESS(reconnStatus))
                    {
                        g_UsbServer.hDevice = hNewDev;
                        g_UsbServer.pFileObj = pNewFileObj;
                        g_UsbServer.PipeIn = newIn;
                        g_UsbServer.PipeOut = newOut;
                        g_UsbServer.fHubMode = TRUE;
                        g_UsbServer.ActiveConnections = 1;
                        currentIn = newIn;
                        currentOut = newOut;
                        curSlot = 0;
                        curRecvSlot = 0;
                        fRecvSlotPosted[0] = FALSE;
                        fRecvSlotPosted[1] = FALSE;
                        // US-P2-5 (ADR-0154): 重连后严格先 FlushPipe 再 ResetPipe
                        UsbHub_AbortPipe(UserVar, TRUE);
                        UsbHub_AbortPipe(UserVar, FALSE);
                        UsbHub_ResetPipe(UserVar, TRUE);
                        UsbHub_ResetPipe(UserVar, FALSE);
                        cbPendingRead = 0;
                        NTSTATUS drainStatus = UsbHub_BulkRead(UserVar, g_UsbServer.pRecvBufSlot[0], USB_SERVER_SLOT_SIZE, 20, TRUE, &cbPendingRead);
                        if (!NT_SUCCESS(drainStatus) && drainStatus != STATUS_TIMEOUT)
                        {
                            DBG("UsbServer_WorkerThread: reconnect hub FIFO drain read failed: 0x%08X", drainStatus);
                            cbPendingRead = 0;
                        }
                        DBG("UsbServer_WorkerThread: [+] USB device hot-plug reconnected! PipeIn=0x%02X, PipeOut=0x%02X",
                            currentIn, currentOut);
                        break;
                    }
                }
                continue;
            }
        }

        consecErrors = 0;

        // US-P0-4: 连续 0 字节成功读保护退避，防止 LOW_REALTIME_PRIORITY 线程 100% 死循环
        if (cbFastRead == 0)
        {
            if (fNeedRepostConsumed && g_UsbServer.fRunning && !fRecvSlotPosted[consumedRecvSlot])
            {
                if (NT_SUCCESS(UsbHub_BulkReadAsync(UserVar, consumedRecvSlot, g_UsbServer.pRecvBufSlot[consumedRecvSlot],
                                                    g_UsbServer.pRecvMdlSlot[consumedRecvSlot], USB_SERVER_SLOT_SIZE)))
                {
                    fRecvSlotPosted[consumedRecvSlot] = TRUE;
                }
            }
            if (++consecZeroReads >= 8)
            {
                UsbServer_WaitStopOrDelay(UserVar, 5);
            }
            continue;
        }
        consecZeroReads = 0;

        // ★★★ USB-X-01 + US-P2-4: 残片按需局部拼接（仅拷补足首帧 cbNeed 字节，其余原地零拷贝解析）★★★
        PUCHAR segBufs[2] = {NULL, NULL};
        ULONG segLens[2] = {0, 0};
        ULONG segCount = 0;
        BOOLEAN fNeedDesyncReset = FALSE;

        LONGLONG nowQpc = (remainTimeoutTicks > 0) ? UserVar->Func.KeQueryPerformanceCounter(NULL).QuadPart : 0;
        if (cbRemain > 0)
        {
            ULONG cbNewFrame = 0;
            BOOLEAN fRemainExpired = (remainTimeoutTicks > 0 && qpcRemainStart > 0 && (nowQpc - qpcRemainStart) >= remainTimeoutTicks);
            BOOLEAN fNewCompleteFrame = (UsbServer_IsValidFrameHeaderAt(pActiveBuf, cbFastRead, 0, &cbNewFrame) &&
                                         cbNewFrame <= cbFastRead &&
                                         UsbServer_HasValidNextBoundary(pActiveBuf, cbFastRead, cbNewFrame));
            if (fRemainExpired || fNewCompleteFrame)
            {
                DBG("UsbServer_WorkerThread: Dropping stale partial frame (cbRemain=%u, newRead=%u, expired=%u, newFrame=%u)",
                    cbRemain, cbFastRead, fRemainExpired ? 1U : 0U, fNewCompleteFrame ? 1U : 0U);
                cbRemain = 0;
                qpcRemainStart = 0;
            }
        }

        if (cbRemain > 0)
        {
            ULONG activeOff = 0;
            BOOLEAN fStitchComplete = FALSE;

            // 先补足 12B 帧头
            if (cbRemain < USB_SERVER_HEADER_SIZE)
            {
                ULONG cbHdrNeed = USB_SERVER_HEADER_SIZE - cbRemain;
                ULONG cbTake = (cbFastRead < cbHdrNeed) ? cbFastRead : cbHdrNeed;
                UserVar->Func.RtlCopyMemory(g_UsbServer.pRecvStitchBuf + cbRemain, pActiveBuf, cbTake);
                cbRemain += cbTake;
                activeOff += cbTake;
            }

            if (cbRemain >= USB_SERVER_HEADER_SIZE)
            {
                ULONG64 qwStitchNonce = *(PULONG64)(g_UsbServer.pRecvStitchBuf + 0);
                ULONG cbStitchPayload = *(PULONG)(g_UsbServer.pRecvStitchBuf + 8);

                if (qwStitchNonce == 0 && cbStitchPayload == 0)
                {
                    // 12B ZLP-Avoidance 哑元尾标：直接丢弃，剩余原地解析
                    cbRemain = 0;
                    qpcRemainStart = 0;
                    fStitchComplete = TRUE;
                }
                else if (cbStitchPayload < sizeof(LEECHRPC_MSG_HDR) || cbStitchPayload > USB_SERVER_SLOT_USABLE_SIZE)
                {
                    DBG("UsbServer_WorkerThread: Stitched frame length %u invalid/oversized (max %u), dropping residual",
                        cbStitchPayload, USB_SERVER_SLOT_USABLE_SIZE);
                    cbRemain = 0;
                    qpcRemainStart = 0;
                    if (++consecFrameSyncFailures >= 3)
                    {
                        fNeedDesyncReset = TRUE;
                    }
                    fStitchComplete = TRUE;
                }
                else
                {
                    ULONG cbFirstFrame = USB_SERVER_HEADER_SIZE + cbStitchPayload;
                    ULONG cbMinValidate = USB_SERVER_HEADER_SIZE + sizeof(LEECHRPC_MSG_HDR);

                    // 先补足到 36B 执行前置 Magic/cbMsg/tpMsg 校验，阻断失步伪大长度黑洞
                    if (cbRemain < cbMinValidate && activeOff < cbFastRead)
                    {
                        ULONG cbNeed36 = cbMinValidate - cbRemain;
                        ULONG cbAvail = cbFastRead - activeOff;
                        ULONG cbTake = (cbAvail < cbNeed36) ? cbAvail : cbNeed36;
                        UserVar->Func.RtlCopyMemory(g_UsbServer.pRecvStitchBuf + cbRemain, pActiveBuf + activeOff, cbTake);
                        cbRemain += cbTake;
                        activeOff += cbTake;
                    }

                    BOOLEAN fStitchHdrValid = TRUE;
                    if (cbRemain >= cbMinValidate)
                    {
                        PLEECHRPC_MSG_HDR pStitchHdr = (PLEECHRPC_MSG_HDR)(g_UsbServer.pRecvStitchBuf + USB_SERVER_HEADER_SIZE);
                        if (pStitchHdr->dwMagic != LEECHRPC_MSGMAGIC ||
                            pStitchHdr->cbMsg != cbStitchPayload ||
                            pStitchHdr->tpMsg <= LEECHRPC_MSGTYPE_NA ||
                            pStitchHdr->tpMsg > LEECHRPC_MSGTYPE_MAX)
                        {
                            DBG("UsbServer_WorkerThread: Stitched header mismatch (magic=0x%08X, cbMsg=%u, cbPayload=%u, tp=%u), resyncing",
                                pStitchHdr->dwMagic, pStitchHdr->cbMsg, cbStitchPayload, pStitchHdr->tpMsg);
                            fStitchHdrValid = FALSE;
                            cbRemain = 0;
                            qpcRemainStart = 0;
                            if (++consecFrameSyncFailures >= 3)
                            {
                                fNeedDesyncReset = TRUE;
                            }
                            fStitchComplete = TRUE;
                        }
                    }

                    if (fStitchHdrValid)
                    {
                        ULONG cbNeed = (cbFirstFrame > cbRemain) ? (cbFirstFrame - cbRemain) : 0;
                        ULONG cbAvail = cbFastRead - activeOff;
                        if (cbAvail < cbNeed)
                        {
                            if (cbAvail > 0)
                            {
                                UserVar->Func.RtlCopyMemory(g_UsbServer.pRecvStitchBuf + cbRemain, pActiveBuf + activeOff, cbAvail);
                                cbRemain += cbAvail;
                                qpcRemainStart = nowQpc;
                            }
                            // 首帧仍未收齐，挂回当前消费槽等待下一块
                            if (fNeedRepostConsumed && g_UsbServer.fRunning && !fRecvSlotPosted[consumedRecvSlot])
                            {
                                if (NT_SUCCESS(UsbHub_BulkReadAsync(UserVar, consumedRecvSlot, g_UsbServer.pRecvBufSlot[consumedRecvSlot],
                                                                    g_UsbServer.pRecvMdlSlot[consumedRecvSlot], USB_SERVER_SLOT_SIZE)))
                                {
                                    fRecvSlotPosted[consumedRecvSlot] = TRUE;
                                }
                            }
                            continue;
                        }
                        if (cbNeed > 0)
                        {
                            UserVar->Func.RtlCopyMemory(g_UsbServer.pRecvStitchBuf + cbRemain, pActiveBuf + activeOff, cbNeed);
                            activeOff += cbNeed;
                        }
                        segBufs[segCount] = g_UsbServer.pRecvStitchBuf;
                        segLens[segCount] = cbFirstFrame;
                        segCount++;
                        cbRemain = 0;
                        qpcRemainStart = 0;
                        fStitchComplete = TRUE;
                    }
                }
            }

            if (fStitchComplete && activeOff < cbFastRead)
            {
                segBufs[segCount] = pActiveBuf + activeOff;
                segLens[segCount] = cbFastRead - activeOff;
                segCount++;
            }
        }
        else
        {
            segBufs[0] = pActiveBuf;
            segLens[0] = cbFastRead;
            segCount = 1;
        }

        // ★★★ 全双工异步批处理流水线 —— 连续收割请求帧并原位直写当前活跃发送槽 ★★★
        ULONG cbSendTotal = 0;
        ULONG cbBatchWireSend = 0;
        ULONG64 tscSendWait = 0;
        BOOLEAN fBatchFallback = FALSE;

        {
            ULONG64 tWait0 = MK_PERF_RDTSC();
            NTSTATUS waitSt = UsbHub_WaitWriteSlot(UserVar, curSlot, NULL);
            tscSendWait += (MK_PERF_RDTSC() - tWait0);
            if (!NT_SUCCESS(waitSt))
            {
                UsbServer_RecoverOutPipe(UserVar, &consecWriteErrors);
            }
        }
        PUCHAR pCurSendBuf = g_UsbServer.pSendBufSlot[curSlot];
        PMDL pCurSendMdl = g_UsbServer.pSendMdlSlot[curSlot];

        for (ULONG segIdx = 0; segIdx < segCount && !fNeedDesyncReset; segIdx++)
        {
            PUCHAR pParseBuf = segBufs[segIdx];
            ULONG cbRecvTail = segLens[segIdx];
            ULONG cbOffset = 0;

            while ((cbRecvTail - cbOffset) >= USB_SERVER_HEADER_SIZE)
            {
                ULONG64 qwReqNonce = *(PULONG64)(pParseBuf + cbOffset + 0);
                ULONG cbPayload = *(PULONG)(pParseBuf + cbOffset + 8);

                // ★ 过滤 12 字节全零哑元短包尾标 (ZLP-Avoidance Trailer)
                if (qwReqNonce == 0 && cbPayload == 0)
                {
                    cbOffset += USB_SERVER_HEADER_SIZE;
                    continue;
                }

                // 校验单帧载荷下限与单槽上限（合法超槽帧明确拒收复位，防黑洞卡死）
                if (cbPayload < sizeof(LEECHRPC_MSG_HDR) || cbPayload > USB_SERVER_SLOT_USABLE_SIZE)
                {
                    ULONG resyncPos = 0;
                    if (UsbServer_FindResyncFrame(pParseBuf, cbRecvTail, cbOffset + 1, &resyncPos))
                    {
                        DBG("UsbServer_WorkerThread: resynchronized invalid/oversized payload %u at offset=%u -> %u",
                            cbPayload, cbOffset, resyncPos);
                        consecFrameSyncFailures = 0;
                        cbOffset = resyncPos;
                        continue;
                    }

                    DBG("UsbServer_WorkerThread: Invalid/oversized payload length %u (max %u) without resync anchor",
                        cbPayload, USB_SERVER_SLOT_USABLE_SIZE);
                    if (++consecFrameSyncFailures == 2)
                    {
                        ExceptionReporter_ReportFormat("UsbServer_Payload", STATUS_INFO_LENGTH_MISMATCH,
                            "Invalid/oversized payload length %u on pipe 0x%02X after consecutive desync", cbPayload, currentIn);
                    }
                    if (consecFrameSyncFailures >= 3)
                    {
                        fNeedDesyncReset = TRUE;
                    }
                    cbOffset = cbRecvTail;
                    break;
                }

                // USB-X-01 + US-P0-3: 剩余 >= 36B 时在分片等待前即刻前置校验 Magic / cbMsg / tpMsg，阻断伪大长度绕过重同步
                ULONG cbAvailNow = cbRecvTail - cbOffset;
                if (cbAvailNow >= USB_SERVER_HEADER_SIZE + sizeof(LEECHRPC_MSG_HDR))
                {
                    PLEECHRPC_MSG_HDR pPeekHdr = (PLEECHRPC_MSG_HDR)(pParseBuf + cbOffset + USB_SERVER_HEADER_SIZE);
                    if (pPeekHdr->dwMagic != LEECHRPC_MSGMAGIC ||
                        pPeekHdr->cbMsg != cbPayload ||
                        pPeekHdr->tpMsg <= LEECHRPC_MSGTYPE_NA ||
                        pPeekHdr->tpMsg > LEECHRPC_MSGTYPE_MAX)
                    {
                        ULONG resyncPos = 0;
                        if (UsbServer_FindResyncFrame(pParseBuf, cbRecvTail, cbOffset + 1, &resyncPos))
                        {
                            DBG("UsbServer_WorkerThread: resynchronized header mismatch at offset=%u -> %u", cbOffset, resyncPos);
                            consecFrameSyncFailures = 0;
                            cbOffset = resyncPos;
                            continue;
                        }

                        DBG("UsbServer_WorkerThread: Header mismatch (magic=0x%08X, cbMsg=%u, cbPayload=%u, tp=%u) without resync anchor",
                            pPeekHdr->dwMagic, pPeekHdr->cbMsg, cbPayload, pPeekHdr->tpMsg);
                        if (++consecFrameSyncFailures == 2)
                        {
                            ExceptionReporter_ReportFormat("UsbServer_Magic", STATUS_INVALID_IMAGE_FORMAT,
                                "Header mismatch: magic=0x%08X cbMsg=%u cbPayload=%u tp=%u pipe=0x%02X",
                                pPeekHdr->dwMagic, pPeekHdr->cbMsg, cbPayload, pPeekHdr->tpMsg, currentIn);
                        }
                        if (consecFrameSyncFailures >= 3)
                        {
                            fNeedDesyncReset = TRUE;
                        }
                        cbOffset = cbRecvTail;
                        break;
                    }
                }

                ULONG cbCurFrame = USB_SERVER_HEADER_SIZE + cbPayload;
                if (cbAvailNow < cbCurFrame)
                {
                    ULONG resyncPos = 0;
                    if (UsbServer_FindBoundedResyncFrame(pParseBuf, cbRecvTail, cbOffset + 1, cbRecvTail, &resyncPos))
                    {
                        DBG("UsbServer_WorkerThread: Discarding truncated frame (have=%u, need=%u), resynced at %u -> %u",
                            cbAvailNow, cbCurFrame, cbOffset, resyncPos);
                        consecFrameSyncFailures = 0;
                        cbOffset = resyncPos;
                        continue;
                    }
                    break;
                }
                if (!UsbServer_HasValidNextBoundary(pParseBuf, cbRecvTail, cbOffset + cbCurFrame))
                {
                    ULONG resyncPos = 0;
                    if (UsbServer_FindBoundedResyncFrame(pParseBuf, cbRecvTail, cbOffset + 1, cbOffset + cbCurFrame, &resyncPos))
                    {
                        DBG("UsbServer_WorkerThread: Discarding coalesced truncated frame (frame=%u, tail=%u), resynced at %u -> %u",
                            cbCurFrame, cbRecvTail - cbOffset, cbOffset, resyncPos);
                        consecFrameSyncFailures = 0;
                        cbOffset = resyncPos;
                        continue;
                    }
                }

                PUCHAR pbPayload = pParseBuf + cbOffset + USB_SERVER_HEADER_SIZE;
                PLEECHRPC_MSG_HDR pHdr = (PLEECHRPC_MSG_HDR)pbPayload;

                consecFrameSyncFailures = 0;
                ULONG cbEstNeeded = 256;
                if (cbPayload >= sizeof(LEECHRPC_MSG_BIN))
                {
                    PLEECHRPC_MSG_BIN pBinPeek = (PLEECHRPC_MSG_BIN)pbPayload;
                    if (pBinPeek->tpMsg == LEECHRPC_MSGTYPE_READSCATTER_REQ)
                    {
                        ULONG cMEMs = (ULONG)pBinPeek->qwData[0];
                        ULONG cbMax = (ULONG)pBinPeek->qwData[1];
                        if (cMEMs <= 0x2000 && cbMax <= (cMEMs << 12))
                        {
                            cbEstNeeded = sizeof(LEECHRPC_MSG_BIN) + cMEMs * sizeof(MEM_SCATTER) + cbMax + 32;
                        }
                    }
                }

                // USB-X-02 + US-P2-1: 按 USB_SERVER_SLOT_USABLE_SIZE 判定溢出；后续为大帧 (>=64KB) 且已满 256KB 时自适应早发
                BOOLEAN fOverflowFlush = (cbSendTotal + USB_SERVER_HEADER_SIZE + cbEstNeeded > USB_SERVER_SLOT_USABLE_SIZE);
                BOOLEAN fPipelineFlush = (cbSendTotal >= USB_SERVER_PIPELINE_FLUSH_BYTES && cbEstNeeded >= (64 * 1024));
                if (cbSendTotal > 0 && (fOverflowFlush || fPipelineFlush))
                {
                    UsbServer_FlushSendSlot(UserVar, &curSlot, &pCurSendBuf, &pCurSendMdl, &cbSendTotal,
                                            &cbBatchWireSend, &tscSendWait, &fBatchFallback, &consecWriteErrors);
                }

                PUCHAR pbDirectOut = NULL;
                ULONG cbDirectOutMax = 0;
                if (cbSendTotal + USB_SERVER_HEADER_SIZE < USB_SERVER_SLOT_USABLE_SIZE)
                {
                    pbDirectOut = pCurSendBuf + cbSendTotal + USB_SERVER_HEADER_SIZE;
                    cbDirectOutMax = USB_SERVER_SLOT_USABLE_SIZE - (cbSendTotal + USB_SERVER_HEADER_SIZE);
                }

                PUCHAR pbRsp = NULL;
                ULONG cbRsp = 0;
                // US-P0-3: 传入已强校验的外层 cbPayload，杜绝绕过 RpcDispatcher 长度检查
                status = MkRpc_DispatchCommandEx(&g_UsbServer.TransportCtx, pbPayload, cbPayload, &pbRsp, &cbRsp,
                                                 (cbDirectOutMax >= 256) ? pbDirectOut : NULL, (cbDirectOutMax >= 256) ? cbDirectOutMax : 0);

                if (NT_SUCCESS(status) && pbRsp && cbRsp > 0)
                {
                    ULONG cbTotalFrame = USB_SERVER_HEADER_SIZE + cbRsp;

                    if (pbRsp == pbDirectOut)
                    {
                        *(PULONG64)(pCurSendBuf + cbSendTotal + 0) = qwReqNonce;
                        *(PULONG)(pCurSendBuf + cbSendTotal + 8) = cbRsp;
                        cbSendTotal += cbTotalFrame;
                        g_UsbServer.TotalRequestsHandled++;
                    }
                    else
                    {
                        fBatchFallback = TRUE;
                        if (pCurSendBuf && (cbSendTotal + cbTotalFrame <= USB_SERVER_SLOT_USABLE_SIZE))
                        {
                            *(PULONG64)(pCurSendBuf + cbSendTotal + 0) = qwReqNonce;
                            *(PULONG)(pCurSendBuf + cbSendTotal + 8) = cbRsp;
                            UserVar->Func.RtlCopyMemory(pCurSendBuf + cbSendTotal + USB_SERVER_HEADER_SIZE, pbRsp, cbRsp);
                            cbSendTotal += cbTotalFrame;
                            g_UsbServer.TotalRequestsHandled++;
                        }
                        else
                        {
                            if (cbSendTotal > 0)
                            {
                                UsbServer_FlushSendSlot(UserVar, &curSlot, &pCurSendBuf, &pCurSendMdl, &cbSendTotal,
                                                        &cbBatchWireSend, &tscSendWait, &fBatchFallback, &consecWriteErrors);
                            }

                            ULONG64 tWaitAll0 = MK_PERF_RDTSC();
                            NTSTATUS drainSt = UsbServer_DrainWriteSlots(UserVar);
                            if (!NT_SUCCESS(drainSt))
                            {
                                UsbServer_RecoverOutPipe(UserVar, &consecWriteErrors);
                            }

                            // USB-X-02 + US-P2-3: 超槽大响应预留 12B ZLP-Avoidance 尾标且免冗余清零
                            BOOLEAN fNeedTrailer = ((cbTotalFrame & 0x1FF) == 0);
                            ULONG cbSendWithTrailer = cbTotalFrame + (fNeedTrailer ? USB_SERVER_HEADER_SIZE : 0);
                            PMDL pTempPagesMdl = NULL;
                            PUCHAR pSendBuf = UsbServer_AllocHeadlessBuffer(UserVar, cbSendWithTrailer, FALSE, &pTempPagesMdl);
                            if (pSendBuf)
                            {
                                *(PULONG64)(pSendBuf + 0) = qwReqNonce;
                                *(PULONG)(pSendBuf + 8) = cbRsp;
                                UserVar->Func.RtlCopyMemory(pSendBuf + USB_SERVER_HEADER_SIZE, pbRsp, cbRsp);
                                if (fNeedTrailer)
                                {
                                    *(PULONG64)(pSendBuf + cbTotalFrame + 0) = 0;
                                    *(PULONG)(pSendBuf + cbTotalFrame + 8) = 0;
                                }
                                ULONG cbWritten = 0;
                                status = UsbHub_BulkWrite(UserVar, pSendBuf, cbSendWithTrailer, &cbWritten);
                                if (NT_SUCCESS(status))
                                {
                                    g_UsbServer.TotalRequestsHandled++;
                                    cbBatchWireSend += cbSendWithTrailer;
                                    consecWriteErrors = 0;
                                }
                                else
                                {
                                    UsbServer_RecoverOutPipe(UserVar, &consecWriteErrors);
                                }
                                UsbServer_FreeHeadlessBuffer(UserVar, pSendBuf, pTempPagesMdl);
                            }
                            else
                            {
                                // 超槽缓冲分配失败时构造标准错误回包，避免客户端 10s 超时
                                LEECHRPC_MSG_HDR hdrOom = {0};
                                hdrOom.dwMagic = LEECHRPC_MSGMAGIC;
                                hdrOom.cbMsg = sizeof(LEECHRPC_MSG_HDR);
                                hdrOom.tpMsg = (LEECHRPC_MSGTYPE)((pHdr->tpMsg & 1) ? (pHdr->tpMsg + 1) : pHdr->tpMsg);
                                hdrOom.fMsgResult = FALSE;
                                hdrOom.dwRpcClientID = pHdr->dwRpcClientID;
                                *(PULONG64)(pCurSendBuf + 0) = qwReqNonce;
                                *(PULONG)(pCurSendBuf + 8) = sizeof(hdrOom);
                                UserVar->Func.RtlCopyMemory(pCurSendBuf + USB_SERVER_HEADER_SIZE, &hdrOom, sizeof(hdrOom));
                                cbSendTotal = USB_SERVER_HEADER_SIZE + sizeof(hdrOom);
                            }
                            tscSendWait += (MK_PERF_RDTSC() - tWaitAll0);
                        }

                        UserVar->Func.ExFreePoolWithTag(pbRsp, LC_POOL_TAG);
                    }
                    pbRsp = NULL;
                }
                else
                {
                    if (pbRsp && pbRsp != pbDirectOut)
                    {
                        UserVar->Func.ExFreePoolWithTag(pbRsp, LC_POOL_TAG);
                        pbRsp = NULL;
                    }

                    ExceptionReporter_ReportFormat("UsbServer_Dispatch", status,
                        "MkRpc_DispatchCommandEx failed (tpMsg=0x%08X, status=0x%08X)", pHdr->tpMsg, status);

                    // US-P1-7: 补齐 tpMsg / dwRpcClientID，满槽时先 Flush 再写入，绝不丢弃错误回包
                    LEECHRPC_MSG_HDR hdrErr = {0};
                    hdrErr.dwMagic = LEECHRPC_MSGMAGIC;
                    hdrErr.cbMsg = sizeof(LEECHRPC_MSG_HDR);
                    hdrErr.tpMsg = (LEECHRPC_MSGTYPE)((pHdr->tpMsg & 1) ? (pHdr->tpMsg + 1) : pHdr->tpMsg);
                    hdrErr.fMsgResult = FALSE;
                    hdrErr.dwRpcClientID = pHdr->dwRpcClientID;

                    ULONG cbErrTotal = USB_SERVER_HEADER_SIZE + sizeof(hdrErr);
                    if (cbSendTotal + cbErrTotal > USB_SERVER_SLOT_USABLE_SIZE)
                    {
                        UsbServer_FlushSendSlot(UserVar, &curSlot, &pCurSendBuf, &pCurSendMdl, &cbSendTotal,
                                                &cbBatchWireSend, &tscSendWait, &fBatchFallback, &consecWriteErrors);
                    }
                    if (pCurSendBuf && (cbSendTotal + cbErrTotal <= USB_SERVER_SLOT_USABLE_SIZE))
                    {
                        *(PULONG64)(pCurSendBuf + cbSendTotal + 0) = qwReqNonce;
                        *(PULONG)(pCurSendBuf + cbSendTotal + 8) = sizeof(hdrErr);
                        UserVar->Func.RtlCopyMemory(pCurSendBuf + cbSendTotal + USB_SERVER_HEADER_SIZE, &hdrErr, sizeof(hdrErr));
                        cbSendTotal += cbErrTotal;
                    }
                }

                cbOffset += cbCurFrame;
            }

            // 仅最后一段允许保留未收齐尾残片到 pRecvStitchBuf
            if (!fNeedDesyncReset && segIdx == (segCount - 1) && cbOffset < cbRecvTail)
            {
                ULONG cbTailLeft = cbRecvTail - cbOffset;
                if (cbTailLeft < USB_SERVER_SLOT_SIZE && UserVar->Func.memmove)
                {
                    UserVar->Func.memmove(g_UsbServer.pRecvStitchBuf, pParseBuf + cbOffset, cbTailLeft);
                    cbRemain = cbTailLeft;
                    qpcRemainStart = nowQpc;
                }
                else
                {
                    cbRemain = 0;
                    qpcRemainStart = 0;
                }
            }
        }

        if (cbSendTotal > 0)
        {
            UsbServer_FlushSendSlot(UserVar, &curSlot, &pCurSendBuf, &pCurSendMdl, &cbSendTotal,
                                    &cbBatchWireSend, &tscSendWait, &fBatchFallback, &consecWriteErrors);
        }

        MkRpc_PerfRecordIo(&g_UsbServer.TransportCtx, MK_PERF_TRANSPORT_USB, cbFastRead, cbBatchWireSend, tscRecvWait, tscSendWait,
                           fBatchFallback);

        // US-P1-7: 持续失步 >= 3 次触发 IN 管道自愈复位
        if (fNeedDesyncReset)
        {
            DBG("UsbServer_WorkerThread: Consecutive frame desync (%u), performing IN pipe self-healing reset...",
                consecFrameSyncFailures);
            UsbHub_CancelReadSlots(UserVar);
            fRecvSlotPosted[0] = FALSE;
            fRecvSlotPosted[1] = FALSE;
            curRecvSlot = 0;
            cbRemain = 0;
            qpcRemainStart = 0;
            consecFrameSyncFailures = 0;
            UsbHub_AbortPipe(UserVar, TRUE);
            UsbHub_ResetPipe(UserVar, TRUE);
            continue;
        }

        // US-P2-1: 本轮解析与残片转移完毕，立即将已消费槽重新挂回 xHCI Ring，维持双槽在飞
        if (fNeedRepostConsumed && g_UsbServer.fRunning && !fRecvSlotPosted[consumedRecvSlot])
        {
            if (NT_SUCCESS(UsbHub_BulkReadAsync(UserVar, consumedRecvSlot, g_UsbServer.pRecvBufSlot[consumedRecvSlot],
                                                g_UsbServer.pRecvMdlSlot[consumedRecvSlot], USB_SERVER_SLOT_SIZE)))
            {
                fRecvSlotPosted[consumedRecvSlot] = TRUE;
            }
        }
    }

    if (g_UsbServer.fHubMode)
    {
        UsbHub_CancelReadSlots(UserVar);
        UsbServer_DrainWriteSlots(UserVar);
    }

worker_exit:
    g_UsbServer.ActiveConnections = 0;
    DBG("UsbServer_WorkerThread: Exited");

    if (UserVar && UserVar->Func.KeSetEvent)
    {
        UserVar->Func.KeSetEvent(&g_UsbServer.ReadyEvent, IO_NO_INCREMENT, FALSE);
        UserVar->Func.KeSetEvent(&g_UsbServer.WorkerExitEvent, IO_NO_INCREMENT, FALSE);
    }
}

static BOOLEAN UsbServer_IsMi05Device(_In_opt_ PCWSTR pszPath)
{
    if (!pszPath)
    {
        return FALSE;
    }
    for (PCWSTR p = pszPath; *p != L'\0'; p++)
    {
        if ((p[0] == L'm' || p[0] == L'M') && (p[1] == L'i' || p[1] == L'I') && (p[2] == L'_') && (p[3] == L'0') && (p[4] == L'5'))
        {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN UsbServer_ContainsSubstrCaseless(_In_reads_(cchStr) PCWSTR pszStr, _In_ ULONG cchStr, _In_ PCWSTR pszSub)
{
    if (!pszStr || !pszSub || cchStr == 0)
    {
        return FALSE;
    }
    ULONG subLen = 0;
    while (pszSub[subLen] != L'\0')
    {
        subLen++;
    }
    if (subLen == 0 || subLen > cchStr)
    {
        return FALSE;
    }

    for (ULONG i = 0; i <= cchStr - subLen; i++)
    {
        BOOLEAN match = TRUE;
        for (ULONG j = 0; j < subLen; j++)
        {
            WCHAR c1 = pszStr[i + j];
            WCHAR c2 = pszSub[j];
            if (c1 >= L'a' && c1 <= L'z')
                c1 -= 32;
            if (c2 >= L'a' && c2 <= L'z')
                c2 -= 32;
            if (c1 != c2)
            {
                match = FALSE;
                break;
            }
        }
        if (match)
        {
            return TRUE;
        }
    }
    return FALSE;
}

/*
 * UsbServer_ProbeAndInitCandidate — 验证候选设备是否为 WinUSB，执行零 IOCTL 内存管道扫描与 USBHUB3 PDO 穿透。
 * 注意：必须保持赢家候选的 hDev 与 pFileObj 打开状态，防止 WinUsb!EvtFileCleanup 触发 WdfDeviceResumeIdle
 * 导致 MI_05 接口进入 D2/D3 选择性挂起 (Selective Suspend) 及 WdfIoTargetStop 停止管道。
 */
static BOOLEAN UsbServer_ProbeAndInitCandidate(
    _In_  MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_  HANDLE hDev,
    _In_  UCHAR reqPipeIn,
    _In_  UCHAR reqPipeOut,
    _Out_ PFILE_OBJECT *ppFileObj,
    _Out_ PUCHAR pPipeIn,
    _Out_ PUCHAR pPipeOut)
{
    *ppFileObj = NULL;
    PFILE_OBJECT pFileObj = NULL;
    NTSTATUS status = UserVar->Func.ObReferenceObjectByHandle(hDev, EVENT_ALL_ACCESS, NULL, KernelMode, (PVOID *)&pFileObj, NULL);
    if (!NT_SUCCESS(status) || !pFileObj || !pFileObj->DeviceObject)
    {
        if (pFileObj)
            UserVar->Func.ObfDereferenceObject(pFileObj);
        return FALSE;
    }

    BOOLEAN bIsWinUsb = FALSE;
    PDEVICE_OBJECT pDev = pFileObj->DeviceObject;
    while (pDev != NULL)
    {
        if (pDev->DriverObject != NULL && pDev->DriverObject->DriverName.Buffer != NULL)
        {
            UNICODE_STRING drvName = pDev->DriverObject->DriverName;
            if (UsbServer_ContainsSubstrCaseless(drvName.Buffer, drvName.Length / sizeof(WCHAR), L"WINUSB"))
            {
                bIsWinUsb = TRUE;
                break;
            }
        }
        pDev = pDev->AttachedDevice;
    }

    if (!bIsWinUsb)
    {
        UserVar->Func.ObfDereferenceObject(pFileObj);
        return FALSE;
    }

    UCHAR epIn = reqPipeIn;
    UCHAR epOut = reqPipeOut;
    NTSTATUS hubStatus = UsbHub_Init(UserVar, pFileObj->DeviceObject, &epIn, &epOut);
    if (!NT_SUCCESS(hubStatus) || epIn == 0 || epOut == 0)
    {
        UserVar->Func.ObfDereferenceObject(pFileObj);
        return FALSE;
    }

    *ppFileObj = pFileObj;
    *pPipeIn = epIn;
    *pPipeOut = epOut;
    return TRUE;
}

static NTSTATUS UsbServer_AutoDetectDeviceAndPipes(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_opt_ PMK_SERVER_START_PARAMS pParams,
                                                   _Out_ PHANDLE phDevice, _Out_ PFILE_OBJECT *ppFileObj,
                                                   _Out_ PUCHAR pPipeIn, _Out_ PUCHAR pPipeOut,
                                                   _Out_writes_(cchMaxPath) PWSTR pszSelectedPath, _In_ ULONG cchMaxPath,
                                                   _In_ BOOLEAN bQuiet)
{
    if (!UserVar || !phDevice || !ppFileObj || !pPipeIn || !pPipeOut || !pszSelectedPath || cchMaxPath == 0)
    {
        return STATUS_INVALID_PARAMETER;
    }

    *phDevice = NULL;
    *ppFileObj = NULL;
    UCHAR reqIn = pParams ? pParams->PipeIn : 0;
    UCHAR reqOut = pParams ? pParams->PipeOut : 0;

    // 1. 若外部显式传入指定 DevicePath 则优先打开
    if (pParams && pParams->DevicePath[0] != L'\0')
    {
        UNICODE_STRING ustrExplicit;
        UserVar->Func.RtlInitUnicodeString(&ustrExplicit, pParams->DevicePath);

        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &ustrExplicit, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        IO_STATUS_BLOCK iosb = {0};
        HANDLE hDev = NULL;
        NTSTATUS status =
            UserVar->Func.ZwCreateFile(&hDev, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, FILE_NON_DIRECTORY_FILE, NULL, 0);

        if (NT_SUCCESS(status) && hDev)
        {
            PFILE_OBJECT pFileObj = NULL;
            if (UsbServer_ProbeAndInitCandidate(UserVar, hDev, reqIn, reqOut, &pFileObj, pPipeIn, pPipeOut))
            {
                *phDevice = hDev;
                *ppFileObj = pFileObj;
                ULONG copyLen = 0;
                while (pParams->DevicePath[copyLen] != L'\0' && copyLen < cchMaxPath - 1)
                {
                    pszSelectedPath[copyLen] = pParams->DevicePath[copyLen];
                    copyLen++;
                }
                pszSelectedPath[copyLen] = L'\0';
                return STATUS_SUCCESS;
            }
            UserVar->Func.ZwClose(hDev);
        }
    }

    // 2. 遍历系统设备接口，专门匹配 MI_05 接口
    static const GUID guidWinUsbGeneric = {0xDEE824EF, 0x729B, 0x4A0E, {0x9C, 0x14, 0xB7, 0x11, 0x7D, 0x33, 0xA8, 0x17}};
    static const GUID guidZadigCustom = {0xBC103702, 0xDD72, 0x406F, {0x9B, 0x28, 0x95, 0xC8, 0x68, 0x33, 0x7B, 0x59}};
    static const GUID guidUsb3380 = {0xF72FE0D4, 0xCBCB, 0x407d, {0x88, 0x14, 0x9E, 0xD6, 0x73, 0xD0, 0xDD, 0x6B}};
    static const GUID guidWinUsbTest = {0xDA812BFF, 0x12C3, 0x46A2, {0x8E, 0x2B, 0xDB, 0xD3, 0xB7, 0x83, 0x4C, 0x43}};
    const GUID *targetGuids[] = {&guidWinUsbGeneric, &guidZadigCustom, &guidUsb3380, &guidWinUsbTest};

    for (ULONG g = 0; g < sizeof(targetGuids) / sizeof(targetGuids[0]); g++)
    {
        PWSTR pLinkList = NULL;
        NTSTATUS ifStatus = UserVar->Func.IoGetDeviceInterfaces(targetGuids[g], NULL, 0x00000001, &pLinkList);
        if (!NT_SUCCESS(ifStatus) || !pLinkList)
        {
            continue;
        }

        for (PWSTR pCur = pLinkList; *pCur != L'\0';)
        {
            ULONG curLen = 0;
            while (pCur[curLen] != L'\0')
            {
                curLen++;
            }

            if (UsbServer_IsMi05Device(pCur))
            {
                UNICODE_STRING ustrDevice;
                UserVar->Func.RtlInitUnicodeString(&ustrDevice, pCur);

                OBJECT_ATTRIBUTES oa;
                InitializeObjectAttributes(&oa, &ustrDevice, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

                IO_STATUS_BLOCK iosb = {0};
                HANDLE hDev = NULL;
                NTSTATUS status = UserVar->Func.ZwCreateFile(&hDev, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL,
                                                             FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                                             FILE_OPEN, FILE_NON_DIRECTORY_FILE, NULL, 0);

                if (NT_SUCCESS(status) && hDev)
                {
                    PFILE_OBJECT pFileObj = NULL;
                    if (UsbServer_ProbeAndInitCandidate(UserVar, hDev, reqIn, reqOut, &pFileObj, pPipeIn, pPipeOut))
                    {
                        *phDevice = hDev;
                        *ppFileObj = pFileObj;
                        ULONG copyLen = (curLen < cchMaxPath - 1) ? curLen : (cchMaxPath - 1);
                        for (ULONG k = 0; k < copyLen; k++)
                        {
                            pszSelectedPath[k] = pCur[k];
                        }
                        pszSelectedPath[copyLen] = L'\0';

                        UserVar->Func.ExFreePoolWithTag(pLinkList, 0);
                        DBG("UsbServer_AutoDetect: Selected MI_05 device! Path: %ws, PipeIn=0x%02X, PipeOut=0x%02X",
                            pszSelectedPath, *pPipeIn, *pPipeOut);
                        return STATUS_SUCCESS;
                    }
                    UserVar->Func.ZwClose(hDev);
                }
            }

            pCur += (curLen + 1);
        }

        UserVar->Func.ExFreePoolWithTag(pLinkList, 0);
    }

    if (!bQuiet)
    {
        DBG("UsbServer_AutoDetect: No MI_05 USB transport device found in system");
        ExceptionReporter_ReportFormat("UsbServer_AutoDetect", STATUS_DEVICE_NOT_CONNECTED,
            "No active WinUSB MI_05 device found in system");
    }
    return STATUS_DEVICE_NOT_CONNECTED;
}

NTSTATUS UsbServer_Init(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_opt_ PMK_SERVER_START_PARAMS pParams)
{
    if (!UserVar)
    {
        return STATUS_INVALID_PARAMETER;
    }

    if (g_UsbServer.fRunning)
    {
        DBG("UsbServer_Init: USB server already running");
        return STATUS_ALREADY_COMMITTED;
    }

    UserVar->Func.RtlZeroMemory(&g_UsbServer, sizeof(MK_USB_SERVER));

    HANDLE hDev = NULL;
    PFILE_OBJECT pFileObj = NULL;
    UCHAR pipeIn = 0;
    UCHAR pipeOut = 0;
    NTSTATUS status = UsbServer_AutoDetectDeviceAndPipes(UserVar, pParams, &hDev, &pFileObj, &pipeIn, &pipeOut, g_UsbServer.DevicePath, 260, FALSE);

    if (!NT_SUCCESS(status))
    {
        DBG("UsbServer_Init: Auto-detect failed, status=0x%08X", status);
        if (Transport_GetLastErrorDesc()[0] == '\0')
        {
            Transport_SetLastErrorDesc("[USB:AutoDetect] No active WinUSB MI_05 candidate interface found");
        }
        return status;
    }

    g_UsbServer.hDevice = hDev;
    g_UsbServer.pFileObj = pFileObj;
    g_UsbServer.PipeIn = pipeIn;
    g_UsbServer.PipeOut = pipeOut;
    g_UsbServer.fHubMode = TRUE;

    // ★★★ 无头 MDL 物理页分配（零 PoolBigPageTable 登记，单槽 MDL 头部 2224B < 4KB 落入 Small Pool，符合 ADR-0095）★★★
    BOOLEAN fBufAllocOk = TRUE;
    for (ULONG i = 0; i < USBHUB_RECV_SLOT_COUNT; i++)
    {
        g_UsbServer.pRecvBufSlot[i] =
            UsbServer_AllocHeadlessBuffer(UserVar, USB_SERVER_SLOT_SIZE, TRUE, &g_UsbServer.pRecvPagesMdlSlot[i]);
        if (!g_UsbServer.pRecvBufSlot[i])
            fBufAllocOk = FALSE;
    }
    g_UsbServer.pRecvStitchBuf =
        UsbServer_AllocHeadlessBuffer(UserVar, USB_SERVER_SLOT_SIZE, TRUE, &g_UsbServer.pRecvStitchPagesMdl);
    if (!g_UsbServer.pRecvStitchBuf)
        fBufAllocOk = FALSE;
    g_UsbServer.pFastRecvBuf = g_UsbServer.pRecvBufSlot[0];

    for (ULONG i = 0; i < USBHUB_SEND_SLOT_COUNT; i++)
    {
        g_UsbServer.pSendBufSlot[i] =
            UsbServer_AllocHeadlessBuffer(UserVar, USB_SERVER_SLOT_SIZE, TRUE, &g_UsbServer.pSendPagesMdlSlot[i]);
        if (!g_UsbServer.pSendBufSlot[i])
            fBufAllocOk = FALSE;
    }
    g_UsbServer.pFastSendBuf = g_UsbServer.pSendBufSlot[0];

    // US-P1-1: 强检所有常驻传输 MDL 分配成功（移除残损非 MDL 回退分支）
    if (fBufAllocOk && UserVar->Func.IoAllocateMdl && UserVar->Func.MmBuildMdlForNonPagedPool)
    {
        for (ULONG i = 0; i < USBHUB_RECV_SLOT_COUNT; i++)
        {
            g_UsbServer.pRecvMdlSlot[i] = UserVar->Func.IoAllocateMdl(g_UsbServer.pRecvBufSlot[i], USB_SERVER_SLOT_SIZE, FALSE, FALSE, NULL);
            if (!g_UsbServer.pRecvMdlSlot[i])
            {
                fBufAllocOk = FALSE;
                break;
            }
            UserVar->Func.MmBuildMdlForNonPagedPool(g_UsbServer.pRecvMdlSlot[i]);
        }
        for (ULONG i = 0; fBufAllocOk && i < USBHUB_SEND_SLOT_COUNT; i++)
        {
            g_UsbServer.pSendMdlSlot[i] = UserVar->Func.IoAllocateMdl(g_UsbServer.pSendBufSlot[i], USB_SERVER_SLOT_SIZE, FALSE, FALSE, NULL);
            if (!g_UsbServer.pSendMdlSlot[i])
            {
                fBufAllocOk = FALSE;
                break;
            }
            UserVar->Func.MmBuildMdlForNonPagedPool(g_UsbServer.pSendMdlSlot[i]);
        }
    }
    else
    {
        fBufAllocOk = FALSE;
    }

    if (!fBufAllocOk)
    {
        g_UsbServer.fHubMode = FALSE;
        UsbHub_Cleanup(UserVar);
        UsbServer_FreeFastBuffers(UserVar);
        if (g_UsbServer.pFileObj)
        {
            UserVar->Func.ObfDereferenceObject(g_UsbServer.pFileObj);
            g_UsbServer.pFileObj = NULL;
        }
        if (g_UsbServer.hDevice)
        {
            UserVar->Func.ZwClose(g_UsbServer.hDevice);
            g_UsbServer.hDevice = NULL;
        }
        Transport_SetLastErrorDesc("[USB:Memory] Insufficient headless MDL pages or transfer MDLs for FastBuf");
        ExceptionReporter_ReportFormat("UsbServer_Init_Memory", STATUS_INSUFFICIENT_RESOURCES,
            "Insufficient headless MDL pages or transfer MDLs for USB FastBuf");
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    if (!UserVar->Func.PsCreateSystemThread || !UserVar->Func.ObReferenceObjectByHandle ||
        !UserVar->Func.pPsThreadType || !(*UserVar->Func.pPsThreadType))
    {
        g_UsbServer.fHubMode = FALSE;
        UsbHub_Cleanup(UserVar);
        UsbServer_FreeFastBuffers(UserVar);
        if (g_UsbServer.pFileObj)
        {
            UserVar->Func.ObfDereferenceObject(g_UsbServer.pFileObj);
            g_UsbServer.pFileObj = NULL;
        }
        if (g_UsbServer.hDevice)
        {
            UserVar->Func.ZwClose(g_UsbServer.hDevice);
            g_UsbServer.hDevice = NULL;
        }
        ExceptionReporter_ReportFormat("UsbServer_Init_ThreadApi", STATUS_PROCEDURE_NOT_FOUND,
            "PsCreateSystemThread or PsThreadType missing in UserVar");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    UserVar->Func.KeInitializeEvent(&g_UsbServer.WorkerExitEvent, NotificationEvent, FALSE);
    UserVar->Func.KeInitializeEvent(&g_UsbServer.StopEvent, NotificationEvent, FALSE);
    UserVar->Func.KeInitializeEvent(&g_UsbServer.ReadyEvent, NotificationEvent, FALSE);
    g_UsbServer.fRunning = TRUE;

    HANDLE hThread = NULL;
    NTSTATUS threadSt = UserVar->Func.PsCreateSystemThread(
        &hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL, UsbServer_WorkerThread, (PVOID)UserVar);
    if (!NT_SUCCESS(threadSt) || !hThread)
    {
        g_UsbServer.fRunning = FALSE;
        g_UsbServer.fHubMode = FALSE;
        UsbHub_Cleanup(UserVar);
        UsbServer_FreeFastBuffers(UserVar);
        if (g_UsbServer.pFileObj)
        {
            UserVar->Func.ObfDereferenceObject(g_UsbServer.pFileObj);
            g_UsbServer.pFileObj = NULL;
        }
        if (g_UsbServer.hDevice)
        {
            UserVar->Func.ZwClose(g_UsbServer.hDevice);
            g_UsbServer.hDevice = NULL;
        }
        ExceptionReporter_ReportFormat("UsbServer_Init_Thread", threadSt,
            "PsCreateSystemThread failed: 0x%08X", threadSt);
        return NT_SUCCESS(threadSt) ? STATUS_UNSUCCESSFUL : threadSt;
    }

    NTSTATUS refSt = UserVar->Func.ObReferenceObjectByHandle(
        hThread, THREAD_ALL_ACCESS, *UserVar->Func.pPsThreadType, KernelMode, &g_UsbServer.pWorkerThread, NULL);
    UserVar->Func.ZwClose(hThread);
    if (!NT_SUCCESS(refSt))
    {
        g_UsbServer.pWorkerThread = NULL;
    }

    // 等待工作线程完成 AbortPipe / ResetPipe / 初始 FIFO Drain 并投递首轮 BulkReadAsync（带 5s 超时保护）
    if (UserVar->Func.KeWaitForSingleObject)
    {
        LARGE_INTEGER readyTimeout;
        readyTimeout.QuadPart = -10LL * 1000LL * 5000LL; // 5000ms
        NTSTATUS waitSt = UserVar->Func.KeWaitForSingleObject(&g_UsbServer.ReadyEvent, Executive, KernelMode, FALSE, &readyTimeout);
        if (waitSt == STATUS_TIMEOUT)
        {
            DBG("UsbServer_Init: WARN: Timed out waiting 5000ms for worker thread readiness");
        }
        else if (!NT_SUCCESS(waitSt))
        {
            DBG("UsbServer_Init: WARN: Wait for ReadyEvent returned 0x%08X", waitSt);
        }
        if (!g_UsbServer.fRunning)
        {
            DBG("UsbServer_Init: Worker thread exited prematurely before becoming ready");
            UsbServer_Stop(UserVar);
            Transport_SetLastErrorDesc("[USB:Ready] Worker thread exited before pipe initialization completed");
            return STATUS_DEVICE_NOT_READY;
        }
    }

    DBG("UsbServer_Init: USB Server started successfully (PipeIn=0x%02X, PipeOut=0x%02X)", g_UsbServer.PipeIn, g_UsbServer.PipeOut);
    return STATUS_SUCCESS;
}

VOID UsbServer_Stop(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!UserVar || (!g_UsbServer.fRunning && !g_UsbServer.pWorkerThread))
    {
        return;
    }

    DBG("UsbServer_Stop: Stopping USB Server...");
    // US-P0-1 + US-P0-2 + US-P3-1: 严禁无锁跨线程调 AbortPipe，改置 fRunning=FALSE + StopEvent + SpinLock 取消活跃 IRP
    g_UsbServer.fRunning = FALSE;
    if (UserVar->Func.KeSetEvent)
    {
        UserVar->Func.KeSetEvent(&g_UsbServer.StopEvent, IO_NO_INCREMENT, FALSE);
    }
    UsbHub_CancelActiveIrps(UserVar);

    // 严格等待 Worker 线程彻底退出代码段后再释放资源（严禁超时强拆触发卸载蓝屏）
    PVOID pWorkerThread = InterlockedExchangePointer(&g_UsbServer.pWorkerThread, NULL);
    if (pWorkerThread)
    {
        UserVar->Func.KeWaitForSingleObject(pWorkerThread, Executive, KernelMode, FALSE, NULL);
        UserVar->Func.ObfDereferenceObject(pWorkerThread);
        DBG("UsbServer_Stop: Worker thread exited cleanly");
    }
    else
    {
        UserVar->Func.KeWaitForSingleObject(&g_UsbServer.WorkerExitEvent, Executive, KernelMode, FALSE, NULL);
        DBG("UsbServer_Stop: Worker exit event signaled");
    }

    if (g_UsbServer.fHubMode)
    {
        g_UsbServer.fHubMode = FALSE;
        UsbHub_Cleanup(UserVar);
    }

    if (g_UsbServer.pFileObj)
    {
        UserVar->Func.ObfDereferenceObject(g_UsbServer.pFileObj);
        g_UsbServer.pFileObj = NULL;
    }

    if (g_UsbServer.hDevice)
    {
        UserVar->Func.ZwClose(g_UsbServer.hDevice);
        g_UsbServer.hDevice = NULL;
    }

    UsbServer_FreeFastBuffers(UserVar);

    g_UsbServer.PipeIn = 0;
    g_UsbServer.PipeOut = 0;
    g_UsbServer.Cached_hLC = NULL;
    g_UsbServer.Cached_dwRpcClientID = 0;
    DBG("UsbServer_Stop: USB Server stopped completely");
}

VOID UsbServer_GetStatus(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Out_ PULONG pActiveConnections, _Out_ PBOOLEAN pfRunning)
{
    UNREFERENCED_PARAMETER(UserVar);
    if (pActiveConnections)
    {
        *pActiveConnections = (ULONG)g_UsbServer.ActiveConnections;
    }
    if (pfRunning)
    {
        *pfRunning = g_UsbServer.fRunning;
    }
}
#else
typedef int dummy_usb_server_translation_unit;
#endif
