#include "Common.h"
#include "ExceptionReporter.h"
#include "Struct.h"
#include "usb_hub.h"
#include "usb_server.h"

#if ENABLE_TRANSPORT_MODES
static MACHENIKE_KERNEL_INTERFACE *g_pUsbHubUserVar = NULL;
static PDEVICE_OBJECT g_pWinUsbFdo = NULL;
static PDEVICE_OBJECT g_pLowerDev = NULL;
static PDEVICE_OBJECT g_pHubPdo = NULL;
static PDEVICE_OBJECT g_pTargetPdo = NULL;
static PVOID g_UcxUsbDeviceHandle = NULL;
static USBD_PIPE_HANDLE g_PipeHandleIn = NULL;
static USBD_PIPE_HANDLE g_PipeHandleOut = NULL;
static UCHAR g_EpIn = 0;
static UCHAR g_EpOut = 0;
static BOOLEAN g_HubReady = FALSE;
static PDRIVER_DISPATCH g_pUsbOriginalDispatch = NULL;
volatile ULONG g_UsbHubLastUsbdStatus = 0;

// 缓存 Wdf01000.sys 基址与上限，避免重复无锁遍历系统模块链
static ULONG_PTR g_CachedWdfBase = 0;
static ULONG_PTR g_CachedWdfEnd = 0;

// SpinLock 保护活跃 IRP 取消与 Cleanup 生命周期同步（杜绝跨线程 AbortPipe TOCTOU UAF）
static KSPIN_LOCK g_HubCancelLock = 0;
static volatile LONG g_HubCancelLockInit = 0;
static BOOLEAN g_HubCancelArmed = FALSE;
static PIRP g_pActiveSyncIrp = NULL;
static ULONG64 g_HubLastActiveTsc = 0;

// ★★★ 全双工重叠 I/O 常驻资源：双缓冲预挂接读 + 4 槽异步写，0 动态池分配、0 动态 IRP 申请 ★★★
typedef struct _HUB_IO_SLOT
{
    PIRP pIrp;
    KEVENT Event;
    struct _URB_BULK_OR_INTERRUPT_TRANSFER Urb;
    volatile LONG Completed;
    BOOLEAN bInFlight;
    BOOLEAN bHasSyncResult;
    NTSTATUS SyncStatus;
    ULONG SyncBytes;
} HUB_IO_SLOT;

typedef struct _HUB_SYNC_CTX
{
    KEVENT Event;
    volatile LONG Completed;
} HUB_SYNC_CTX;

static HUB_IO_SLOT g_HubRecvSlots[USBHUB_RECV_SLOT_COUNT] = {0};
static HUB_IO_SLOT g_HubSendSlots[USBHUB_SEND_SLOT_COUNT] = {0};

#define USBHUB_KERNEL_VA_MIN 0xFFFF800000000000ULL
#define USBHUB_KERNEL_VA_MAX 0xFFFFFF0000000000ULL

#ifdef MmIsAddressValid
#undef MmIsAddressValid
#endif
#define MmIsAddressValid(va)                                                                                                               \
    ((g_pUsbHubUserVar && g_pUsbHubUserVar->Func.MmIsAddressValid) ? g_pUsbHubUserVar->Func.MmIsAddressValid((PVOID)(va)) : FALSE)

/*
 * UsbHub_IsValidKernelRange — 严格逐页内核地址区间校验 (遵循 ADR-0046，严禁依赖内核 SEH)
 */
static BOOLEAN UsbHub_IsValidKernelRange(_In_ ULONG_PTR va, _In_ SIZE_T cb)
{
    if (cb == 0 || va < USBHUB_KERNEL_VA_MIN || va >= USBHUB_KERNEL_VA_MAX)
        return FALSE;
    if (va + cb < va || (va + cb) > USBHUB_KERNEL_VA_MAX)
        return FALSE;

    ULONG_PTR cur = va & ~((ULONG_PTR)PAGE_SIZE - 1);
    ULONG_PTR last = (va + cb - 1) & ~((ULONG_PTR)PAGE_SIZE - 1);
    for (;;)
    {
        if (!MmIsAddressValid((PVOID)cur))
            return FALSE;
        if (cur == last)
            break;
        cur += PAGE_SIZE;
    }
    return TRUE;
}

static VOID UsbHub_EnsureCancelLockInit(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (InterlockedCompareExchange(&g_HubCancelLockInit, 1, 0) == 0)
    {
        if (UserVar && UserVar->Func.KeInitializeSpinLock)
        {
            (UserVar->Func.KeInitializeSpinLock)(&g_HubCancelLock);
        }
        InterlockedExchange(&g_HubCancelLockInit, 2);
    }
    else
    {
        while (InterlockedCompareExchange(&g_HubCancelLockInit, 0, 0) != 2)
        {
            YieldProcessor();
        }
    }
}

static BOOLEAN UsbHub_ContainsSubstrCaseless(_In_reads_(cchStr) PCWSTR pszStr, _In_ ULONG cchStr, _In_ PCWSTR pszSub)
{
    if (!pszStr || !pszSub || cchStr == 0)
        return FALSE;
    ULONG subLen = 0;
    while (pszSub[subLen] != L'\0')
        subLen++;
    if (subLen == 0 || subLen > cchStr)
        return FALSE;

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
            return TRUE;
    }
    return FALSE;
}

/*
 * UsbHub_IsValidUcxPipeHandle — 严格校验候选指针是否为合法的 UCX / USBD_PIPE_HANDLE 结构 (ADR-0095 AND 契约)
 *
 * 逆向依据 (ucx01000!Endpoint_Create & Urb_USBPORTStyle_ProcessURB):
 *   - [PipeHandle - 0x10] == 'Endp' (0x70646E45)
 *   - [PipeHandle + 0x08] == 0 (bIsStreamPipe == FALSE)
 *   - [PipeHandle + 0x0C] == 2 (UsbdPipeTypeBulk)
 *   - [PipeHandle + 0x20] == PipeHandle (自引用校验，Urb_USBPORTStyle_ProcessURB 强校验项)
 */
static BOOLEAN UsbHub_IsValidUcxPipeHandle(_In_ ULONG_PTR raw)
{
    if ((raw & 0x7) != 0 || !UsbHub_IsValidKernelRange(raw - 0x10, 0x38))
        return FALSE;

    PUCHAR pPipe = (PUCHAR)raw;
    if (*(PULONG)(pPipe - 0x10) != 0x70646E45) // 'Endp'
        return FALSE;

    if (*(PULONG_PTR)(pPipe + 0x20) != raw)
        return FALSE;

    if (*(PUCHAR)(pPipe + 0x08) != 0 || *(PULONG)(pPipe + 0x0C) != USBHUB_BULK_PIPE_TYPE)
        return FALSE;

    return TRUE;
}

/*
 * UsbHub_ExtractUcxDeviceHandle — 从 USBD_PIPE_HANDLE 确定性提取所属 UCXUSBDEVICE 句柄
 *
 * 逆向依据 (ucx01000!UcxEndpointCreate & UcxUsbDeviceCreate & Urb_USBPORTStyle_ProcessURB):
 *   - PipeHandle 指向 UCXENDPOINT_PRIVCONTEXT + 0x10:
 *       [PipeHandle - 0x10] == 'Endp' (0x70646E45)
 *       [PipeHandle + 0x30] == PUCXCONTROLLER_PRIVCONTEXT
 *       [PipeHandle + 0x38] == PUCXUSBDEVICE_PRIVCONTEXT
 *   - PUCXUSBDEVICE_PRIVCONTEXT 头部布局:
 *       [pUsbDevCtx + 0x00] == 'Devi' (0x69766544)
 *       [pUsbDevCtx + 0x10] == UCXUSBDEVICE (WDF 句柄，即 UrbHeader.UsbdDeviceHandle)
 *       [pUsbDevCtx + 0x18] == PUCXCONTROLLER_PRIVCONTEXT (与 Endpoint 交叉校验)
 */
static PVOID UsbHub_ExtractUcxDeviceHandle(_In_ USBD_PIPE_HANDLE PipeHandle)
{
    ULONG_PTR raw = (ULONG_PTR)PipeHandle;
    if ((raw & 0x7) != 0 || !UsbHub_IsValidKernelRange(raw - 0x10, 0x50))
        return NULL;

    PUCHAR pPipe = (PUCHAR)raw;
    if (*(PULONG)(pPipe - 0x10) != 0x70646E45) // 'Endp'
        return NULL;

    PVOID pCtlrCtx = *(PVOID *)(pPipe + 0x30);
    PUCHAR pUsbDevCtx = *(PUCHAR *)(pPipe + 0x38);
    if (((ULONG_PTR)pUsbDevCtx & 0x7) != 0 || !UsbHub_IsValidKernelRange((ULONG_PTR)pUsbDevCtx, 0x20))
        return NULL;

    if (*(PULONG)(pUsbDevCtx + 0x00) != 0x69766544) // 'Devi'
        return NULL;

    if (pCtlrCtx && *(PVOID *)(pUsbDevCtx + 0x18) != pCtlrCtx)
        return NULL;

    return *(PVOID *)(pUsbDevCtx + 0x10);
}

static USBD_PIPE_HANDLE UsbHub_ResolvePipeHandleFromObject(
    _In_      PDEVICE_OBJECT pWinUsbFdo,
    _In_      PVOID pPipeObj,
    _In_      UCHAR expectedEp,
    _Out_opt_ PUCHAR pResolvedEp)
{
    UNREFERENCED_PARAMETER(pWinUsbFdo);
    if (pResolvedEp)
        *pResolvedEp = 0;
    if (!pPipeObj)
        return NULL;

    ULONG_PTR raw = (ULONG_PTR)pPipeObj;

    // 路径 1: WDFUSBPIPE 句柄解算 (Wdf01000!imp_WdfUsbTargetPipeWdmGetPipeHandle: FxUsbPipe Type=0x1203)
    if (raw < USBHUB_KERNEL_VA_MIN)
    {
        ULONG_PTR fxAddr = (~raw) & ~7ULL;
        if (!UsbHub_IsValidKernelRange(fxAddr, 0x20))
            return NULL;

        PUCHAR pFx = (PUCHAR)fxAddr;
        if (raw & 1)
        {
            USHORT backOff = *(PUSHORT)pFx;
            if (backOff > 0x4000)
                return NULL;
            pFx -= backOff;
        }

        if (!UsbHub_IsValidKernelRange((ULONG_PTR)pFx, 0x198))
            return NULL;

        USHORT fxType = *(PUSHORT)(pFx + 8);
        if (fxType == 0x1203)
        {
            // 标准偏移: FxUsbPipe + 0x180 为 USBD_PIPE_INFORMATION (+0x182=EndpointAddress, +0x184=PipeType, +0x188=PipeHandle)
            UCHAR fxEp = *(PUCHAR)(pFx + 0x182);
            ULONG fxPipeType = *(PULONG)(pFx + 0x184);
            PVOID pPipeHandle = *(PVOID *)(pFx + 0x188);
            if (fxEp != 0 && fxPipeType == USBHUB_BULK_PIPE_TYPE &&
                (expectedEp == 0 || fxEp == expectedEp) && pPipeHandle != NULL)
            {
                ULONG_PTR val = (ULONG_PTR)pPipeHandle;
                if (UsbHub_IsValidUcxPipeHandle(val))
                {
                    if (pResolvedEp)
                        *pResolvedEp = fxEp;
                    return (USBD_PIPE_HANDLE)val;
                }
            }

            // 跨版本兜底扫描 FxUsbPipe 内嵌的 USBD_PIPE_INFORMATION
            for (ULONG off = 0x120; off <= 0x220; off += sizeof(ULONG))
            {
                if (!UsbHub_IsValidKernelRange((ULONG_PTR)(pFx + off), 0x10))
                    continue;
                UCHAR candEp = *(PUCHAR)(pFx + off + 2);
                ULONG candType = *(PULONG)(pFx + off + 4);
                ULONG_PTR val = *(PULONG_PTR)(pFx + off + 8);
                if (candEp != 0 && (expectedEp == 0 || candEp == expectedEp) &&
                    candType == USBHUB_BULK_PIPE_TYPE && UsbHub_IsValidUcxPipeHandle(val))
                {
                    if (pResolvedEp)
                        *pResolvedEp = candEp;
                    return (USBD_PIPE_HANDLE)val;
                }
            }
        }
        return NULL;
    }

    // 路径 2: 直接传入内核指针时，必须满足 UCXPIPE_INFO 自引用与 'Endp' 契约
    if (expectedEp != 0 && UsbHub_IsValidUcxPipeHandle(raw))
    {
        if (pResolvedEp)
            *pResolvedEp = expectedEp;
        return (USBD_PIPE_HANDLE)raw;
    }

    return NULL;
}

static VOID UsbHub_RecordPipeCandidate(
    _In_    UCHAR epAddr,
    _In_    USBD_PIPE_HANDLE hUsbd,
    _Inout_ PUCHAR pEpIn,
    _Inout_ PUCHAR pEpOut,
    _Inout_ USBD_PIPE_HANDLE *phPipeIn,
    _Inout_ USBD_PIPE_HANDLE *phPipeOut)
{
    if (epAddr == 0 || !hUsbd)
        return;

    if ((epAddr & 0x80) != 0)
    {
        if (*phPipeIn == NULL && (*pEpIn == 0 || *pEpIn == epAddr))
        {
            *phPipeIn = hUsbd;
            *pEpIn = epAddr;
        }
    }
    else
    {
        if (*phPipeOut == NULL && (*pEpOut == 0 || *pEpOut == epAddr))
        {
            *phPipeOut = hUsbd;
            *pEpOut = epAddr;
        }
    }
}

/*
 * UsbHub_AutoScanBulkPipes — 零 IOCTL 内存直扫提取 WinUSB 双向 Bulk 端点地址与 USBD_PIPE_HANDLE
 */
static BOOLEAN UsbHub_AutoScanBulkPipes(
    _In_    PDEVICE_OBJECT pFdo,
    _Inout_ PUCHAR pEpIn,
    _Inout_ PUCHAR pEpOut,
    _Out_   USBD_PIPE_HANDLE *phPipeIn,
    _Out_   USBD_PIPE_HANDLE *phPipeOut)
{
    *phPipeIn = NULL;
    *phPipeOut = NULL;

    if (!pFdo || !pFdo->DeviceExtension)
        return FALSE;

    PUCHAR pDevExt = (PUCHAR)pFdo->DeviceExtension;
    if (!UsbHub_IsValidKernelRange((ULONG_PTR)pDevExt, 0x10))
        return FALSE;

    PUCHAR candidateExts[2] = {NULL, pDevExt};
    USHORT ctxOffset = *(PUSHORT)(pDevExt + 0x0A);
    if (ctxOffset > 0 && ctxOffset < 0x2000 && UsbHub_IsValidKernelRange((ULONG_PTR)(pDevExt + ctxOffset + 0x30), sizeof(PVOID)))
    {
        candidateExts[0] = pDevExt + ctxOffset + 0x30;
    }

    for (int c = 0; c < 2; c++)
    {
        PUCHAR pWinUsbDevExt = candidateExts[c];
        if (!pWinUsbDevExt || !UsbHub_IsValidKernelRange((ULONG_PTR)pWinUsbDevExt, sizeof(PVOID)))
            continue;

        for (ULONG off = 0x10; off <= 0x150; off += sizeof(PVOID))
        {
            ULONG checkOff = (off == 0x10) ? 0x88 : ((off == 0x88) ? 0x10 : off);

            PVOID *ppTable = (PVOID *)(pWinUsbDevExt + checkOff);
            if (!UsbHub_IsValidKernelRange((ULONG_PTR)ppTable, sizeof(PVOID)) || *ppTable == NULL)
                continue;

            ULONG_PTR tableAddr = (ULONG_PTR)*ppTable;
            if (!UsbHub_IsValidKernelRange(tableAddr, sizeof(PVOID)))
                continue;

            PUCHAR pPipeTable = (PUCHAR)tableAddr;

            for (ULONG slot = 0; slot < 64; slot++)
            {
                for (ULONG baseOff = 0; baseOff <= 0x18; baseOff += 0x18)
                {
                    PVOID *ppEntry = (PVOID *)(pPipeTable + slot * sizeof(PVOID) + baseOff);
                    if (!UsbHub_IsValidKernelRange((ULONG_PTR)ppEntry, sizeof(PVOID)) || *ppEntry == NULL)
                        continue;

                    ULONG_PTR entryAddr = (ULONG_PTR)*ppEntry;
                    if (!UsbHub_IsValidKernelRange(entryAddr, 0xA8))
                        continue;

                    PUCHAR pPipeEntry = (PUCHAR)entryAddr;

                    // 1. 标准 WINUSB_PIPE_ENTRY (+0x08=EndpointAddress, +0x0C=PipeType, +0xA0=WDFUSBPIPE)
                    PVOID hWdfPipe = *(PVOID *)(pPipeEntry + 0xA0);
                    if (hWdfPipe != NULL)
                    {
                        UCHAR resolvedEp = 0;
                        USBD_PIPE_HANDLE hUsbd = UsbHub_ResolvePipeHandleFromObject(pFdo, hWdfPipe, 0, &resolvedEp);
                        if (hUsbd && resolvedEp != 0)
                        {
                            UsbHub_RecordPipeCandidate(resolvedEp, hUsbd, pEpIn, pEpOut, phPipeIn, phPipeOut);
                            if (*phPipeIn && *phPipeOut)
                                return TRUE;
                        }
                    }

                    // 2. 跨版本偏移兜底扫描
                    for (ULONG hOff = 0x20; hOff <= 0xD0; hOff += sizeof(PVOID))
                    {
                        if (hOff == 0xA0 || !UsbHub_IsValidKernelRange((ULONG_PTR)(pPipeEntry + hOff), sizeof(PVOID)))
                            continue;
                        PVOID hCand = *(PVOID *)(pPipeEntry + hOff);
                        if (hCand != NULL && ((ULONG_PTR)hCand < USBHUB_KERNEL_VA_MIN))
                        {
                            UCHAR resolvedEp = 0;
                            USBD_PIPE_HANDLE hUsbd = UsbHub_ResolvePipeHandleFromObject(pFdo, hCand, 0, &resolvedEp);
                            if (hUsbd && resolvedEp != 0)
                            {
                                UsbHub_RecordPipeCandidate(resolvedEp, hUsbd, pEpIn, pEpOut, phPipeIn, phPipeOut);
                                if (*phPipeIn && *phPipeOut)
                                    return TRUE;
                            }
                        }
                    }
                }
            }
        }
    }

    // 兜底直接扫描 DeviceExtension 指针表
    for (ULONG off = 0; off <= 0x200; off += sizeof(PVOID))
    {
        PVOID *pCand = (PVOID *)(pDevExt + off);
        if (!UsbHub_IsValidKernelRange((ULONG_PTR)pCand, sizeof(PVOID)) || *pCand == NULL)
            continue;

        ULONG_PTR candAddr = (ULONG_PTR)*pCand;
        if (!UsbHub_IsValidKernelRange(candAddr, 0xB0))
            continue;

        PUCHAR pPtr = (PUCHAR)candAddr;
        UCHAR candEp = *(PUCHAR)(pPtr + 0x08);
        ULONG pipeType = *(PULONG)(pPtr + 0x0C);
        ULONG maxPkt = *(PULONG)(pPtr + 0x04);
        if (candEp != 0 && pipeType == USBHUB_BULK_PIPE_TYPE && maxPkt >= 64 && maxPkt <= 1024)
        {
            for (ULONG fOff = 0x10; fOff <= 0x120; fOff += sizeof(PVOID))
            {
                if (!UsbHub_IsValidKernelRange((ULONG_PTR)(pPtr + fOff), sizeof(PVOID)))
                    continue;
                PVOID candPtr = *(PVOID *)(pPtr + fOff);
                UCHAR resolvedEp = 0;
                USBD_PIPE_HANDLE resolved = UsbHub_ResolvePipeHandleFromObject(pFdo, candPtr, candEp, &resolvedEp);
                if (resolved)
                {
                    UsbHub_RecordPipeCandidate(candEp, resolved, pEpIn, pEpOut, phPipeIn, phPipeOut);
                    if (*phPipeIn && *phPipeOut)
                        return TRUE;
                }
            }
        }
    }

    return (*phPipeIn != NULL && *phPipeOut != NULL);
}

static BOOLEAN UsbHub_IsHub3Driver(_In_ PDEVICE_OBJECT pDev)
{
    if (!pDev || !pDev->DriverObject || !pDev->DriverObject->DriverName.Buffer)
        return FALSE;
    UNICODE_STRING *pName = &pDev->DriverObject->DriverName;
    return UsbHub_ContainsSubstrCaseless(pName->Buffer, pName->Length / sizeof(WCHAR), L"USBHUB3") ||
           UsbHub_ContainsSubstrCaseless(pName->Buffer, pName->Length / sizeof(WCHAR), L"USBHUB");
}

/*
 * UsbHub_PenetrateToHub3Pdo — 严格硬件总线穿透直达 \Driver\usbhub3 (排除其他中间驱动)
 */
static PDEVICE_OBJECT UsbHub_PenetrateToHub3Pdo(_In_ PDEVICE_OBJECT pStartDev)
{
    if (!pStartDev)
        return NULL;

    // 路径 1: 检查 pStartDev 自身是否就是 \Driver\usbhub3
    if (UsbHub_IsHub3Driver(pStartDev))
    {
        if (g_pUsbHubUserVar && g_pUsbHubUserVar->Func.ObfReferenceObject)
        {
            g_pUsbHubUserVar->Func.ObfReferenceObject(pStartDev);
        }
        DBG("[+] UsbHub_PenetrateToHub3: StartDev is already authentic USBHUB3 device %p", pStartDev);
        return pStartDev;
    }

    // 路径 2: 沿垂直设备栈向下穿透查找 USBHUB3
    if (g_pUsbHubUserVar && g_pUsbHubUserVar->Func.IoGetLowerDeviceObject)
    {
        PDEVICE_OBJECT pCur = pStartDev;
        while (pCur != NULL)
        {
            PDEVICE_OBJECT pNextLower = g_pUsbHubUserVar->Func.IoGetLowerDeviceObject(pCur);
            if (!pNextLower)
                break;

            if (UsbHub_IsHub3Driver(pNextLower))
            {
                if (pCur != pStartDev && g_pUsbHubUserVar->Func.ObfDereferenceObject)
                {
                    g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
                }
                DBG("[+] UsbHub_PenetrateToHub3: Found direct USBHUB3 device from vertical stack: %p", pNextLower);
                return pNextLower; // IoGetLowerDeviceObject 已持有引用
            }

            if (pCur != pStartDev && g_pUsbHubUserVar->Func.ObfDereferenceObject)
            {
                g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
            }
            pCur = pNextLower;
        }

        if (pCur && pCur != pStartDev && g_pUsbHubUserVar->Func.ObfDereferenceObject)
        {
            g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
        }
    }

    // 路径 3A: 针对 usbccgp 子 PDO ('PdoC')，精确解算其所属的 ParentFdoExt ('FdoC') 指向的真实 USBHUB3 PDO
    if (pStartDev->DeviceExtension && UsbHub_IsValidKernelRange((ULONG_PTR)pStartDev->DeviceExtension, 0x168))
    {
        PUCHAR pChildDevExt = (PUCHAR)pStartDev->DeviceExtension;
        for (ULONG off = 0x80; off <= 0x160; off += sizeof(PVOID))
        {
            ULONG checkOff = (off == 0x80) ? 0xF0 : ((off == 0xF0) ? 0x80 : off);
            if (!UsbHub_IsValidKernelRange((ULONG_PTR)(pChildDevExt + checkOff), sizeof(PVOID)))
                continue;

            ULONG_PTR candFdoExt = *(PULONG_PTR)(pChildDevExt + checkOff);
            if ((candFdoExt & 0x7) != 0 || !UsbHub_IsValidKernelRange(candFdoExt - 8, 0x38))
                continue;

            PUCHAR pFdoExt = (PUCHAR)candFdoExt;
            if (*(PULONG)(pFdoExt - 8) == 0x43627355 && *(PULONG)pFdoExt == 0x436F6446) // 'UsbC' & 'FdoC'
            {
                PDEVICE_OBJECT pDirectPdo = *(PDEVICE_OBJECT *)(pFdoExt + 0x18);
                if (pDirectPdo && UsbHub_IsValidKernelRange((ULONG_PTR)pDirectPdo, sizeof(DEVICE_OBJECT)) && UsbHub_IsHub3Driver(pDirectPdo))
                {
                    if (g_pUsbHubUserVar && g_pUsbHubUserVar->Func.ObfReferenceObject)
                    {
                        g_pUsbHubUserVar->Func.ObfReferenceObject(pDirectPdo);
                    }
                    DBG("[+] UsbHub_PenetrateToHub3: Exact match USBHUB3 PDO %p via usbccgp FdoC (+0x%X)", pDirectPdo, checkOff);
                    return pDirectPdo;
                }

                PDEVICE_OBJECT pParentFdo = *(PDEVICE_OBJECT *)(pFdoExt + 0x20);
                if (pParentFdo && UsbHub_IsValidKernelRange((ULONG_PTR)pParentFdo, sizeof(DEVICE_OBJECT)) &&
                    g_pUsbHubUserVar && g_pUsbHubUserVar->Func.IoGetLowerDeviceObject)
                {
                    PDEVICE_OBJECT pCur = pParentFdo;
                    while (pCur != NULL)
                    {
                        PDEVICE_OBJECT pNextLower = g_pUsbHubUserVar->Func.IoGetLowerDeviceObject(pCur);
                        if (!pNextLower)
                            break;
                        if (UsbHub_IsHub3Driver(pNextLower))
                        {
                            if (pCur != pParentFdo && g_pUsbHubUserVar->Func.ObfDereferenceObject)
                                g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
                            DBG("[+] UsbHub_PenetrateToHub3: Resolved USBHUB3 PDO %p from matched ParentFdo %p", pNextLower, pParentFdo);
                            return pNextLower;
                        }
                        if (pCur != pParentFdo && g_pUsbHubUserVar->Func.ObfDereferenceObject)
                            g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
                        pCur = pNextLower;
                    }
                    if (pCur && pCur != pParentFdo && g_pUsbHubUserVar->Func.ObfDereferenceObject)
                    {
                        g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
                    }
                }
            }
        }
    }

    // 路径 3B: 安全遍历 usbccgp 驱动实例链表定位归属 Parent FDO（防跨复合设备 PDO 串扰）
    if (pStartDev->DriverObject && g_pUsbHubUserVar && g_pUsbHubUserVar->Func.IoGetLowerDeviceObject)
    {
        PDEVICE_OBJECT pUniqueHubPdo = NULL;
        ULONG cMatchedHubPdos = 0;
        PDEVICE_OBJECT pCand = pStartDev->DriverObject->DeviceObject;

        for (ULONG iter = 0; iter < 64 && pCand != NULL; iter++)
        {
            if (!UsbHub_IsValidKernelRange((ULONG_PTR)pCand, sizeof(DEVICE_OBJECT)))
                break;

            if (pCand != pStartDev)
            {
                // 校验 pStartDev 的 DeviceExtension 是否直接引用了 pCand 或 pCand->DeviceExtension
                BOOLEAN fBelongsToStart = FALSE;
                if (pStartDev->DeviceExtension && UsbHub_IsValidKernelRange((ULONG_PTR)pStartDev->DeviceExtension, 0x200))
                {
                    PUCHAR pChildExt = (PUCHAR)pStartDev->DeviceExtension;
                    for (ULONG off = 0; off <= 0x1F8; off += sizeof(PVOID))
                    {
                        PVOID ptr = *(PVOID *)(pChildExt + off);
                        if (ptr == (PVOID)pCand || (pCand->DeviceExtension && ptr == pCand->DeviceExtension))
                        {
                            fBelongsToStart = TRUE;
                            break;
                        }
                    }
                }

                PDEVICE_OBJECT pFoundHubPdo = NULL;
                PDEVICE_OBJECT pCur = pCand;
                while (pCur != NULL)
                {
                    PDEVICE_OBJECT pNextLower = g_pUsbHubUserVar->Func.IoGetLowerDeviceObject(pCur);
                    if (!pNextLower)
                        break;

                    if (UsbHub_IsHub3Driver(pNextLower))
                    {
                        if (pCur != pCand && g_pUsbHubUserVar->Func.ObfDereferenceObject)
                            g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
                        pFoundHubPdo = pNextLower;
                        break;
                    }

                    if (pCur != pCand && g_pUsbHubUserVar->Func.ObfDereferenceObject)
                        g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
                    pCur = pNextLower;
                }
                if (!pFoundHubPdo && pCur && pCur != pCand && g_pUsbHubUserVar->Func.ObfDereferenceObject)
                {
                    g_pUsbHubUserVar->Func.ObfDereferenceObject(pCur);
                }

                if (pFoundHubPdo)
                {
                    if (fBelongsToStart)
                    {
                        if (pUniqueHubPdo && g_pUsbHubUserVar->Func.ObfDereferenceObject)
                            g_pUsbHubUserVar->Func.ObfDereferenceObject(pUniqueHubPdo);
                        DBG("[+] UsbHub_PenetrateToHub3: Exact owner match USBHUB3 PDO %p from Parent FDO %p", pFoundHubPdo, pCand);
                        return pFoundHubPdo;
                    }
                    cMatchedHubPdos++;
                    if (cMatchedHubPdos == 1)
                    {
                        pUniqueHubPdo = pFoundHubPdo;
                    }
                    else if (g_pUsbHubUserVar->Func.ObfDereferenceObject)
                    {
                        g_pUsbHubUserVar->Func.ObfDereferenceObject(pFoundHubPdo);
                    }
                }
            }

            pCand = pCand->NextDevice;
        }

        // 仅当系统内该驱动下存在唯一复合设备 Parent FDO 时才允许兜底使用，杜绝多设备 PDO 串扰
        if (cMatchedHubPdos == 1 && pUniqueHubPdo)
        {
            DBG("[+] UsbHub_PenetrateToHub3: Resolved unique USBHUB3 PDO %p (Drv=%wZ, StackSize=%d)",
                pUniqueHubPdo, (pUniqueHubPdo->DriverObject) ? &pUniqueHubPdo->DriverObject->DriverName : NULL,
                (int)pUniqueHubPdo->StackSize);
            return pUniqueHubPdo;
        }
        if (pUniqueHubPdo && g_pUsbHubUserVar->Func.ObfDereferenceObject)
        {
            g_pUsbHubUserVar->Func.ObfDereferenceObject(pUniqueHubPdo);
        }
    }

    return NULL;
}

/*
 * UsbHub_GetWdfModuleBounds — 查找并缓存 Wdf01000.sys 的基址与内存范围（逐页边界校验）
 */
static BOOLEAN UsbHub_GetWdfModuleBounds(_In_ PDRIVER_OBJECT pDrv, _Out_ PULONG_PTR pBase, _Out_ PULONG_PTR pEnd)
{
    *pBase = 0;
    *pEnd = 0;

    if (g_CachedWdfBase != 0 && g_CachedWdfEnd > g_CachedWdfBase)
    {
        *pBase = g_CachedWdfBase;
        *pEnd = g_CachedWdfEnd;
        return TRUE;
    }

    if (!pDrv || !pDrv->DriverSection || !UsbHub_IsValidKernelRange((ULONG_PTR)pDrv->DriverSection, sizeof(KLDR_DATA_TABLE_ENTRY)))
        return FALSE;

    PKLDR_DATA_TABLE_ENTRY pEntry = (PKLDR_DATA_TABLE_ENTRY)pDrv->DriverSection;
    PLIST_ENTRY pHead = &pEntry->InLoadOrderLinks;
    PLIST_ENTRY pCurr = pHead->Flink;

    for (int i = 0; i < 512; i++)
    {
        if (pCurr == pHead || !pCurr || !UsbHub_IsValidKernelRange((ULONG_PTR)pCurr, sizeof(LIST_ENTRY)))
            break;

        PKLDR_DATA_TABLE_ENTRY pMod = CONTAINING_RECORD(pCurr, KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        if (UsbHub_IsValidKernelRange((ULONG_PTR)pMod, sizeof(KLDR_DATA_TABLE_ENTRY)) &&
            pMod->BaseDllName.Buffer && pMod->BaseDllName.Length >= 6 * sizeof(WCHAR) &&
            pMod->BaseDllName.Length <= 512 &&
            UsbHub_IsValidKernelRange((ULONG_PTR)pMod->BaseDllName.Buffer, pMod->BaseDllName.Length))
        {
            if (UsbHub_ContainsSubstrCaseless(pMod->BaseDllName.Buffer, pMod->BaseDllName.Length / sizeof(WCHAR), L"wdf01000"))
            {
                ULONG_PTR base = (ULONG_PTR)pMod->DllBase;
                ULONG_PTR end = base + (ULONG_PTR)pMod->SizeOfImage;
                if (base >= USBHUB_KERNEL_VA_MIN && end > base && end <= USBHUB_KERNEL_VA_MAX)
                {
                    g_CachedWdfBase = base;
                    g_CachedWdfEnd = end;
                    *pBase = base;
                    *pEnd = end;
                    return TRUE;
                }
            }
        }
        pCurr = pCurr->Flink;
    }

    return FALSE;
}

/*
 * UsbHub_ResolveOriginalDispatch — 提取目标 KMDF 驱动的 Wdf01000!FxDevice::DispatchWithLock 原生分发网关
 */
static PDRIVER_DISPATCH UsbHub_ResolveOriginalDispatch(_In_ PDRIVER_OBJECT pDrv)
{
    if (!pDrv)
        return NULL;

    ULONG_PTR wdfBase = 0;
    ULONG_PTR wdfEnd = 0;
    BOOLEAN hasWdfBounds = UsbHub_GetWdfModuleBounds(pDrv, &wdfBase, &wdfEnd);

    if (hasWdfBounds)
    {
        /* 阶段 1：若 IRP_MJ_INTERNAL_DEVICE_CONTROL 自身落在 Wdf01000.sys 内（例如未被 Hook 的 USBXHCI），直接使用 */
        ULONG_PTR pfnInternal = (ULONG_PTR)pDrv->MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL];
        if (pfnInternal >= wdfBase && pfnInternal < wdfEnd)
        {
            DBG("[+] UsbHub: Target driver IRP_MJ_INTERNAL_DEVICE_CONTROL is clean Wdf01000 gateway: %p", (PVOID)pfnInternal);
            return (PDRIVER_DISPATCH)pfnInternal;
        }

        /* 阶段 2：从同驱动未受篡改的相邻槽位提取 Wdf01000!FxDevice::DispatchWithLock */
        static const UCHAR preferSlots[] = {IRP_MJ_DEVICE_CONTROL, IRP_MJ_SYSTEM_CONTROL, IRP_MJ_POWER,
                                            IRP_MJ_CREATE,         IRP_MJ_CLOSE,          IRP_MJ_CLEANUP};

        for (ULONG i = 0; i < sizeof(preferSlots); i++)
        {
            UCHAR slot = preferSlots[i];
            ULONG_PTR pfn = (ULONG_PTR)pDrv->MajorFunction[slot];
            if (pfn >= wdfBase && pfn < wdfEnd)
            {
                DBG("[+] UsbHub: Found authentic Wdf01000 dispatch from intra-driver slot 0x%X: %p", slot, (PVOID)pfn);
                return (PDRIVER_DISPATCH)pfn;
            }
        }

        for (ULONG slot = 0; slot <= IRP_MJ_MAXIMUM_FUNCTION; slot++)
        {
            if (slot == IRP_MJ_INTERNAL_DEVICE_CONTROL)
                continue;

            ULONG_PTR pfn = (ULONG_PTR)pDrv->MajorFunction[slot];
            if (pfn >= wdfBase && pfn < wdfEnd)
            {
                DBG("[+] UsbHub: Found authentic Wdf01000 dispatch from slot 0x%X: %p", slot, (PVOID)pfn);
                return (PDRIVER_DISPATCH)pfn;
            }
        }
    }

    ULONG_PTR drvBase = (ULONG_PTR)pDrv->DriverStart;
    ULONG_PTR drvEnd = drvBase + pDrv->DriverSize;
    if (drvBase != 0 && drvEnd > drvBase)
    {
        ULONG_PTR pfn = (ULONG_PTR)pDrv->MajorFunction[IRP_MJ_INTERNAL_DEVICE_CONTROL];
        if (pfn >= drvBase && pfn < drvEnd)
        {
            return (PDRIVER_DISPATCH)pfn;
        }

        for (ULONG slot = 0; slot <= IRP_MJ_MAXIMUM_FUNCTION; slot++)
        {
            if (slot == IRP_MJ_INTERNAL_DEVICE_CONTROL)
                continue;
            pfn = (ULONG_PTR)pDrv->MajorFunction[slot];
            if (pfn >= drvBase && pfn < drvEnd)
            {
                return (PDRIVER_DISPATCH)pfn;
            }
        }
    }

    return NULL;
}

/*
 * UsbHub_SyncCompletionRoutine — 同步 IRP 完成例程
 * 先 KeSetEvent 后 InterlockedExchange(&Completed, 1) (Release 语义)，确保等待方销毁栈帧前完成例程不再访问 ctx
 */
static NTSTATUS UsbHub_SyncCompletionRoutine(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp,
                                             _In_reads_opt_(_Inexpressible_("varies")) PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);

    HUB_SYNC_CTX *pSync = (HUB_SYNC_CTX *)Context;
    if (pSync)
    {
        if (g_pUsbHubUserVar && g_pUsbHubUserVar->Func.KeSetEvent)
        {
            g_pUsbHubUserVar->Func.KeSetEvent(&pSync->Event, IO_NETWORK_INCREMENT, FALSE);
        }
        InterlockedExchange(&pSync->Completed, 1);
    }

    return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS UsbHub_SlotCompletionRoutine(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp,
                                             _In_reads_opt_(_Inexpressible_("varies")) PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Irp);

    HUB_IO_SLOT *pSlot = (HUB_IO_SLOT *)Context;
    if (pSlot)
    {
        if (g_pUsbHubUserVar && g_pUsbHubUserVar->Func.KeSetEvent)
        {
            g_pUsbHubUserVar->Func.KeSetEvent(&pSlot->Event, IO_NETWORK_INCREMENT, FALSE);
        }
        // Release 语义：必须在 KeSetEvent 之后最后置位，确保等待方短自旋退出后完成例程不再访问 pSlot
        InterlockedExchange(&pSlot->Completed, 1);
    }

    return STATUS_MORE_PROCESSING_REQUIRED;
}

/*
 * UsbHub_CancelActiveIrps — 在 SpinLock 保护下安全取消所有在飞同步/异步 IRP（供 UsbServer_Stop 跨线程调用）
 */
VOID UsbHub_CancelActiveIrps(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    MACHENIKE_KERNEL_INTERFACE *pUv = UserVar ? UserVar : g_pUsbHubUserVar;
    if (!pUv || !pUv->Func.KeAcquireSpinLockRaiseToDpc || !pUv->Func.KeReleaseSpinLock || !pUv->Func.IoCancelIrp)
        return;

    UsbHub_EnsureCancelLockInit(pUv);

    KIRQL oldIrql = pUv->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
    if (g_HubCancelArmed)
    {
        if (g_pActiveSyncIrp)
        {
            pUv->Func.IoCancelIrp(g_pActiveSyncIrp);
        }
        for (ULONG i = 0; i < USBHUB_RECV_SLOT_COUNT; i++)
        {
            if (g_HubRecvSlots[i].bInFlight && g_HubRecvSlots[i].pIrp)
            {
                pUv->Func.IoCancelIrp(g_HubRecvSlots[i].pIrp);
            }
        }
        for (ULONG i = 0; i < USBHUB_SEND_SLOT_COUNT; i++)
        {
            if (g_HubSendSlots[i].bInFlight && g_HubSendSlots[i].pIrp)
            {
                pUv->Func.IoCancelIrp(g_HubSendSlots[i].pIrp);
            }
        }
    }
    (pUv->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
}

static NTSTATUS UsbHub_SubmitUrb(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ PURB pUrb,
                                 _In_ ULONG TimeoutMs, _In_ ULONG TotalTimeoutMs, _In_ BOOLEAN fReturnOnTimeout)
{
    if (UserVar)
    {
        g_pUsbHubUserVar = UserVar;
    }
    MACHENIKE_KERNEL_INTERFACE *pUv = UserVar ? UserVar : g_pUsbHubUserVar;
    if (!pUv || !pUv->Func.IoAllocateIrp || !pUv->Func.IoFreeIrp || !pUv->Func.KeInitializeEvent || !pUv->Func.KeWaitForSingleObject)
    {
        return STATUS_DEVICE_NOT_READY;
    }

    PDEVICE_OBJECT pTarget = g_pTargetPdo;
    if (!pTarget)
    {
        return STATUS_DEVICE_NOT_READY;
    }

    if (g_UcxUsbDeviceHandle)
    {
        pUrb->UrbHeader.UsbdDeviceHandle = g_UcxUsbDeviceHandle;
    }

    CCHAR stackSize = pTarget->StackSize + 1;
    if (stackSize < 6)
        stackSize = 6;

    PIRP pIrp = pUv->Func.IoAllocateIrp(stackSize, FALSE);
    if (!pIrp)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    HUB_SYNC_CTX syncCtx;
    syncCtx.Completed = 0;
    pUv->Func.KeInitializeEvent(&syncCtx.Event, NotificationEvent, FALSE);

    PIO_STACK_LOCATION nextSp = IoGetNextIrpStackLocation(pIrp);
    nextSp->MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
    nextSp->Parameters.DeviceIoControl.IoControlCode = IOCTL_INTERNAL_USB_SUBMIT_URB;
    nextSp->Parameters.Others.Argument1 = pUrb;
    nextSp->DeviceObject = pTarget;

    IoSetCompletionRoutine(pIrp, UsbHub_SyncCompletionRoutine, &syncCtx, TRUE, TRUE, TRUE);

    PDRIVER_DISPATCH pDispatch = g_pUsbOriginalDispatch;
    if (!pDispatch && pTarget->DriverObject)
    {
        pDispatch = UsbHub_ResolveOriginalDispatch(pTarget->DriverObject);
        g_pUsbOriginalDispatch = pDispatch;
    }

    if (!pDispatch)
    {
        pUv->Func.IoFreeIrp(pIrp);
        return STATUS_ACCESS_DENIED;
    }

    pIrp->CurrentLocation--;
    pIrp->Tail.Overlay.CurrentStackLocation--;
    IoGetCurrentIrpStackLocation(pIrp)->DeviceObject = pTarget;

    UsbHub_EnsureCancelLockInit(pUv);
    if (pUv->Func.KeAcquireSpinLockRaiseToDpc && pUv->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = pUv->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        g_pActiveSyncIrp = pIrp;
        (pUv->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }

    NTSTATUS status = pDispatch(pTarget, pIrp);

    if (status == STATUS_PENDING)
    {
        ULONG sliceMs = (TimeoutMs > 0) ? TimeoutMs : 500;
        ULONG elapsedMs = 0;
        while (TRUE)
        {
            ULONG waitMs = sliceMs;
            if (TotalTimeoutMs > 0)
            {
                if (elapsedMs >= TotalTimeoutMs)
                {
                    waitMs = 0;
                }
                else if (waitMs > (TotalTimeoutMs - elapsedMs))
                {
                    waitMs = TotalTimeoutMs - elapsedMs;
                }
            }

            LARGE_INTEGER Timeout;
            Timeout.QuadPart = -10LL * 1000LL * (LONGLONG)waitMs;
            NTSTATUS waitStatus = pUv->Func.KeWaitForSingleObject(&syncCtx.Event, Executive, KernelMode, FALSE, &Timeout);

            if (waitStatus == STATUS_SUCCESS)
            {
                while (InterlockedCompareExchange(&syncCtx.Completed, 0, 0) == 0)
                {
                    YieldProcessor();
                }
                status = pIrp->IoStatus.Status;
                break;
            }

            if (waitStatus == STATUS_TIMEOUT)
            {
                elapsedMs += waitMs;
                BOOLEAN fTotalExpired = (TotalTimeoutMs > 0 && elapsedMs >= TotalTimeoutMs);
                if (fReturnOnTimeout || fTotalExpired || !g_UsbServer.fRunning)
                {
                    if (pUv->Func.IoCancelIrp)
                    {
                        pUv->Func.IoCancelIrp(pIrp);
                    }
                    pUv->Func.KeWaitForSingleObject(&syncCtx.Event, Executive, KernelMode, FALSE, NULL);
                    while (InterlockedCompareExchange(&syncCtx.Completed, 0, 0) == 0)
                    {
                        YieldProcessor();
                    }
                    status = pIrp->IoStatus.Status;
                    if ((fReturnOnTimeout || fTotalExpired) && status == STATUS_CANCELLED)
                    {
                        status = STATUS_TIMEOUT;
                    }
                    break;
                }
                continue;
            }

            // 非 STATUS_SUCCESS / STATUS_TIMEOUT 的异常等待返回值：立即取消 IRP 并退出，严禁死循环
            if (pUv->Func.IoCancelIrp)
            {
                pUv->Func.IoCancelIrp(pIrp);
            }
            pUv->Func.KeWaitForSingleObject(&syncCtx.Event, Executive, KernelMode, FALSE, NULL);
            while (InterlockedCompareExchange(&syncCtx.Completed, 0, 0) == 0)
            {
                YieldProcessor();
            }
            status = NT_SUCCESS(pIrp->IoStatus.Status) ? waitStatus : pIrp->IoStatus.Status;
            break;
        }
    }
    else
    {
        // 同步分支：若分发返回错误但 IoStatus.Status 仍为初始 STATUS_SUCCESS，以分发返回值为准
        if (!NT_SUCCESS(status) && NT_SUCCESS(pIrp->IoStatus.Status))
        {
            // keep status
        }
        else
        {
            status = pIrp->IoStatus.Status;
        }
    }

    if (pUv->Func.KeAcquireSpinLockRaiseToDpc && pUv->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = pUv->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        if (g_pActiveSyncIrp == pIrp)
        {
            g_pActiveSyncIrp = NULL;
        }
        (pUv->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }

    pUv->Func.IoFreeIrp(pIrp);
    return status;
}

NTSTATUS UsbHub_Init(
    _In_    MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_    PDEVICE_OBJECT pBaseDev,
    _Inout_ PUCHAR pEpIn,
    _Inout_ PUCHAR pEpOut)
{
    if (!UserVar || !pBaseDev || !pBaseDev->DriverObject || !pEpIn || !pEpOut)
    {
        return STATUS_INVALID_PARAMETER;
    }

    // 防重入泄漏：若上次初始化对象未清理，先完整回收
    if (g_HubReady || g_pWinUsbFdo || g_pLowerDev || g_pHubPdo)
    {
        UsbHub_Cleanup(UserVar);
    }

    g_pUsbHubUserVar = UserVar;
    UsbHub_EnsureCancelLockInit(UserVar);

    PDEVICE_OBJECT pTargetFdo = NULL;
    PDEVICE_OBJECT pCur = pBaseDev;
    while (pCur != NULL)
    {
        if (pCur->DriverObject && pCur->DriverObject->DriverName.Buffer)
        {
            UNICODE_STRING *pName = &pCur->DriverObject->DriverName;
            if (UsbHub_ContainsSubstrCaseless(pName->Buffer, pName->Length / sizeof(WCHAR), L"WINUSB"))
            {
                pTargetFdo = pCur;
                break;
            }
        }
        pCur = pCur->AttachedDevice;
    }

    if (!pTargetFdo)
    {
        pTargetFdo = pBaseDev;
    }

    UCHAR epIn = *pEpIn;
    UCHAR epOut = *pEpOut;
    USBD_PIPE_HANDLE hPipeIn = NULL;
    USBD_PIPE_HANDLE hPipeOut = NULL;

    // ★★★ 零 IOCTL 内存直扫：直接从 WinUsb DeviceExtension 扫描双向 Bulk 端点与 USBD_PIPE_HANDLE ★★★
    if (!UsbHub_AutoScanBulkPipes(pTargetFdo, &epIn, &epOut, &hPipeIn, &hPipeOut) || !hPipeIn || !hPipeOut)
    {
        DBG("[-] UsbHub_Init: AutoScanBulkPipes failed on TargetFdo=%p (epIn=0x%02X->%p, epOut=0x%02X->%p)",
            pTargetFdo, epIn, hPipeIn, epOut, hPipeOut);
        Transport_SetLastErrorFormat("[USB:ScanPipe] Bulk PipeHandles not found (epIn=0x%02X, epOut=0x%02X)", epIn, epOut);
        ExceptionReporter_ReportFormat("UsbHub_Init_ScanPipe", STATUS_NOT_FOUND,
            "Bulk PipeHandles not found (epIn=0x%02X, epOut=0x%02X)", epIn, epOut);
        return STATUS_NOT_FOUND;
    }

    // ★★★ 从 PipeHandle 提取 UCXUSBDEVICE 句柄 (urb.Hdr.UsbdDeviceHandle)，校验 In/Out 归属同一设备 ★★★
    PVOID hUcxDevIn = UsbHub_ExtractUcxDeviceHandle(hPipeIn);
    PVOID hUcxDevOut = UsbHub_ExtractUcxDeviceHandle(hPipeOut);
    if (!hUcxDevIn || hUcxDevIn != hUcxDevOut)
    {
        DBG("[-] UsbHub_Init: UcxUsbDeviceHandle mismatch or invalid (In=%p, Out=%p)", hUcxDevIn, hUcxDevOut);
        Transport_SetLastErrorDesc("[USB:UcxDev] Invalid or mismatched UCXUSBDEVICE handle in PipeHandle");
        ExceptionReporter_ReportFormat("UsbHub_Init_UcxDev", STATUS_NOT_FOUND,
            "Invalid or mismatched UCXUSBDEVICE handle (In=%p, Out=%p)", hUcxDevIn, hUcxDevOut);
        return STATUS_NOT_FOUND;
    }

    PDEVICE_OBJECT pLower = (UserVar && UserVar->Func.IoGetLowerDeviceObject) ? UserVar->Func.IoGetLowerDeviceObject(pTargetFdo) : NULL;
    if (!pLower)
    {
        Transport_SetLastErrorDesc("[USB:HubInit] IoGetLowerDeviceObject returned NULL for target FDO");
        ExceptionReporter_ReportFormat("UsbHub_Init_LowerDev", STATUS_DEVICE_NOT_READY,
            "IoGetLowerDeviceObject returned NULL for TargetFdo=%p", pTargetFdo);
        return STATUS_DEVICE_NOT_READY;
    }

    PDEVICE_OBJECT pHubPdo = UsbHub_PenetrateToHub3Pdo(pLower);
    if (!pHubPdo || !UsbHub_IsHub3Driver(pHubPdo))
    {
        PUNICODE_STRING pLowerDrvName = (pLower->DriverObject) ? &pLower->DriverObject->DriverName : NULL;
        Transport_SetLastErrorFormat("[USB:HubInit] PenetrateToHub3Pdo failed (LowerDrv=%wZ)", pLowerDrvName);
        ExceptionReporter_ReportFormat("UsbHub_Init_Hub3Pdo", STATUS_NOT_FOUND,
            "PenetrateToHub3Pdo failed (LowerDrv=%wZ)", pLowerDrvName);
        if (pHubPdo && UserVar->Func.ObfDereferenceObject)
            UserVar->Func.ObfDereferenceObject(pHubPdo);
        if (UserVar->Func.ObfDereferenceObject)
            UserVar->Func.ObfDereferenceObject(pLower);
        return STATUS_NOT_FOUND;
    }

    // ★★★ 绑定至真实 USBHUB3 PDO 并使用其纯净 Wdf01000 网关（原生支持 0x1E SYNC_RESET_PIPE_AND_CLEAR_STALL 且内部直转 USBXHCI RootHub PDO）★★★
    PDEVICE_OBJECT pActiveTarget = pHubPdo;

    PDRIVER_DISPATCH pCleanDispatch = UsbHub_ResolveOriginalDispatch(pActiveTarget->DriverObject);
    if (!pCleanDispatch)
    {
        if (UserVar && UserVar->Func.ObfDereferenceObject)
        {
            UserVar->Func.ObfDereferenceObject(pHubPdo);
            UserVar->Func.ObfDereferenceObject(pLower);
        }
        Transport_SetLastErrorDesc("[USB:Dispatch] Failed to resolve Wdf01000 original dispatch gateway");
        ExceptionReporter_ReportFormat("UsbHub_Init_Dispatch", STATUS_NOT_FOUND,
            "Failed to resolve Wdf01000 original dispatch gateway (HubPdo=%p)", pActiveTarget);
        return STATUS_NOT_FOUND;
    }

    if (UserVar && UserVar->Func.ObfReferenceObject)
    {
        UserVar->Func.ObfReferenceObject(pTargetFdo);
    }

    g_pWinUsbFdo = pTargetFdo;
    g_pLowerDev = pLower;
    g_pHubPdo = pHubPdo;
    g_pTargetPdo = pActiveTarget;
    g_UcxUsbDeviceHandle = hUcxDevIn;
    g_PipeHandleIn = hPipeIn;
    g_PipeHandleOut = hPipeOut;
    g_EpIn = epIn;
    g_EpOut = epOut;
    g_pUsbOriginalDispatch = pCleanDispatch;
    g_HubLastActiveTsc = 0;
    *pEpIn = epIn;
    *pEpOut = epOut;

    DBG("[+] UsbHub_Init: Direct TargetPdo=%p (Drv=%wZ, StackSize=%d), UcxUsbDevice=%p, EpIn=0x%02X(%p), EpOut=0x%02X(%p)",
        g_pTargetPdo, &g_pTargetPdo->DriverObject->DriverName, (int)g_pTargetPdo->StackSize,
        g_UcxUsbDeviceHandle, g_EpIn, g_PipeHandleIn, g_EpOut, g_PipeHandleOut);

    CCHAR stackSize = g_pTargetPdo->StackSize + 1;
    if (stackSize < 6)
        stackSize = 6;

    // ★★★ 初始化双缓冲常驻接收 IRP、4 槽异步发送 IRP 及预填 URB 模板（强检全部 IRP 分配成功）★★★
    if (!UserVar->Func.IoAllocateIrp || !UserVar->Func.KeInitializeEvent)
    {
        UsbHub_Cleanup(UserVar);
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    for (ULONG i = 0; i < USBHUB_RECV_SLOT_COUNT; i++)
    {
        if (UserVar->Func.RtlZeroMemory)
            UserVar->Func.RtlZeroMemory(&g_HubRecvSlots[i], sizeof(HUB_IO_SLOT));

        g_HubRecvSlots[i].pIrp = UserVar->Func.IoAllocateIrp(stackSize, FALSE);
        if (!g_HubRecvSlots[i].pIrp)
        {
            UsbHub_Cleanup(UserVar);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        UserVar->Func.KeInitializeEvent(&g_HubRecvSlots[i].Event, NotificationEvent, FALSE);
        g_HubRecvSlots[i].Urb.Hdr.Length = sizeof(struct _URB_BULK_OR_INTERRUPT_TRANSFER);
        g_HubRecvSlots[i].Urb.Hdr.Function = URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER;
        g_HubRecvSlots[i].Urb.Hdr.UsbdDeviceHandle = g_UcxUsbDeviceHandle;
        g_HubRecvSlots[i].Urb.PipeHandle = g_PipeHandleIn;
        g_HubRecvSlots[i].Urb.TransferFlags = USBD_TRANSFER_DIRECTION_IN | USBD_SHORT_TRANSFER_OK;
    }

    for (ULONG i = 0; i < USBHUB_SEND_SLOT_COUNT; i++)
    {
        if (UserVar->Func.RtlZeroMemory)
            UserVar->Func.RtlZeroMemory(&g_HubSendSlots[i], sizeof(HUB_IO_SLOT));

        g_HubSendSlots[i].pIrp = UserVar->Func.IoAllocateIrp(stackSize, FALSE);
        if (!g_HubSendSlots[i].pIrp)
        {
            UsbHub_Cleanup(UserVar);
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        UserVar->Func.KeInitializeEvent(&g_HubSendSlots[i].Event, NotificationEvent, FALSE);
        g_HubSendSlots[i].Urb.Hdr.Length = sizeof(struct _URB_BULK_OR_INTERRUPT_TRANSFER);
        g_HubSendSlots[i].Urb.Hdr.Function = URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER;
        g_HubSendSlots[i].Urb.Hdr.UsbdDeviceHandle = g_UcxUsbDeviceHandle;
        g_HubSendSlots[i].Urb.PipeHandle = g_PipeHandleOut;
        g_HubSendSlots[i].Urb.TransferFlags = USBD_TRANSFER_DIRECTION_OUT;
    }

    if (UserVar->Func.KeAcquireSpinLockRaiseToDpc && UserVar->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = UserVar->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        g_HubCancelArmed = TRUE;
        (UserVar->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }

    g_HubReady = TRUE;
    return STATUS_SUCCESS;
}

VOID UsbHub_Cleanup(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    MACHENIKE_KERNEL_INTERFACE *pUv = UserVar ? UserVar : g_pUsbHubUserVar;

    // ADR-0198 S1: 在释放 g_pHubPdo 引用之前把 InstancePath 还原为真实 VID/PID
    UsbIdentitySpoofer_Restore();

    g_HubReady = FALSE;

    // 先在 SpinLock 下撤防，确保任何并发的 UsbHub_CancelActiveIrps 不再触碰即将释放的 IRP
    if (pUv && pUv->Func.KeAcquireSpinLockRaiseToDpc && pUv->Func.KeReleaseSpinLock)
    {
        UsbHub_EnsureCancelLockInit(pUv);
        KIRQL oldIrql = pUv->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        g_HubCancelArmed = FALSE;
        g_pActiveSyncIrp = NULL;
        (pUv->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }

    // 优雅排空处于在飞状态的接收与发送 IRP
    for (ULONG i = 0; i < USBHUB_RECV_SLOT_COUNT; i++)
    {
        if (g_HubRecvSlots[i].bInFlight && g_HubRecvSlots[i].pIrp)
        {
            if (pUv && pUv->Func.IoCancelIrp)
                pUv->Func.IoCancelIrp(g_HubRecvSlots[i].pIrp);
            if (pUv && pUv->Func.KeWaitForSingleObject)
                pUv->Func.KeWaitForSingleObject(&g_HubRecvSlots[i].Event, Executive, KernelMode, FALSE, NULL);
            while (InterlockedCompareExchange(&g_HubRecvSlots[i].Completed, 0, 0) == 0)
                YieldProcessor();
            g_HubRecvSlots[i].bInFlight = FALSE;
        }
        g_HubRecvSlots[i].bHasSyncResult = FALSE;

        if (g_HubRecvSlots[i].pIrp)
        {
            if (pUv && pUv->Func.IoFreeIrp)
                pUv->Func.IoFreeIrp(g_HubRecvSlots[i].pIrp);
            g_HubRecvSlots[i].pIrp = NULL;
        }
    }

    for (ULONG i = 0; i < USBHUB_SEND_SLOT_COUNT; i++)
    {
        if (g_HubSendSlots[i].bInFlight && g_HubSendSlots[i].pIrp)
        {
            if (pUv && pUv->Func.IoCancelIrp)
                pUv->Func.IoCancelIrp(g_HubSendSlots[i].pIrp);
            if (pUv && pUv->Func.KeWaitForSingleObject)
                pUv->Func.KeWaitForSingleObject(&g_HubSendSlots[i].Event, Executive, KernelMode, FALSE, NULL);
            while (InterlockedCompareExchange(&g_HubSendSlots[i].Completed, 0, 0) == 0)
                YieldProcessor();
            g_HubSendSlots[i].bInFlight = FALSE;
        }
        g_HubSendSlots[i].bHasSyncResult = FALSE;

        if (g_HubSendSlots[i].pIrp)
        {
            if (pUv && pUv->Func.IoFreeIrp)
                pUv->Func.IoFreeIrp(g_HubSendSlots[i].pIrp);
            g_HubSendSlots[i].pIrp = NULL;
        }
    }

    g_PipeHandleIn = NULL;
    g_PipeHandleOut = NULL;
    g_UcxUsbDeviceHandle = NULL;
    g_pTargetPdo = NULL;
    g_pUsbOriginalDispatch = NULL;
    g_EpIn = 0;
    g_EpOut = 0;
    g_HubLastActiveTsc = 0;

    if (g_pHubPdo)
    {
        if (pUv && pUv->Func.ObfDereferenceObject)
            pUv->Func.ObfDereferenceObject(g_pHubPdo);
        g_pHubPdo = NULL;
    }

    if (g_pLowerDev)
    {
        if (pUv && pUv->Func.ObfDereferenceObject)
            pUv->Func.ObfDereferenceObject(g_pLowerDev);
        g_pLowerDev = NULL;
    }

    if (g_pWinUsbFdo)
    {
        if (pUv && pUv->Func.ObfDereferenceObject)
            pUv->Func.ObfDereferenceObject(g_pWinUsbFdo);
        g_pWinUsbFdo = NULL;
    }
}

NTSTATUS UsbHub_BulkRead(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Out_ PVOID pBuf, _In_ ULONG cbBuf, _In_ ULONG TimeoutMs,
                           _In_ BOOLEAN fReturnOnTimeout, _Out_ PULONG pcbRead)
{
    if (pcbRead)
        *pcbRead = 0;
    if (!UserVar || !g_HubReady || !g_PipeHandleIn)
        return STATUS_DEVICE_NOT_READY;
    if (!pBuf || cbBuf == 0)
        return STATUS_INVALID_PARAMETER;
    if (!UserVar->Func.IoAllocateMdl || !UserVar->Func.MmBuildMdlForNonPagedPool || !UserVar->Func.IoFreeMdl)
        return STATUS_PROCEDURE_NOT_FOUND;

    struct _URB_BULK_OR_INTERRUPT_TRANSFER urb;
    UserVar->Func.RtlZeroMemory(&urb, sizeof(urb));
    urb.Hdr.Length = sizeof(struct _URB_BULK_OR_INTERRUPT_TRANSFER);
    urb.Hdr.Function = URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER;
    urb.Hdr.UsbdDeviceHandle = g_UcxUsbDeviceHandle;
    urb.PipeHandle = g_PipeHandleIn;
    urb.TransferFlags = USBD_TRANSFER_DIRECTION_IN | USBD_SHORT_TRANSFER_OK;
    urb.TransferBufferLength = cbBuf;
    urb.TransferBuffer = pBuf;

    PMDL pMdl = UserVar->Func.IoAllocateMdl(pBuf, cbBuf, FALSE, FALSE, NULL);
    if (!pMdl)
        return STATUS_INSUFFICIENT_RESOURCES;

    UserVar->Func.MmBuildMdlForNonPagedPool(pMdl);
    urb.TransferBufferMDL = pMdl;

    NTSTATUS status = UsbHub_SubmitUrb(UserVar, (PURB)&urb, TimeoutMs, fReturnOnTimeout ? TimeoutMs : 0, fReturnOnTimeout);
    g_UsbHubLastUsbdStatus = (ULONG)urb.Hdr.Status;

    UserVar->Func.IoFreeMdl(pMdl);

    if (NT_SUCCESS(status))
    {
        if (pcbRead)
        {
            *pcbRead = urb.TransferBufferLength;
        }
    }
    return status;
}

NTSTATUS UsbHub_BulkWrite(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ PVOID pBuf, _In_ ULONG cbBuf, _Out_ PULONG pcbWritten)
{
    if (pcbWritten)
        *pcbWritten = 0;
    if (!UserVar || !g_HubReady || !g_PipeHandleOut)
        return STATUS_DEVICE_NOT_READY;
    if (!pBuf || cbBuf == 0)
        return STATUS_INVALID_PARAMETER;
    if (!UserVar->Func.IoAllocateMdl || !UserVar->Func.MmBuildMdlForNonPagedPool || !UserVar->Func.IoFreeMdl)
        return STATUS_PROCEDURE_NOT_FOUND;

    struct _URB_BULK_OR_INTERRUPT_TRANSFER urb;
    UserVar->Func.RtlZeroMemory(&urb, sizeof(urb));
    urb.Hdr.Length = sizeof(struct _URB_BULK_OR_INTERRUPT_TRANSFER);
    urb.Hdr.Function = URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER;
    urb.Hdr.UsbdDeviceHandle = g_UcxUsbDeviceHandle;
    urb.PipeHandle = g_PipeHandleOut;
    urb.TransferFlags = USBD_TRANSFER_DIRECTION_OUT;
    urb.TransferBufferLength = cbBuf;
    urb.TransferBuffer = pBuf;

    PMDL pMdl = UserVar->Func.IoAllocateMdl(pBuf, cbBuf, FALSE, FALSE, NULL);
    if (!pMdl)
        return STATUS_INSUFFICIENT_RESOURCES;

    UserVar->Func.MmBuildMdlForNonPagedPool(pMdl);
    urb.TransferBufferMDL = pMdl;

    NTSTATUS status = UsbHub_SubmitUrb(UserVar, (PURB)&urb, 500, 5000, FALSE);

    UserVar->Func.IoFreeMdl(pMdl);

    if (NT_SUCCESS(status))
    {
        if (pcbWritten)
        {
            *pcbWritten = urb.TransferBufferLength;
        }
    }
    return status;
}

NTSTATUS UsbHub_AbortPipe(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ BOOLEAN bIsIn)
{
    USBD_PIPE_HANDLE hPipe = bIsIn ? g_PipeHandleIn : g_PipeHandleOut;
    if (!UserVar || !g_HubReady || !hPipe)
        return STATUS_DEVICE_NOT_READY;

    struct _URB_PIPE_REQUEST urb;
    UserVar->Func.RtlZeroMemory(&urb, sizeof(urb));
    urb.Hdr.Length = sizeof(struct _URB_PIPE_REQUEST);
    urb.Hdr.Function = URB_FUNCTION_ABORT_PIPE;
    urb.Hdr.UsbdDeviceHandle = g_UcxUsbDeviceHandle;
    urb.PipeHandle = hPipe;

    return UsbHub_SubmitUrb(UserVar, (PURB)&urb, 500, 2000, FALSE);
}

NTSTATUS UsbHub_ResetPipe(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ BOOLEAN bIsIn)
{
    USBD_PIPE_HANDLE hPipe = bIsIn ? g_PipeHandleIn : g_PipeHandleOut;
    if (!UserVar || !g_HubReady || !hPipe)
        return STATUS_DEVICE_NOT_READY;

    struct _URB_PIPE_REQUEST urb;
    UserVar->Func.RtlZeroMemory(&urb, sizeof(urb));
    urb.Hdr.Length = sizeof(struct _URB_PIPE_REQUEST);
    urb.Hdr.Function = URB_FUNCTION_SYNC_RESET_PIPE_AND_CLEAR_STALL;
    urb.Hdr.UsbdDeviceHandle = g_UcxUsbDeviceHandle;
    urb.PipeHandle = hPipe;

    return UsbHub_SubmitUrb(UserVar, (PURB)&urb, 500, 2000, FALSE);
}

BOOLEAN UsbHub_IsReady(VOID) { return g_HubReady; }
BOOLEAN UsbHub_HasAceInfo(VOID) { return g_bAceDetected; }

// ADR-0198 S1: 暴露唯一目标 PDO（UsbHub_Init 经 usbccgp FdoC 穿透命中并持引用）
PDEVICE_OBJECT UsbHub_GetTargetPdo(VOID) { return g_pHubPdo; }
PDEVICE_OBJECT UsbHub_GetLowerPdo(VOID) { return g_pLowerDev; }

// ★★★ 双缓冲异步预挂接读（xHCI IN DMA 与 CPU RPC 处理 100% 重叠，零动态分配、零 URB 清零）★★★
NTSTATUS UsbHub_BulkReadAsync(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ ULONG slotIndex, _In_ PVOID pBuf, _In_ PMDL pMdl,
                              _In_ ULONG cbBuf)
{
    if (slotIndex >= USBHUB_RECV_SLOT_COUNT)
        return STATUS_INVALID_PARAMETER;
    if (!UserVar || !g_HubReady || !g_PipeHandleIn || !g_pTargetPdo || !g_pUsbOriginalDispatch)
        return STATUS_DEVICE_NOT_READY;
    if (!pBuf || cbBuf == 0 || !pMdl || pBuf != MmGetMdlVirtualAddress(pMdl))
        return STATUS_INVALID_PARAMETER;

    HUB_IO_SLOT *pSlot = &g_HubRecvSlots[slotIndex];
    if (!pSlot->pIrp)
        return STATUS_INSUFFICIENT_RESOURCES;

    if (pSlot->bInFlight)
    {
        UsbHub_WaitReadSlot(UserVar, slotIndex, NULL);
    }
    pSlot->bHasSyncResult = FALSE;

    // 复用预初始化 URB 模板，仅更新可变字段
    pSlot->Urb.Hdr.Status = 0;
    pSlot->Urb.Hdr.UsbdFlags = 0;
    pSlot->Urb.TransferBufferLength = cbBuf;
    pSlot->Urb.TransferBufferMDL = pMdl;
    pSlot->Urb.TransferBuffer = pBuf;
    pSlot->Urb.UrbLink = NULL;

    PIRP pIrp = pSlot->pIrp;
    UserVar->Func.IoReuseIrp(pIrp, STATUS_SUCCESS);
    pSlot->Completed = 0;

    if (UserVar->Func.KeClearEvent)
        UserVar->Func.KeClearEvent(&pSlot->Event);
    else
        UserVar->Func.KeInitializeEvent(&pSlot->Event, NotificationEvent, FALSE);

    PIO_STACK_LOCATION nextSp = IoGetNextIrpStackLocation(pIrp);
    nextSp->MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
    nextSp->Parameters.DeviceIoControl.IoControlCode = IOCTL_INTERNAL_USB_SUBMIT_URB;
    nextSp->Parameters.Others.Argument1 = &pSlot->Urb;
    nextSp->DeviceObject = g_pTargetPdo;

    IoSetCompletionRoutine(pIrp, UsbHub_SlotCompletionRoutine, pSlot, TRUE, TRUE, TRUE);

    pIrp->CurrentLocation--;
    pIrp->Tail.Overlay.CurrentStackLocation--;
    IoGetCurrentIrpStackLocation(pIrp)->DeviceObject = g_pTargetPdo;

    if (UserVar->Func.KeAcquireSpinLockRaiseToDpc && UserVar->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = UserVar->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        pSlot->bInFlight = TRUE;
        (UserVar->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }
    else
    {
        pSlot->bInFlight = TRUE;
    }

    NTSTATUS status = g_pUsbOriginalDispatch(g_pTargetPdo, pIrp);

    if (status == STATUS_PENDING)
    {
        return STATUS_SUCCESS;
    }

    if (UserVar->Func.KeAcquireSpinLockRaiseToDpc && UserVar->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = UserVar->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        pSlot->bInFlight = FALSE;
        (UserVar->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }
    else
    {
        pSlot->bInFlight = FALSE;
    }

    NTSTATUS finalStatus = (!NT_SUCCESS(status) && NT_SUCCESS(pIrp->IoStatus.Status)) ? status : pIrp->IoStatus.Status;
    pSlot->SyncStatus = finalStatus;
    pSlot->SyncBytes = NT_SUCCESS(finalStatus) ? pSlot->Urb.TransferBufferLength : 0;
    pSlot->bHasSyncResult = TRUE;
    return STATUS_SUCCESS;
}

// ★★★ 等待指定预挂接接收槽位完成并返回结果（含活跃期 ~20us RDTSC 有界短自旋）★★★
NTSTATUS UsbHub_WaitReadSlot(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ ULONG slotIndex, _Out_opt_ PULONG pcbRead)
{
    if (pcbRead)
        *pcbRead = 0;
    if (slotIndex >= USBHUB_RECV_SLOT_COUNT)
        return STATUS_INVALID_PARAMETER;

    HUB_IO_SLOT *pSlot = &g_HubRecvSlots[slotIndex];
    if (!pSlot->pIrp)
        return STATUS_DEVICE_NOT_READY;

    if (pSlot->bHasSyncResult)
    {
        pSlot->bHasSyncResult = FALSE;
        g_UsbHubLastUsbdStatus = (ULONG)pSlot->Urb.Hdr.Status;
        if (pcbRead)
            *pcbRead = pSlot->SyncBytes;
        if (NT_SUCCESS(pSlot->SyncStatus) && pSlot->SyncBytes > 0)
            g_HubLastActiveTsc = __rdtsc();
        return pSlot->SyncStatus;
    }

    if (!pSlot->bInFlight)
        return STATUS_INVALID_DEVICE_STATE;

    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN fSpunComplete = FALSE;

    // 活跃突发窗口 (~10ms) 内执行有界短自旋 (~20us)，命中则绕过内核睡眠与调度器上下文切换
    ULONG64 nowTsc = __rdtsc();
    if (g_HubLastActiveTsc != 0 && (nowTsc - g_HubLastActiveTsc) < 30000000ULL)
    {
        ULONG64 spinDeadline = nowTsc + 60000ULL;
        while (__rdtsc() < spinDeadline)
        {
            if (InterlockedCompareExchange(&pSlot->Completed, 0, 0) != 0)
            {
                fSpunComplete = TRUE;
                break;
            }
            if (!g_UsbServer.fRunning)
                break;
            YieldProcessor();
        }
    }

    if (fSpunComplete)
    {
        status = pSlot->pIrp->IoStatus.Status;
    }
    else
    {
        LARGE_INTEGER Timeout;
        Timeout.QuadPart = -10LL * 1000LL * 500LL; // 500ms 守护轮询

        while (TRUE)
        {
            NTSTATUS waitStatus = UserVar->Func.KeWaitForSingleObject(&pSlot->Event, Executive, KernelMode, FALSE, &Timeout);
            if (waitStatus == STATUS_SUCCESS)
            {
                while (InterlockedCompareExchange(&pSlot->Completed, 0, 0) == 0)
                {
                    YieldProcessor();
                }
                status = pSlot->pIrp->IoStatus.Status;
                break;
            }
            if (waitStatus == STATUS_TIMEOUT)
            {
                if (!g_UsbServer.fRunning)
                {
                    if (UserVar->Func.IoCancelIrp)
                        UserVar->Func.IoCancelIrp(pSlot->pIrp);
                    UserVar->Func.KeWaitForSingleObject(&pSlot->Event, Executive, KernelMode, FALSE, NULL);
                    while (InterlockedCompareExchange(&pSlot->Completed, 0, 0) == 0)
                    {
                        YieldProcessor();
                    }
                    status = pSlot->pIrp->IoStatus.Status;
                    break;
                }
                // ADR-0198 S1: 空闲等待 URB 期间借 500ms 守护轮询驱动 2s 节流自愈
                UsbIdentitySpoofer_Tick(UserVar);
                continue;
            }

            // 非 STATUS_SUCCESS / STATUS_TIMEOUT：立即取消并退出，杜绝死循环
            if (UserVar->Func.IoCancelIrp)
                UserVar->Func.IoCancelIrp(pSlot->pIrp);
            UserVar->Func.KeWaitForSingleObject(&pSlot->Event, Executive, KernelMode, FALSE, NULL);
            while (InterlockedCompareExchange(&pSlot->Completed, 0, 0) == 0)
            {
                YieldProcessor();
            }
            status = NT_SUCCESS(pSlot->pIrp->IoStatus.Status) ? waitStatus : pSlot->pIrp->IoStatus.Status;
            break;
        }
    }

    if (UserVar->Func.KeAcquireSpinLockRaiseToDpc && UserVar->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = UserVar->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        pSlot->bInFlight = FALSE;
        (UserVar->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }
    else
    {
        pSlot->bInFlight = FALSE;
    }

    g_UsbHubLastUsbdStatus = (ULONG)pSlot->Urb.Hdr.Status;

    if (NT_SUCCESS(status))
    {
        if (pcbRead)
        {
            *pcbRead = pSlot->Urb.TransferBufferLength;
        }
        if (pSlot->Urb.TransferBufferLength > 0)
        {
            g_HubLastActiveTsc = __rdtsc();
        }
    }
    return status;
}

// ★★★ 取消并排空所有处于在飞状态的接收槽位 ★★★
VOID UsbHub_CancelReadSlots(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    for (ULONG i = 0; i < USBHUB_RECV_SLOT_COUNT; i++)
    {
        HUB_IO_SLOT *pSlot = &g_HubRecvSlots[i];
        if (pSlot->bInFlight && pSlot->pIrp)
        {
            if (UserVar && UserVar->Func.IoCancelIrp)
                UserVar->Func.IoCancelIrp(pSlot->pIrp);
            if (UserVar && UserVar->Func.KeWaitForSingleObject)
                UserVar->Func.KeWaitForSingleObject(&pSlot->Event, Executive, KernelMode, FALSE, NULL);
            while (InterlockedCompareExchange(&pSlot->Completed, 0, 0) == 0)
                YieldProcessor();
            if (UserVar && UserVar->Func.KeAcquireSpinLockRaiseToDpc && UserVar->Func.KeReleaseSpinLock)
            {
                KIRQL oldIrql = UserVar->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
                pSlot->bInFlight = FALSE;
                (UserVar->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
            }
            else
            {
                pSlot->bInFlight = FALSE;
            }
        }
        pSlot->bHasSyncResult = FALSE;
    }
}

// ★★★ 4 槽异步提交发送（0 阻塞、与接收端全双工重叠流水线、复用预初始化 URB 模板）★★★
NTSTATUS UsbHub_BulkWriteAsync(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ ULONG slotIndex, _In_ PVOID pBuf, _In_ PMDL pMdl,
                               _In_ ULONG cbBuf)
{
    if (slotIndex >= USBHUB_SEND_SLOT_COUNT)
        return STATUS_INVALID_PARAMETER;
    if (!UserVar || !g_HubReady || !g_PipeHandleOut || !g_pTargetPdo || !g_pUsbOriginalDispatch)
        return STATUS_DEVICE_NOT_READY;
    if (!pBuf || cbBuf == 0 || !pMdl)
        return STATUS_INVALID_PARAMETER;

    HUB_IO_SLOT *pSlot = &g_HubSendSlots[slotIndex];
    if (!pSlot->pIrp)
        return STATUS_INSUFFICIENT_RESOURCES;

    // 若该槽位处于在飞状态，先等待其完成
    if (pSlot->bInFlight)
    {
        NTSTATUS prevStatus = UsbHub_WaitWriteSlot(UserVar, slotIndex, NULL);
        if (!NT_SUCCESS(prevStatus))
            return prevStatus;
    }

    // 复用预初始化 URB 模板，仅更新可变字段
    pSlot->Urb.Hdr.Status = 0;
    pSlot->Urb.Hdr.UsbdFlags = 0;
    pSlot->Urb.TransferBufferLength = cbBuf;
    pSlot->Urb.TransferBufferMDL = pMdl;
    pSlot->Urb.TransferBuffer = pBuf;
    pSlot->Urb.UrbLink = NULL;

    PIRP pIrp = pSlot->pIrp;
    UserVar->Func.IoReuseIrp(pIrp, STATUS_SUCCESS);
    pSlot->Completed = 0;

    if (UserVar->Func.KeClearEvent)
        UserVar->Func.KeClearEvent(&pSlot->Event);
    else
        UserVar->Func.KeInitializeEvent(&pSlot->Event, NotificationEvent, FALSE);

    PIO_STACK_LOCATION nextSp = IoGetNextIrpStackLocation(pIrp);
    nextSp->MajorFunction = IRP_MJ_INTERNAL_DEVICE_CONTROL;
    nextSp->Parameters.DeviceIoControl.IoControlCode = IOCTL_INTERNAL_USB_SUBMIT_URB;
    nextSp->Parameters.Others.Argument1 = &pSlot->Urb;
    nextSp->DeviceObject = g_pTargetPdo;

    IoSetCompletionRoutine(pIrp, UsbHub_SlotCompletionRoutine, pSlot, TRUE, TRUE, TRUE);

    pIrp->CurrentLocation--;
    pIrp->Tail.Overlay.CurrentStackLocation--;
    IoGetCurrentIrpStackLocation(pIrp)->DeviceObject = g_pTargetPdo;

    if (UserVar->Func.KeAcquireSpinLockRaiseToDpc && UserVar->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = UserVar->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        pSlot->bInFlight = TRUE;
        (UserVar->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }
    else
    {
        pSlot->bInFlight = TRUE;
    }

    NTSTATUS status = g_pUsbOriginalDispatch(g_pTargetPdo, pIrp);

    if (status == STATUS_PENDING)
    {
        return STATUS_SUCCESS;
    }

    if (UserVar->Func.KeAcquireSpinLockRaiseToDpc && UserVar->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = UserVar->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        pSlot->bInFlight = FALSE;
        (UserVar->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }
    else
    {
        pSlot->bInFlight = FALSE;
    }

    NTSTATUS finalStatus = (!NT_SUCCESS(status) && NT_SUCCESS(pIrp->IoStatus.Status)) ? status : pIrp->IoStatus.Status;
    pSlot->SyncStatus = finalStatus;
    if (NT_SUCCESS(finalStatus))
    {
        g_HubLastActiveTsc = __rdtsc();
    }
    return finalStatus;
}

// ★★★ 等待指定发送槽位完成并返回结果（含活跃期 ~20us RDTSC 有界短自旋与 5s 总超时）★★★
NTSTATUS UsbHub_WaitWriteSlot(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ ULONG slotIndex, _Out_opt_ PULONG pcbWritten)
{
    if (pcbWritten)
        *pcbWritten = 0;
    if (slotIndex >= USBHUB_SEND_SLOT_COUNT)
        return STATUS_INVALID_PARAMETER;

    HUB_IO_SLOT *pSlot = &g_HubSendSlots[slotIndex];
    if (!pSlot->pIrp)
        return STATUS_SUCCESS;

    if (!pSlot->bInFlight)
    {
        NTSTATUS st = pSlot->SyncStatus;
        if (pcbWritten)
            *pcbWritten = NT_SUCCESS(st) ? pSlot->Urb.TransferBufferLength : 0;
        return st;
    }

    NTSTATUS status = STATUS_SUCCESS;
    BOOLEAN fSpunComplete = FALSE;

    // 活跃突发窗口 (~10ms) 内执行有界短自旋 (~20us)
    ULONG64 nowTsc = __rdtsc();
    if (g_HubLastActiveTsc != 0 && (nowTsc - g_HubLastActiveTsc) < 30000000ULL)
    {
        ULONG64 spinDeadline = nowTsc + 60000ULL;
        while (__rdtsc() < spinDeadline)
        {
            if (InterlockedCompareExchange(&pSlot->Completed, 0, 0) != 0)
            {
                fSpunComplete = TRUE;
                break;
            }
            if (!g_UsbServer.fRunning)
                break;
            YieldProcessor();
        }
    }

    if (fSpunComplete)
    {
        status = pSlot->pIrp->IoStatus.Status;
    }
    else
    {
        LARGE_INTEGER Timeout;
        Timeout.QuadPart = -10LL * 1000LL * 500LL; // 500ms 守护轮询
        ULONG elapsedMs = 0;

        while (TRUE)
        {
            NTSTATUS waitStatus = UserVar->Func.KeWaitForSingleObject(&pSlot->Event, Executive, KernelMode, FALSE, &Timeout);
            if (waitStatus == STATUS_SUCCESS)
            {
                while (InterlockedCompareExchange(&pSlot->Completed, 0, 0) == 0)
                {
                    YieldProcessor();
                }
                status = pSlot->pIrp->IoStatus.Status;
                break;
            }
            if (waitStatus == STATUS_TIMEOUT)
            {
                elapsedMs += 500;
                BOOLEAN fTotalExpired = (elapsedMs >= 5000); // 写 URB 5s 总超时
                if (!g_UsbServer.fRunning || fTotalExpired)
                {
                    if (UserVar->Func.IoCancelIrp)
                        UserVar->Func.IoCancelIrp(pSlot->pIrp);
                    UserVar->Func.KeWaitForSingleObject(&pSlot->Event, Executive, KernelMode, FALSE, NULL);
                    while (InterlockedCompareExchange(&pSlot->Completed, 0, 0) == 0)
                    {
                        YieldProcessor();
                    }
                    status = pSlot->pIrp->IoStatus.Status;
                    if (fTotalExpired && status == STATUS_CANCELLED)
                    {
                        status = STATUS_TIMEOUT;
                    }
                    break;
                }
                continue;
            }

            // 非 STATUS_SUCCESS / STATUS_TIMEOUT：立即取消并退出，杜绝死循环
            if (UserVar->Func.IoCancelIrp)
                UserVar->Func.IoCancelIrp(pSlot->pIrp);
            UserVar->Func.KeWaitForSingleObject(&pSlot->Event, Executive, KernelMode, FALSE, NULL);
            while (InterlockedCompareExchange(&pSlot->Completed, 0, 0) == 0)
            {
                YieldProcessor();
            }
            status = NT_SUCCESS(pSlot->pIrp->IoStatus.Status) ? waitStatus : pSlot->pIrp->IoStatus.Status;
            break;
        }
    }

    if (UserVar->Func.KeAcquireSpinLockRaiseToDpc && UserVar->Func.KeReleaseSpinLock)
    {
        KIRQL oldIrql = UserVar->Func.KeAcquireSpinLockRaiseToDpc(&g_HubCancelLock);
        pSlot->bInFlight = FALSE;
        (UserVar->Func.KeReleaseSpinLock)(&g_HubCancelLock, oldIrql);
    }
    else
    {
        pSlot->bInFlight = FALSE;
    }

    pSlot->SyncStatus = status;
    if (NT_SUCCESS(status))
    {
        g_HubLastActiveTsc = __rdtsc();
    }

    if (pcbWritten)
    {
        *pcbWritten = NT_SUCCESS(status) ? pSlot->Urb.TransferBufferLength : 0;
    }

    return status;
}
#else
typedef int dummy_usb_hub_translation_unit;
#endif
