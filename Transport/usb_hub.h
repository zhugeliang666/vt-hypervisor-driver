#pragma once

#include "Common.h"
#include <usb.h>
#include <usbioctl.h>

#ifndef MK_USB_POOL_TAG
// ACE对抗：伪装为 I/O Manager 通用 Tag，规避 BigPool 枚举审计
#define MK_USB_POOL_TAG 'mNoI'
#endif

#define USBHUB_SCAN_RANGE_BYTES     0x40000
#define USBHUB_SCAN_ALIGN           4
#define USBHUB_BULK_PIPE_TYPE       2
#define USBHUB_MIN_PACKET_SIZE      64
#define USBHUB_MAX_PACKET_SIZE      1024
#define USBHUB_RECV_SLOT_COUNT      2
#define USBHUB_SEND_SLOT_COUNT      4

#ifdef __cplusplus
extern "C"
{
#endif

NTSTATUS UsbHub_Init(
    _In_    MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_    PDEVICE_OBJECT pWinUsbFdo,
    _Inout_ PUCHAR pEpIn,
    _Inout_ PUCHAR pEpOut);

VOID UsbHub_Cleanup(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar);

NTSTATUS UsbHub_BulkRead(
    _In_  MACHENIKE_KERNEL_INTERFACE *UserVar,
    _Out_ PVOID pBuf,
    _In_  ULONG cbBuf,
    _In_  ULONG TimeoutMs,
    _In_  BOOLEAN fReturnOnTimeout,
    _Out_ PULONG pcbRead);

NTSTATUS UsbHub_BulkWrite(
    _In_  MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_  PVOID pBuf,
    _In_  ULONG cbBuf,
    _Out_ PULONG pcbWritten);

// ★★★ 全双工重叠 I/O：常驻双缓冲异步预挂接读与异步双缓冲写 ★★★
NTSTATUS UsbHub_BulkReadAsync(
    _In_ MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_ ULONG slotIndex,
    _In_ PVOID pBuf,
    _In_ PMDL pMdl,
    _In_ ULONG cbBuf);

NTSTATUS UsbHub_WaitReadSlot(
    _In_      MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_      ULONG slotIndex,
    _Out_opt_ PULONG pcbRead);

VOID UsbHub_CancelReadSlots(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar);
VOID UsbHub_CancelActiveIrps(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar);

NTSTATUS UsbHub_BulkWriteAsync(
    _In_ MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_ ULONG slotIndex,
    _In_ PVOID pBuf,
    _In_ PMDL pMdl,
    _In_ ULONG cbBuf);

NTSTATUS UsbHub_WaitWriteSlot(
    _In_      MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_      ULONG slotIndex,
    _Out_opt_ PULONG pcbWritten);

NTSTATUS UsbHub_AbortPipe(
    _In_ MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_ BOOLEAN bIsIn);

NTSTATUS UsbHub_ResetPipe(
    _In_ MACHENIKE_KERNEL_INTERFACE *UserVar,
    _In_ BOOLEAN bIsIn);

BOOLEAN UsbHub_IsReady(VOID);
BOOLEAN UsbHub_HasAceInfo(VOID);
extern volatile ULONG g_UsbHubLastUsbdStatus;

// ADR-0198 S1: 已 ObReferenceObject 保活的真实 USBHUB3 PDO（调用方仅做指针比较/取值，
// 严禁解引用后释放；生命周期由 UsbHub_Init / UsbHub_Cleanup 独占管理）
PDEVICE_OBJECT UsbHub_GetTargetPdo(VOID);
PDEVICE_OBJECT UsbHub_GetLowerPdo(VOID);

// Stealth/UsbIdentitySpoofer.cpp 导出的 C 桥：2s 节流身份自愈 / 卸载还原
VOID UsbIdentitySpoofer_Tick(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar);
VOID UsbIdentitySpoofer_Restore(VOID);

#ifdef __cplusplus
}
#endif
