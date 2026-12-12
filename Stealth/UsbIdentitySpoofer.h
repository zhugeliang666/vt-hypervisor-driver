#pragma once
#include "Common.h"

#ifdef __cplusplus
// ============================================================
// UsbIdentitySpoofer: USB 设备身份伪造（ADR-0198 S1 单目标定稿）
// 零遍历 / 零 IRP / 零函数表写入：仅对框架已定位并持引用的 USBHUB3 PDO
// 的 _DEVICE_NODE.InstancePath 原地等长覆写 4 个 hex 字符。
// ============================================================
class UsbIdentitySpoofer
{
  public:
    /* 绑定动态 API 表并复位回滚记录（DriverCore::Initialize 阶段调用） */
    static NTSTATUS Initialize(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar);

    /* 单目标身份自愈：真实 ID 命中映射表时把 InstancePath 覆写为伪造 ID（幂等） */
    static VOID Enforce(VOID);

    /* 卸载 / 停止时反向还原（必须在 UsbHub_Cleanup 释放 PDO 引用之前调用） */
    static VOID Restore(VOID);
};
#endif
