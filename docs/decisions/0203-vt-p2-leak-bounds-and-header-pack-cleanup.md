# ADR-0203: VT 框架 P2 回滚泄漏、边界回绕、并发发布序与头文件对齐收口规范（Batch 4：`A-P2-01` ~ `A-P2-04`）

- **状态**: 已采纳（全 5 份 Release|x64 二进制编译、三合一内嵌打包、双份归档、60 项布局与 SHA-256 强断言及 Zero IAT 核查通过；双平台实机待复测）
- **日期**: 2026-12-26
- **核心领域**: VT-x / AMD-SVM 回滚清理 / 边界与并发发布序 / 头文件 ABI 卫生

## 一、上下文与痛点

继 `ADR-0200`（Batch 0 + Batch 1）、`ADR-0201`（Batch 2）与 `ADR-0202`（Batch 3）收口全部 6 项死代码清理、16 项 P0 与 8 项 P1 缺陷后，Batch 4 完成最后 4 项 P2 缺陷与 1 项头文件打包污染修复（总计 34/34 项清单 A + B 全部收口；清单 C 按维护者裁决保持未动）：
1. **AMD 部分启动失败回滚泄漏（`A-P2-01`）**：`hv::create` 为全部 `0..vcpu_count-1` 核预分配 `svm_vcpu_state`（含每核约 `18.3 MiB` NPT 页表），但 `vt/VtHypervisor/vt/hv.cpp` 中 `rollback_started_vcpus` 仅销毁 `0..started_count-1`，导致未启动核非分页池永久泄漏；
2. **UB 与 MTRR 越界防线核验（`A-P2-02`）**：确认 `remove_vtcallstack_node` 返回值已补齐（配合 `/we4715` 门禁），`vt/VtHypervisor/vt/mtrr.cpp` 四处 MTRR 循环已带 `kMaxMtrrRanges` 上限与 `_BitScanForward64` 非零判据；
3. **驱动初始化与嵌入分配失败回滚疏漏（`A-P2-03`）**：`Core/DriverCore.cpp` 在 `RpcDispatcher::Init` 失败路径漏调 `VtEngine::Cleanup(UserVar)`；`Stealth/VtEngine.cpp` `VtEmbeddedAllocate` 失败回滚直接解引用 `g_pGlobalUserVar->Func.ZwFreeVirtualMemory` 缺空指针防护；
4. **顶端页回绕、批量截断、先增计数后填槽与死分支（`A-P2-04`）**：
   - `vt/VtResidentPayload/bridge/debug/watch/apply_pages.inl` 中 `PayloadDbgWatchCollectGpaPages` 使用 `page_va += 0x1000` 遍历，命中 `0xFFFFFFFFFFFFF000ULL` 顶端页时回绕为 0；
   - `vt/VtResidentPayload/bridge/hypercall/hook_management.inl` 中 `PayloadBridgeHandleEhRemoveAllByProcess` 仅单轮收集 `pfns[32]`，超过 32 个 Hook 时截断漏拆；`PayloadMgmtFindBlank`/`PayloadMgmtFindBlankPage` 缺扫描上限与上界溢出检查；`PayloadBridgeHandleVhTrampAddPage`/`Slot` 先增 `count` 后写字段且解锁无原子释放语义；
   - `vt/VtResidentPayload/bridge/hypercall/resident_commands.inl` 中 `PayloadBridgeQueuePendingHidePfn` 无锁先增 `count` 后写 PFN，`PayloadBridgeAppendLegacyProtectRange` 缺发布屏障；
   - `vt/VtResidentPayload/bridge/hooks/hook_dispatch.inl` 在 `VT_DIRECT_SLOT_CLAIM_ALL == 0` 时存在前置无条件 `return 0;` 阻断 `PayloadBridgeHandleResidentHook`；
5. **用户态公共头 `#pragma pack(push, 1)` 泄漏**：`loader/loader_common.h:85` 开启 1 字节对齐后未在 `DRV_BOOT_CONFIG_EX` 结束处配对 `pop`，污染后续 `#include <winioctl.h>` 及包含它的用户态翻译单元。

## 二、技术决策与规范

1. **AMD 启动回滚两阶段全核释放（`A-P2-01`）**：
   - `vt/VtHypervisor/vt/hv.cpp:683` `rollback_started_vcpus` 严格拆分为两阶段：仅对已虚拟化的 `0..started_count-1` 核执行停机，随后遍历全量 `0..g_ghv->vcpu_count-1` 释放所有预分配 `svm_vcpu_state` 与 NPT 池内存（保留 `ADR-0051` 第 5 条规定的合法 `ExAllocatePoolWithTag(NonPagedPoolNx, ...)` 分配路径）。
2. **驱动异常回滚对称化与空指针门控（`A-P2-03`）**：
   - `Core/DriverCore.cpp:2520` 在 `RpcDispatcher::Init` 失败分支补充 `#if ENABLE_VT_FRAMEWORK VtEngine::Cleanup(UserVar); #endif`；
   - `Stealth/VtEngine.cpp:1125` 在 `VtEmbeddedAllocate` 回滚路径增加 `if (g_pGlobalUserVar && g_pGlobalUserVar->Func.ZwFreeVirtualMemory)` 判空门控。
3. **溢出安全页遍历、分批全量拆除与先写后发布序（`A-P2-04`）**：
   - `apply_pages.inl` 改用 `first_page`/`last_page`/`total_pages` 计数循环并校验 `first_page <= (~0xFFFull - ((total_pages - 1ull) << 12))`，根除顶端页地址回绕；
   - `hook_management.inl:355` `PayloadBridgeHandleEhRemoveAllByProcess` 改为外层分批循环（每批最多 32 个 PFN 刷洗直至全部移除）；`FindBlank*` 增加 `max_scan <= 0x100000ull` 硬上限与加法溢出防线；`VhTrampAddPage`/`Slot` 及 `resident_commands.inl:257` `PayloadBridgeQueuePendingHidePfn`/`AppendLegacyProtectRange` 统一先写满全部字段 + `_ReadWriteBarrier()` 再发布 `count + 1`（`PendingHidePfn` 加自旋锁串行化，`PayloadMgmtTrampPoolUnlock` 升级为 `_InterlockedExchange` 释放语义）；
   - `hook_dispatch.inl:396` 移除死 `return 0;` 并用 `#if !VT_DIRECT_SLOT_CLAIM_ALL` 清晰门控旧派发分支。
4. **头文件打包作用域隔离**：
   - `loader/loader_common.h:137` 在 `static_assert(sizeof(DRV_BOOT_CONFIG_EX) == 980, ...)` 后立即配对 `#pragma pack(pop)`，确保 `<winioctl.h>` 与 `loader.exe` 恢复默认对齐。

## 三、已知约束与避坑

- **多核预分配资源回滚必须按 `vcpu_count` 而非 `started_count` 释放**，仅停机动作限定于已启动核；
- **Ring -1 无锁/半无锁表项扩容严禁先增 `count` 后写字段**，必须遵循“写满字段 → `_ReadWriteBarrier()` → 发布 `count`”，对应解锁必须使用 `_InterlockedExchange` 释放屏障；
- **任何包含跨环共享结构的头文件开启 `#pragma pack(push, 1)` 后必须在结构末尾立即 `#pragma pack(pop)`**，严禁跨越系统头文件（如 `<winioctl.h>`）泄漏 1 字节对齐。
