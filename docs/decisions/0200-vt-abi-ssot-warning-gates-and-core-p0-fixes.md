# ADR-0200: VT 框架共享 ABI 单一真相源、编译警告门禁与核心 P0 止血规范（Batch 0 + Batch 1）

- **状态**: 已采纳（静态编译、内嵌打包、布局强断言与 Zero IAT 核查通过；实机双平台验证待复测）
- **日期**: 2026-12-26
- **核心领域**: VT-x / AMD-SVM 架构 / ABI 治理 / 构建门禁 / 崩溃与并发安全

## 一、上下文与痛点

全栈静态审计与 EGM 5 阶段交叉核验定位出 VT 框架多处高危根因与工程防线缺失：
1. 三份 VT `.vcxproj` 均开启 `TurnOffAllWarnings`（`/W0`），直接放行了 `C4715`（`hv::remove_vtcallstack_node`、`Utils::WideCharToMultiByte` 缺失返回值）与同类低级缺陷；
2. 跨模块诊断版本号与标志位缺乏单一真相源：Intel `hc::get_resident_hv_diag` 仍硬编码 `version = 24`（与 `MAPCTL_HV_DIAG_LAYOUT_VERSION == 27` 冲突）；Intel 桥接 `resident_commands.inl:131` 复用 `0x2ull`（AMD-SVM 标志位）并经 `VtBootstrapDriver` `set_hv_diag` 二跳污染缓存；`loader/vt_loader.h:827` 使用精确等号 `check.diag.flags == 2`；
3. `VtEngine::RawHypercall` 读取被 Intel VMCS Shadow 隐藏的 `CR4.VMXE`（bit 13）恒为 0，阻断 Intel 全量业务 Hypercall；且双端无 HV 时热路径裸发陷入指令存在低剩余内核栈 `#UD` → `0x7F` 风险（违背 `ADR-0051` 第 22 条）；
4. Intel `PayloadBridgeHandleReadPhysMem` 实参反序；AMD 崩溃转储路径（`svm-exit.cpp`、`vcpu.cpp`）先清 `EFER.SVME` 再执行 `STGI` 且在 Host CR3 裸解引用 `KPCR`/`TSS`；`vt/mtrr.cpp` 误将 `PAGE_SIZE` 定义为 `0x1024`（4132 B）且首 2 MiB 未按 4 KiB 细分；`VtBootstrapDriver` `HANDOFF_DROPCTL` 将 8.8 KiB `mapctl_memcheck` 压入默认 IOCTL 栈，且状态变更 IOCTL 无互斥保护导致 `g_control_device` 存在 Double-Delete 竞态；
5. 活跃源文件中残留 6 组 0 调用死代码及 `payload_bridge.inl` 对 `vt/business_backup/pmo/` 的反向 `#include`。

## 二、技术决策与规范

1. **Batch 0 — 0 调用死代码清理与归档断链（遵循 `ADR-0061`）**：
   - 物理删除 0 调用死函数 `update_cr3_monitor_info`、`add_cr3_map_by_user_mode`、`get_src_cr3`、`remove_bp_hook`/`remove_breakpoint_hook`、无锁死链表操作函数（`protect_list`/`cr3_monitor_list` 保留 `g_ghv` 字段占位零 ABI 偏移）及未使用的 PMU 裸读测量 `measure_vm_exit_mperf_overhead`/`measure_vm_exit_ref_tsc_overhead`；
   - 斩断 `vt/VtResidentPayload/payload_bridge.inl` 对 `vt/business_backup/pmo/` 的反向 `#include` 并清理 `VtResidentPayload.vcxproj` 中的 `..\business_backup` 包含目录。
2. **轻量共享 ABI SSOT（`vt/common/vt_abi.h`）与编译警告门禁**：
   - 新建 `vt/common/vt_abi.h`（按 `vt_config.h` 转发范式由 `mapctl_ioctl.h` 统一包含），固化 `MAPCTL_HV_DIAG_LAYOUT_VERSION (27ull)` 与三组正交标志位：`MAPCTL_HV_DIAG_FLAG_INTEL_VMX (1ull << 0)`、`MAPCTL_HV_DIAG_FLAG_AMD_SVM (1ull << 1)`、`MAPCTL_HV_DIAG_FLAG_PAYLOAD_SUPPLIED (1ull << 8)`；
   - 升级 `VtHypervisor.vcxproj`、`VtResidentPayload.vcxproj`、`VtBootstrapDriver.vcxproj` 为 `/W3` + `/we4706 /we4715 /we4700 /we4701`，并在 `vt/verify_vt_layout.py` 增加 11 项 ABI/警告/断链强断言；同步修复 `/we4715` 捕获的 `hv::remove_vtcallstack_node` 与 `Utils::WideCharToMultiByte` 缺 `return` UB。
3. **核心止血修复（Batch 1）**：
   - **`A-P0-01`（Zero IAT 扩栈探测）**：在 `Core/Common.h` `MACHENIKE_PFN`（`KeSetPriorityThread` 后）与 `Core/DriverCore.cpp` `FunctionArray` 同步动态补入 `KeExpandKernelStackAndCalloutEx`（`0x39469B23`）；新增 `VtEngine::ProbeHypervisorActive()` 通过 24 KiB 扩栈 + SEH 执行冷启动探测；移除 `RawHypercall` 的 `CR4.VMXE` 检查，对未激活态非 PING 调用直接门控返 0，PING 调用仅在 `__readcr8() <= APC_LEVEL` 时走扩栈探测，保持 0 新增静态 IAT。
   - **`A-P0-02` / `A-P0-04`（诊断 ABI 对齐）**：Intel `get_resident_hv_diag` 改为 `MAPCTL_HV_DIAG_LAYOUT_VERSION` 与 `MAPCTL_HV_DIAG_FLAG_INTEL_VMX`；`resident_commands.inl:131` 改用 `MAPCTL_HV_DIAG_FLAG_PAYLOAD_SUPPLIED`；全仓替换 `diag.flags & 2ull` 及 `loader/vt_loader.h:827` `flags == 2` 为位掩码 `MAPCTL_HV_DIAG_FLAG_AMD_SVM`；`PayloadIsAmdSvmBackend()` 仅认启动期 `CPUID(0)` 缓存，`PayloadSetHvDiag` 拒绝与当前 CPU 厂商矛盾的 `flags`。
   - **`A-P0-03`（物理读实参修正）**：`PayloadBridgeHandleReadPhysMem` 修正为 `PayloadBridgeCopyPhysToGuest(ctx->rdx, ctx->rcx, ctx->r8)`（保持 `WritePhysMem` 不变）。
   - **`A-P0-05`（AMD 崩溃安全关闭序）**：`bugcheck_from_svm_vmexit` 与 `trigger_host_crash_dump` 均在 `host_cr3` 下经 `read_guest_virtual_memory(system_cr3, ...)` 读取 `guest_krsp`，随后严格遵循 `svm_prepare_stop_c` 安全序 `__writecr3(sys_cr3)` → `(if EFER.SVME) svm_stgi_asm()` → `(if has_svm_state) __writemsr(HSAVE)` → `__writemsr(EFER)`。
   - **`A-P0-06`（MTRR 与首 2 MiB 预拆）**：修正 `PAGE_SIZE = 0x1000`，`calc_mtrr_mem_type` 按保守优先级 `UC > WC > WT > WP > WB` 合并重叠区间，`prepare_ept` 静态预拆首 2 MiB（`pds_2mb[0][0]`）为 512 × 4 KiB PTE。
   - **`A-P0-14`（Bootstrap 栈与设备锁）**：`HANDOFF_DROPCTL` 的 `hide_check` 改由 `mapdriver_alloc_scratch_buffer` 堆分配（OOM 返回 `STATUS_INSUFFICIENT_RESOURCES`）；新增 `g_ioctl_state_lock` 显式加解锁（兼容 `__try/__except` 规避 C2712）串行化 9 类状态变更 IOCTL，解锁后再完成 IRP 与销毁设备；`mapdriver_delete_control_device` 改用 `InterlockedExchangePointer(&g_control_device, nullptr)` 原子防双删。

## 三、已知约束与避坑

- 严禁在三份 VT 工程恢复 `TurnOffAllWarnings`；严禁在 `VtHypervisor`/`VtResidentPayload` 中硬编码诊断版本号或复用 `diag.flags` bit 1；
- 严禁在 `VtEngine` 热路径未确认 `s_bVtActive` 时直接触发裸栈 `VMCALL`/`VMMCALL`；严禁在 `VtEngine` 裸调静态导入 `KeGetCurrentIrql()`（须用 `__readcr8()`）；
- `VtBootstrapDriver` 在 `mapdriver_ctl_device_control` 中存在 `__try/__except`，禁止在同函数内使用带析构函数的 C++ RAII 锁对象（会触发 `C2712`）。
