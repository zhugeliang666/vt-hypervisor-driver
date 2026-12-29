# ADR-0201: VT 框架 Ring -1 稳定性与多核并发规范（Batch 2：`A-P0-07` ~ `A-P0-13`、`A-P0-15`）

- **状态**: 已采纳（静态编译、三合一内嵌打包、60 项布局与 SHA-256 强断言及 Zero IAT 核查通过；实机双平台验证待复测）
- **日期**: 2026-12-26
- **核心领域**: VT-x / AMD-SVM 虚拟化 / Ring -1 并发安全 / EPT & NPT 单所有者模型 / 驱动生命周期

## 一、上下文与痛点

继 `ADR-0200`（Batch 0 + Batch 1）完成 ABI 单一真相源与核心止血后，Batch 2 聚焦于 Ring -1（VMX-root / SVM Host）运行期稳定性与多核并发缺陷：
1. **Hypercall 跨页越界与死循环（`A-P0-07`）**：5 处活跃 Hypercall 直接裸解引用 `gva2hva()` 缺空指针与跨页分段保护，Intel `hide_pfn_list` 在距页尾 `<8 B` 时因 `room == 0` 陷入死循环（`0x101`）；
2. **高物理地址 `>=512 GiB` 映射缺失（`A-P0-08`）**：Intel EPT 仅初始化 `pml4[0]`，AMD `npt_exec_view` 漏同步 `pml4[1..511]`，Above 4G 大 BAR 设备访问触发 `#GP(0)` 或 `#NPF` 熔断；
3. **MTF 恢复指针错判与短路竞态（`A-P0-09`）**：`ept_mtf_handlers.inl` 用高半区判据检验低半区直映物理地址、3 处 MTF 写回窄权限 PTE 后漏 `INVEPT`、三套 MTF 处理器以 `||` 短路串联导致后置子系统权限永久放宽；
4. **Ring -1 非法 OS 调用与 AMD `memcheck` 路径错配（`A-P0-10`）**：`PayloadAllocHostPageTablePage` 在 VMX-root 调 `MmAllocateIndependentPages`/`MmSetPageProtection`、`verify_ranges.inl` 调 `PAYLOAD_LOG` 且 AMD 路径误查 Intel `vcpu->ept`；
5. **Intel 自停机/`vmresume` 失败/Host NMI/`LMSW`/扩展栈反查（`A-P0-11`）**：`vmcall.asm` 三处 `rax==2` 误走 C++ postlude 且 `payload_bridge_no_target` 缺跳跌落 `payload_bridge_panic_landing`，双端 `vmresume` 失败后穿透进 `stop_virtualization`，Host NMI 直接覆写 VMCS 待注入事件，双端 `LMSW` 允许清零 `CR0.PE`，`resolve_vcpu_from_host_rsp` 无法识别扩展 Host 栈；
6. **多核无锁改表、过早清槽与双视图跨核不对称（`A-P0-12`）**：`hv::spin_lock::release()` 缺释放屏障，`page-tables.cpp` 无锁递增 `page_use` 且源表 `>=512 GiB` 时 `memset(0)` 抹平宿主页表子树，多处跨核直写他核运行中 `vcpu->ept`/`probe_mtf`，`vtcall-hook` 首核卸载即 `memset` 清槽并泄漏跳板，`EhInstall`/`EhRemove` 未全核对称且进程退出跳过 `EhRemove` 致 PFN 跨进程污染；
7. **Normal 模式清空宿主设备链、Intel 回滚漏判与位图左移 UB（`A-P0-13`）**：`BUILD_MODE_VT` 强制 `MK_ENABLE_MANUAL_MAP=1` 使 `--normal` 模式清空宿主 `DriverObject->DeviceObject`，`VtHypervisor/main.cpp:469` 回滚仅检 `svm.launched` 漏判 Intel 在役核，9 处 `1ULL << idx` 缺失 `<64` 防护；
8. **AMD 群核 Panic 向 Ring 3 栈写帧与 Probe 过早摘槽（`A-P0-15`）**：从核走 `svm_vmrun_stop` 向用户栈写 `iretq` 帧致二次页错误；Probe 移除早于远端 TLB 失效注入伪 `#BP`。

## 二、技术决策与规范

1. **跨页安全与高物理地址覆盖（`A-P0-07`、`A-P0-08`、`A-P0-15`）**：
   - `hypercalls.cpp`（`get_pool_blocks` 加 4096 步上限、`hide_pfn_list` 64 项栈批读）与 `svm-exit.cpp`（`get_info`/`get_gamevt_image_base`/`get_hide_diag`）全部替换为 `read_guest_virtual_memory`/`write_guest_virtual_memory`；
   - Intel EPT 新增 `ensure_ept_mapped`（`CPUID.80000008H` `MAXPHYADDR` 校验 + `UC` 内存类型）并在 `handle_ept_violation` 缺失违例路径按需映射与 `invept_single_context`；AMD NPT 新增 `sync_exec_view_high_pml4` 在 `init_exec_view`/`ensure_npt_mapped`/`activate_npt_exec_view` 同步复制 `pml4[1..511]` 并置位 NX；
   - AMD 群核 Panic 失利从核统一 `_disable(); for (;;) { __halt(); _mm_pause(); }`，严禁写 Ring 3 栈；Probe 移除改为两阶段（在 `ept_probe_slot` 尾部 6B 对齐空洞追加 `retiring`/`orig_byte` 保持 `sizeof == 88`，先还原原字节并在 `try_handle_ept_probe_bp` 吸收退役槽位，待远端 `pending_ept_invept_bitmap` 归零后回收）。
2. **MTF 一致性与 Ring -1 零 OS 调用（`A-P0-09`、`A-P0-10`）**：
   - `ept_mtf_handlers.inl` 改用直接物理映射区间校验；三套 MTF 写回窄权限 PTE 后统一 `PayloadEptInveptSingleContext()`（`exit-handlers.cpp` 同步恢复 `vmx_invept`）；`bridge_entry.inl` 新增非短路协调器 `PayloadBridgeHandleAllMtf` 全量排空三套处理器后再统一关闭硬件 MTF 位；
   - `PayloadEnsureHostPtPool` 在 `PayloadStart`（`PASSIVE_LEVEL`）预分配 64 页固定宿主页表池并以 `MmGetPhysicalAddress` 缓存 PA，`PayloadAllocHostPageTablePage` 在 Ring -1 仅原子递减领用（零 OS 调用）；`verify_ranges.inl` 移除 `PAYLOAD_LOG` 改为原子计数，`watch_core.inl` 增加 AMD NPT 页表分派 `PayloadDbgWatchLocateAmdNptPteForVcpu`。
3. **Intel 自停机/NMI/`LMSW`/跨平台栈反查（`A-P0-11`）**：
   - `vmcall.asm` 修正 3 处孪生跳转（`rax==2` 直跳 `payload_bridge_restore_context`、`payload_bridge_no_target` 补 `jmp payload_bridge_dispatch_done`、`payload_bridge_panic_landing` 置 `xor eax, eax; jmp payload_bridge_restore_context`），并在 `vmcall.asm` 与 `vm-exit.asm` 的 `vmresume` 后追加 `cli; ud2` 故障拦截（`PayloadHandleHostInterrupt` 以 `!g_payload_vtpanic_active` 防递归）；
   - Host NMI ISR（`vcpu.cpp` & `payload.cpp`）严禁直接覆写 `VMCS_CTRL_VMENTRY_INTERRUPTION_INFORMATION_FIELD`，改为递增 `queued_nmis` 并置位 `nmi_window_exiting = 1`，在 `handle_nmi_window` 原子递减注入并二次核查防竞态；
   - `exit-handlers.cpp::emulate_lmsw` 与 `control_register.inl` 强制保持 `CR0.PE = 1`；
   - `struct vcpu` **严格尾部追加** `active_host_stack_low`/`active_host_stack_high`/`cpu_virtualized`（零既有偏移漂移），双端 `set_host_rsp` 同步维护活动栈区间，初始 `host_stack` 写入魔数锚点 `vcpu_host_stack_anchor_magic`，`resolve_vcpu_from_host_rsp` 按区间 + 锚点跨平台反查（严禁读 Intel `VPID`）。
4. **多核单所有者并发与生命周期加固（`A-P0-12`、`A-P0-13`）**：
   - `hv::spin_lock::release()` 改用 `_InterlockedExchange(&lock, 0)` 补齐释放屏障，固化 Ring -1 锁序（`slot_lock -> event_lock`）与**严禁跨 Ring 0 / Ring -1 共享自旋锁**铁律；
   - `page-tables.cpp` 改用无锁 `_InterlockedIncrement64(&page_use)` 领用页槽与 `_InterlockedCompareExchange64` 发布表项，`clone_host_page_table_page` 源页不可达时直接返回 `false` 严禁 `memset(0)`；
   - 彻底执行每核 EPT/NPT 单所有者模型：`eh_install_all` 委托 `eh_install_all_deferred`、`pte_helpers.inl` 移除 `IMMEDIATE_ALL` 跨核写、`ept-probe.cpp` 新增 `ept_probe_drain_pending` 消除跨核修改他核 `ept`/`probe_mtf`、`vmcall_vh_remove`/`PayloadBridgeHandleVhRemove` 仅在 `per_vcpu_active_bitmap == 0` 后释放跳板并清零槽位；
   - `Core/Common.h`/`MachenikeString.h`/`DriverCore.cpp` 动态补入 `KeIpiGenericCall`（`0x18BB664D`，Zero IAT 零新增静态导入），`VtEngine` 对 `EhInstall`/`EhRemove`/`EhEnable`/`EhDisable`/`EhRemoveAllByProcess` 统一全核 IPI 对称广播（`EhInstall` 任一核失败自动回滚 `EhRemove`），`CleanupNotepadNptTest` 在释放 `PEPROCESS` 前无条件执行 `EhRemoveAllByProcess` 防 PFN 跨进程污染；
   - `DriverCore::Initialize` 依据 `pRegistryPath` 区分真实注册表 `PUNICODE_STRING` 与 `DRV_BOOT_CONFIG_MAGIC`，`VtBootstrapDriver/Utils.cpp::LoadMachenike` 无条件恢复宿主 `DriverObject->DeviceObject`；`VtHypervisor/main.cpp` 回滚统一校验 `cpu_virtualized || svm.launched`；`hv::create` 入口显式拒绝 `vcpu_count == 0 || vcpu_count > 64`，全仓 9 处位移补齐 `<64` 防护。

## 三、已知约束与避坑

- **严禁跨 Ring 0 / Ring -1 共享自旋锁**（必发同核自死锁或 AB-BA 死锁 `0x101`）；宿主页表池与 Ring -1 分配均须使用阶段隔离或无锁原子预分配池；
- **严禁跨核直接修改他核运行中的 `vcpu->ept` / `cpu->svm.npt` / `probe_mtf`**；所有跨核装卸必须走目标核私有延迟队列或全核同步 IPI 单所有者执行；
- **`vcpu_ept_data` 布局冻结**：严禁在 `mmr[120]` 与 `mmr_mtf_pte` 之间插入字段（破坏 `hook_management.inl:418` 负偏移）；`struct vcpu` 仅允许尾部追加字段；
- **`vmresume` 后严禁无保护滑入 `stop_virtualization`**；Host NMI ISR 严禁直接写 `VMENTRY_INTERRUPTION_INFORMATION`；`LMSW` 严禁清零 `CR0.PE`。
