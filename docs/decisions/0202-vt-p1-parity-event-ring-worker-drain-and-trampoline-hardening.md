# ADR-0202: VT 框架 P1 跨平台对齐、事件环无锁快照、维护工作项排空与跳板加固规范（Batch 3：`A-P1-01` ~ `A-P1-08`）

- **状态**: 已采纳（静态编译、三合一内嵌打包、60 项布局与 SHA-256 强断言及 Zero IAT 核查通过；实机双平台验证待复测）
- **日期**: 2026-12-26
- **核心领域**: VT-x / AMD-SVM 对齐 / 事件环与回调排空 / Zero IAT / 跳板与 MSR 安全

## 一、上下文与痛点

继 `ADR-0200`（Batch 0 + Batch 1）与 `ADR-0201`（Batch 2）解决全部 16 项 P0 级缺陷后，Batch 3 聚焦全栈 8 项 P1 级缺陷：
1. **Intel MSR 位图整字节覆写（`A-P1-01`）**：`vmx.inl` 对 4 张 MSR 位图使用 `=` 覆写整字节，配置任意 MSR 会擦除同字节其余 7 个相邻 MSR 拦截位；
2. **AMD TLB 丢失、Lost Wakeup、槽位发布前读与无锁 `memcheck` 缓冲（`A-P1-02`）**：`activate/deactivate_npt_exec_root` 写 `tlb_control = 0` 覆盖前序刷新；各 `drain_*` 先扫后清构成 Lost Wakeup；`enqueue_raw_npt_*` 先置 `allocated=1` 再填字段；Intel `memcheck` 共享无锁全局 `g_payload_memcheck_scratch`，且 `memcheck(repair)` 与 PFN 隐藏漏通知他核刷 TLB；
3. **调试事件环锁内拷贝、整环误清、墓碑虚占与游标跳事件（`A-P1-03`）**：持 `g_payload_dbg_event_lock` 拷贝 Guest、`clear && copied` 清空整环未消费条目、`ClearEvents` 回退 `next_seq = 1`、中段墓碑不收缩 `count`、`Poll` 二次加锁返回全局 `next_seq` 跳过并行新事件；
4. **生产维护工作项被测试宏误关、回调并发 UAF/自注销死锁与卸载尾声 UAF（`A-P1-04`）**：`GenericMaintenanceWorker` 误受 `VT_DEBUG_NOTEPAD_NPT_TEST` 门控；回调内调 `Unregister` 递归死锁、外部注销无在飞排空屏障、注册失败回滚可能误删他人槽位；`StopGenericMaintenanceWorker` 漏调 `KeFlushQueuedDpcs()` 且 2 秒硬超时放弃等待；
5. **Intel vs AMD Hypercall/调试分发断层与 `eh_*` 内核 VA 未归一化（`A-P1-05`）**：Intel 缺 94~97 分发、`VtEngine.h` 漏 96/97；AMD `prepare_self_hide_commit` 漏登记 `PoolManager`/`prot_ranges`、`svm-asm.asm` 未消费 `host_rsp_next`、`get_hide_diag` 硬编码 `out[4]=0`、`PayloadAmdDbgDispatch` 仅放行 `0x2005` 且受 `0x100` 栈拷贝限制、`amd_vh_dispatch` 未推 `PAYLOAD_DBG_EVT_HOOK`；双端 `eh_*` 漏将 `>= 0xFFFF800000000000ULL` 归一化至 `system_cr3`；
6. **Intel 禁 `FSGSBASE` 崩溃与 `IA32_DEBUGCTL`/可选 MSR 写入错误（`A-P1-06`）**：停机/转储裸调 `_writefsbase_u64`/`_writegsbase_u64`；`IA32_DEBUGCTL` 误用逻辑或 `||`（触发 C4804）且无条件写可选 MSR `RTIT_CTL`/`LBR_CTL`；
7. **跳板与 Hook 表基础设施缺陷（`A-P1-07`）**：读原页失败填全 `0x00` 页继续安装、跳板未拒绝 RIP 相对寻址或相对分支指令、`hook_table_support.inl:947` 忽略锁超时返回值、`vtcall-hook.cpp` 两个安装函数各自持有独立局部 `s_install_lock`；
8. **Bootstrap 掩盖 Payload 失败与 `ReadVa` 规范地址/虚报长度（`A-P1-08`）**：`DriverMain` 在 `!payload_ok` 时将 `STATUS_UNSUCCESSFUL` 改写为 `STATUS_SUCCESS`；`PayloadDbgTranslateVa` 缺规范地址校验、`ReadVa(ALLOW_HOLES)` 丢弃错误码并虚报 `bytes_written`。

## 二、技术决策与规范

1. **位图、TLB/队列一致性与每核 `memcheck`（`A-P1-01`、`A-P1-02`）**：
   - `vmx.inl` 全部 4 张 MSR 位图统一改为 `mask = 1u << (msr & 7u)` 按位 `|=` / `&= ~mask`；
   - `svm-exit.cpp`：`activate/deactivate_npt_exec_root` 仅在需刷新时置 `v->tlb_control = 1`（绝不写 `0`）；全部 `drain_*`（含 Intel `vcpu.cpp:270`）统一先原子清 `my_bit` 再扫描；`enqueue_raw_npt_hook_all`/`remove_all` 采用 3 态槽位（`0=free, 1=init, 2=ready`），填完字段后 `_InterlockedExchange(&allocated, 2)` 发布；
   - 废除全局无锁 `g_payload_memcheck_scratch`，在每核 `g_payload_vcpu_status_scratch[64]` 内嵌 `mapctl_memcheck memcheck`；`memcheck(repair)` 与 `hide_pfn_commands.inl` 全部 4 处修改路径在刷本核后统一广播 `PayloadEptArmLegacyPendingInvept(others)`。
2. **事件环无锁快照与紧凑收拢（`A-P1-03`）**：
   - 保留单环架构（`ADR-0179`）：`event_ring.inl` 改为每 32 条锁内快照至栈局部缓冲 → 解锁跨页拷贝至 Guest → 仅紧凑弹出实际成功拷贝的 `seq <= last_seq` 条目（消灭墓碑虚占 `count` 与整环误清），单次返回精确 `next_seq = last_seq + 1`；`ClearEvents` 严禁回退 `g_payload_dbg_event_next_seq`；`VtEngine::PollVmcallHookEvents` 优先推进游标至本批末条事件 `Sequence`。
3. **Zero IAT 维护工作项排空与回调生命周期屏障（`A-P1-04`）**：
   - `Core/Common.h`/`MachenikeString.h`/`DriverCore.cpp` 动态补入 `KeFlushQueuedDpcs`（`0x2D105E19`，0 新增静态 IAT）；
   - `GenericMaintenanceWorker` 与 `StartBackgroundEngines` 外层门控放宽为 `#if ENABLE_VT_FRAMEWORK`，仅内部 Notepad 测试调用保留 `#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST`；新增 `KEVENT WorkerDoneEvent`，`StopGenericMaintenanceWorker` 按“置停止 → `KeCancelTimer` → `DpcLock` 屏障 → `KeFlushQueuedDpcs()` → 无超时 `KeWaitForSingleObject(&WorkerDoneEvent)`”彻底排空；
   - `VtEngine` 以手工初始化 `FAST_MUTEX` + `s_VtHookEventCallbackInFlight` + `s_VtHookEventCallbackDrainedEvent` 保护轮询与并发注销；检测 `KeGetCurrentThread() == s_VtHookEventPollThread` 时 `Unregister` 仅标 `PendingRemove` 延后摘除杜绝死锁；注册失败按精确槽位匹配回滚。
4. **Intel/AMD 功能对齐、MSR 门控、跳板防护与 Bootstrap 回滚（`A-P1-05` ~ `A-P1-08`）**：
   - `vt/common/vt_abi.h` 与 `VtEngine.h` 补齐 94~97 号 Hypercall 常量；Intel `exit-handlers.cpp`/`hypercalls.cpp` 补全 94~97 分发与 `unhide_pfn_list`；AMD `svm-exit.cpp` 补齐 `prepare_self_hide_commit` 池/范围登记、`get_hide_diag` `out[4]` 统计全核最大 `num_used_free_pts`、`svm-asm.asm` 经 `svm_switch_host_rsp_if_pending_c` 消费 `host_rsp_next` 迁移栈帧；
   - 重写 `PayloadAmdDbgDispatch(guest_cr3, subcmd, in_gva, in_size, out_gva, out_size, flags_or_session)` 基于跨页 `PayloadDbgCopyFromGuestCr3`/`ToGuestCr3` 与 `PayloadDbgEventCopyToGuestExCr3` 开放 `{0x2005, 0x5004, 0x5005}`，并在 `amd_vh_dispatch` 调用 `PayloadAmdPushHookEvent` 推入 `PAYLOAD_DBG_EVT_HOOK`；双端 `eh_*`（`ept-hook.cpp` & `svm-exit.cpp`）统一将内核 VA（`>= 0xFFFF800000000000ULL`）归一化至 `system_cr3`；
   - Intel `vcpu.cpp`/`vmcs.cpp` 改用 `__writemsr(IA32_FS_BASE / IA32_GS_BASE, ...)` 替代 `_writefsbase_u64`/`_writegsbase_u64`，修正 `IA32_DEBUGCTL_LBR_FLAG | IA32_DEBUGCTL_BTS_FLAG` 并以 CPUID(7,0) 能力位（EBX[25] PT / EDX[19] LBR）门控可选 MSR 写入；
   - `hook_table_support.inl` 与 `ept-hook.cpp` 读原页失败中止回滚禁填零；`hook_table_support.inl` 与 `vtcall-hook.cpp` 复用 `hde64s`（`F_RELATIVE` 与 `F_MODRM && modrm_mod==0 && modrm_rm==5`）拒绝 RIP 相对与相对分支前导指令，检查锁获取返回值，并将 `vtcall-hook.cpp` 两处局部静态锁合并为文件作用域单一 `g_vh_install_lock`；
   - `VtBootstrapDriver/main.cpp` 在 `!payload_ok` 时执行 `mapdriver_full_unload_runtime` 回滚 HV 并明确返回 `STATUS_UNSUCCESSFUL`；`PayloadDbgTranslateVa` 入口强制检验 `PayloadIsCanonical(va)`，`PayloadDbgCmdReadVa` 如实回传错误码与实际 `rsp.read` 字节数。

## 三、已知约束与避坑

- **严禁在 `activate/deactivate_npt_exec_root` 中写 `v->tlb_control = 0`**，避免擦除同次退出链中前序队列排空置位的 TLB 刷新请求；
- **严禁在持有 `g_payload_dbg_event_lock` 时访问 Guest 页表，严禁在 `ClearEvents` 回退 `g_payload_dbg_event_next_seq`**；
- **严禁在 Zero IAT 驱动中调用 WDK `ExInitializeFastMutex` 宏**（展开为静态导入 `KeInitializeEvent`），须手工填字段并调 `UserVar->Func.KeInitializeEvent`；
- **严禁对包含 RIP 相对寻址或相对分支的前导指令生成无重定位跳板**，亦严禁在读原页失败时用全 `0x00` 影子页继续安装。
