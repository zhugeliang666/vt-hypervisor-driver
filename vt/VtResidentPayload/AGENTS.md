# Agent memory for `VtResidentPayload`

> **布局说明（2026-12 对齐）**：本工程位于 VT 三合一布局的 `vt/VtResidentPayload/`。
> 根目录直接包含 `bridge/` 与 `hooks/`（**不存在**旧文档中的 `src/` 或 `src/bridge/pmo/` 层级）；
> 旧业务代码（含 `pmo_callout_state.inl`、`game.cpp`）已归档至 `vt/business_backup/`。
> 历史产物 `payloadRuntime.sys`、`vtcall.exe`、`TestDriver`、`mapDriver` 及本机不存在的
> `C:\Users\Administrator\Desktop\newdriver\...` 归档路径均已失效。

## VMCALL dispatch parity

When migrating or debugging hooks in `VtResidentPayload`, do not treat hook-site VMCALL dispatch as a trampoline-pool reverse lookup. The split is:

1. Hook-site VMCALL dispatch walks `g_vt_hook_table`, matches `VMCS_GUEST_RIP == slot.data.address`, calls the registered handler when the process filter allows it, and if the handler did not change RIP, writes `VMCS_GUEST_RIP = slot.trampoline_va`.
   （旧 `gamecommon/game.cpp` 已归档至 `vt/business_backup/`。）
2. Trampoline-pool scanning is only the later `#BP` stage: after the trampoline runs copied bytes and hits `0xCC`, the `#BP` handler matches `slot.bp_rip` and rewrites RIP to `slot.target_resume`.
3. Prefer direct `vt_hook_table` slot lookup (`data.address`, `trampoline_va`, `bp_rip`, `target_resume`) over `tramp_pool` reverse scan.
4. Do not attribute `dxgi!GetBuffer` crashes to a remembered GS-cookie/prologue pattern without current disassembly. First verify whether dispatch had a valid slot-backed `trampoline_va`.
5. `vh_install_host_deferred` 当前位于 `VtResidentPayload/hooks/vtcall-hook.{h,cpp}`（及 `bridge/ept/trampoline/pte_helpers.inl:1793`）。

## Payload host-stack slots

1. `g_host_stack_base/size/slot_size/slot_count` describe the payload-owned host stack slab used for VMX-root host stacks.
2. The first `g_cached_hv_diag.vcpu_count` host-stack slots are permanent `VMCS_HOST_RSP` stacks installed by `VtBootstrapDriver` during handoff.
3. Temporary PMO `CallUser` continuations must allocate only from slots after those permanent per-vCPU slots. （旧 `PayloadPmoAllocStackSlot` 仅存在于 `vt/business_backup/pmo/`。）

## Resident status & trace cleanup

当前活跃源码仍保留的核心符号与机制：

- `hypercall_get_payload_status`（code `91`）
- `PayloadBridgePostDispatchTraceScrub`
- `g_host_stack_base`、`g_cached_hv_diag`
- `payload_boot_context.trace_unload_*` 与 `payload_boot_context.trace_hash_*`

当前活跃源码中**已移除**的旧符号/宏（勿再作为现行契约引用）：

- `PAYLOAD_RESIDENT_CTL_ENABLED`
- `YVT_ENABLE_EXT_MM_SYMBOLS`
- `g_KernelHashBucketList`
- `PayloadPmoAllocStackSlot`（仅 `vt/business_backup/pmo/`）
- `pterw`

WdFilter is not cleaned or verified from VT by default; removal mutates lists/arrays and may call `MpFreeDriverInfoEx`, which is not safe from VMX-root.

## `PTE_SEAL` 状态核查提示

> **注意（源码与历史基线规则存在差异，待维护者核查）**：历史 ABI85 规则曾要求不在稳定线保留 `PTE_SEAL`/`pterw`，但**当前活跃源码中仍包含相关实现**：
> - `VtResidentPayload/payload.cpp:5260-5299`：`PAYLOAD_DBG_PTE_SEAL` 与 `PayloadDbgExecutePteSeal`
> - `VtHypervisor/amd/svm-exit.cpp:3419`：`amd_dbg_pte_seal = 0x2005`
>
> 请维护者在后续发布或基线验收时确认这些路径的保留/门禁策略。
