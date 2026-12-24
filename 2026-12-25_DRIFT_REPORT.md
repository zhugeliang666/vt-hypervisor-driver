# `vt-hypervisor-driver` 文档-代码漂移检测报告（2026-12-25）

> **修复状态**：✅ **全部 18 篇漂移文档已于 2026-12-25 对齐当前源码**（`docs/decisions/README.md` 达 203/203 全覆盖、0 断链；未修改任何驱动 C/C++/ASM 源码及单篇历史 ADR 正文；`brandConfig.js` 经 UTF-8 核实为正常 `"主机文件"` 未做改动）。

> **排查范围**：`E:\Project\kernel\vt-hypervisor-driver` 下全部 19 篇活跃文档（顶层 `SKILL.md`、ADR 索引、架构文档、加载器/UI README、`LeechLoader` 规范、VT 三合一 `AGENTS.md`、AMD-SVM 文档、`payload_hook` 文档及 2 篇活跃工程 Skills）。
> **排除范围**：`artifacts/` 与 `scratch/` 下的历史对照快照，以及 `docs/decisions/` 中单篇 ADR 正文（按规范严禁改动历史 ADR，仅校验 `README.md` 索引完整性与编号冲突）。
> **方法**：严格遵循 `egm-drift-report` 规范，仅记录实证存在的差异项（Missing Features / Incomplete Models / Logic Shortcuts / Architectural Divergence / Broken Paths or Unreferenced Code）。

---

## SKILL.md

- **Incomplete Models / 文档统计数字失真 (`SKILL.md:91`)**：宣称“完整 254+ 篇 ADR 索引与负向知识见 `docs/decisions/README.md`”，但磁盘 `docs/decisions/` 实际仅 **203 篇** ADR `.md` 文件（排除 `README.md`），且 `docs/decisions/README.md` 仅链接了其中 **151 篇**。（引用的 `ADR-0194/0196/0197/0198/0199` 及 `artifacts/verified_native_deep_alignment/followup_skill_full_implementation/` 下 9 个历史快照 Skill 路径均真实存在。）
- **Incomplete Models / `DRV_BOOT_CONFIG` 尺寸失真 (`SKILL.md:77`)**：宣称“`DRV_BOOT_CONFIG` 严格保持 120 字节对齐”，实际 `Core/Common.h:269-280` 在 `#pragma pack(push, 1)` 下为 `Magic(4) + TransportMode(4) + Port(2) + Reserved(2) + AuthToken(4) + Flags(4) + SessionToken[16](16) =` **36 字节**（无 `static_assert`）。
- **Incomplete Models / `HOOK_CPU_CONTEXT` 缺少来源路径与尺寸断言说明 (`SKILL.md:83`)**：仅称“`HOOK_CPU_CONTEXT` 本体 `0x180` 字节”，未注明位于 `DebugShellcode/DebugShellcode.h:47-66`（该文件仅有 `offsetof(..., R15) == 0x100` 与 `offsetof(..., Rax) == 0x178` 断言，无显式 `sizeof == 0x180` 断言，实际计算为 `0x178 + 8 = 0x180`）。
- **Architectural Divergence / `Core/Common.h` 宏覆写规则未完整描述 (`SKILL.md:57`)**：仅列出 `BUILD_MODE`、`ENABLE_AUTH`、`ENABLE_SECURITY_MONITOR`、`ENABLE_TRANSPORT_MODES`、`ENABLE_VMP_PROTECTION`，未说明在 `BUILD_MODE_VT` 分支下 `Core/Common.h:68-89` 会强制 `#undef`/`#define` 覆写 `ENABLE_AUTH=0`、`ENABLE_SECURITY_MONITOR=0`、`ENABLE_TRANSPORT_MODES=0`、`MK_ENABLE_MANUAL_MAP=1`、`ENABLE_VT_FRAMEWORK=1`。
- **Missing Features / 未提及的顶层目录与关键根文件 (`SKILL.md:27-35`)**：仅列出 7 个 `.sln` 子工程与 7 个主驱动模块目录，未提及仓库实际存在的：
  - 目录：`Naraka/`、`games/`、`host_loader/host_loader_ui/`（Wails + React 桌面 UI，非 `.sln` 工程）
  - 根源码/资源：`i225v.rc`、`inverted_table.c`、`ioctl_pte_handler.c`、`pte_hijack.c`、`kernel_payload.c`
- **Broken Paths or Unreferenced Code / 构建产物与签名口径偏差 (`SKILL.md:27-35, 66-69`)**：
  - `vt\VtBootstrapDriver\VtBootstrapDriver.vcxproj:136` PostBuild 会临时拷贝 `bin\mapDriver.sys`（Release 下又被 `RemoveLegacyBootstrapAliases` 目标删除）。
  - `host_loader\LeechLoader\LeechLoader.vcxproj:185,210,236` 构建后还会复制到 `E:\Project\games\machenike-suite\naraka_ui\backend\asset\NarakaBladepoint.exe` 及 `host_loader\host_loader_ui\backend\dll\host_loader.dll`，未记载。
  - `E:\Program_Tools\signTool\bin\CSignTool.exe` 确实存在且 `.vcxproj` 直接调用它，但与全局工程基建规定的 `E:\Project\Directory.Build.targets` 自动签名口径不一致，未注明。
  - `loader/loader.vcxproj` 的产物路径 `bin\loader.exe` 未在子工程表格中显式写出。

---

## docs/decisions/README.md

- **Incomplete Models / 52 篇磁盘 ADR 未被索引**：磁盘 `docs/decisions/` 共 **203 篇** ADR `.md` 文件（排除 `README.md`，编号区间 `0001`..`0199`）；`README.md` 含 151 个唯一 `.md` 链接（**0 断链**），遗漏 **52 篇**：
  - 无 `ADR-` 前缀未索引（33 篇）：`0008-headless-physical-canary-and-kuser-shared-data-removal.md`, `0096`, `0097`, `0099`, `0100`, `0110`, `0117`, `0120`~`0132`, `0134`~`0137`, `0144`~`0147`, `0157`~`0159`, `0172`, `0181`（其中 `0157` 仅在顶部导航有纯文字引用无链接）。
  - 带 `ADR-` 前缀未索引（19 篇）：`ADR-0164`~`ADR-0174`（含两篇 `ADR-0171`）、`ADR-0178`~`ADR-0182`、`ADR-0185`、`ADR-0186`。
- **Architectural Divergence / 编号格式混用与同号冲突**：
  - 同时存在 `NNNN-<slug>.md`（180 篇）与 `ADR-NNNN-<slug>.md`（23 篇：`ADR-0164`~`ADR-0188`）。
  - 重复编号冲突：
    - `0051`：`0051-driver-plaintext-and-pe-metadata-stripping.md` 与 `0051-vt-hypervisor-framework-integration.md`
    - `0065`：`0065-bootstrap-ucxxrt-wdf-unload-wrapper-preservation-bsod-0xd4.md` 与 `0065-persistent-module-list-anchor-and-worker-av.md`
    - `ADR-0171`：`ADR-0171-auto-prepare-spoofcall.md` 与 `ADR-0171-ucx-roothub-pdo-direct-urb-and-handleless-winusb.md`
    - 跨命名格式同号：`0172-*.md` 与 `ADR-0172-*.md`、`0181-*.md` 与 `ADR-0181-*.md`。
- **Broken Paths or Unreferenced Code / 顶部导航纯文字编号未挂链**：`README.md` 正文引用了 17 个 `ADR-0164`..`ADR-0188` 编号但未挂 `.md` 链接（`0164, 0165, 0166, 0167, 0168, 0169, 0170, 0171, 0173, 0174, 0178, 0179, 0180, 0183, 0184, 0187, 0188`）。

---

## docs/MACHENIKE_VMCALL_HOOK_ARCHITECTURE.md

- **Broken Paths / 目标路径不存在**：第 4 行指向目录 `vt/VtResidentPayload/hooks/vtcall-hook`，实际文件为 `vt/VtResidentPayload/hooks/vtcall-hook.cpp` 和 `vtcall-hook.h`（同目录还有 `ept-hook.{h,cpp}`、`ept-probe.{h,cpp}`、`hde64.{h,c}`）。
- **Missing Features / 设计接口与结构体全仓 0 命中**：`VT_VMCALL_HOOK_REQUEST`、`HOOK_REGISTER_CONTEXT`、`PFN_MACHENIKE_HOOK_CALLBACK`、`VtEngine::VmcallHook::Install / Uninstall / SetState` 均未在源码中落地。
- **Architectural Divergence / 实际实现已转向延迟事件队列轮询模型**：`Stealth/VtEngine.h:74` 虽保留 `VT_HC_ADD_VMCALL_HOOK = 52`，但 `Stealth/VtEngine.h:441-460` 与 `Core/DriverCore.cpp:1081` 实际实现为 `VtEngine::RegisterVmcallHookEventCallback` / `UnregisterVmcallHookEventCallback` / `PollVmcallHookEvents()`（仅限 `PASSIVE_LEVEL`），而非文档描述的 Ring -1 原位改写 `VMCS_GUEST_RIP`/`VMCS_GUEST_RSP` 同步回弹执行并命中 `ReturnStubVa`。

---

## loader/README.md

- **Broken Paths / 声明的文件不存在**：`loader/` 目录下不存在 `CMakeLists.txt` 与 `shellcode.obj`。
- **Missing Features / 未反映实际构建方式与新增核心头文件**：实际采用 MSBuild（`loader.sln`、`loader.vcxproj`、`build.bat`），且遗漏 `pool_mapper.h`、`scm_loader.h`、`vt_loader.h`、`wechat_parser.h`（均被 `loader/main.cpp:10-21` 引入）。
- **Architectural Divergence / 默认目标驱动与职责已大幅演进**：文档仍将其描述为仅加载 `mswsk.sys` 的单功能 WHQL default 分支注入工具；实际 `loader/main.cpp:2-7, 1074-1084, 1606-1610` 已演进为 `i225v / Machenike / VT 三合一` 诊断与加载器（候选驱动顺序 `vt-hypervisor-driver.sys` → `vt-hypervisor-driver_llvm.sys` → `i225v.sys` → `mswsk.sys` → `mswsk_llvm.sys`，宿主默认 `nvlddmkm.sys`），并新增 SCM 加载、VT 重复加载检测与 `--force` 卸载、输入/置顶诊断及异常上报测试（`TestTriggerDriverReport`，`main.cpp:89`）。

---

## host_loader/host_loader_ui/README.md

- **Missing Features / 仍为官方 Wails 默认模板，未反映真实业务**：仅 19 行模板说明，未记载：
  - `wails.json:3-4` 伪装名 **OneDrive** 及多品牌构建（`build_default.bat`、`build_liejiu.bat`、`frontend/.env.{default,liejiu}`、`brandConfig.js`、`AppDefault.jsx`、`AppLiejiu.jsx`）。
  - `backend/app.go:22-23` 通过 `//go:embed` 内嵌 `dll/host_loader.dll`、`dll/close_defender.exe`、`dll/zadig.exe`、`dll/file.docx`（磁盘另存在未 embed 的 `backend/dll/NarakaBladepoint.exe`）。
  - `backend/app.go` 实际提供的 17+ 业务方法（`LoadDLL`、`InitConfig`、`GetConnectMode`、`GetApiUrl`、`GetLogList`、`ClearLogList`、`GetSelfMD5Hex`、`HttpGet`、`DisableFirewall`、`CheckFirewallStatus`、`CheckDefenderStatus`、`DisableDefender`、`RunZadig`、`CheckPortInUse`、`DeleteSelfAndQuit`、`CheckClashProcess`、`KillClashProcess`）。
  - 另发现实存代码缺陷：`frontend/src/config/brandConfig.js` 中 `title` 存在 UTF-8 乱码（`"涓绘満鏂囦欢"`）。

---

## host_loader/LeechLoader/docs/superpowers/specs/2026-07-28-dynamic-api-loading-design.md

- **Broken Paths / 设计引用文件不存在**：第 9、62 行引用的 `lsp_utils.cpp` 在 `host_loader/LeechLoader/` 下不存在。
- **Architectural Divergence / 实际改为哈希解析 + 全量 IAT 代理桩**：
  - `lc_winapi.h`（724 行）不存在设计所写的 `LC_WINAPI_PROC` 宏及 81 个 API 名称宏拦截，实际采用 `HASH_DLL_*` / `HASH_API_*` + `LcWinApi_GetProcAddressByHashPure` + `LdrLoadDll` 转发解析。
  - `lc_winapi_import.c`（567 行）实际定义 **191 条 `LC_WINAPI_IMPORT*` 代理存根**（覆盖 CRT/第三方库依赖，远超设计精简列表）。
- **Incomplete Models / 缺失设计清单中的 16 个 API 与 2 个 DLL 哈希**：
  - `lc_winapi_import.c` 缺失：`CreateToolhelp32Snapshot`, `Process32FirstW`, `Process32NextW`, `OpenProcess`, `QueryFullProcessImageNameW`, `GlobalAlloc`, `GlobalFree`, `OutputDebugStringA`, `WSCEnumProtocols`, `WSCInstallProvider`, `WSCDeinstallProvider`, `WSCWriteProviderOrder`, `GetExtendedTcpTable`, `SHGetKnownFolderPath`, `PathRemoveFileSpecW`, `UuidCreate`。
  - `lc_winapi.h` 缺失：`Shlwapi.dll`、`Rpcrt4.dll` 哈希常量（当前仅 9 个 `HASH_DLL_*`）。

---

## vt/VtHypervisor/AGENTS.md

- **Broken Paths（目录/归档路径失效）**：
  - `docs\sjz\{AGENT_PLAYBOOK,VERSION_INDEX,TROUBLESHOOTING}.md`、`tools\ue4_workflow_check.py` 不存在（`sjz\` 已迁至 `vt\business_backup\sjz\`）。
  - `VtHypervisor\TestDriver`、`mapDriver`、`payloadRuntime.sys`、`gamecommon\game.cpp`、`payload\src\bridge\pmo\pmo_callout_state.inl` 不存在（`game.cpp` 与 `pmo_callout_state.inl` 已迁至 `vt\business_backup\`）。
  - 桌面基线归档 `C:\Users\Administrator\Desktop\newdriver\stable_20260611_2114_abi85_exact_desktoproot\` 在本机不存在。
- **Broken Paths or Unreferenced Code（已移除符号）**：活跃源码中无 `YVT_ENABLE_EXT_MM_SYMBOLS`、`PAYLOAD_RESIDENT_CTL_ENABLED`、`PayloadPmoAllocStackSlot`（仅存于 `business_backup\pmo\`）、`MAPDRIVER_AUTO_ONEKEY_KEEP_MAP_CTL`、`vtcall.exe`、`payloadRuntime.sys`、`pterw`。
- **Architectural Divergence / 开关与 `PTE_SEAL` 状态冲突**：
  - 文档称 `MAPDRIVER_AUTO_ONEKEY_RETURN_FAILURE=1` 为默认最终配置，但 `VtBootstrapDriver\VtBootstrapDriver.vcxproj:33` 默认值为 `0`。
  - 文档称 `PTE_SEAL` 已从稳定线移除，但 `VtHypervisor\amd\svm-exit.cpp:3419`（`amd_dbg_pte_seal = 0x2005`）与 `VtResidentPayload\payload.cpp:5260-5299`（`PAYLOAD_DBG_PTE_SEAL` / `PayloadDbgExecutePteSeal`）仍保留并启用。
  - `vh_install_host_deferred` 已不在 `VtHypervisor`，仅存在于 `VtResidentPayload\hooks\vtcall-hook.{h,cpp}` 与 `bridge\ept\trampoline\pte_helpers.inl:1793`。

---

## vt/VtBootstrapDriver/AGENTS.md

- **Broken Paths / Renamed Artifacts**：文档仍以 `mapDriver.sys`、`payloadRuntime.sys`、`vtcall.exe` 命名产物并指向本机不存在的 `C:\Users\Administrator\Desktop\newdriver\...`；实际 `VtBootstrapDriver.vcxproj:208-210` 的 `RemoveLegacyBootstrapAliases` 在 Release|x64 下会**删除** `bin\mapDriver.sys`，仅保留 `bin\VtBootstrapDriver.sys`。活跃源码无 `payloadRuntime.sys`、`vtcall.exe`、`pterw`。
- **Architectural Divergence（`PTE_SEAL` 已在源码中接入）**：文档称严禁在稳定线重新引入 `PTE_SEAL`/`pterw`，但 `VtResidentPayload\payload.cpp:5271-5299` 与 `VtHypervisor\amd\svm-exit.cpp:3416-3453` 实际包含 `PAYLOAD_DBG_PTE_SEAL` / `amd_dbg_pte_seal = 0x2005` 实现。

---

## vt/VtResidentPayload/AGENTS.md

- **Broken Paths（路径与 `src\` 层级漂移）**：文档引用 `src\bridge\pmo\pmo_callout_state.inl`、`..\VtHypervisor\gamecommon\game.cpp`、`TestDriver\vt\hv.cpp`、`payloadRuntime.sys`、`vtcall.exe` 及本机不存在的桌面归档路径。实际 `VtResidentPayload` 根目录直接为 `bridge\`（无 `src\` 与 `pmo\` 子目录），相关文件已迁至 `vt\business_backup\`。
- **Missing / Unreferenced Symbols**：活跃源码无 `PAYLOAD_RESIDENT_CTL_ENABLED`、`g_KernelHashBucketList`、`PayloadPmoAllocStackSlot`（仅 `business_backup\pmo\`）、`pterw`。（`PayloadBridgePostDispatchTraceScrub`、`hypercall_get_payload_status == 91`、`g_host_stack_base`、`g_cached_hv_diag`、`trace_unload_*`、`trace_hash_*` 仍存在。）
- **Architectural Divergence**：文档称不应重新引入 `PTE_SEAL`/`pterw`，但 `VtResidentPayload\payload.cpp:5260-5299` 已存在 `PAYLOAD_DBG_PTE_SEAL` 与 `PayloadDbgExecutePteSeal`。

---

## vt/VtHypervisor/docs/amd-svm/README.md

- **Broken Paths**：DBVM 参考路径 `E:\yang\kernel\vt\cheat-engine-7.5\dbvm\vmm\*` 在本机不存在。
- **Missing Features / Unreferenced Code**：未收录现存的 `VtResidentPayload\amd_resident_runtime.cpp`（117 行，含 `svm_take_resident_loop_c` / `svm_ack_resident_loop_c` / `PayloadAmdResidentActivate`）及 `VtHypervisor\amd\svm-exit.cpp` 中的 `YVT_RESIDENT_PAYLOAD_COPY` 常驻桥接路径；仍沿用旧名 `TestDriver`。

---

## vt/VtHypervisor/docs/amd-svm/implementation-stages-cn.md

- **Architectural Divergence / Outdated Naming**：全篇沿用 `TestDriver` 旧目录视角，未提及已落地的 `VtResidentPayload\amd_resident_runtime.cpp` 常驻 handoff 与 `YVT_RESIDENT_PAYLOAD_COPY` 分支；Phase 5 列出的统一抽象 `arch_get_guest_rip()` / `arch_set_guest_rip()` / `arch_flush_second_level_tlb()` 未见于当前 `amd/` 实现。
- **Incomplete Status**：Phase 6/7 仍将 `EPT probe` / `dual-root` 写成“待迁移”，但 `VtHypervisor\amd\npt.cpp`（657 行，含 `exec_root`）与 `svm-exit.cpp`（3946 行，含 `ept_probe` L1898、`hypercall_dbg_dispatch` L3416、`hypercall_get_payload_status` L3459）已落地。

---

## vt/VtHypervisor/docs/amd-svm/handoff-2026-05-30-cn.md

- **Broken Paths**：引用的历史 worktree 路径 `F:\sjz-newversion\TestDriver{,-amdonly,-merge-main}` 及 `sjz/{coord_cache,offsets}.h` 与当前布局不符。
- **Architectural Divergence**：第 4 条称“当前保守使用 `vmcb_clean_bits = 0`”，但实际 `VtHypervisor\amd\svm-exit.cpp:412-416` 已新增 `mark_vmcb_npt_asid_dirty()`（仅清 `~(clean_np | clean_asid)`）；亦未记载后续新增的 AMD 常驻 payload 接入及 `hypercall_dbg_dispatch`（`0x2005`）/ `hypercall_get_payload_status`。

---

## vt/VtHypervisor/docs/amd-svm/architecture-vmx-vs-svm-cn.md

- **Missing Features / Outdated Architecture**：仍按 `TestDriver` 与 `feature/amd-svm-testdriver` 视角编写；第 15 节称 `EPT probe` 尚未实现，但 `svm-exit.cpp:1898` 与 `npt.cpp:503` 已实现 `ept_probe` 与 `exec_root` 双根视图；第 13 节文件映射遗漏 `amd\npt.h`、`amd\svm.h`、`amd\svm-exit.h`、`amd\amd64.h`（及空文件 `amd\amd64.hpp`）与 `VtResidentPayload\amd_resident_runtime.cpp`。

---

## vt/VtHypervisor/docs/amd-svm/dbvm-port-design-cn.md

- **Severe Staleness / Architectural Divergence**：开头及第 1.2 节仍声称“`amd\svm.cpp` 是空壳，无 VMCB/VMRUN/NPT/SVM VMEXIT/VMMCALL 实现”，但实际 `VtHypervisor\amd\` 已完整实现 `svm.cpp`（618 行）、`svm-asm.asm`（383 行）、`svm-exit.cpp`（3946 行）、`npt.cpp`（657 行）、`vmcb.h`（235 行）。
- **Broken Paths / Renamed Files**：第 1.1 节列出的 `gamecommon\game.{h,cpp}`、`hook\epthook.cpp`、`hook\vtcallhook.cpp` 已不在 `VtHypervisor\` 中；第 4.2 节规划的 `namespace hv::arch` 及 `amd\svm.asm`（实际为 `amd\svm-asm.asm`）与现状不符；未反映 `VtResidentPayload\amd_resident_runtime.cpp`。

---

## vt/VtHypervisor/work/projects/payload_hook/docs/DOC_INDEX.md

- **No drift detected**（所列 8 篇 markdown 文件在同目录下均真实存在；仅格式不统一且全部反映 2026-06 旧 `F:\sjz-newversion` 布局）。

---

## vt/VtHypervisor/work/projects/payload_hook/docs/FULL_HIDE_HOOK_ROADMAP.md

- **Broken Paths**：引用失效快照路径 `F:\sjz-newversion\.snapshots\payload-pmo-draw-stable-abi67-20260604-203605`。
- **Missing / Removed Gate Macros（15 个宏中 13 个已不存在）**：活跃源码仅保留 `MAPDRIVER_AUTO_ONEKEY_LOAD` 与 `MAPDRIVER_AUTO_ONEKEY_RETURN_FAILURE`（`VtBootstrapDriver.vcxproj:97`），其余 13 个（`PAYLOAD_BISECT_ENABLE_*`、`MAPDRIVER_PAYLOAD_HIDE_*`、`MAPDRIVER_AUTO_ONEKEY_{KEEP_MAP_CTL,DROP_MAP_CTL,FREE_TEST_IMAGE}`、`MAPDRIVER_FREE_PAYLOAD_ARENA_ON_UNLOAD`、`MAPDRIVER_FULL_UNLOAD_PRE_UNHIDE_ENABLED`）均 0 命中。
- **Logic Divergence**：文档列 `MAPDRIVER_AUTO_ONEKEY_LOAD = 0`，实际 `VtBootstrapDriver.vcxproj:32` 默认值为 `1`。

---

## vt/VtHypervisor/work/projects/payload_hook/docs/ISSUES.md

- **Broken Paths**：全篇停留在 2026-06-03 ~ 2026-06-08（ABI67~ABI75），引用的 `sessions/` 目录及 `F:\sjz-newversion\...`、`C:\Users\Administrator\Desktop\newdriver\...` 均不存在。
- **Outdated Terminology / Unreferenced Symbols**：大量引用已重命名或移除实体（`TestDriver`、`mapDriver`、`payload_ctl`、`PAYLOAD_BISECT_*`、`payloadRuntime.sys`、`pmo_callout_state.inl`），未涵盖三合一重构、`VtHypervisor/VtBootstrapDriver/VtResidentPayload`、ABI85 或 `PTE_SEAL`。

---

## .agents/skills/vt-shellcode-stack-spoof/SKILL.md

- **Incomplete Models / `RuntimeSlot` 与 `EntryBusy` 偏移漂移 (`L348,429,595,616,637`)**：文档记 `RuntimeSlot` 为 `0x38` 字节、`EntryBusy` 在 `SHELLCODE_DATA_PAGE + 0x38`；实际 `DebugShellcode/DebugShellcode.h:15-43,145-153` 中 `EntryBusy`（`+0x38`）与 `Reserved`（`+0x3C`）在 `RuntimeSlot` 内部，`static_assert(sizeof(RuntimeSlot) == 0x40)`。
- **Architectural Divergence / 废弃符号与硬编码栈顶 (`L205,210,399,479`)**：引用 `SHELLCODE_RUNTIME_DATA`（实际为 `GENERIC_RUNTIME_DATA`，`DebugShellcode/Common.h:499`）；硬编码私有栈顶 `data_base + 0xFA0`（实际由 `kPrivateStackTopOffset` 编译期推导，`DebugShellcodeAsm.asm:72-74` 读 `[r11+20h]` 并支持回退原生栈）。
- **Incomplete Models / `SPOOF_CALL_CONTEXT` 与函数签名漂移 (`L168-174,357-363,544`)**：文档示例仅 `0x28`/`0x30` 字节，且 `PrepareSpoofCallContext(userVar, slot)` 为双参数；实际 `DebugShellcode/Common.h:477-494` 与 `DebugShellcode.h:83-90,428` 已扩展至 14 字段且为单参数 `(PGENERIC_RUNTIME_CONTEXT userVar)`。
- **Architectural Divergence / 副槽导出名与隔离语义相反 (`L442,516,535,554`)**：文档写 `CustomHookDispatch_2` 且复用主槽 `UserVar`；实际 `DebugShellcode.cpp:179-203`、`DebugShellcode.h:205` 导出名为 **`CustomHookDispatch2`**（无下划线），且副槽拥有独立 Arena、`SpoofContext` 与私有栈并自行调用 `RuntimeInitWithInput`。
- **Missing / Architectural Divergence / 无 `DEFINE_SHELLCODE_HOOK_ENTRY` 与 `s_ActiveHooks[k]` (`L452-502,557`)**：`DebugShellcodeAsm.asm:9-297` 为手写独立 `X1`/`X2` `PROC`（无宏）；`Stealth/VtEngine.cpp:3183-3256` 仅支持单个副槽 `s_AdditionalShellcodeHook`。
- **Logic Divergence / 无损跳回与锁释放指令 (`L470-496,511,555`)**：跳回并非 14B `FF 25 00 00 00 00 <8B>`，实际 `DebugShellcodeAsm.asm:291-294` 与 `Stealth/VtEngine.cpp:1688-1695` 使用 **6 字节** RIP 相对 `FF 25 disp32`；深层模式会复制 `0x31` 个 QWORD 到私有栈并在回调后回写，解锁使用 `lock btr dword ptr [r15+38h], 0`。
- **Logic Shortcuts / Doc Ahead of Code (`L54-120,639,665-672`)**：
  - `RuntimeInitWithInput`（`DebugShellcode.cpp:620-699`）仍在栈上构造明文 `pfnTable`，熵源为 `GetTickCount64()`（而非 `0x7FFE0008`）再统一循环 `CryptIndexedPtr` 加密。
  - `ScanTextForSpoofGadgets`（`DebugShellcode.cpp:259-492`）已升级为多参数清理长度扫描 `IsValidCfgIndirectCallRetCleanup` 并联动 `QueryInstructionUnwindFrameSize`。
  - `DebugShellcode.vcxproj:291-294`（`XLLVMRelease|x64`）仅配 `/Gs9999999`，未配置文档要求的 `-mno-stack-arg-probe`。

---

## .agents/skills/ace-ssc-drv64-scan-telemetry/SKILL.md

- **Broken Paths（断链）**：第 225 行引用的 `NON_VM_FUNCTIONS_COMPLETE_ANALYSIS.md` 在 `E:\Project\kernel\vt-hypervisor-driver` 仓库内不存在（全局检索无匹配）。
- **外部逆向事实说明**：文档主体（`sub_1400164E5`、`sub_140011B60`、`sub_140015BE0`、`sub_140002BD0`、`sub_140010250` 等）为针对外部驱动 `ACE-SSC-DRV64.sys`（基址 `0x140000000`）的静态逆向笔记，当前仓库源码无对应实现引用，属外部知识库而非实现漂移。
