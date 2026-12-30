---
name: vt-hypervisor-driver
description: Windows Intel VT-x/AMD-V 虚拟化驱动与双机加载全栈工程（7 子工程、内嵌打包、EV 签名与红线索引）。
---

# VT-Hypervisor-Driver (`vt-hypervisor-driver`) 总控技能规范

> 本文档为 `E:\Project\kernel\vt-hypervisor-driver` 的顶层总入口与操作态单一真相源（SSOT）。在进行任何内核/VT 架构修改、协议变更或 BugCheck 排查前，**必须先查阅** [`docs/decisions/README.md`](docs/decisions/README.md) 及对应 ADR。

---

## 一、 项目定位与技术栈

- **定位**：Windows x64/ARM64 双模硬件虚拟化与跨机/跨环物理内存访问驱动平台，支持 **Leech 独立驱动模式 (`BUILD_MODE_LEECH`)** 与 **Intel VT-x / AMD SVM 硬件虚拟化协同模式 (`BUILD_MODE_VT`)**。
- **核心技术栈**：
  - **内核驱动层**：WDK (`WindowsKernelModeDriver10.0`) WDM/KMDF + 纯静态类零虚表架构（`ADR-0030`）+ Zero IAT 全量动态 API 解析（`ADR-0034`）+ Per-CPU 零锁 PTE 窗口物理读写（`ADR-0199`）。
  - **硬件虚拟化层**：三合一内嵌打包（`VtHypervisor` + `VtResidentPayload` + `VtBootstrapDriver`），支持 Intel EPT / AMD NPT 双视图（`EXEC_SHADOW_READ_ZERO` / `EXEC_SHADOW_READ_ORIGINAL`）、VMCALL 事件队列与 AMD-SVM 常驻 `VMRUN` 迁移（`ADR-0051`/`0055`/`0181`）。
  - **传输与鉴权层**：多传输通道（WSK TCP / UDP / USB / Raw Ethernet `i225v`）+ KDF 动态会话密钥 (`SipHash-2-4`) + 云端盲签租约与 `CreateFile` 内存锚点加密透传（`ADR-0029`/`0031`/`0194`/`0196`）。
  - **反作弊对抗与保护**：WFP Callout 自愈、USB/NET/API/ETW 只读监控、USB `InstancePath` VID/PID 伪造（`ADR-0198`）、VMProtect 3.6.0（`.ksec` 节）+ LLVM-MSVC-EX (`ReleaseLLVM|x64`) + `CSignTool.exe`。

---

## 二、 7 个子工程与 11 个子 Skill 路由

### 1. 解决方案子工程（[`vt-hypervisor-driver.sln`](vt-hypervisor-driver.sln)）
| 子工程 | 路径 | 类型与产物 | 核心职责 |
| :--- | :--- | :--- | :--- |
| **`vt-hypervisor-driver`** | [`vt-hypervisor-driver.vcxproj`](vt-hypervisor-driver.vcxproj) | 驱动 (`bin\vt-hypervisor-driver.sys`) | 主业务驱动：`Core/`、`Memory/`、`Transport/`、`Security/`、`Stealth/`、`Diagnostics/`、`Input/` |
| **`VtHypervisor`** | [`vt/VtHypervisor/VtHypervisor.vcxproj`](vt/VtHypervisor/VtHypervisor.vcxproj) | 驱动 (`bin\vt\VtHypervisor.sys`) | VT-x / AMD-SVM 核心监控程序（EPT/NPT 双视图、VMCALL 分发、纯净解耦） |
| **`VtResidentPayload`** | [`vt/VtResidentPayload/VtResidentPayload.vcxproj`](vt/VtResidentPayload/VtResidentPayload.vcxproj) | 驱动 (`bin\vt\VtResidentPayload.sys`) | 常驻内存载荷（含 AMD-SVM 固定 `VMRUN/VMEXIT` 闭环与 ABI 87 卸载入口） |
| **`VtBootstrapDriver`** | [`vt/VtBootstrapDriver/VtBootstrapDriver.vcxproj`](vt/VtBootstrapDriver/VtBootstrapDriver.vcxproj) | 驱动 (`bin\vt\VtBootstrapDriver.sys`) | 三合一引导驱动，内嵌打包并映射展开 `VtHypervisor`/`VtResidentPayload`/主驱动 |
| **`loader`** | [`loader/loader.vcxproj`](loader/loader.vcxproj) | R3 应用 (`bin\loader.exe`) | 本地三合一加载与诊断器（`i225v` / `Machenike` / `VT`、SCM、输入/置顶与异常上报测试） |
| **`DebugShellcode`** | [`DebugShellcode/DebugShellcode.vcxproj`](DebugShellcode/DebugShellcode.vcxproj) | R3 载荷 | 注入态 R3 Shellcode，经 `generate_embed.py` 生成 `Stealth/DebugShellcodeImage.h` |
| **`LeechLoader`** | [`host_loader/LeechLoader/LeechLoader.vcxproj`](host_loader/LeechLoader/LeechLoader.vcxproj) | R3 应用 (`LeechLoader.exe`) | 宿主双模加载器（标准 MSVC `v143`；PostBuild 复制至 `games\machenike-suite\naraka_ui\backend\asset\NarakaBladepoint.exe` [Debug] 及 `host_loader\host_loader_ui\backend\dll\host_loader.dll` [Release]） |

> 补充目录与根文件：仓库另含 `Naraka/`、`games/`、`host_loader/host_loader_ui/`（Wails + React 桌面 UI，非 `.sln` 工程），以及根资源/源码 `i225v.rc`、`inverted_table.c`、`ioctl_pte_handler.c`、`pte_hijack.c`、`kernel_payload.c`。

### 2. 11 个子 Skill 路由表
| 分类 | Skill 路径 | 主题与用途 |
| :--- | :--- | :--- |
| **活跃工程 Skill (1)** | [`.agents/skills/ace-ssc-drv64-scan-telemetry/SKILL.md`](.agents/skills/ace-ssc-drv64-scan-telemetry/SKILL.md) | `ACE-SSC-DRV64.sys` 全量原生函数逆向与 EPT/ETW/句柄审计规避规范 |
| **活跃工程 Skill (2)** | [`.agents/skills/vt-shellcode-stack-spoof/SKILL.md`](.agents/skills/vt-shellcode-stack-spoof/SKILL.md) | R3 Shellcode 堆栈伪造（Native Gadget / Ghost / Deep Unwind）与多 Hook 扩展规范 |
| **历史快照 Skill (3~11)** | `artifacts/verified_native_deep_alignment/followup_skill_full_implementation/` 下 9 个副本：<br>• `baseline/.agents/skills/vt-shellcode-stack-spoof/SKILL.md`<br>• `modified/.agents/skills/vt-shellcode-stack-spoof/SKILL.md`<br>• `rollback_fixture/.agents/skills/vt-shellcode-stack-spoof/SKILL.md`<br>• `namespace_shellcode_spoof/{baseline,modified,rollback_fixture}/.agents/skills/vt-shellcode-stack-spoof/SKILL.md`<br>• `transform_cache_cleanup/{baseline,modified,rollback_fixture}/.agents/skills/vt-shellcode-stack-spoof/SKILL.md` | `vt-shellcode-stack-spoof` 演进期基线/修改/回滚对照快照（仅作考古比对，日常开发以 `.agents/skills/` 为准） |

---

## 三、 编译、VT 内嵌打包与 CSignTool 签名

### 1. 编译命令（MSBuild）
```powershell
# 主驱动与全解决方案 Release 编译
msbuild E:\Project\kernel\vt-hypervisor-driver\vt-hypervisor-driver.sln /p:Configuration=Release /p:Platform=x64 /m

# 主驱动 ReleaseLLVM 混淆编译（clang-cl + lld-link，输出 bin\vt-hypervisor-driver_llvm.sys）
msbuild E:\Project\kernel\vt-hypervisor-driver\vt-hypervisor-driver.vcxproj /p:Configuration=ReleaseLLVM /p:Platform=x64 /m

# 单独编译 DebugShellcode 并嵌入头文件（由 vcxproj Target UpdateEmbeddedDebugShellcode 触发）
msbuild E:\Project\kernel\vt-hypervisor-driver\vt-hypervisor-driver.vcxproj /p:Configuration=Release /p:Platform=x64 /p:EnableDebugShellcodeImage=1
```
- **核心开关 ([`Core/Common.h`](Core/Common.h))**：`BUILD_MODE`（`BUILD_MODE_LEECH=1` / `BUILD_MODE_VT=2`）、`ENABLE_AUTH`、`ENABLE_SECURITY_MONITOR`、`ENABLE_TRANSPORT_MODES`、`ENABLE_VMP_PROTECTION`、`MK_ENABLE_MANUAL_MAP`、`ENABLE_VT_FRAMEWORK`。
  - 在 `BUILD_MODE_VT` 分支下（`Core/Common.h:68-89`）会强制覆写：`ENABLE_AUTH=0`、`ENABLE_SECURITY_MONITOR=0`、`MK_ENABLE_SECURITY_MONITOR=0`、`ENABLE_TRANSPORT_MODES=0`、`MK_ENABLE_MANUAL_MAP=1`、`ENABLE_VT_FRAMEWORK=1`、`MK_ENABLE_VT_FRAMEWORK=1`。
- **后置编码钩子**：修改 `.c/.cpp/.h/.hpp` 源码后，必须在 `E:\Project\kernel\vt-hypervisor-driver` 执行 `python convert_bom.py`。

### 2. VT 打包与布局校验工具
- `python vt\pack_embedded_vt.py`：将 `VtHypervisor`、`VtResidentPayload` 等编译产物 XPRESS 压缩打包内嵌至 `VtBootstrapDriver`（`ADR-0051`）。
- `python vt\verify_vt_layout.py`：修改任何 VT 模块或诊断结构体后**强制运行**，校验共享 ABI 头文件 [`vt/common/vt_abi.h`](vt/common/vt_abi.h)（`MAPCTL_HV_DIAG_LAYOUT_VERSION == 27`、`resident_hv_diag_record` `0x650` 字节与三组正交 `diag.flags`）、三份 VT `.vcxproj` 警告门禁（`/W3 /we4706 /we4715 /we4700 /we4701`）、三合一内嵌映像 SHA-256 与体积一致及 `business_backup` 零反向包含（`ADR-0061` / `ADR-0200`）。

### 3. `CSignTool.exe` 签名与产物说明
`vt-hypervisor-driver.vcxproj` 与 `VtBootstrapDriver.vcxproj` 在 `AfterTargets="Build"` 中**直接调用** `E:\Program_Tools\signTool\bin\CSignTool.exe`（与全局 `E:\Project\Directory.Build.targets` 自动签名入口并存；`VtBootstrapDriver.vcxproj` PostBuild 临时拷贝的 `bin\mapDriver.sys` 会在 Release `RemoveLegacyBootstrapAliases` 目标中被删除，仅保留 `bin\VtBootstrapDriver.sys`）。手动补签命令：
```powershell
E:\Program_Tools\signTool\bin\CSignTool.exe sign /r test /f "E:\Project\kernel\vt-hypervisor-driver\bin\vt-hypervisor-driver.sys" /ac
E:\Program_Tools\signTool\bin\CSignTool.exe sign /r test /f "E:\Project\kernel\vt-hypervisor-driver\bin\vt\VtBootstrapDriver.sys" /ac
```

---

## 四、 核心契约

1. **纯静态类与 Zero IAT 契约（`ADR-0030` / `ADR-0034`）**：
   - 全模块采用纯静态类（0 虚函数、0 vtable、0 单行透传垫片），动态 API 解析严格使用 `Utils::HashStringA`（因子 `0x1003f` 忽略大小写），Release 下 Import/IAT 目录尺寸须为 0。
2. **跨环启动与内存锚点契约（`ADR-0029` / `ADR-0044` / `ADR-0045` / `ADR-0196`）**：
   - 废除 HexPayload 路径，采用用户态 `.data` 节 16B 对齐 `DRV_USER_PAYLOAD_ANCHOR` + 动态 `Tag0/Tag1` + RC4 密文在 `DispatchCreate` 阶段由内核直读并物理清零。
   - `DRV_BOOT_CONFIG` 严格保持 **36 字节**（`Core/Common.h:269-280`，`#pragma pack(push, 1)`，无 `static_assert`；120 字节对齐约束属于 `ShellcodeParams`），扩展字段置于 `DRV_BOOT_CONFIG_EX` 尾部并受 `DRV_BOOT_FLAG_EXTENDED_CONFIG` 门控。
3. **KDF 动态会话密钥、租约与严格心跳挑战（`ADR-0031` / `ADR-0194` / `ADR-0197` / `ADR-0204`）**：
   - WSK/UDP 传输层由 `SessionToken` 经 `SipHash-2-4` 派生 `SessionCryptKey`；ETH/USB 依据 `ADR-0197` 显式豁免载荷流加密；
   - 心跳挑战为 16 槽按 `dwRpcClientID` 隔离，拒绝 `ClientId=0`，仅 `PING_REQ(qwResponse=0)` 可建握，关闭连接仅调 `ResetChallengeSlot`（`ADR-0204`）。
4. **Per-CPU PTE 物理读写引擎（`ADR-0199`）**：
   - 4096 槽 Per-CPU 零锁窗口 + CPUID `MAXPHYADDR` + $O(\log N)$ RAM 二分白名单校验，禁止热路径 SEH。
5. **VT / SVM 与 R3 SpoofCall ABI（`ADR-0055` / `ADR-0061` / `ADR-0175`~`0181`）**：
   - `HOOK_CPU_CONTEXT` 位于 `DebugShellcode/DebugShellcode.h:47-66`（无显式 `sizeof` 断言，按 `offsetof(HOOK_CPU_CONTEXT, Rax) == 0x178` 计算为 `0x180` 字节），Deep 入口统一复制 `0x31` 个 QWORD；VMCALL Hook 仅在 Ring -1 入队固定宽度事件由 `PASSIVE_LEVEL` 工作项回调。

---

## 五、 高频红线与 ADR 索引

> [!CAUTION]
> 完整 **209 篇** ADR 索引（全覆盖，0 断链）与负向知识见 [`docs/decisions/README.md`](docs/decisions/README.md)，以下为最高频蓝屏/检测红线：

1. **Zero IAT 与纯游离 MDL 内存** → `ADR-0001` / `ADR-0006` / `ADR-0034`
   - 严禁调用 `ExAllocatePoolWithTag` 大池或写 `_MMPFN`（PatchGuard `0x109`）；统一使用 `MmAllocatePagesForMdl` 或复用宿主页（`ADR-0041`/`0042`）。
2. **PTE 窗口跨核 TLB 一致性** → `ADR-0004` / `ADR-0199`
   - `__invlpg` 仅刷新本核 TLB，跨核命中缓存必须校验并补刷 `TlbValidMask` 防止跨核脏读。
3. **传输层并发、IRP 栈与卸载排空** → `ADR-0011` / `ADR-0012` / `ADR-0022` / `ADR-0157` / `ADR-0197`
   - 严禁在动态生命周期使用裸 `LIST_ENTRY`（`0x139`）；IRP `StackSize` 须为 4（防 `0xA`）；TCP 退出须先 Close Socket 再 Drain；`ExceptionReporter::Cleanup` 必须在 `DriverUnload` 首部排空防 `0xD1` UAF。
4. **OLLVM 栈爆炸防 `0x7F (#DF)` 与 VMP 防嵌套** → `ADR-0038` / `ADR-0039` / `ADR-0059` / `ADR-0193` / `ADR-0195`
   - 严禁使用 `__attribute__((optnone))`；含长循环/大局部变量的业务文件严禁挂载 `--bcf`；VMP 块内禁 SEH 与 `PAGE` 节（用 `.ksec`），禁跨库 Ultra 嵌套。
5. **只读监控与 WFP/USB 安全边界** → `ADR-0033` / `ADR-0036` / `ADR-0046` / `ADR-0054` / `ADR-0058` / `ADR-0198`
   - 严禁强写第三方驱动只读页（`0x109` / `0xBE`）；解引用内核指针前必须经过 `Utils::IsValidKernelRange` 跨页校验（内核 SEH 无法捕获系统空间未映射页 `0x50`）；WFP `ResetState` 前必须 CAS 还原 Wrapper。
6. **VT / SVM 生命周期、ABI、栈安全与 Ring -1 多核并发** → `ADR-0051` / `ADR-0055` / `ADR-0056` / `ADR-0062` / `ADR-0149` / `ADR-0153` / `ADR-0200` / `ADR-0201` / `ADR-0202` / `ADR-0203`
   - 严禁将 `MSR_VM_HSAVE_PA` 复用于 `VMSAVE/VMLOAD`；`#VMEXIT` 内严禁调 `DbgPrintEx`/`MmGetVirtualForPhysical`/`MmAllocateIndependentPages`；Bootstrap 大结构离栈（防 `0x50`/`0x7F`）且状态变更 IOCTL 须受 `g_ioctl_state_lock` 串行化并原子删设备；AMD-SVM 崩溃关闭须严格遵守 `sys_cr3 -> (if SVME) STGI -> HSAVE -> EFER`；三份 VT 工程严禁回退 `/W0` 且诊断版本号/标志位/94~97 号 Hypercall 须唯一来自 `vt/common/vt_abi.h`；无 HV 探测须经 `VtEngine::ProbeHypervisorActive` 24 KiB 扩栈执行；
   - **Ring -1 并发、对齐、边界与跳板红线（`ADR-0201` / `ADR-0202` / `ADR-0203`）**：严禁跨 Ring 0/Ring -1 共享自旋锁；严禁跨核直接写他核运行中 `ept`/`npt`/`probe_mtf`（全核装卸统一经单所有者延迟队列或动态 `KeIpiGenericCall` 广播，进程退出前必先 `EhRemoveAllByProcess`）；`vcpu_ept_data` 严禁在 `mmr[120]` 与 `mmr_mtf_pte` 间插字段（`struct vcpu` 仅允许尾部追加）；`vmresume` 后禁滑入 `stop_virtualization`；Host NMI 须经 NMI-window 注入、双端 `LMSW` 必保 `CR0.PE=1`、`hv::create` 显式拒绝 `vcpu_count > 64`；AMD 禁写 `tlb_control=0`、事件环禁持锁拷贝 Guest 或回退 `next_seq`、Zero IAT 禁调静态展开的 `ExInitializeFastMutex` 宏、跳板生成须用 `hde64s` 拒绝 RIP 相对与相对分支前导指令；多核预分配回滚须按 `vcpu_count` 释放，Ring -1 扩表须先填字段 + `_ReadWriteBarrier()` 后发布 `count`，头文件 `#pragma pack(push, 1)` 必须就近 `pop` 禁污染 `<winioctl.h>`。
