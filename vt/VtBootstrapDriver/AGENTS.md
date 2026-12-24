# Agent memory for `VtBootstrapDriver`

> **布局说明（2026-12 对齐）**：本工程由历史 `mapDriver` 重构而来，当前位于 `vt/VtBootstrapDriver/`，
> 是 VT 三合一布局（`VtHypervisor` / `VtBootstrapDriver` / `VtResidentPayload`）的引导驱动。

## 构建产物与默认宏配置

以 `VtBootstrapDriver.vcxproj` 当前真实配置为准：

1. **产物命名**：`RemoveLegacyBootstrapAliases` 目标（`VtBootstrapDriver.vcxproj:208-210`）在 `Release|x64` 构建后会**删除**临时生成的 `bin\mapDriver.sys`，仅保留 `bin\VtBootstrapDriver.sys`。
2. **默认开关**（`VtBootstrapDriver.vcxproj:32-33,97`）：
   - `MapDriverAutoOneKey`（`MAPDRIVER_AUTO_ONEKEY_LOAD`）默认值为 `1`。
   - `MapDriverAutoOneKeyReturnFailure`（`MAPDRIVER_AUTO_ONEKEY_RETURN_FAILURE`）默认值为 `0`。
3. **已移除的历史产物与符号**：活跃源码中已不存在 `payloadRuntime.sys`、`vtcall.exe`、`pterw`、`MAPDRIVER_AUTO_ONEKEY_KEEP_MAP_CTL`、`PAYLOAD_RESIDENT_CTL_ENABLED`；旧桌面基线归档路径 `C:\Users\Administrator\Desktop\newdriver\stable_20260611_2114_abi85_exact_desktoproot\` 在本机不存在。

## ABI85 历史基线记录

历史记录中曾确认过 2026-06-11 21:14 的 ABI85 二进制哈希（仅供溯源，不代表当前重构产物）：

```text
mapDriver.sys      len=448512 sha256=135563269B08370F6749F71A17F48884BA23B7F6642F42C70225740321564F46
payloadRuntime.sys len=180224 sha256=1EA58799207FC13260AFD04095C6B860FD25028976CC236213C44B9E3688AD2D
vtcall.exe         len=46080  sha256=B9CEF0B6DD117E2022D1FD1C73B6D1B10F5C2D4CD46EA5D16C1DAEA77C72ADD6
```

## `PTE_SEAL` 状态核查提示

> **注意（源码与历史基线规则存在差异，待维护者核查）**：历史 ABI85 规则曾要求不在稳定线保留 `PTE_SEAL`/`pterw`，但**当前活跃源码中仍包含相关实现**：
> - `VtResidentPayload/payload.cpp:5271-5299`（`PAYLOAD_DBG_PTE_SEAL` / `PayloadDbgExecutePteSeal`）
> - `VtHypervisor/amd/svm-exit.cpp:3416-3453`（`amd_dbg_pte_seal = 0x2005`）
>
> 请维护者在后续稳定线验收时确认其保留/门禁策略；未获实测验证前不要将未经测试的重建标记为稳定基线。
