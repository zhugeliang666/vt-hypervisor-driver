# ADR-0205: 传输层初始化单一根因上报收敛与异常卡片纯 `<pre>` 格式规范

- **状态**: 已采纳
- **日期**: 2026-12-29
- **修订关系**: 修订 `ADR-0109` 中 "`SetLastError*` 自动触发 `ExceptionReporter::Report`" 的条款
- **关联模块**: `Diagnostics/ExceptionReporter.cpp`, `host_loader/LeechLoader/report.cpp`, `Transport/TransportManager.h/.cpp`, `Transport/eth_server.cpp`, `Transport/wsk_server.c`, `Transport/usb_hub.c`, `Transport/usb_server.h/.c`

## 一、 背景与问题根因

线上 `[yaer]` 以太网初始化失败（`STATUS_DEVICE_NOT_READY / 0xC00000A3`）连发 3 条内容重复的告警卡片，且诊断详情裸露显示 `<code class="language-text">...</code>` 标签：

1. **三连发级联告警**：
   - `TransportManager::SetLastErrorDesc/Format` 与 `Transport_SetLastErrorFormat` 内部隐式调用 `ExceptionReporter::Report(..., STATUS_UNSUCCESSFUL, ...)`，产生伪状态码 `0xC0000001` 的重复告警；
   - `EthServer_Init`、`WskServerThread`、`UsbHub_Init`、`UsbServer_Init` 在写入 `SetLastError*` 后又直接调用 `ExceptionReporter::ReportFormat`，再经 `StartTransportByIo` 汇总上报形成二次重复；
   - `EthServer_DmFatal` 在初始化期（`g_fInitCompleted == 0`）仍上报 `EthServer::DirectMiniportFatal`，形成第三次重复；
   - `UsbServer_Init` 使用 `Transport_GetLastErrorDesc()[0] == '\0'` 判空，但空缓冲默认返回 `"Transport start failed"`，导致判空恒假。
2. **标签裸露**：`ExceptionReporter.cpp` 与 `host_loader/LeechLoader/report.cpp` 在 `<pre>` 内嵌套 `<code class="language-text">`，部分客户端/前端解析时直接将标签文本裸露显示。

## 二、 架构决策与修复规范

1. **统一单一根因上报责任链**：
   - `TransportManager::SetLastError*` 与 `Transport_SetLastError*` 剥离全部隐式 `ExceptionReporter::Report` 调用，回归纯错误描述记录器职责（移除 `TransportManager.cpp` 对 `ExceptionReporter.h` 的依赖）；
   - 新增纯静态无 CRT 依赖接口 `TransportManager::HasLastErrorDesc()` 与 C 桥接 `Transport_HasLastErrorDesc()`，修复 `UsbServer_Init` 空错误判断；
   - `EthServer_Init`、`WskServerThread`、`UsbHub_Init`、`UsbServer_Init` 所有同步返回给 `StartTransportByIo` 的初始化失败分支统一只写 `SetLastError*`，由 `StartTransportByIo` 单次上报真实 NTSTATUS 与子步骤根因；
   - `EthServer_DmFatal` 将 `ExceptionReporter::ReportFormat("EthServer::DirectMiniportFatal", ...)` 移入 `g_fInitCompleted != 0` 门控内，确保仅运行期断链上报，初始化期不重报；
   - 保留所有运行期告警（`EthServer::DirectMiniportFatal` 运行期断链、`UsbServer_ReadPipe`/`Payload`/`Magic`/非心跳 `Dispatch` 等）。
2. **移除 `<code class="language-text">` 嵌套标签**：
   - `Diagnostics/ExceptionReporter.cpp` 与 `host_loader/LeechLoader/report.cpp` 诊断详情统一改为 `<pre>%s</pre>` / `<pre>...</pre>`。

## 三、 约束与红线

- 严禁在 `TransportManager::SetLastError*` 中重新挂接隐式上报，严禁在同步返回至 `StartTransportByIo` 的初始化分支内重复调用 `ExceptionReporter`。
- 严禁在驱动与加载器异常卡片中使用 `<code class="language-text">` 嵌套标签。
