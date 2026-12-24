# `host_loader_ui`（OneDrive 伪装宿主加载器桌面端）

基于 **Wails v2 + React (Vite)** 的 Windows 桌面端宿主加载器前端与 Go 后端桥接工程（非 `.sln` 子工程）。

---

## 一、 伪装与多品牌构建

- **应用标识**：[`wails.json`](wails.json) 中 `name` 与 `outputfilename` 均为 **`OneDrive`**。
- **多品牌支持**：
  - 配置与视图：`frontend/.env.default`、`frontend/.env.liejiu`、`frontend/src/config/brandConfig.js`、`AppDefault.jsx`、`AppLiejiu.jsx`；
  - 构建脚本：
    - 默认版本：`build_default.bat`（注入 `VITE_APP_BRAND=default`，拷贝 `assets_icons\default_icon.{png,ico}`，执行 `wails build -clean`）；
    - Liejiu 版本：`build_liejiu.bat`（注入 `VITE_APP_BRAND=liejiu`，拷贝 `assets_icons\liejiu_icon.{png,ico}`，执行 `wails build -clean`）。
- **开发调试**：在当前目录执行 `wails dev`。

---

## 二、 `//go:embed` 内嵌资源

[`backend/app.go`](backend/app.go) 第 22-23 行通过 `embed.FS` 内嵌以下运行资产：

| 内嵌路径 | 用途 |
| :--- | :--- |
| `dll/host_loader.dll` | 核心宿主加载 DLL（由 `host_loader/LeechLoader` Release 构建后自动拷贝至此） |
| `dll/close_defender.exe` | 辅助关闭 Windows Defender 实时保护工具 |
| `dll/zadig.exe` | USB 驱动替换工具（WinUSB） |
| `dll/file.docx` | 运行 `RunZadig` 时随附释放并打开的说明文档 |

> 注：磁盘 `backend/dll/` 目录另存在未纳入 `//go:embed` 的 `NarakaBladepoint.exe`。

---

## 三、 `backend/app.go` 导出方法清单

| 方法名 | 职责说明 |
| :--- | :--- |
| `Startup` / `Shutdown` | Wails 生命周期钩子 |
| `LoadDLL(useLocalDir bool)` | 释放并加载内嵌 `host_loader.dll`，校验导出函数指针 |
| `InitConfig()` | 调用 DLL `InitConfig` 初始化运行配置 |
| `GetConnectMode()` | 获取当前连接模式（`1` 表示 USB） |
| `GetApiUrl()` | 从 DLL 读取当前环境 API 地址 |
| `GetLogList()` | 批量读取并释放 C 端分配的日志列表 |
| `ClearLogList()` | 清空 C 端日志缓冲 |
| `GetTempFilePath()` | 返回当前释放的 DLL 临时路径（调试用） |
| `GetSelfMD5Hex()` | 在内存中撤销 `.modcfg` 节 patch 后计算自身原文件 MD5 |
| `HttpGet(reqUrl string)` | 后端发起 HTTP GET 请求（绕过前端 CORS） |
| `DisableFirewall()` | 通过 `netsh` 关闭系统防火墙 |
| `CheckFirewallStatus()` | 检测系统防火墙是否已关闭 |
| `CheckDefenderStatus()` | 通过 PowerShell 检测 Defender 实时保护是否关闭 |
| `DisableDefender()` | 释放并运行内嵌 `close_defender.exe` |
| `RunZadig()` | 释放 `zadig.exe` 与 `file.docx` 并启动 |
| `CheckPortInUse(port int)` | 探测本地 TCP 端口是否处于监听状态 |
| `DeleteSelfAndQuit()` | 延时调用 `cmd.exe` 删除自身可执行文件 |
| `CheckClashProcess()` | 检测 `Clash.exe` 进程是否运行 |
| `KillClashProcess()` | 强制结束 `Clash.exe` 进程 |
