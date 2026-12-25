# `loader` 三合一驱动加载与诊断器

## 项目概述

`loader` 已由早期的 `mswsk.sys` WHQL 注入工具演进为 **`i225v / Machenike / VT` 三合一**加载与端到端诊断器，支持 SCM 服务加载、手动映射（Pool Mapper / Code Cave Shellcode）、VT 协同加载与重复加载检测、键盘输入与窗口置顶诊断，以及内核异常上报闭环测试。

---

## 目录结构

```text
loader/
├── loader.sln                # Visual Studio 解决方案
├── loader.vcxproj            # MSBuild 工程（输出 ..\bin\loader.exe）
├── loader.vcxproj.filters
├── build.bat                 # 一键构建脚本
├── main.cpp                  # 主入口（权限提升、候选驱动选择、SCM/VT/诊断分发）
├── loader_common.h           # 通用结构与配置定义
├── whql_io.h                 # WHQL 驱动 I/O 封装（SipHash 认证、物理读写/触发）
├── phys_walk.h               # 用户态页表遍历（VA→PA 转换、FindKernelExport）
├── manual_map.h              # PE 手动映射
├── pool_mapper.h             # Pool 手动映射加载器
├── scm_loader.h              # SCM 服务加载与卸载
├── vt_loader.h               # VT 协同加载、重复加载检测与卸载
├── wechat_parser.h           # 微信解析诊断辅助（受宏开关控制）
├── shellcode_builder.h       # Shellcode 构造器（Code Cave 注入）
├── shellcode.asm             # x64 汇编 Shellcode 源码
└── extract_shellcode.py      # 提取 shellcode 字节码脚本
```

---

## 构建步骤（MSBuild）

```powershell
# 推荐：直接运行构建脚本
E:\Project\kernel\vt-hypervisor-driver\loader\build.bat

# 或使用 MSBuild
msbuild E:\Project\kernel\vt-hypervisor-driver\loader\loader.sln /p:Configuration=Release /p:Platform=x64 /m
```

产物输出：`E:\Project\kernel\vt-hypervisor-driver\bin\loader.exe`。

---

## 核心能力与默认参数

1. **管理员权限校验与 UAC 自动提权**（`IsRunAsAdmin` / `ElevateAndRestart`）。
2. **候选驱动自动探测顺序**（`loader/main.cpp:1604-1610`）：
   1. `vt-hypervisor-driver.sys`
   2. `vt-hypervisor-driver_llvm.sys`
   3. `i225v.sys`
   4. `mswsk.sys`
   5. `mswsk_llvm.sys`
3. **默认宿主驱动**：`nvlddmkm.sys`（NVIDIA，支持显式参数覆盖）。
4. **加载模式**：
   - SCM 加载与卸载（`scm_loader.h`，`--unload` / `--unload-all`）；
   - 手动映射（`pool_mapper.h` / `shellcode_builder.h`，按编译开关分流）；
   - VT 框架加载、CLI 子命令与重复加载检测/`--force` 卸载（`vt_loader.h`）。
5. **端到端诊断能力**：
   - 键盘输入测试（`RunKeyboardInputTest`）；
   - 窗口置顶测试（`RunWindowTopmostTest`）；
   - 内核异常上报测试（`TestTriggerDriverReport`，`loader/main.cpp:89`）；
   - 微信内存解析测试（`WeChatParser::RunWeChatParserTestAuto`，受 `ENABLE_WECHAT_PARSER_TEST` 控制）。

---

## 安全与使用说明

- 仅限在授权测试环境以管理员权限运行；
- 修改 `.c/.cpp/.h/.hpp` 源码后请在仓库根目录运行 `python convert_bom.py`。
