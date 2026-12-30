# CheatDrv 架构决策记录索引 (Architecture Decision Records)

本文档是 `CheatDrv` 项目所有关键架构决策、通信协议规范、系统级负向知识与避坑铁律的全局总索引。
**【AI 助手与研发团队铁律】**：在进行任何内核方案设计、协议重构、以及排查内核崩溃（BSOD/BugCheck）之前，**必须首先查阅本索引表与对应 ADR 正文**，严禁引入已被废弃的历史方案，严禁违反已知约束。

---

## 主题分卷导航 (By Domain)

> 按当前排障或开发任务领域快速定位相关 ADR 编号，再于下方总表或对应文件查阅正文：

| 主题域 | 核心覆盖范围 | 关键 ADR 编号索引 |
| :--- | :--- | :--- |
| **1. 内核内存、PTE 引擎与免杀架构** | Zero IAT、纯静态类、游离 MDL 页、Per-CPU PTE 窗口与 TLB 一致性、明文剥离 | `ADR-0001`, `ADR-0004`, `ADR-0006`, `ADR-0030`, `ADR-0034`, `ADR-0051`, `ADR-0199` |
| **2. 跨环/跨机传输层 (TCP/UDP/USB/ETH)** | WSK/WinSock2 流水线、Flat-Combining 组提交、UDP 分片重组、USB PDO 穿透、RawEth `i225v` | `ADR-0005`, `ADR-0007`, `ADR-0009`~`0014`, `ADR-0020`~`0024`, `ADR-0026`, `ADR-0028`, `ADR-0052`, `ADR-0154`, `ADR-0155`, `ADR-0184`, `ADR-0185`, `ADR-0191`, `ADR-0192`, `ADR-0197` |
| **3. 鉴权、加密、租约与加载生命周期** | `CreateFile` 内存锚点、KDF 会话密钥、盲签租约、`BootConfig` 扩展、宿主自粉碎 | `ADR-0016`~`0019`, `ADR-0025`, `ADR-0027`, `ADR-0029`, `ADR-0031`, `ADR-0044`, `ADR-0045`, `ADR-0048`, `ADR-0186`, `ADR-0194`, `ADR-0196`, `ADR-0204` |
| **4. OLLVM 混淆、VMP 3.6 加壳与栈安全** | `ReleaseLLVM`、`lld-link`、禁用 `optnone` / `--bcf` 防 `0x7F`、VMP 分级与 `.ksec` 节 | `ADR-0035`, `ADR-0037`~`0039`, `ADR-0059`, `ADR-0193`, `ADR-0195` |
| **5. 反作弊对抗与只读安全监控** | 四重完整性门禁、DR0-DR7 指纹、WFP 自愈、NET/USB/API/ETW 只读巡检、USB VID/PID 伪造 | `ADR-0032`, `ADR-0033`, `ADR-0036`, `ADR-0043`, `ADR-0046`, `ADR-0054`, `ADR-0057`, `ADR-0058`, `ADR-0060`, `ADR-0156`, `ADR-0182`, `ADR-0198` |
| **6. VT-x / AMD-SVM 虚拟化与 R3 Shellcode** | 三合一内嵌打包、NPT/EPT 双视图、SVM 常驻迁移、R3 `SpoofCall` 堆栈伪造与 `DebugShellcode` | `ADR-0002`, `ADR-0015`, `ADR-0041`, `ADR-0042`, `ADR-0047`, `ADR-0049`, `ADR-0050`, `ADR-0051`(VT), `ADR-0055`, `ADR-0056`, `ADR-0061`, `ADR-0062`, `ADR-0146`~`0181`, `ADR-0200`, `ADR-0201`, `ADR-0202`, `ADR-0203` |
| **7. 异常遥测、崩溃根治与外设输入** | 端到端加密上报、指纹去重、WSK 卸载排空防 `0xD1`、`MouClass` 鼠标注入 | `ADR-0040`, `ADR-0053`, `ADR-0157`, `ADR-0188`, `ADR-0205` |

---

## 一、 架构决策速查总表

| ADR 编号 | 决策标题 | 核心领域 | 状态 | 核心技术要点 | 关键避坑与负向知识 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [**ADR-0001**](0001-iat-clean-and-hal-removal.md) | 驱动 IAT 导入表极致净化与 HAL 依赖彻底剥离 | 内核安全 / 静态免杀 | **已采纳** | 剥离 `HAL.dll`（CPU 自旋替代 `KeStallExecutionProcessor`）；内存分配与 IRP 全量动态化重定向；CR8 读取 IRQL | 严禁在驱动源码全局 `#define` 系统导出（如 `ObfDereferenceObject`），防止污染 WDK 头文件；IAT 仅保留 `__C_specific_handler` |
| [**ADR-0002**](0002-pte-remap-stealth-and-ace-mitigation.md) | PTE Remap 驱动高隐匿性架构改造与反作弊(ACE)规避规范 | 内存挂接 / 隐蔽注入 | **部分被替代** | JIT 动态翻转 `NX` 标志（微秒级执行窗口）；本地单核 TLB 刷新；纯叶子平栈中继；`PsInvertedFunctionTable` 启发式接管 | 严禁改 `CR0.WP` 强写（触碰 HVCI）；严禁侵入 `.rsrc` 节；严禁寄生于 `tcpip.sys`；*(注：第 6 条 Ghost Pool 解绑方案已被 ADR-0006 替代)* |
| [**ADR-0003**](0003-wechat-memory-parser-precision-model.md) | 微信 64 位内存数据解析模型重构与结构对齐 | 应用层逆向 / 内存解析 | **已采纳** | 64 位 `std::string` 手机号锚点对齐模型；群聊 `@chatroom` 强类型校验；589 联系人全量双流聚合；高清头像 URL 后向提取 | `std::string` 容量 > 15 为堆指针模式；MSVC CRT `fopen_s` 严禁混用 `"ccs=UTF-8"` 与字节流 `fprintf`（会引发 `0xC0000417` 闪退），需用 `"wb"` + 手动 BOM |
| [**ADR-0004**](0004-pte-cache-and-cr3-hierarchical-caching.md) | 轻量级 System PTE 驻留窗口缓存与 CR3 页表分级缓存架构 | 内核内存读写 / 性能优化 | **已采纳** | 1024 槽黄金平衡 System PTE 驻留窗口 + 斐波那契散列；Sequence Lock + `TlbValidMask` 跨核硬件 TLB 一致性并发直读；阶梯式退避；RPC 原位直读零拷贝 | 读写属性严格分离（NX=1, RW=0/1）；**`__invlpg` 仅刷新本核 TLB，跨核命中缓存必须校验并补刷 `TlbValidMask` 根除跨核脏读**；清理时必须原子复原 1024 槽 PTE |
| [**ADR-0005**](0005-transport-layer-performance-and-reliability-overhaul.md) | 传输层通信架构重构与性能可靠性加固 (TCP / UDP / USB) | 跨环/跨机网络通信 | **已采纳** | TCP 常驻 IRP 循环重用 (`IoReuseIrp`) 与滑动窗口游标；UDP 1400 字节 MTU 友好型分片重组；USB 流水线非阻塞轮询 | 严禁对常驻 IRP 重入调用；重用必须重置栈指针并重新挂接完成例程；线程退出前必须确保 IRP 处于非挂起态 |
| [**ADR-0006**](0006-headless-mdl-pages-and-pool-removal.md) | 全面废弃 ExAllocatePool 机制与纯游离物理页(MDL)架构决策 | 内存分配 / 反作弊对抗 | **已采纳** | 彻底废除 `ExAllocatePoolWithTag`；引入 `MmAllocatePagesForMdl` 纯游离物理页；宿主原生常驻物理页原位复用；`ScopedThreadAffinity` 绑核 | 严禁使用大池内存（`PoolBigPageTable` 必有记录）；严禁强行清零源 PTE 制造 `MmPfnDatabase` 孤儿页；严禁物理写 `_MMPFN` 结构（会触发 PatchGuard `0x109` 蓝屏） |
| [**ADR-0007**](0007-leechcore-rpc-protocol-1to1-alignment.md) | LeechCore RPC 服务端协议一比一对齐与防错位规范 | 跨环/跨机网络通信 / 协议规范 | **已采纳** | `WriteScatter` 响应严格采用 `cMEMs * sizeof(BOOL)` 布尔数组；`ReadScatter` 实施两阶段紧密打包仅打包成功页（杜绝 Offset Shift）；集成 4 槽 XPRESS 并发压缩与自动解压管道；继承 64 槽 System PTE 读写底座 | 严禁在 WriteScatter 返回全量 `MEM_SCATTER` 结构体；严禁在 ReadScatter 响应中保留失败页空洞数据；严禁硬编码工作区体积（必须动态查询）；严禁解包超过 64MB 防止溢出 |
| [**ADR-0009**](0009-wsk-nng-async-worker-pool-and-multiplexing.md) | WSK NNG 流水线批处理与全双工异步双缓冲发送架构 (Pipeline Batching & Double-Buffered Async Send) | 跨环/跨机网络通信 / 并发优化 | **已采纳** | 彻底废除多工作线程池；纯单线程流水线批处理（0 额外系统线程，100% 免疫反作弊）；4 槽位 1MB 全双工深度环形流水线；100~240 页大跨页 100% DirectOut 原位直写；分发前智能预估与前置异步冲刷（消灭 100% 大池分配与二次 memcpy）；`WSK_FLAG_NODELAY` 即时出网 | 严禁在热路径频繁调用 `ExAllocatePoolWithTag` 导致内核池自旋锁争用；严禁在热路径使用 KeWaitForSingleObject 微秒超时轮询（受限于系统时钟节拍导致 2ms 延迟雪崩）；严禁异步 IRP 完成例程使用局部栈变量上下文（会引发 BugCheck `0xD1`）；WSK 关闭必须原子置空指针防范二次 Close |
| [**ADR-0010**](0010-transport-layer-unified-optimization-udp-usb.md) | 全传输层高性能优化同步与统一直通架构 (UDP & USB Transport Layer Optimization) | 跨环/跨机网络通信 / 传输层统一 | **已采纳** | 统一抽象 `MK_TRANSPORT_CONTEXT` 通用直通上下文；UDP/USB 零锁句柄直通消灭互斥体争用；UDP 扩容至 1MB 支持 100% DirectOut 原位直写；UDP 常驻 `pSliceBuf` + 预构建 MDL 彻底消灭分片热路径动态分配；USB 全双工双缓冲重叠 I/O 流水线 (`UsbHub_BulkWriteAsync` + `UsbHub_BulkReadFast`，常驻 IRP / MDL 0 动态申请，消灭 250 微秒单管停等气泡) | 严禁在传输服务端停止时遗留旧句柄缓存（必须显式置空）；UDP 切片必须遵循 `MK_UDP_SLICE_HDR` 契约；严禁引入额外内核线程 |
| [**ADR-0011**](0011-zero-list-permanent-thread-and-corrupt-entry-bsod.md) | 零链表架构、常驻单线程模型与彻底根除 BugCheck 0x139 (FAST_FAIL_CORRUPT_LIST_ENTRY) | 网络通信架构 / 系统崩溃根治 | **已采纳** | 彻底废除 `LIST_ENTRY` 双向链表与多客户端并发模型；驱动全生命周期仅创建单个常驻系统线程（`WskServerThread`）；单例 5.2MB 上下文一次性预分配与持久化复用；串行 Accept 阻塞唤醒 | 严禁在网络断线重连等动态生命周期中使用裸 `LIST_ENTRY`（内核 `int 29h` 完整性校验极易引发 `0x139` 蓝屏）；严禁在客户端接入时动态调用 `PsCreateSystemThread` 触发反作弊深度审计；大尺寸缓冲严禁高频申请释放 |
| [**ADR-0012**](0012-wsk-transport-context-corruption-and-stack-underflow-bsod-0xa.md) | 传输层通用直通上下文强类型化与彻底根除 BugCheck 0xA (IRQL_NOT_LESS_OR_EQUAL) | 跨环网络通信 / 系统崩溃根治 / 类型安全防御 | **已采纳** | `PMK_TRANSPORT_CONTEXT` 强类型化废除 `PVOID` 传递；`MK_WSK_CLIENT` 嵌入 `TransportCtx` 彻底隔离 `Socket` 偏移；IRP `StackSize` 统一由 1 升至 4 防止下层过滤驱动栈下溢；内核规范高半区指针校验 | 严禁使用弱类型 `PVOID` 传递包含可写成员的跨层上下文（导致结构体偏移错位踩踏对象首字段）；IRP 栈大小严禁写死 1；套接字派遣前必须强校验规范指针地址 |
| [**ADR-0013**](0013-rpc-handle-uaf-and-inactivity-watcher-removal-bsod-0x1e.md) | 废除 RPC 后台超时看门狗线程、句柄槽位双向强校验与彻底根除 BugCheck 0x1E (Use-After-Free) | 跨环网络通信 / 生命周期管理 / 系统崩溃根治 | **已采纳** | 彻底废除 `LeechRPC_LcHandle_InactivityWatcherThread` 后台线程；`Cached_hLC` 绑定 `ClientList` 槽位与 `LC_CONTEXT_VERSION` 签名双重无锁校验；`SharedUserData` 零开销刷新时间戳；`LcClose` 释放前清零签名与函数表 | 严禁快路径缓存绕过保活时间戳更新导致后台线程 30 秒误杀活跃句柄（引发 `LcReadScatter` UAF `0x1E` 蓝屏）；严禁未校验 `LC_CONTEXT_VERSION` 与规范地址直接间接调用 `pfnReadScatter` |
| [**ADR-0014**](0014-usb-transport-group-commit-and-pipeline-batching.md) | USB 传输层 Flat-Combining 组提交与流水线批处理合并回包架构 (Group Commit & Pipeline Batching) | 跨机/跨环 USB 通信 / 并发优化 | **已采纳** | 客户端 Flat-Combining 组提交（64 静态槽位 + Leader 批量打包 + 1 次 WinUsb 发送/接收 + Nonce 映射唤醒）；驱动端多帧流水线滑动收割与合并回包；原样回传 `qwReqNonce`；大包直通旁路保证 157 MB/s 零退化；IRP StackSize=4 纵深防御 | 严禁在组提交中使用动态内存分配或链表；严禁在持有 `QueueLock` 时执行物理 I/O；大包必须走独占硬件直通通道；驱动必须原样回传 Nonce |
| [**ADR-0015**](0015-branch-2b-kernel-pte-remap-and-direct-copy-pipeline.md) | 宿主驱动原位 PTE 缝合、CR3 进程直读特权与彻底根除 ZwMapViewOfSection 反作弊特征 (Branch 2B Architecture) | 内核隐蔽注入 / 反作弊(ACE)规避 / 内存挂接架构 | **已采纳** | 借用 Loader 线程当前 CR3 直读特权；3 微秒 `rep movsb` 硬件级搬移镜像；内核原语 `MmAllocatePagesForMdl` + `MmMapIoSpace` 闭环重映射 PTE；单次未知 IOCTL 触发；用户态物理写次数与 `ZwMapViewOfSection` 彻底归零 | 严禁在用户态频繁调用工具驱动物理写 IOCTL（触发反作弊 `\Device\PhysicalMemory` 句柄监控）；Shellcode 严格限制在 333 字节内防止溢出 463 字节 Code Cave 红线；保持跳回宿主现场恢复 `rdi` |
| [**ADR-0016**](0016-dual-mode-driver-dispatch-and-neac-init-wiping.md) | 跨机双模驱动分发、自适应加载决策与 NEAC 级 INIT 节区擦除生命周期闭环 | 跨机通信 / 驱动加载与反转储 / 生命周期治理 | **已采纳** | 云端 `core_driver` 与 `driver_mode` (1正常/2映射) 纳管分发；B 机跨机动态参数与载荷投递；`host_loader` 正常模式绝不释放 `Machenike.sys` 白驱动；驱动尾部 NEAC Discardable INIT 节区与 PE 头部物理清零；就绪后 `host_loader` 延时 500ms 自动退出消除进程审计 | 模式 1 严禁落地白驱动；`host_loader` 发完 ACK 必须等待 500ms 防止 TCP 栈发送 RST 报文导致 B 机 10054 错误；INIT 擦除必须经 `MmIsAddressValid` 校验 |
| [**ADR-0017**](0017-system-wsk-driver-and-device-stealth-disguise.md) | 驱动体系化伪装、原生 WSK 符号链接契约与特征脱节消除 | 反作弊对抗 / 符号伪装 / 架构精简 | **已采纳** | 驱动文件重构为原生系统语义 `mswsk.sys`；SCM 服务名为 `mswsk`；内核设备对象 `\Device\MsNetEndpoint` 与符号链接 `\DosDevices\MsNetEndpoint` 统一切换消除 0xC0000035 冲突；消除旧白驱动残留变量与两次分支重复代码 | 跨端打开路径必须严格对齐 `\\.\MsNetEndpoint`；驱动卸载必须成对销毁设备与符号；严禁使用第三方特征前缀驱动名 |
| [**ADR-0018**](0018-targeted-host-loader-deletion-via-system-worker-item.md) | 废除常驻线程硬编码盲删、宿主加载器自路径透传与驱动入口系统工作项精准粉碎 | 反作弊对抗 / 痕迹清理 / 跨环契约 | **已采纳** | 废除 `WskServerThread` 启动时硬编码候选路径盲删；扩展 `DRV_BOOT_CONFIG_EX` 透传真实路径；宿主加载器通过 `GetModuleFileNameW` 自提取并下发；驱动入口挂靠系统工作线程（System Worker Thread）记录调用方 PID 并循环探测进程生命周期（200ms 步长，超时 10 秒退出，退出确认后粉碎文件） | 严禁破坏 `ShellcodeParams` 120 字节对齐（必须通过派生结构体扩展）；文件打开必须强制 `OBJ_KERNEL_HANDLE`；必须循环轮询等待宿主完全退出释放执行句柄，超时必须主动安全退出线程防死锁 |
| [**ADR-0019**](0019-no-auth-debug-mode-and-loader-preservation.md) | 驱动 NoAuth 免认证与免删 Loader 调试开关规范 | 跨环通信契约 / 调试模式治理 / 痕迹清理控制 | **部分被替代** | 引入 `NO_AUTH` / `ENABLE_NO_AUTH` 宏开关；跳过 `MachenikeDispatchCreate` 文件名 Token 计算与 `IOCTL_MK_START_TRANSPORT` 魔数拒绝；驱动入口跳过系统工作项删除 Loader 保留二进制现场 | 生产发布环境严禁使能；宿主删除逻辑被 ADR-0044 彻底解耦，改由 Flags 动态位掩码控制 |
| [**ADR-0020**](0020-usb-transport-full-duplex-pipeline-and-micro-coalescing.md) | USB 传输层全双工读写双锁流水线、单趟自适应微聚拢与静态 MDL 物理偏移修复 | 跨机/跨环 USB 通信 / 并发优化 / 系统稳定性 | **已采纳** | 驱动端修复 `cbRemain > 0` 静态 MDL 覆写与双缓冲 **Wait-Before-Write** 在飞 DMA 踩踏；发送槽扩容至 `0x110000`；客户端单趟交接、15µs 微聚拢、SendLock/RecvLock 全双工重叠；大包直通统一接入 `cbRecvRemain` 与在飞 Nonce 互助分发根除 121 超时 | 静态 MDL 严禁传入带偏移地址或置空 MDL；双缓冲严禁未 `WaitWriteSlot` 先覆写 `pbDirectOut`；严禁开启 `RAW_IO` 破坏非对齐续读 |
| [**ADR-0021**](0021-tcp-wsk-pipeline-slot-expansion-and-scatter-read-acceleration.md) | TCP 传输层槽位扩容、消灭 1MB 溢槽雪崩与散列读请求零分配加速 | 跨机/跨环 TCP 通信 / 性能优化 / 内存分配优化 | **已采纳** | 驱动端单发送槽位 `MK_WSK_SEND_SLOT_SIZE` 与压缩缓冲扩容至 `0x110000` (1MB+64KB)；256 页（整 1MB 数据）散列读 100% 命中 DirectOut 原位直写与 4 槽位全双工异步发送；客户端剥离 `READSCATTER_REQ` 画蛇添足压缩，消灭驱动端高频动态池解压；移除物理读热路径高频 DBG 打印与冗余清零 | 传输层单帧最大有效载荷计算必须包含协议头与元数据，严禁槽位尺寸刚好等于数据纯载荷（导致溢出）；只对写载荷启用压缩，严禁压缩只读地址描述符 |
| [**ADR-0022**](0022-tcp-wsk-nng-stability-and-deadlock-prevention.md) | TCP (WSK/NNG) 传输层半开死锁根除与优雅退出防挂起闭环 | 跨机/跨环 TCP 通信 / 稳定性与死锁防护 | **已采纳** | 客户端补全 `SetOption` 漏发调用；TLS 绑定当前 `sock.id` 防止断线重连失效并禁止全局 `TlsFree`；驱动端分包读取全链路启用 10 秒超时（`WskSyncReceiveTimed`）根除半开连接假死；`Cleanup` 遵循“先 Close Socket 后 Drain Pending Send”铁律，并在 `WskDrainPendingSend` 引入 5 秒超时与 `IoCancelIrp` 双重防死锁兜底；发送大包前排空异步流水线 | 退出清理严禁先 Drain 后 Close（未决 IRP 依赖对端 ACK 会导致永久死锁）；网络分包接收严禁无超时无限等待 |
| [**ADR-0023**](0023-udp-transport-slice-reassembly-and-aba-prevention.md) | UDP 传输层协议断层修复、零拷贝分片重组器与防串包闭环 | 跨机/跨环 UDP 通信 / 协议对齐 / 系统稳定性 | **已采纳** | 客户端实现 `MK_UDP_SLICE_HDR` (`'UDPS'`) 零拷贝分片重组器，彻底修复 $\ge 4\text{KB}$ 大包通信 100% 失败；驱动端响应严格回传 `qwReqNonce` 结合客户端 Nonce 断言消灭 ABA 串包；升级 `udp_discovery.c` 为 `StackSize = 4` 消除蓝屏隐患；全局持久化静态缓冲消除 128KB 局部栈开销；开启 UDP XPRESS 硬件线速压缩并将 `dwMaxChunk` 扩容至 128 页 | UDP 切片传输中客户端严禁缺失重组协议；无连接 UDP RPC 响应严禁回填随机 Nonce（必须回传请求原 Nonce） |
| [**ADR-0024**](0024-udp-flat-combining-group-commit-and-pipeline-aggregation.md) | UDP 传输层 Flat-Combining 组提交与 MTU 安全聚合发车架构 | 跨机/跨环 UDP 通信 / 并发性能优化 | **已采纳** | 客户端 64 槽位 Flat-Combining 组提交；严格受限于 1400 字节 MTU 安全聚合发车；驱动端多帧流水线连续收割与合并回传；客户端批量解包与 Nonce 精准匹配分发；`Leader Handoff` 平滑交接彻底根除末班车孤儿死锁；大包独占通道零退化 | 客户端聚合发车与服务端合并回传严格 $\le 1400$ 字节，严禁溢出导致 IP 分片丢包；必须通过 64 位 Nonce 强断言匹配对应槽位，严禁隐式顺序匹配 |
| [**ADR-0025**](0025-dispatch-create-dynamic-token-auth-and-loader-alignment.md) | 驱动端 IRP_MJ_CREATE 动态 Token 防伪接入与加载器全链路协同 | 访问控制 / 动态 Token / 跨环契约 | **已采纳** | 挂接 `MachenikeDispatchCreate` 验证时间戳 Token；增强 `UserVar` 空指针防御（回退 `g_pGlobalUserVar`）；SCM/Host 加载器全链路提供 `OpenDriverDeviceCompatible` 支持 `[-1, 0, 1]` 窗口 Token 计算与 NoAuth 裸路径平滑降级；前端移除选择模式自动盲连 | 跨环打开时必须具备时间窗口容差；生产环境严格受 `NO_AUTH 0` 约束；修改源码必须运行 `convert_bom.py` 保证 UTF-8 BOM 编码 |
| [**ADR-0026**](0026-usb-single-pipeline-and-zlp-avoidance-trailer.md) | USB 传输层单轨组提交流水线、ZLP-Avoidance 尾标与周期性假死挂起彻底根除 | 跨机/跨环 USB 通信 / 协议契约 / 稳定性根治 | **已采纳** | 废除 `fLargeReq` 双轨制，所有请求 100% 登记入 `Slots[64]` 并支持 `pbCallerBuf` 零分配接收；Leader 实施单槽水位上限（`MAX_BATCH_EST_RSP = 0xE0000`）根除双槽满载死锁；驱动发送满 512/1024B 追加 12B 全零短包尾标；接收长度强制按 `& ~0x3FFU` 对齐 1024B；USB 并发小页合并保持整波满载聚拢 (`targetWave = peakNow`) | 严禁绕过全局槽位独立收发；严禁无上限批量收割超出驱动单槽容量 `0x110000`；USB 读取长度必须向下对齐 1024B；严禁在 USB 半双工管道上拆半波或 `SendLock` 后提前交接 Leader |
| [**ADR-0027**](0027-createfile-token-payload-pipeline-and-ioctl-elimination.md) | 驱动 CreateFile 阶段 Token 与参数复合透传及 IOCTL 彻底消除规范 | 跨环通信契约 / 鉴权与极简架构 | **已采纳** | 驱动端 `DispatchCreate` 优先校验 Token 防伪，通过后解析复合路径 HexPayload 直接激活服务；Loader 默认一次性透传 Token 与参数并立即释放句柄，彻底消除 `IOCTL_MK_START_TRANSPORT` 与 `IOCTL_MK_GET_STATUS` | 严禁跳过 Token 校验短路处理 HexPayload；驱动启动服务失败必须赋回 NTSTATUS 错误状态；严禁在激活后遗留无用 IOCTL 交互 |
| [**ADR-0028**](0028-tcp-native-group-commit-and-wsk-sliding-window-fix.md) | TCP 传输层原生 WinSock2 组提交重构、WSK 滑动窗口尾部枯竭根治与常驻 IRP 超时重用 | 跨机/跨环 TCP 通信 / 并发优化 / 依赖剥离 | **已采纳** | 剥离 `nng.lib`/`mbedtls` 原生 WinSock2 + 64 槽位组提交；同波次全页校验合并去重（2026-11-14 废除客户端 `MicroSets` 与驱动压缩记忆化）；`FastRecvBuf` 前置归一化 + 常驻 IRP 复用；`BusyLock` 实时 XPRESS 压缩 | 常驻 IRP 超时取消后必须同步等待 `Sync.pEvent`；**底层 `leechcore` 严禁跨请求缓存物理页数据或仅校验 `ppMEMs[0]` 合批**；驱动共享压缩槽必须受 `BusyLock` 互斥保护 |
| [**ADR-0029**](0029-user-mode-memory-anchor-encrypted-payload.md) | 用户态内存锚点加密传输、动态 Tag 直读与 Hex 路径彻底淘汰规范 | 跨环通信契约 / 反作弊规避 / 内存加密 | **已采纳** | 用户态 `.data` 节区建立 `DRV_USER_PAYLOAD_ANCHOR` 静态锚点；动态 Token 派生 `Tag0/Tag1` 消灭静态特征码；RC4 密文传输；驱动 `MachenikeDispatchCreate` 原生 CR3 上下文节区直读解密；内核特权物理清零用户态内存实现“阅后即焚”；彻底淘汰 HexPayload 路径 | 节区扫描必须置于 `PASSIVE_LEVEL` 且由 `__try/__except` 强保护；用户态结构体必须 16 字节对齐且驻留在读写数据节；严禁保留老旧 Hex 路径代码 |
| [**ADR-0030**](0030-pure-static-class-modular-architecture-refactor.md) | 驱动全模块纯静态类封装与功能子目录架构解耦规范 | 架构重构 / 纯静态类 / 模块化解耦 | **已采纳** | 驱动按六大高内聚模块规划功能子目录（`Core/`, `Security/`, `Diagnostics/`, `Memory/`, `Transport/`, `Stealth/`）；全量抽象为纯静态类（`DriverCore`, `DrvSecurity`, `Utils`, `ExceptionReporter`, `LeechCoreEngine`, `RpcDispatcher`, `TransportManager`, `StealthReloc`, `WfpBypass`, `NetMonitor`）；0 虚函数（无 vtable 反作弊特征）、0 动态实例、0 单行垫片；`Main.cpp` 极简收敛直调；彻底清除历史死代码 | 严禁声明虚函数产生 vtable 靶点；类定义必须置于 `#ifdef __cplusplus` 防止纯 C 模块报错；跨目录头文件统一由 MSBuild 包含目录注入；源码必须维持 UTF-8 BOM 编码 |
| [**ADR-0031**](0031-kdf-dynamic-session-crypt-and-anti-patch.md) | 鉴权因子强绑定 KDF 动态通信密钥与去分支化抗 Patch 架构 | 鉴权与防破解 / 跨环协议 / 加密通信 | **已采纳** | 彻底废除全工程写死静态密钥；驱动由 `SessionToken` 经 SipHash-2-4 实时推导 `SessionCryptKey`；`wsk/udp/usb` 传输全链路去分支化加解密；客户端（`leechcore`）支持 URL `k=` 解析与 API 动态下发；入口 Patch 即静默瘫痪物理读写 | 传输层密钥读取必须支持在任意 IRQL 下并发原子直读；空/无效 Token 严禁命中默认密钥，确保非法调用链路彻底错乱 |
| [**ADR-0032**](0032-multi-layered-anti-tamper-integrity-and-hardware-audit.md) | 内核深度防御四重门禁（代码自完整性、控制流数学不变量、DR0-DR7硬件断点自检与双向心跳保活） | 内存保护 / 反逆向对抗 / 完整性防御 | **已采纳** | 核心例程代码前 64 字节 Adler32 动态交叉自检；基于代数同余模型的控制流数学不变量；MSVC `__readdr(7)` / `__readdr(0..3)` 硬件断点审计；60 秒双向 RPC 心跳超时阻断；任何一项违背立即将 `SessionCryptKey` 归零阻断读写 | 所有防御原语均为无锁纯计算，严格受限于非分页只读代码段内部采样，绝不调用阻塞 API，兼容 IRQL PASSIVE 至 DISPATCH |
| [**ADR-0033**](0033-read-only-net-usb-hook-monitor-and-deduplicated-alarm.md) | 网络与 USB 全链路 10 秒只读 Hook 审计、去中和化与单次去重上报引擎 | 反作弊对抗 / Hook 审计 / 只读防御 | **已采纳** | 彻底删除 `usb_hub.c` 中和脱钩代码，100% 只读巡检；扩展 `GetInlineHookTarget` 解码 ROP/双 Push/短跳；监控 `pacer` 及 WFP Callout 动态重挂钩；纯静态类 `UsbMonitor` 覆盖 5 大 USB 核心驱动；纯静态位图单次去重防抖上报；2s*5=10s 严格节拍调度 | 严禁写第三方驱动指针（触碰 PatchGuard 0x109 与 HVCI 0xBE）；对象遍历必须受限于 PASSIVE_LEVEL 并由 `__try/__except` 强保护；成对调用 `ObfDereferenceObject` 防止对象悬挂 |
| [**ADR-0034**](0034-zero-iat-full-dynamic-api-resolution-and-seh-trampoline.md) | 驱动全链路 Zero IAT 架构设计、全量动态 API 解析与本地 SEH 转发桩 | 反作弊对抗 / 静态免杀 / Zero IAT | **已采纳** | 全量扩展 ntoskrnl 与 cng.sys（13个 BCrypt 函数）哈希与函数表；DriverCore 导出表动态解算；零 CRT 安全字符串实现；本地 `__C_specific_handler` 异常分发桩阻断编译器静态导入；`/Gs9999999` 消除 `__chkstk`；达成真正的 100% 0 导入表（Import Directory 与 IAT Directory 尺寸均为 0） | 严禁定义与系统 API 同名宏污染结构体字段；`g_pGlobalUserVar` 必须在入口初始化并在卸载时原子置空；PE 目录项必须经 dumpbin 强断言为 0；动态解析哈希必须严格基于项目原生乘法哈希（`Utils::HashStringA`，因子 `0x1003f` 且忽略大小写），严禁混用 Jenkins 等其他算法导致查找失败 |
| [**ADR-0035**](0035-llvm-msvc-ex-obfuscation-and-releasellvm-build-mode.md) | LLVM-MSVC-EX 混淆工具链集成、ReleaseLLVM 独立编译模式与零导入（Zero IAT）闭环 | 编译体系 / 代码混淆 / 静态免杀 / 符号治理 | **已采纳** | 在 `Machenike.vcxproj` 中新增 `ReleaseLLVM|x64` 配置；指定 `clang-cl.exe` 注入字符串加密、常量混淆、虚假控制流与 MBA 替换；强制绑定 `lld-link.exe` 根除 MSVC `link.exe` 的 COMDAT 损坏（LNK1143）；注入 `-mno-stack-arg-probe` 配合内联安全字符串消除 `__chkstk` 与 `strlen` 外部符号残留；达成 100% 0 导入表（Zero IAT）且与原生 Release 模式隔离 | 链接经过 OLLVM 混淆的目标文件严禁使用原生 `link.exe`；严禁移除栈探针抑制参数（防止引入隐式 `__chkstk`）；双模式配置必须严格独立，严禁破坏默认 Release 的 MSVC 构建流程 |
| [**ADR-0036**](0036-zwmapviewofsection-and-high-risk-api-hook-monitor.md) | ZwMapViewOfSection 动态接入与 28 项高危敏感函数四维只读 Hook 监控引擎 | 反作弊对抗 / Hook 审计 / Zero IAT | **已采纳** | 动态接入 `ZwMapViewOfSection`/`ZwUnmapViewOfSection` 并统一收敛 7 个散落高危函数至 `MACHENIKE_PFN`；构建纯静态类 `ApiMonitor` 聚焦 28 个核心高危敏感 API，实施 EAT 篡改、32B Inline/Adler32 基线、SSDT (`Zw*->Nt*`) 双端穿透与 5 大通信/USB 驱动 IAT 四维 100% 只读巡检及位图去重上报 | 严禁扫描已被回收的 `INIT` 节区（防 `0x50` 蓝屏）；严禁强写还原系统驱动/内核只读页（防 PatchGuard `0x109` 与 HVCI `0xBE`）；`FunctionArray` 顺序必须与 `MACHENIKE_PFN` 严格对齐 |
| [**ADR-0037**](0037-fine-grained-obfuscation-and-stack-exhaustion-bsod-0x7f.md) | 精细化分级混淆架构、反作弊与热路径原生豁免及彻底根除 BugCheck 0x7F (#DF) | 编译优化 / 代码混淆 / 系统稳定性 | **部分被替代** | 全局降噪为仅 `-mllvm --string-obfus`；仅在核心防御模块开启 BCF/MBA 混淆；反作弊三大 Monitor 全面原生豁免 | 被 ADR-0038 纠正：严禁使用 `__attribute__((optnone))` 进行函数级豁免（防止 IR 混淆与 -O0 叠加引发栈溢出） |
| [**ADR-0038**](0038-optnone-ollvm-stack-explosion-bsod-0x7f.md) | 根除 optnone 在 OLLVM 下的灾难性栈溢出 (BugCheck 0x7F #DF) 与基础密码学算力原语架构下沉规范 | 代码混淆 / 栈安全 / 密码学原语架构 | **已采纳** | 彻底禁用 `__attribute__((optnone))`；将 `CalcAdler32`、`SipHash24`、`Rc4Encrypt` 等底层算法原语下沉至原生零混淆单元 `Utils.cpp`；全链路直连，消除 24KB 栈膨胀，实现 0 栈开销高速运算 | 混淆源文件中严禁挂载 `optnone`（防机器码后端禁用优化导致栈槽爆炸）；高频算力原语必须置于原生未混淆文件，确保纯寄存器执行 |
| [**ADR-0039**](0039-ollvm-bcf-loop-stack-explosion-and-crypto-isolation.md) | 彻底根除 OLLVM BCF 虚假基本块循环累加减栈 (BugCheck 0x7F #DF) 与密码学混淆算力隔离架构规范 | 代码混淆 / 栈安全 / 逆向对抗隔离 | **已采纳** | 复杂业务与长跨度扫描文件（`DrvSecurity.cpp`）彻底移除 `-mllvm --bcf`，杜绝循环内疯狂执行垃圾 `alloca`；核心敏感加解密/签名算法（SipHash24、CalcAdler32、RC4）物理隔离至独立无字符串源文件 `CryptoPrimitives.cpp` 并启用全套深度混淆（栈深稳定在 300 字节）；`Utils.cpp` 维持原生零混淆 | 严禁在带长循环、大局部变量或 SEH 的业务函数中开启 OLLVM `--bcf`；需重度混淆代码必须严格物理隔离在无字符串/无大循环的微型算力文件中；混淆产物必须以 `llvm-objdump -d` 审查单帧栈分配严格 `< 1.5KB` |
| [**ADR-0040**](0040-end-to-end-exception-report-encryption-and-server-decryption.md) | 全端异常上报统一端到端二进制加密与服务端解密规范 | 通信协议 / 加密规范 / 跨环契约 | **已采纳** | 剔除驱动冗余 `plainHex` 中间层，直连明文字节流加密；统一 9 字节安全秘钥与 8 字节动态 Nonce；密文字节流减半；客户端（`DeltaForceVMMInterface`）全量异常捕获与对齐上报；服务端标准解密算法落地与旧报文向下兼容 | 严禁在流加密前做冗余 Hex 编码导致解密结果二次呈现 Hex；异步上报必须受保护防止递归调用自身引发死锁与堆栈溢出 |
| [**ADR-0041**](0041-native-resident-pages-reuse-and-hardware-shellcode.md) | 废除内核 MmMapIoSpace 限制、宿主原生物理页复用与纯硬件级 214 字节直拷 Shellcode 架构 | 内核隐蔽注入 / 内存挂接 / 稳定性保障 | **已采纳** | 废除对 `MmMapIoSpace`（Win10 1803+ 严禁映射系统 RAM 导致 `0xC0000772`）与内核重复申请物理页的依赖；遵循 ADR-0006 Priority 1 原位复用宿主常驻物理页，单次 IOCTL (416B) 将 52 个原生 PTE 标记为 RWX；Shellcode 极致精简至 214 字节纯硬件指令（`invlpg` 逐页刷新 + 3 微秒 `rep movsb` 直拷 + 直调 DriverEntry）；彻底根除内核 API 失败隐患 | 严禁使用 `MmMapIoSpace` 映射常规物理 RAM；单次 IOCTL 仅更新 PTE 属性（416B），严禁通过用户态 IOCTL 循环写物理镜像 |
| [**ADR-0042**](0042-headless-mdl-pages-binding-and-illegal-instruction-bsod-0x1e-elimination.md) | 游离物理页(MDL)挂接宿主节区与彻底根除 BugCheck 0x1E (STATUS_ILLEGAL_INSTRUCTION #UD) 蓝屏 | 内核隐蔽注入 / 内存挂接 / 系统崩溃根治 | **已采纳** | 废除对宿主 Discardable 节区自带常驻物理页的假设；81 字节微型探针 Shellcode (`scAllocMdlProbe`) 单次触发 `MmAllocatePagesForMdl` 申请纯游离物理页；读取 `pMdl + 0x30` PFN 数组并逐页通过 `GetPtePhysAddr` 写入宿主节区 PTE（解决 PFN=0 映射物理 0x0 触发 #UD 0xC000001D）；配合 214 字节硬件直拷 Shellcode 瞬间激活 DriverEntry | 严禁对 PFN 为 0 的未映射 PTE 盲目置位 Present 位；PTE 物理地址定位必须逐页解算防止跨 2MB PDE 页目录边界；探针平栈与寄存器契约严格成对 |
| [**ADR-0043**](0043-periodic-hardware-breakpoint-and-text-integrity-monitoring.md) | 常驻安全工作项硬件断点自检与代码段动态完整性周期巡检规范 | 反作弊对抗 / 内存保护 / 周期巡检 | **已采纳** | 剥离 `MachenikeDispatchCreate` 单次单点防御；复用原生 `ExpWorkerThread`（`SecurityWorkerRoutine`）零新增线程；2s 节拍巡检 CPU `DR0-DR7` 硬件断点；10s 节拍执行 `.text` 代码段 Adler32 动态完整性比对；违规即时熔断 `SessionCryptKey` 并加密上报 | 工作项必须在 `PASSIVE_LEVEL` 运行；自检严禁调用高开销阻塞例程；基线统一在驱动初始化单次固化 |
| [**ADR-0044**](0044-dynamic-host-loader-cleanup-and-security-monitor-switch.md) | 宿主自粉碎标记动态解耦与安全监控扫描引擎编译开关宏规范 | 跨环协议契约 / 痕迹清理控制 / 性能与调试治理 | **已采纳** | 废除驱动端删除 Loader 对 `NO_AUTH` 的编译期绑定；在 `DRV_BOOT_CONFIG.Flags` 定义 `DRV_BOOT_FLAG_ENABLE_HOST_LOADER_CLEANUP` (0x1) 动态控制自粉碎；在 `Common.h` 开关控制台新增 `ENABLE_SECURITY_MONITOR` (默认1)，置 0 时彻底跳过 DPC 定时器与工作项调度 | 严禁改变 `DRV_BOOT_CONFIG` 结构体对齐尺寸；动态自删除必须严格在首个业务包到达后异步触发 |
| [**ADR-0045**](0045-cardkey-cross-ring-penetration-and-driver-boot-config-extension.md) | 跨环穿透 CardKey 与驱动启动配置扩展规范 | 跨环协议契约 / 鉴权穿透 / 结构体对齐治理 | **已采纳** | 在 `DRV_BOOT_CONFIG_EX` 尾部扩展 `CardKey[64]`；同步扩展 `HSTV_DRIVER_START_REQ`；宿主加载器通过 `VerifyAndActivateDriver` 下发卡密；驱动 `DriverCore.cpp` 增加全局 `g_CardKey` 并解析记录 | 严禁在基础头 `DRV_BOOT_CONFIG` 增加字段（防破坏原位映射 120 字节机器码偏移）；所有参与节点（驱动、Loader、VerifyLib）必须严格同步扩展确保 `sizeof(DRV_BOOT_CONFIG_EX)` 完全一致 |
| [**ADR-0046**](0046-wfp-callout-dkom-scan-hardening-and-bsod-0x50-elimination.md) | WFP Callout DKOM 指针扫描边界收紧与根除 BugCheck 0x50 蓝屏规范 | 网络监控 / 系统崩溃根治 / DKOM 安全 | **已采纳** | 统一引入 `WfpBypass_IsValidKernelPtr` 探针（高半区 `< 0xFFFFFF0000000000` + `MmIsAddressValid`）；全轨道（模式 1/模式 2/Track-3/Track-4）指针与字段解引用前双重校验，彻底根除 32 位符号扩展伪指针引发的 MMU 缺页停机 | 内核态 SEH（`__try/__except`）无法捕获系统内核空间未映射页缺页（直接触发 BugCheck 0x50）；严禁对未校验系统空间指针裸解引用；指针初筛严禁仅做单向 `> 0xFFFF800000000000` |
| [**ADR-0047**](0047-maple-subclass-thunk-and-main-thread-packet-dispatch.md) | 游戏主线程窗口子类化无痕封包拦截与主动发包架构规范 | 游戏逆向工程 / 反作弊对抗 / 纯静态类 | **已采纳** | 原生 `WndProc` (RVA 0x02CEAA90) 12 字节前导中继跳转挂接；透传分支补齐原生 7 个 push 指令跳回 +12 处；`OnRead(pSocket, 0)` 接管收包与 `DecryptData` 瞬时明文截获；`m_sock=0` 阻断滞留与无锁环形队列；`WM_USER+0x777` 主线程安全发包 | 严禁在驱动后台开启定时器轮询（完全基于消息泵驱动）；结构体必须 `#pragma pack(push, 8)`；严禁依赖 Win10/11 桌面堆不可改写槽位 |
| [**ADR-0048**](0048-disabled-transport-modes-graceful-success-and-session-crypt.md) | 传输模式禁用态(ENABLE_TRANSPORT_MODES=0)平滑准出与会话密钥无条件派生 | 跨环协议契约 / 鉴权与加解密 / 错误治理 | **已采纳** | 前置无条件执行 `SessionToken` 密钥派生（保障全模式下安全态与会话密钥生效）；当 `ENABLE_TRANSPORT_MODES=0` 或客户端传入 `Mode=0` (纯本地 IOCTL) 时打印跳过日志并平滑返回 `STATUS_SUCCESS`；彻底根除 `DispatchCreate` 阶段 `0xC00000BB` 异常拦截 | 严禁在 `ENABLE_TRANSPORT_MODES=0` 时返回非成功状态码阻断 `CreateFile`；纯 IOCTL 模式同样依赖 `SessionCryptKey`，必须确保密钥派生先于任何状态返回 |
| [**ADR-0049**](0049-data-cave-physical-isolation-and-wndproc-thunk-crash-fix.md) | Data Cave 读写区物理隔离与 WndProc Thunk 崩溃根除 | 进程寄生执行 / 内存权限契约 / 崩溃根除 | **被 ADR-0050 替代** | 共享数据结构 `g_SharedThunk` 与 RingBuffer 彻底迁出 `.text` 代码节，转移至 IDA 确证的 `.data` 节区 8KB 纯零空洞 `0x03B7C000`（原生 `PAGE_READWRITE`）；WndProc 彻底删除 `0x401` 侵入拦截，网络事件与普通消息 100% 走 passthrough 零破坏透传；Thunk 仅处理 `0x777` 主线程主动发包并遵守 x64 ABI 16 字节对齐与 Shadow Space 规范；后台工作项自动收割发送队列明文 | 严禁将任何可写缓冲区或环形队列放置于 `.text` 等只读节区（R3 写入必触发 `0xC0000005` 写保护崩溃）；`COutPacket` 尺寸超 1100 字节，严禁在局部栈盲目小额分配导致非易失性寄存器被覆写踩踏 |
| [**ADR-0050**](0050-image-backed-rx-section-and-gwlp-wndproc-subclassing.md) | 独立 Image-Backed RX 映像节、独立 RW 共享节与单次主线程 GWLP_WNDPROC 子类化架构 | 游戏逆向工程 / Section 映射 / 窗口子类化 | **已采纳** | 独立 C++ 子工程 `MapleRxPayload` 编译零导入表微型 PE（`EmbedPeToHeader.ps1` 自动提取导出 RVA 生成 `MapleRxPayloadImage.h`），通过 `SEC_IMAGE` (`PAGE_EXECUTE_READ`) 映射独立 RX 映像节；通过 `ZwSetInformationVirtualMemory(VmCfgCallTargetInformation)`（`0x28` 字节标准结构 + 16 字节对齐导出 RVA）直接传内核栈参数注册 CFG 位图；创建双端映射的独立 `PAGE_READWRITE` 共享节存放 `RingBuffer`（`&__ImageBase + 0x10000` RIP 相对寻址）；单次 User APC 切入主窗口线程执行 `SubclassInitEntry` 调用 `SetWindowLongPtrW(GWLP_WNDPROC)`；后续收发包 100% 由正常窗口消息 (`0x0401`/`0x0777`/`CallWindowProcW`) 驱动 | 严禁向 `MapleStory.exe` 主模块写入任何 Code Cave 字节；严禁在 `KeUnstackDetachProcess` 后解引用目标进程用户空间地址（引发 `BugCheck 0x7E`）；`VM_CFG_TARGET_INFORMATION` 必须严格为 `0x28` 字节且导出 RVA 16 字节对齐；卸载时成对 Unmap 双端视图 |
| [**ADR-0051**](0051-driver-plaintext-and-pe-metadata-stripping.md) | 驱动二进制明文消除（编译期宽串加密、立即数去明文）与 PE 导出/调试元数据剥离 | 反作弊对抗 / 代码混淆 / PE 净化 | **已采纳** | 新增 `MK_OBF_WSTR`（`static constexpr` 编译期宽串 XOR + `volatile` 栈还原）；收敛 `BuildKernelAuthKey` 预异或密文常量；移除 `/EXPORT:DriverEntry` 消除 `.edata`；关闭 `<GenerateDebugInformation>` 剥离 PDB 路径 | 严禁在 `ObfWStrData` 构造时遗漏 `static constexpr`（否则 C++14 可能回落为运行期初始化并保留明文）；严禁在源码先写明文常量再做双重异或（防止 `movabs` 立即数泄密） |
| [**ADR-0051**](0051-vt-hypervisor-framework-integration.md) | VT/SVM 硬件虚拟化框架全量集成、三合一单驱动内嵌打包、重复加载防护与逆序卸载规范 | 硬件虚拟化 / 三合一映射 / 反作弊探针防御 | **已采纳** | `VtBootstrapDriver` 内嵌三类载荷并实现 AMD SVM 启动转储闭环；分离 `host_save_pa` 与 `host_vmcb_pa`；AMD unload 对齐生产 `stop_ack_bitmap` 契约并由跨核看门狗保护；无 HV 的 ping 探测在 24 KiB 扩展栈中处理 `#UD`；Stage10.5 将 external arena disposition 延后到 payload quiesce 与全核 stop ACK 之后 | 严禁将 `MSR_VM_HSAVE_PA` 区域复用于 `VMSAVE/VMLOAD`；严禁在低剩余内核栈上以 `VMCALL/VMMCALL+#UD` 作为普通探测；生产 stop 必须满足 `expected=after=ack` 后才释放运行时；Payload 卸载阶段严禁释放仍由 HV 使用的 arena；`#VMEXIT` 内严禁调用 `DbgPrintEx`/`MmGetVirtualForPhysical` |
| [**ADR-0052**](0052-usb-hub-pdo-penetration-and-pipe-handle-fix.md) | USB 传输层严格穿透直达 USBHUB3 物理 PDO 与 WDF 原生网关直发规范 | 跨机/跨环 USB 通信 / 设备栈穿透 / 高可用治理 | **已采纳** | 排除 `usbccgp` 等一切中间驱动，通信严格穿透直达总线驱动 `\Driver\usbhub3` 的物理 PDO；提取 `Wdf01000.sys` 内存边界内的原生统一网关（100% 免疫 ACE Hook）；单次 URB 读限制在单槽大小（`0x110000`）防止溢出 | 严禁向 PCI 主控器 FDO (USBXHCI) 发送端点 URB；严禁在 `USBHUB3_STRICT_MODE` 下开启普通 WinUSB 读写回退 |
| [**ADR-0053**](0053-exception-reporting-deduplication-and-visual-card-enhancement.md) | 驱动内核异常上报全链路降噪、全局去重频控与高直观度视觉看板卡片规范 | 异常监控 / 通信协议 / 架构降噪 / 视觉体验 | **已采纳** | 确立“底层报根因，上层只传码”消灭 DispatchCreate 级联二报；内置 16 槽指纹缓存实现 60 秒故障指纹滑动冷却与 10 秒同卡密全局频控；硬件断点单次锁定（Sticky Latch）；全链路注入传输子步骤诊断前缀；淘汰生硬 XML 标签，重构为带状态中文翻译与图标的 Telegram 视觉看板卡片 | 去重表必须在非分页内存无锁运行；格式化缓冲区受限于 512 字节以内防止溢出 1024 字节密文上限；严禁在源码中直接写 4 字节 Emoji，统一转义为 UTF-8 字节常量规避 C4566 警告 |
| [**ADR-0054**](0054-wfp-callout-self-healing-and-upstream-port-sync.md) | WFP Callout 防逆向还原自愈、精确模块取证上报与上游动态端口同步规范 | 反作弊对抗 / 网络监控 / 纯静态类 | **已采纳** | 废除一次性安装假死逻辑；构建 VerifyAndRepairSlots 遍历槽位 CAS 自动夺回被 ACE 还原的 Callout；`ResetState` 清零前强制 CAS 还原已挂接 Wrapper；识别 `STATUS_DEVICE_NOT_READY` 消除 5s 防抖期误报；统一收敛 `Utils::DecodeInlineHookTarget` 与 `Utils::IsValidKernelRange` 跨页探针；前置 `g_bAceDetected` 短路与 5 大系统驱动基址预缓存 | 严禁未还原 Callout 表 Wrapper 直接清零 `g_Slots`（防断网与卸载 `0x50`/`0xCE` 蓝屏）；解引用结构体前必须强制通过 `Utils::IsValidKernelRange` 跨页校验；DISPATCH_LEVEL 过滤路径严禁使用阻塞锁与内存分配 |
| [**ADR-0055**](0055-amd-svm-resident-vmrun-loop-handoff.md) | AMD-SVM 固定 VMRUN/VMEXIT 闭环迁移至 VtResidentPayload | 硬件虚拟化 / 活动执行流迁移 / 生命周期 | **迁移与旧映像释放已实机验证；Bootstrap 卸载待验证** | Guest 全寄存器保存后按 vCPU 一次性跳入 ResidentPayload 同源 SVM 循环；目的映像发布 ACK；ABI 87 驻留卸载叶函数允许 SCM 仅解除 Bootstrap | ACK 严禁由旧映像提前发布；Bootstrap 原卸载函数会停止驻留运行时，必须先原子切换到 ResidentPayload 入口；部分成功必须失败关闭 |
| [**ADR-0056**](0056-remove-vt-flow-test-macros.md) | 删除 VT 流程测试宏并固化常驻业务路径 | 硬件虚拟化 / 编译配置 / 生命周期 | **已采纳** | 删除 Stage、Bisect、Selftest、Stability 流程门；固化当前交接行为；协议常量改用业务语义名称；保留日志、平台契约和部署能力宏 | 禁止重新用编译宏拼接生命周期阶段；失败回滚必须依赖运行态状态机与 ACK，而不是切换测试宏 |
| [**ADR-0057**](0057-hardware-breakpoint-atomic-fingerprint-and-dr7-gating.md) | 硬件断点动态 64 位原子指纹感知、DR7 使能前置门禁与惰性调度脏数据误报根除 | 反逆向对抗 / 硬件自检 / 架构防抖 | **已采纳** | 严格以 `(dr7 & 0xFF) != 0` 作为断点激活绝对前置条件，彻底根除操作系统调度器未清零物理寄存器留下的残留脏数据误报；维护 64 位动态原子断点指纹（FNV-1a 状态混淆 + CAS 原子比较），实现断点变动即时感知与未变状态静默防刷屏 | 严禁在 `DR7 & 0xFF == 0` 时上报 DR0~DR3；断点解除时必须原子复位指纹缓存确保重新下断可被再次捕获 |
| [**ADR-0058**](0058-etw-guid-hash-table-ace-provider-monitor.md) | 全局 ETW Provider 哈希表启发式巡检与 ACE 注册回调只读监控引擎 | 反作弊对抗 / ETW 监控 / 纯静态类 | **已采纳** | 纯静态类 `EtwMonitor` 60 秒周期低频巡检（ACE 首次出现立即首扫）；预计算哈希 + 3 层 `call` 递归反汇编 (`0x48/0x4C` REX) + PE `.data` 节精准扫描；自适应 `_ETW_HASH_BUCKET` 步长 (`0x38`/`0x18`/`0x10`)；`RegListHead` 偏移自学习 O(1) 缓存；`ModuleHash+RVA` 128 槽永久去重仅报新增 | 100% 只读巡检（防 PatchGuard 0x109）；严禁假定 `0x10` 步长或传 `Length=0` 给 `HashStringA`；结构体跨页必须校验尾字节防 `0x50` 蓝屏；去重表只增不覆写禁重报 |
| [**ADR-0059**](0059-drivercore-ollvm-bcf-removal-and-stack-exhaustion-bsod-0x7f.md) | 彻底根除 DriverCore.cpp 混淆虚假控制流(--bcf)累加减栈与 BugCheck 0x7F (#DF) 闭环规范 | 代码混淆 / 栈安全 / 系统崩溃根治 | **已采纳** | 彻底剥离 DriverCore.cpp 的 --bcf、--mba-subs 与 --const-obfus 混淆选项；回归全局 -mllvm --string-obfus；DriverCore.obj 中 sub.*rsp 指令数由 3793 骤降至 19 条；单函数栈深从 26KB 恢复至 < 1KB | 凡含长扫描循环或庞大复杂业务函数，绝对严禁挂载 OLLVM --bcf，防止动态 alloca 在循环体内累加击穿内核 28KB 线程栈底 |
| [**ADR-0060**](0060-wfp-unprotected-false-positive-and-genuine-callout-guard.md) | WFP Callout 零注册静默巡检与未受保护精确告警门禁规范 | 反作弊对抗 / 网络监控 / 异常防误报 | **已采纳** | 维持对所有驱动（包括 ACE-BOOT）全量监控；在 WfpBypass 4 大扫描轨中引入 g_UnprotectedCalloutCount 原子计数；NetMonitor 仅在系统真实匹配到属于受监控模块的 Callout 且 CAS 替换失败（unprotectedCount > 0）时告警；若表中匹配为 0（如仅加载 ACE-BOOT 未注册网络回调），保持静默巡检杜绝 0xC0000424 误报 | 严禁以 !IsInstalled() 粗暴作为告警依据；严禁在 IsAceModuleName 中硬编码跳过特定驱动名；保持零抽象与原子操作 |
| [**ADR-0061**](0061-vthypervisor-legacy-archived-call-cleanup-and-pure-hv-decoupling.md) | VtHypervisor 归档业务代码调用彻底剥离与纯净虚拟机监控程序解耦规范 | VT 核心架构 / 代码净化 / 模块解耦 / 死代码清除 | **已采纳** | 彻底移除 `test()` 内已归档业务调用分发分支，恢复单行 `skip_instruction()`；清除顶部兼容桩；诊断结构体废弃渲染字段重定向至安全静态 `s_dummy_render`（与 AMD SVM 对齐）；清除 15 个未引用的已归档死函数桩与声明 | 严禁破坏 `resident_hv_diag_record` 0x640 字节刚性 ABI 对齐；汉化与注释重构严禁机械替换代码变量名；修改 VT 模块后必须通过 `verify_vt_layout.py` 38 项强断言检验 |
| [**ADR-0062**](0062-bootstrap-handoff-dropctl-stack-exhaustion-bsod-0x50.md) | Bootstrap HANDOFF_DROPCTL 大结构离栈与 BugCheck 0x50 根因闭环 | 内核栈安全 / 生命周期 / 系统崩溃根治 | **已采纳** | 迁移检查、STATUS 响应与 unhide 状态对象复用 scratch allocator 离栈；PFN 收集器直接填充调用方状态对象；三处热点固定帧降至 `0xD0/0x188/0xB0` | 普通内核栈严禁连续叠加 `0x20xx` 级固定帧；扩展栈只能隔离症状，大结构应优先离栈；构建通过不代替 `0x2222CC` 实机复测 |
| [**ADR-0063**](0063-amd-resident-unhide-pfn-hypercall-95.md) | AMD Resident PFN 显现 Hypercall 95 与内核 `#UD` 根因闭环 | AMD SVM / NPT / 跨环 ABI / 系统崩溃根治 | **已采纳** | 将 94/95 纳入共享 Hypercall ABI；Resident SVM 为 95 安全捕获 Guest PFN 数组，识别 2 MB identity leaf 的已可见幂等状态，仅在真实修改时触发 TLB invalidation | 新增 Bootstrap Hypercall 必须同步核验 VMX/AMD Resident 分派；严禁默认分支把合法控制调用注入 `#UD`；成功数量必须包含已满足目标状态的 PFN |
| [**ADR-0064**](0064-resident-payload-state-hosting-and-hot-reload.md) | 载荷状态常驻托管 (Resident State Hosting)、手动映射防重与免重启热重载规范 | 硬件虚拟化 / 状态持久化 / 防重复加载 / 免重启热重载 | **已采纳** | 扩展 96/97 号 Hypercall 将 Machenike 运行时状态持久化托管至常驻 `VtResidentPayload`；AMD `svm-exit.cpp` 补齐 96/97 分发闭环；全核 `VerifyAllCpusHvReady` 位图门禁 + `try_vmcall` SEH 保护 + 状态发布失败逆序回滚 + `g_mapdriver_lifecycle_busy` 并发互斥；支持 `--force` 免重启热重载 | 严禁探测本地通信端口（10001）；AMD `svm-exit.cpp` 严禁漏挂新增控制 Hypercall（防默认分支注入 `#UD` 触发 `0x3B`）；状态发布失败必须逆序回滚 `DriverUnload` 并释放映像 |
| [**ADR-0065**](0065-bootstrap-ucxxrt-wdf-unload-wrapper-preservation-bsod-0xd4.md) | 保留 UCXXRT/WDF DriverUnload 包装器链与 Bootstrap 轻量退出根除 BugCheck 0xD4 | 生命周期 / CRT 与 WDF 锁清理 / 系统崩溃根治 | **已采纳** | 禁止将 `DriverObject->DriverUnload` 直接覆写为 `ResidentPayload` 空叶函数；保留 `WDF -> UCXXRT -> unload_driver` 包装器链；`unload_driver` 在 `g_payload_detached && mapdriver_hv_ready()` 时仅执行控制设备删除并自然返回，由 UCXXRT/WDF 配对调用 `ExDeleteResourceLite` 与 framework unbind | 严禁运行期覆盖 `DriverObject->DriverUnload` 绕过 UCXXRT/WDF 卸载包装器（导致静态 `ERESOURCE` 滞留 `nt!ExpSystemResourcesList` 引发 `0xD4`）；严禁在 handoff IOCTL 内提前调用 CRT uninitialize |
| [**ADR-0065**](0065-persistent-module-list-anchor-and-worker-av.md) | 持久模块链表锚点与后台工作项访问异常根因闭环 | 内核生命周期 / 模块枚举 / 系统崩溃根治 | **已采纳** | 周期工作项改用系统同寿命的 ntoskrnl 加载项锚点；原子发布/读取/清空；1024 节点上限、双向链一致性、名称边界和 SEH 失败关闭 | 严禁跨 Bootstrap/Handoff 卸载长期保存宿主 `DriverSection`；链表失配必须终止当轮扫描，不得继续追逐未知指针；构建通过不替代多周期实机复测 |
| [**ADR-0066**](0066-resident-hv-diag-page-aware-guest-write.md) | Resident Hypervisor 诊断记录跨页写入与用户堆覆盖根因闭环 | 硬件虚拟化 / Guest 内存 / 系统崩溃根治 | **已采纳** | AMD/Intel 统一使用完整区间预检、逐页翻译的 Guest GVA 写入；仅完整写入 `0x640` 才返回成功 | 严禁把首个 GVA 翻译所得 HVA 当作跨页连续缓冲；调用方页对齐不能替代 Hypercall 服务端边界校验 |
| [**ADR-0067**](0067-amd-resident-handoff-retain-legacy-image.md) | AMD Resident Handoff 默认保留旧 Hypervisor 映像 | AMD SVM / 生命周期 / 无转储硬复位隔离 | **被 ADR-0070 替代** | 历史稳定性隔离方案：全核 Resident ACK 后保留旧映像 | 当前由 ADR-0070 的完整 RELEASE 与 Bootstrap 轻量卸载流程替代 |
| [**ADR-0068**](0068-amd-svm-payload-status-scratch-and-probe-descriptor.md) | AMD SVM 状态查询 Per-vCPU Scratch 缓冲与异常探针描述符强校验闭环 | AMD SVM / Host CR3 边界 / 异常恢复 / 系统崩溃根治 | **已采纳** | 路径 A：`hypercall_get_payload_status` (`0x5B`) 写入 Host CR3 已映射的 per-vCPU `status_scratch`，再由 `copy_to_guest` 安全拷贝至 Guest VA，失败注入 `#PF`；废弃仅凭 `r10/r11` 非零的异常恢复，引入 per-vCPU `active_probe` 6 项强校验 + 正常返回清零 `r10/r11` + 首次异常现场锁定 + Resident Host IDT 重绑定 | 严禁在 Host CR3 中直接向 Guest VA 解引用写入；严禁仅凭 `r10/r11` 非零触发异常恢复（防陈旧寄存器引发 `pop/pop/ret` 跳飞至 `0x5B` 触发 `0xDEAD000E`） |
| [**ADR-0069**](0069-image-visibility-disable-switch.md) | 驱动映像隐藏统一关闭开关 | 编译配置 / 映像可见性 / 稳定性 | **被 ADR-0076 替代** | 历史方案：`VT_IMAGE_HIDE_ENABLED` 同时关闭 VtResidentPayload 与 Machenike | 当前使用 ADR-0076 的两个独立开关 |
| [**ADR-0070**](0070-visible-image-handoff-and-legacy-release.md) | 可见映像模式下释放 VtHypervisor 与卸载 VtBootstrapDriver | AMD SVM / 生命周期 / Bootstrap 卸载 | **已采纳** | 全核 ACK 与零引用门禁后释放旧 VtHypervisor；可见模式跳过隐藏证明并保留 WDF/UCXXRT 包装器链卸载 Bootstrap | 任一 RELEASE、引用扫描或轻量卸载门禁失败必须保留控制通道并失败关闭 |
| [**ADR-0071**](0071-amd-second-bootstrap-state-restore.md) | AMD 第二次 Bootstrap 加载的 Resident 状态恢复与模式配置顺序 | AMD SVM / Resident 状态 / 重复加载 | **已采纳** | Root-mode 状态查询失败回退 payload 导出；Host 映射后配置 EPT/Hook；恢复 Machenike 状态并跳过重复映射 | AMD 不使用 HOST_RIP 就绪门禁；模式配置必须在 Host 映射后执行；查询失败保持可重试控制路径 |
| [**ADR-0072**](0072-manual-map-image-quarantine-lookaside-bsod-0xa.md) | 手动映像延迟回收与 CRT Lookaside 链隔离 | 手动映射 / CRT 生命周期 / BugCheck 0xA | **已采纳** | `UnloadDriverEx(TRUE)` 仅摘除 PoolManager 跟踪并保留映像页，不再清零/释放；记录 quarantine 计数，允许后续映射 | 严禁在系统异步 Lookaside 扫描结束前清零或释放映像；摘除失败时保持活动记录并停止释放；quarantine 页仅在重启后回收 |
| [**ADR-0073**](0073-payload-machenike-lookaside-quarantine-bsod-0xa.md) | Payload 与 Machenike 映像 Lookaside 链隔离 | 手动映射 / Payload / Machenike / BugCheck 0xA | **已采纳** | `UnloadPayload()` 与 `UnloadMachenike()` 统一改为保留完整映像；Payload 摘除 PoolManager 跟踪；新增 quarantine 计数日志 | 禁止清零或释放仍挂在 `ExNPagedLookasideListHead` 的 Payload/Machenike 映像；摘除失败保持活动记录；真实回收前必须完成 CRT/WDF 注销与全核引用归零 |
| [**ADR-0076**](0076-independent-payload-machenike-hide-switches.md) | Payload 与 Machenike 映像隐藏独立开关 | 编译配置 / 映像可见性 / 稳定性 | **被 ADR-0083 替代** | 历史方案：两个映像隐藏宏独立门控 | Machenike 旧版全映像隐藏代码已删除；Payload 隐藏链路继续由独立宏控制 |
| [**ADR-0077**](0077-payload-image-hide-eresource-stable-gate.md) | Payload 全映像隐藏 ERESOURCE 稳定门禁 | EPT/NPT / Payload / BugCheck 0x139 | **被 ADR-0078 替代** | 历史方案：`VT_PAYLOAD_IMAGE_HIDE_FULL_ENABLED=0` 关闭全映像 PFN 隐藏与头擦除 | 活跃 `ERESOURCE` 所在页禁止读零映射；当前改用 ADR-0078 的 `.text` 页集合 |
| [**ADR-0078**](0078-payload-text-only-pfn-hide.md) | Payload 仅隐藏 `.text` 页并保持数据节可读 | EPT/NPT / Payload / 稳定性 | **被 ADR-0079 替代** | `.text` 页集合规则与独立宏保留；直接 PFN→dummy 已废弃 | 直接隐藏活动代码页会让取指看到全零并触发 BugCheck 0x1E |
| [**ADR-0079**](0079-payload-text-dual-view-stability-fix-0x1e.md) | Payload `.text` 执行原页、读取零页双视图 | EPT/NPT / Payload / BugCheck 0x1E | **部分被 ADR-0080 补充** | 全核 `hypercall_eh_install` flags=3；执行原 PFN、读取零页；失败全量回滚；卸载先移除 EH 再恢复 PFN | 仅完整 `.text` 页；禁止对活动代码调用 `hypercall_hide_pfn_list`；AMD/Intel 共用 EH 契约 |
| [**ADR-0080**](0080-payload-image-pool-overlap-exclusion.md) | Payload 映像与 PoolManager 隐藏范围隔离 | EPT/NPT / Payload / PoolManager / BugCheck 0x1E | **已采纳** | resident pool、arena、direct、host-stack 与 Payload 映像重叠时跳过；`.text` 仅由 EH 双视图处理 | 禁止对包含 Payload 映像的 pool block 做 PFN→dummy；卸载清单同步排除映像 block |
| [**ADR-0081**](0081-poolmanager-hide-switch-compatibility.md) | PoolManager 分配跟踪与 resident 隐藏开关解耦 | 编译配置 / PoolManager / 生命周期 / EPT/NPT | **已采纳** | 分配、跟踪、quarantine、释放始终保留；Host 映射与 PFN→dummy 由派生宏独立门控；Machenike 宏不参与判定 | 隐藏关闭时禁止发出 hide/unhide VMCALL；隐藏开启时快照失败阻断交接；Payload 映像 block 强制排除 |
| [**ADR-0082**](0082-machenike-driverentry-dual-view-gate-bsod-0xc0000005.md) | Machenike DriverEntry 双视图安装时序与零页取指蓝屏隔离 | EPT/NPT / Machenike / BugCheck 0xC0000005 | **被 ADR-0083 替代** | 历史门禁：双视图启用时跳过旧全映像 PFN→dummy 与 PE 头擦除 | 旧版全映像代码已删除，当前仅保留 `.text` EH 双视图 |
| [**ADR-0083**](0083-remove-legacy-machenike-full-image-hide.md) | 删除 Machenike 旧版全映像隐藏链路 | EPT/NPT / Machenike / 稳定性 | **已采纳** | 删除 `HideVirtualRange`、自身 PFN 隐藏回滚、PE 头/INIT/.reloc 擦除及相关宏；Machenike 仅保留 `.text` 执行原页/读取零页双视图 | 禁止恢复 PFN→dummy 全映像隐藏；PE 头必须保留至双视图页集合登记完成；卸载先移除 EH 条目 |
| [**ADR-0084**](0084-amd-svm-resident-memcheck-hypercall-94.md) | AMD SVM Resident memcheck Hypercall 94 路由闭环 | AMD SVM / NPT / 跨环 ABI / 稳定性 | **已采纳** | 94 号请求经每 vCPU `status_scratch` 进入 `PayloadBridgeHandleMemcheck`，逐页复制 Guest 输入并安全回写；校验 canary、generation、scratch 范围并失败关闭 | AMD Resident 不得漏挂 94 号 Hypercall；Host CR3 不得直接解引用 Guest VA；输入/输出边界失败时注入 Guest `#PF` |
| [**ADR-0085**](0085-full-unload-expanded-stack-dual-view-teardown.md) | FULL_UNLOAD 扩展内核栈与双视图卸载时序 | 内核栈安全 / 驱动生命周期 / EPT/NPT / BugCheck 0x7F | **已采纳** | `MAPCTL_IOCTL_FULL_UNLOAD` 使用 48 KiB `KeExpandKernelStackAndCalloutEx`，由 `noinline` callout 承载双视图删除、多核 VMCALL、DriverUnload 与日志；扩展失败保持运行态并由 Loader 重试 | 禁止普通栈 inline fallback；禁止扩展失败后释放映像或删除控制面；`DbgPrintEx` 是二次故障落点，不是根因 |
| [**ADR-0086**](0086-amd-svm-vmread-guard-dead0006.md) | AMD-SVM 交接路径 VMX 指令防护与 BugCheck 0xDEAD0006 | AMD SVM / VMX 指令隔离 / 交接稳定性 | **已采纳** | `PayloadVmread/VMwrite` 在 AMD 后端先行阻断；诊断缓存未就绪时使用缓存 CPUID 厂商判定；Intel 保持 VMCS 读写 | AMD Root/VMEXIT 严禁执行 VMREAD/VMWRITE；`0xDEAD0006` 表示 #UD，不是普通页错误；调用方必须走 SVM VMCB 或 scratch 路径 |
| [**ADR-0087**](0087-machenike-normal-load-visible-text.md) | Machenike 正常加载保持 `.text` 可见 | Machenike / 稳定双视图 / Payload 独立隐藏 | **已采纳** | 仅手动映射 mode=2 安装 Machenike `.text` 双视图；正常加载 mode=1 保持原始 `.text` 可读；Payload `.text` 隐藏继续独立生效 | 重复加载按 mode=2 恢复双视图；不得用 Machenike 条件关闭 Payload 隐藏 |
| [**ADR-0089**](0089-amd-resident-memcheck-known-host-range.md) | AMD Resident memcheck scratch 已知 Host 范围校验 | AMD SVM / NPT / memcheck / 稳定性 | **已采纳** | 94 号 memcheck 与 91 号 status 共用 vCPU、image、arena、host-stack、direct、host-state 六类已知 Host 区间；乘法溢出先拒绝 | 不得放宽为任意内核地址；必须保留内核指针、固定结构体长度、逐页 memcheck 和 `done/checked/hidden` 结果门禁 |
| [**ADR-0090**](0090-amd-npt-high-physical-page-mapping.md) | AMD NPT 高物理地址页表页解析 | AMD SVM / NPT / BugCheck 0x7E / 稳定性 | **已采纳** | NPT 页表页按本 vCPU 的 free-PT PFN 回查 Host VA，避免 512 GiB 线性窗口限制；未知 PFN 才回退 Host 物理窗口 | 禁止把 512 GiB Host 窗口当成完整物理内存；高物理地址 NPF 必须先建立 identity leaf 映射；VM-exit 路径不得裸解引用未映射物理页 |
| [**ADR-0091**](0091-payload-text-range-cache-before-dual-view.md) | Payload 双视图前缓存 `.text` 范围 | ResidentPayload / EPT-NPT 双视图 / memcheck | **已采纳** | 双视图安装前缓存对齐后的 `.text` 范围；隐藏后 memcheck 与 RIP 判断复用缓存，避免从读零视图解析 PE 头 | 缓存失败继续 fail-closed；只登记完整 4KB 页；禁止在读取零页上解析 PE 头 |
| [**ADR-0092**](0092-amd-memcheck-dedicated-scratch.md) | AMD Resident memcheck 独立扩展 Scratch 缓冲 | AMD SVM / 跨环 ABI / memcheck / 稳定性 | **已采纳** | `mapctl_memcheck` `0x2258` 不再写入 `status_scratch` `0x20B8`；新增 per-vCPU `memcheck_bytes` 并固定尺寸断言 | Hypercall 94 禁止复用 status 缓冲；保留 Hypercall 91 status ABI、canary、generation 与 Guest 拷贝失败门禁 |
| [**ADR-0093**](0093-amd-npt-dummy-pfn-diag-offset.md) | AMD NPT dummy PFN 诊断偏移与后端分支读取 | AMD SVM / NPT / 跨环 ABI / memcheck | **已采纳** | 诊断布局版本 27 追加 `vcpu_off_svm_npt` 与 `svm_npt_off_dummy_page_pfn`；AMD 通过 NPT 指针间接读取 dummy PFN，Intel 保持 EPT 偏移 | 禁止把 `vcpu.ept` 偏移用于 AMD；record 与 Payload ABI 必须同步为 `0x650`，偏移加法需防回绕 |
| [**ADR-0094**](0094-mapctl-hv-diag-loader-abi-sync.md) | MAPCTL HV 诊断布局与 Loader 构建同步 | Loader / VtBootstrapDriver / 跨环 ABI | **已采纳** | Loader 编译期校验诊断版本与结构尺寸；MigrateCheck 区分 IOCTL 失败、短回复、魔数错误和版本不匹配 | `mapctl_hv_diag` 变更后必须同步重建 Loader 与 Bootstrap；旧 Loader 的迁移缓冲区会导致 Machenike 加载前门禁失败 |
| [**ADR-0074**](0074-machenike-text-dual-view-stable-mode.md) | Machenike 稳定模式 `.text` 执行原页/读取零页双视图 | EPT/NPT / Machenike / 稳定性 | **已采纳** | 仅登记完整 `.text` 4KB 页；flags=3 安装 EH 双视图；`.rdata/.data/.pdata/.xdata` 保持正常；全核亲和性安装与卸载；失败回滚 | 严禁把 PFN→dummy 的全量隐藏机制用于 Machenike；混合边界页跳过；卸载先移除所有 EH 条目再进入 DriverUnload；`.text` 内嵌数据读取需实机验证 |
| [**ADR-0075**](0075-loader-unload-all-driver-services.md) | Loader `--unload-all` 全驱动停止与可验证失败闭环 | Loader / 驱动生命周期 / SCM | **已采纳** | 先验证 VT 控制面完整停止，再移除 `MsPmtSvc`、`MsPmtDrv`、`mswsk`、`Machenike` 服务；新增 `--unload-all` 与 `--vt-cmd unload-all` | 控制设备缺失时不得把 Resident Hypervisor 误报为已卸载；手动映射映像无 SCM 服务时必须依赖完整控制面卸载 |
| [**ADR-0088**](0088-hal-dispatch-swapcontext-and-pagefault-chain-monitor.md) | HalDispatchTable / HalPrivateDispatchTable 二级指针穿透、SwapContext 切换标志与 #PF 异常链只读监控规范 | 反作弊对抗 / Hook 审计 / 只读防御 | **已采纳** | 扩展 `ApiMonitor` 在 `Init` 单次提取 `HalDispatchTable`/`HalPrivateDispatchTable` 一级槽位、二级 `.data`/计数器对象回调指针、`IDT[0x0E]`->`KiPageFault`->`MmAccessFault` 缺页链及 `PerfGlobalGroupMask`；10s 周期纯 O(1) 只读比对与位图去重上报 | 100% 只读巡检禁写还原（防 PG `0x109`）；严禁在 10s 周期内遍历进程线程或做全节扫描；二级指针解引用前必须经 `Utils::IsValidKernelRange` 校验 |
| [**ADR-0095**](0095-usb-headless-mdl-buffers-and-ucx-wdf-monitoring.md) | USB 传输栈无头 MDL 物理页缓冲改造、Ucx01000/Wdf01000 监控与 ReadPipe 0xC000000D 修复闭环 | USB 传输隐蔽性 / Zero BigPool / Hook 审计 / 管道句柄解算 | **已采纳** | `usb_server.c` 改用 `MmAllocatePagesForMdl` + `MmMapLockedPagesSpecifyCache` 单槽分立映射（MDL 头 `< 4KB` 落入 Small Pool），并与 URB 传输 MDL 解耦；监控纳入 `Ucx01000.sys` 与 `Wdf01000.sys`；`usb_hub.c` 校验 `UCXPIPE_INFO` `+0x20` 自指针与 `'FdoC'` 父设备扩展 | 严禁将 `MmAllocatePagesForMdl` 原生 MDL 直接交给 URB；严禁将未校验 `+0x20` 自指针的内核地址当作 `USBD_PIPE_HANDLE`；停止时先释放传输 MDL 再回收物理页 |
| [**ADR-0098**](0098-host-stack-expansion-after-nvlddmkm-0x7e.md) | Host Stack 扩容与 nvlddmkm 异常分发双重故障隔离 | AMD SVM / Host RSP / BugCheck 0x7E、0x7F | **已采纳** | `hv::host_stack_size` 与 `PAYLOAD_HOST_STACK_SLOT_SIZE` 统一为 `0x40000`，四组件同批重建并重新嵌入 | 扩容仅阻断二次栈耗尽；首个 `nvlddmkm` 无效指针需继续按 ADR-0090 取证；禁止复用旧 64 KiB 运行时映像 |
| [**ADR-0101**](0101-amd-npt-force-split-preensure-0x7e.md) | AMD NPT 高 PFN 强制分裂前置映射 | AMD SVM / NPT / BugCheck 0x7E / 稳定性 | **已采纳** | `get_npt_pte(..., true)` 在强制分裂前调用 `ensure_npt_mapped`，支持 992 GiB 等动态 PML4 路径；`force_split=false` 保持纯查询 | 高 PFN 隐藏前必须完成动态页表建立；失败跳过隐藏并保留诊断，禁止因页表缺失注入 `#GP(0)` |
| [**ADR-0102**](0102-amd-resident-memcheck-npt-walk-and-pool-manifest-read.md) | AMD Resident memcheck NPT 遍历与 Pool Manifest 稳定读取 | AMD SVM / NPT / Resident 验证 / 稳定性 | **已采纳** | AMD 诊断分流到 NPT PML4/PDPT/PD/PT 只读叶项定位；Pool manifest 优先走 system CR3 物理读取并保留 Host VA 回退 | Intel EPT-only 定位会把 AMD 全部页误报为 unknown；交接后零记录不得进入释放路径；修改后必须重建并重新嵌入 Bootstrap |
| [**ADR-0103**](0103-fix-bugcheck-0xce-workitem-drain-abort-protocol.md) | 规避工作项未排空导致 BugCheck 0xCE 的原子中止与卸载同步规范 | 系统级负向知识 / 蓝屏踩坑闭环 / 生命周期治理 / 稳定性 | **已采纳** | `AsyncDeleteHostLoaderWorkRoutine` 采用 50ms 分片休眠与 `s_DeleteLoaderAbort` 快速短路；新增 `s_DeleteLoaderQueued` 与 `s_DeleteLoaderClosing`；手动映射模式禁止由即将释放的 `mswsk.sys` 自身排队 HostLoader 回调；卸载先关入队闸门再等待 queued/running 双状态；队列提交前完成上下文日志 | 严禁在工作项仍在执行或已入队时释放驱动代码页；手动映射清理回调必须由常驻模块承载；卸载必须先禁止新入队；秒级内核休眠必须分片支持即时响应退出 |
| [**ADR-0104**](0104-resident-hide-memcheck-dual-view-pool-cache.md) | Resident 隐藏验证分页、双视图语义与 Pool 快照缓存 | AMD SVM / Resident 隐藏 / 双视图 / 生命周期稳定性 | **已采纳** | 接管成功时缓存有效 Pool 块；DROPCTL memcheck 使用游标分页并汇总；新增双视图允许标志，仅放行 Payload `.text` 执行页 | VtHypervisor 释放后禁止再次读取 PoolManager 链表；非 IMAGE 范围仍必须 `visible=0`；游标不前进必须失败 |
| [**ADR-0105**](0105-handoff-dropctl-memcheck-stack-frame-fix.md) | HANDOFF_DROPCTL memcheck 大结构离栈与 BugCheck 0x50 修复 | 内核栈安全 / DROPCTL / 隐藏验证 / 系统崩溃根治 | **已采纳** | `mapctl_memcheck` 的 aggregate/page 与迁移检查统一使用 scratch；memcheck 固定帧降至 `0x78`，分配失败保持控制面 | 普通 IOCTL 栈禁止同时放置两份 `0x2258` 状态对象；必须保留 fail-closed 与成对清零释放；构建通过仍需实机复测 `0x2222CC` |
| [**ADR-0106**](0106-amd-resident-ack-snapshot-release-gate.md) | AMD Resident ACK 快照与 DROPCTL 释放门禁 | AMD SVM / Resident 交接 / 生命周期稳定性 | **已采纳** | 保存迁移成功时的 `ack/vcpu_count/ghv/vcpus` 快照；最终释放前重新 Ping 并校验身份一致后恢复 ACK | 禁止按固定 vCPU 数量放行；Intel 路径不使用快照；隐藏验证、旧映像卸载或隔离及 Hypervisor 活跃状态仍必须全部通过 |
| [**ADR-0107**](0107-amd-npt-hide-pt-capacity-and-mmio-gp.md) | AMD NPT 隐藏页表容量与高地址 MMIO #GP 修复 | AMD SVM / NPT / NVIDIA MMIO / BugCheck 0x3B | **已采纳** | 每个 vCPU 的 NPT PT 页池由 `0x400` 扩展到 `0x1000`；容量失败递增诊断计数并 fail-closed | 禁止 VM-exit 动态分配分页内存；高地址 MMIO 不得通过 Host 512GiB 线性窗口读取；必须同批重建并复测 `DdiEscape` 路径 |
| [**ADR-0108**](0108-bootstrap-reload-adopts-resident-payload-tracking.md) | Bootstrap 重载接管 ResidentPayload 跟踪记录 | Bootstrap / PoolManager / ResidentPayload / 卸载 | **已采纳** | 重载恢复 `payloadBase/payloadSize` 后幂等登记当前 PoolManager ActiveList；标记 quarantine-only，保证完整卸载可摘除记录 | 不得让新 Bootstrap 实例直接释放旧 Payload 映像；仍需保持 Lookaside quarantine，HV 停止后再处置 arena |
| [**ADR-0109**](0109-transport-and-rpc-failure-path-exception-reporting.md) | 传输层与 RPC 协议全失败路径异常上报闭环规范 | 跨环/跨机网络通信 / 可观测性 / 异常治理 | **已采纳** | ExceptionReporter 暴露纯 C 导出桥接；TransportManager 错误记录自动直连上报；wsk_server/usb_server/RpcDispatcher/DrvSecurity 全链路补齐失败分支上报 | 严格遵循 s_DedupTable 5秒哈希防洪泛门禁；上报统一走 DelayedWorkQueue 工作项 PASSIVE_LEVEL 异步出网，绝不阻塞通信热路径 |
| [**ADR-0111**](0111-debug-only-vt-unload-reload-cli.md) | VT_DEBUG_RELOAD_MODE 专用卸载与重载命令 | Loader / VT 生命周期 / 调试配置 | **已采纳** | Debug 构建保留控制面并提供 `--unload`/`--reload`；完整 FullUnload 验证后才允许重载；生产构建保持一次性 handoff | 生产模式不得因缺少控制设备而误报 Resident VT 已停止；卸载证据不足时禁止继续加载；必须保持扩展栈、全核 ACK 和 WDF/UCXXRT 包装链 |
| [**ADR-0112**](0112-debug-control-retain-with-production-hide.md) | Debug 控制面保留与生产隐藏功能同开 | VT 隐藏 / Debug 生命周期 / EPT-NPT 双视图 | **已采纳** | `VT_DEBUG_RELOAD_MODE` 只由 `vt/common/vt_config.h` 手动设置，不绑定 Debug/Release；Debug 只保留控制设备；Payload/Machenike/Pool 隐藏和 `.text` 双视图保持开启；FullUnload 在 VT 仍活跃时解除隐藏，随后完成全核 stop ACK 与引用归零再释放；Debug 拒绝所有 DROPCTL 入口 | 隐藏状态下禁止直接释放映像或 Arena；必须保留控制入口直到 unhide、stop ACK 和引用归零全部通过；修改宏后必须四组件全量重建 |
| [**ADR-0113**](0113-exception-reporter-hardening-and-monitor-failure-telemetry.md) | ExceptionReporter 可靠性加固与全监控引擎失败/异常遥测闭环规范 | 异常上报 / 安全监控遥测 / TLS 握手 / 去重限流 | **已采纳** | 指纹哈希纳入 `extraMsg`；废除 10s 单条全局锁死改为 10s 8 条突发窗口；新增 8 槽早期暂存环并在 `SetApiUrl` 时自动冲刷；补齐 ManualMap `SetApiUrl`；封装 `SafeSnprintf` 防 `-1` 截断；修复 TLS 分片重复 Hash；全量补齐 `UsbMonitor`/`ApiMonitor`/`NetMonitor`/`WfpBypass`/`EtwMonitor`/`DriverCore` 失败与异常上报 | `Report` 同步路径严禁阻塞或发起网络 I/O；监控失败/异常上报必须配合原子单次门禁防洪泛；禁止直接信任 `_vsnprintf` 返回值推进缓冲区指针 |
| [**ADR-0114**](0114-maple-rx-payload-removal-and-nested-page-observation.md) | MapleRxPayload 映射链移除与 NPT/EPT 只读页事件观测统一 | VT 观测 / 生命周期 / 代码净化 | **已采纳** | 移除 SEC_IMAGE/RW 共享节、APC、GWLP_WNDPROC、目标进程扫描与写入；Machenike 工程与解决方案不再编译/依赖 Maple 映射链；AMD NPT 与 Intel EPT 统一记录固定大小、无阻塞、可选 Arm 的只读事件环 | VM-Exit 快路径只记录事件，不做分页遍历、阻塞或协议解析；事件环默认关闭；不宣称页事件等同封包边界；未提供第三方目标注入、改写或重放路径 |
| [**ADR-0115**](0115-notepad-npt-debug-test.md) | Machenike Notepad NPT/EPT 双视图调试用例 | VT 调试 / NPT-EPT / 进程页钩子 | **已采纳** | 独立宏默认关闭；动态定位 notepad.exe，选择可读非执行 `.rdata`/`.data` 页；EH flags=3 执行原页、读取零页；AMD 走 NPT、Intel 走 EPT；卸载先移除钩子再释放进程引用 | 不扫描或写入目标代码；Notepad、VT、PE 节表任一条件失败即退出；不与 Debug/Release 绑定；不接入生产隐藏链 |
| [**ADR-0116**](0116-remove-legacy-vmcall-hook-abi.md) | 删除旧 VMCALL Hook Hypercall 接口 | VTCall / Hypercall ABI / 代码净化 | **已采纳** | 移除旧 52-55 号 Add/Enable/Disable/Remove 接口；显式固定 `hypercall_eh_install=56` 保持后续 ABI 不变；统一使用 `Vh*` 接口 | Bootstrap、VtHypervisor、ResidentPayload 必须同步重建；禁止旧接口回退分派；旧请求按未知 Hypercall 处理 |
| [**ADR-0133**](0133-notepad-wndproc-runtime-signature-resolution.md) | Notepad WndProc 运行时签名解析 | 调试 Hook / PE 节表 / 动态解析 | **已采纳** | 删除固定 WndProc RVA，在目标可执行节按入口与 `WM_COMMAND` 参数序列唯一匹配并返回运行时 VA，随后执行 HDE64 指令边界校验 | 读取失败、无匹配或多匹配必须失败关闭；仅用于 Notepad 调试用例，不接入生产隐藏链 |
| [**ADR-0138**](0138-hv-call-fake-stack-hardening.md) | hv::Call/CallK 伪造堆栈跨页与返回值安全加固 | VTCall / Guest 栈 / BugCheck 0x50 / ABI 稳定性 | **已采纳** | 保留伪造堆栈，按页读写 Guest 栈；参数类型安全打包；校验 VPID、目标 RIP 与返回桩；float 从 XMM0 恢复 | 严禁把单页 gva2hva 当作 0x400 字节连续缓冲；Guest 栈读写失败不得切换 RIP/RSP；VM-exit 高频路径不得递归调用 CallK 日志 |
| [**ADR-0139**](0139-hv-call-api-naming-integration.md) | hv::CallUser/hv::CallKernel 用户态与内核态调用 API 重命名 | VTCall / API 契约 / 项目集成 | **已采纳** | `CallUser` 明确用户态返回桩，`CallKernel` 明确内核态返回桩；同步更新定义、业务调用点与 VM-exit 注释 | 禁止恢复 `Call`/`CallK` 旧别名；`CallUser` 与 `CallKernel` 不得交换返回桩；`Call2/Call3/Call4` 保持历史接口 |
| [**ADR-0140**](0140-machenike-call-interface.md) | Machenike CallUser/CallKernel 接口接入 ResidentPayload | VTCall / ResidentPayload / 跨环 ABI | **已采纳** | `VtEngine::CallUser`/`CallKernel` 通过 `VT_HC_DBG_DISPATCH` 的独立子命令接入保留伪造 Guest 堆栈的 PMO 调用链；请求/响应固定宽度、8 字节对齐、最多 12 个参数 | 用户态与内核态返回桩严格分离；目标地址必须匹配调用模式；不得恢复 `Call`/`CallK` 旧别名；跨 VCPU 返回不得提前释放 Host Stack 槽位 |
| [**ADR-0141**](0141-r3-plan1-native-call-gadget.md) | R3 Shellcode 方案1真实 call-reg Gadget 调用链 | Shellcode / x64 ABI / 调用链稳定性 | **已采纳** | 初始化期在可执行节内扫描 `FF D0 48 83 C4 28 C3` 与 `FF 23`；原生栈保存上下文；四参数桥接后使用合法模块 `call rax; add rsp,28h; ret` 返回 | 仅限四个寄存器参数；扫描必须受 PE 映像边界约束；未找到 Gadget 对必须失败；禁止堆栈切换、跨进程写入及在目标函数返回前释放上下文 |
| [**ADR-0142**](0142-runtime-slot-failure-rollback.md) | RuntimeSlot 初始化失败的驱动侧轮询与 Hook 回滚 | Shellcode / 驱动生命周期 / Hook 恢复 | **已采纳** | 既有 PASSIVE_LEVEL 工作项读取 `dataBase + 0x10`；`state == 3` 复用统一清理路径，恢复原始入口、移除视图、释放目标页并解除进程引用 | 读取失败不等同于 state=3；固定布局为 `value/input/state = 0x00/0x08/0x10`；不新增线程、不在 VM-Exit 快路径清理、不删除无关 Hook |
| [**ADR-0143**](0143-generic-maintenance-work-item-and-vt-polling.md) | 通用维护工作项与 Notepad RuntimeSlot 轮询解耦 | 驱动调度 / PASSIVE_LEVEL 维护 / Hook 生命周期 | **已采纳** | 独立定时器/DPC/系统工作项承载 `RunGenericMaintenanceTasks`；启动后立即投递一次初始工作项，随后按 2 秒周期轮询；`PollNotepadShellcodeState` 与 ACE 扫描解耦；不新增 `PsCreateSystemThread`；正确忽略 `KeSetTimerEx` 的旧信号状态返回值 | DPC 仅投递；卸载先停机、取消定时器、建立 DPC 屏障并排空工作项；维护任务输出进入/完成/跳过原因；禁止在 DPC/VM-Exit 快路径清理 Hook；不得把 `KeSetTimerEx` 的 BOOLEAN 当 NTSTATUS |
| [**ADR-0148**](0148-debug-shellcode-plan-switch-and-deep-unwind.md) | DebugShellcode 三方案编译开关与方案3深层栈嫁接 | Shellcode / 栈伪造 / 跨环契约 | **已采纳** | `Core/StackSpoofConfig.h` 统一选择方案 1/2/3；方案3在 `X1` 入口保存 `OriginalRsp` 并切换至数据页尾部私有栈，调用外部 R3 函数前恢复原生栈锚点并结合 `.pdata` 静态栈帧补偿；方案2校验 `VT_SHELLCODE_PLAN2_GHOST_RET_RVA` 前置 `E8`/`FF 15` 并安装 `EXEC_SHADOW_READ_ORIGINAL` 双视图；当前 notepad.exe 19041.5794 使用 image RVA `0x28D3`（`.text+0x18D3`），换版本必须重新 CE 校验 | `RuntimeSlot::state` 固定保持 `0x10`；方案2未配置或未安装 `GhostRetVa` 时严禁静默回退方案1；私有栈严禁写入 `.text` |
| [**ADR-0149**](0149-notepad-runtime-slot-lifetime-lease.md) | Notepad RuntimeSlot 轮询与清理生命周期原子租约 | 系统崩溃根治 / UAF 防御 / 跨环契约 | **已采纳** | 引入 `s_NotepadShellcodeReaders` 原子租约；轮询读取前加租约，清理先置状态为 3 并 Drain 排空活动读者后再注销视图与释放物理页；修正方案3 `JmpFrameSize` 结构偏移至 `+0x48` | 严禁在工作项仍在读取目标进程用户空间时释放物理页；持有 EPROCESS 引用不保证用户地址空间未被释放 |
| [**ADR-0150**](0150-plan1-native-fixup-stack-restoration.md) | 方案1兼容原生栈与方案3条件化栈恢复规范 | Shellcode / 栈稳定性 / 方案兼容 | **已采纳** | `X1` 仅在 `SpoofPlan == 3` 时记录原生栈；`SpoofNativeFixup` 仅在 `OriginalRsp` 非零时恢复私有栈，方案1无条件保留原生栈返回行为 | 严禁方案3私有栈恢复逻辑侵入方案1的原生调用链 |
| [**ADR-0151**](0151-plan1-slot-placeholder-fault.md) | 移除 X1 首部未补丁占位地址解引用根除用户态崩溃 | Shellcode / 补丁器契约 / 异常根治 | **已采纳** | 彻底删除 `X1` 入口处未被 `49 BB` 扫描器替换的 `mov rax, 1122334455667788h` 裸解引用；全链路统一基于补丁后的 `r11` 派生；方案3通过保存栈槽基址推导入口栈 | 严禁在未经运行时动态打桩的裸指令中使用 64 位占位魔数解引用 |
| [**ADR-0152**](0152-plan2-ghost-deep-stack-bridge.md) | 方案2幽灵返回点 .pdata 栈帧补偿与深度栈伪造桥接 | 硬件虚拟化 / 幽灵返回点 / 深度栈回溯 | **已采纳** | 驱动端通过 `IMAGE_DIRECTORY_ENTRY_EXCEPTION` 动态解算 `GhostRetVa` 对应函数的 `UNWIND_INFO` 栈帧大小 `GhostFrameSize`；`SpoofCallGhostDeepAsm` 结合 `OriginalRsp` 压栈补偿深度栈展开；返回经影子执行页 `FF 23` 安全返回 | 严禁在未解析 .pdata 帧大小时盲目调用深度伪造栈；`GhostRetVa` 必须处于合法模块只读代码段冷分支 |
| [**ADR-0153**](0153-notepad-pe-prefault-safe-copy.md) | Notepad PE 头与节表跨进程安全预取与退出状态重试门禁 | 内核内存读写 / 跨进程预取 / 蓝屏根治 | **已采纳** | 彻底废除手工映射代码直接解引用目标用户 VA 预取页；改为动态解析 `MmCopyVirtualMemory` 单字节跨进程探测；前置 `PsGetProcessExitStatus == STATUS_PENDING` 强校验；租约获取失败由维护工作项自然重试 | 严禁在手工映射代码中以裸指针解引用用户空间地址；严禁对已退出或正在退出的进程执行任何内存映射与钩子操作 |
| [**ADR-0154**](0154-usb-readpipe-1024b-alignment-and-stall-recovery.md) | USB 残片续读 1024B 对齐恢复、xHCI 端点 Stall 自愈与连续错误重连闭环 | 跨机/跨环 USB 通信 / 稳定性根治 / 异常自愈 | **已采纳** | 残片续读长度恢复 `& ~0x3FFU` (1024B) 对齐根除 Babble (`0xC0000001`)；非超时错误立即执行 `ResetPipe + FlushPipe` 清除 xHCI Halted 状态；连续 16 次失败降级转入热插拔重连；直连透传 `g_UsbHubLastUsbdStatus` | 严禁在 USB 3.0 Bulk IN 管道传入非 1024B 对齐长度；裸 URB 报错后必须调用 `ResetPipe` 恢复端点环 |
| [**ADR-0160**](0160-native-deep-unwind-frame-alignment.md) | 方案1深层 Native Gadget 的 8 字节帧对齐修复 | Shellcode / x64 ABI / 栈稳定性 | **已采纳** | Native 深层门禁接受 `.pdata` 帧低位 `0/8`；帧低位 `0` 额外补偿 8 字节，帧低位 `8` 不重复补偿；保持真实 `JmpFrameSize` 与 RuntimeSlot ABI | `OriginalRsp % 16` 必须为 8；帧低位仅允许 0/8；禁止删除对齐校验或篡改真实 `.pdata` 帧值 |
| [**ADR-0161**](0161-direct-function-pointer-invoke-macro.md) | 堆栈伪造调用宏直接接收目标函数指针 | Shellcode / 调用宏 / x64 ABI | **已采纳** | `VT_SHELLCODE_INVOKE_4` 在同一调用表达式写入 `TargetFunc (+0x28)` 并按两个现有开关选择 Native/Ghost 入口；不新增汇编透传层 | 仅支持当前四参数 ABI；目标指针必须先校验；禁止将函数指针作为第五个栈参数；Ghost 不得回退 Native |
| [**ADR-0162**](0162-spoofcall-macro-name.md) | 统一堆栈伪造一键调用宏命名为 `SpoofCall` | Shellcode / 调用宏 / API 命名 | **已采纳** | 公开宏统一为 `SpoofCall(context, target, arg0, arg1, arg2, arg3)`，内部选择器为 `SpoofCallSelected4`；保持 TargetFunc 与汇编 ABI 不变 | 固定四参数 ABI；不保留旧宏别名；目标指针需先校验；不得新增变参透传 |
| [**ADR-0163**](0163-generic-spoofcall-template.md) | `SpoofCall` 改为四参数通用类型模板 | Shellcode / C++ 模板 / 跨 ABI | **已采纳** | 保留三个汇编原始入口，C++ 模板负责目标地址、指针/整数/枚举参数打包、Native/Ghost/Deep 选择和标量/指针/void 返回还原；第 4 参数槽改读完整 64 位 | 仅支持四参数标量/指针调用；不支持浮点、聚合体、变参或第 5+ 参数；不改变 RuntimeSlot 与深层栈布局 |
| [**ADR-0175**](0175-shellcode-private-stack-copy-length-fix.md) | X1/X2 私有栈保存区复制长度修复 | Shellcode / 私有栈 / 用户态稳定性 | **部分被替代** | `HOOK_CPU_CONTEXT` 本体仍为 `0x30` 个 QWORD（`0x180` 字节）；完整 Deep 入口复制由 ADR-0177 扩展为 `0x31` 个 QWORD，额外包含原始返回地址槽 | 禁止使用 `0x60` 个 QWORD；`0x30` 不能作为完整入口帧；汇编改动后必须重新生成嵌入镜像、构建并签名驱动 |
| [**ADR-0176**](0176-native-deep-pivot-entry-alignment.md) | Native Deep 目标入口栈对齐修复 | Shellcode / x64 ABI / 崩溃根治 | **已采纳** | Native 与 Native Frame Deep Pivot 均直接跳过当前栈专用的 `sub rsp, 8`；仅当前栈路径保留相位补偿，使目标入口 `RSP % 16 == 8` 并保持 `.pdata` 帧回接 `OriginalRsp` | 禁止在 Native Deep 或 Native Frame Deep 路径重复增加 8 字节；`OriginalRsp % 16` 必须为 8，`JmpFrameSize` 低位仅允许 0/8；修改后必须重嵌入、重建并签名 |
| [**ADR-0177**](0177-private-stack-return-slot-copy-fix.md) | Deep 私有栈复制补齐入口原始返回地址槽 | Shellcode / 私有栈 / 用户态崩溃根治 | **已采纳** | X1、X2 两个私有栈方向及回写循环统一复制 `0x31` 个 QWORD；前 `0x30` 个为 `HOOK_CPU_CONTEXT`，第 `0x31` 个为入口原始返回地址 | `0x30` 会使私有栈顶返回槽为零并跳转 `RIP=0`；禁止恢复 `0x60`；修改后必须重嵌入、重建、签名并完成回滚哈希校验 |


| [**ADR-0155**](0155-wsk-listen-socket-system-process-context-isolation.md) | WSK 监听套接字创建下沉至 System 线程消除宿主进程 PID 归属暴露 | 网络隐蔽性 / WSK 架构 / 进程归属隔离 | **已采纳** | 将 `WskRegister`、`WskCaptureProviderNPI`、`WskSyncSocket` 与 `WskSyncBind` 从 R3 IOCTL 线程全量下沉至 `PsCreateSystemThread` 创建的常驻系统线程执行，通过 `InitEvent` 同步返回绑定状态 | 严禁在 R3 `DeviceIoControl` 线程上下文中直接调用 `WskSocket`/`WskBind`，防止 `tcpip.sys` 记录 Loader PID 并阻塞进程退出 |
| [**ADR-0156**](0156-ace-module-delta-time-dwm-and-vt-monitoring.md) | ???????? (Delta Time)?DWM ??????? VT ???????? | ?????? / DWM ????? / ?? VT ?? | **???** | 2s ????? `DeltaForceClient-Win64-Shipping.exe` ????? `g_GameProcessStartTime`??????????????? `[dt=%llu??%02u?%02u?]`??? `CheckHardwareVtState` ? `CheckDwmAndGraphicsHooks` ?????? R0 `dxgkrnl.sys` ? R3 `dwm.exe` 5 ????? | ?? `dwm.exe` ?? `KeStackAttachProcess` ????????????????? + `MmCopyVirtualMemory`?`.text` ??????? `off += 16` ????? `0xE9`????? `.pdata` (`BeginAddress`) ??????????????????????? `[dt=` ?? |
| [**ADR-0183**](ADR-0183-direct-miniport-filter-chain-bypass.md) | Direct Miniport 直连与 NDIS 底层指示槽位接管 | 跨机以太网通信 / 过滤器旁路 / 隐蔽传输 | **已采纳** | 通过 `_NDIS_COMMON_OPEN_BLOCK->MiniportHandle` 直调 Miniport `SendNetBufferListsHandler`；接管 `Next` 与 `TopIndicateNetBufferListsHandler` 截留签名帧；上行透传走 `NoFilter` 实现过滤器全链失明 | 严禁回退 `NdisSendNetBufferLists`；严禁物理摘除 `_NDIS_FILTER_BLOCK` 链表；直连不可用立即判死并交由 R3 卸载服务 |
| [**ADR-0184**](ADR-0184-ndis-networksetup2-dynamic-binding-and-unload-safety.md) | Win10/11 NDIS NetworkSetup2 动态协议绑定、后台引擎延迟启动与失败卸载安全闭环 | 跨机以太网通信 / NDIS 协议绑定 / 驱动生命周期 | **已采纳** | 唯一使用服务名 `i225v`；置位 `ProtChars.Flags = 0x20000000` 触发 `ndisReEnumerateRefreshBindings`；瞬时向 `NetworkSetup2\Interfaces\{GUID}\Kernel\ProtocolList` 追加 `i225v` 并在 `NdisReEnumerateProtocolBindings` 后立即无痕还原；后台引擎延后至传输激活成功启动；`DispatchCreate` 失败保留设备与符号链接 | 严禁使用 `LLTDIO`/`RSPNDR`/`NDISUIO` 协议名抢占；严禁将 `MK_LINKAGE_BACKUP` (~13KB) 置于内核栈；严禁在 `DispatchCreate` 失败路径删除设备或符号链接 |
| [**ADR-0182**](0182-usb-cross-driver-dedup-and-report-category-enrichment.md) | USB 跨驱动/跨例程威胁级去重闭环与异常上报类型正文字段补齐规范 | 异常监控 / USB 监控 / 告警去重 / 协议契约 | **已采纳** | 引入 `s_ReportedUsbAttachedGlobal` 解决 USB 栈分层挂钩导致 CCGP/HUB3/XHCI 逐个刷屏；构建 16 槽已报 Handler 地址池消灭跨检测项重复告警；单轮 10 秒巡检单告警限频；`plainData` 正文字段显式追加 `🔔 上报类型：%s\r\n`，HTTP POST 表单追加 `&category=%s` | 缓存池必须为固定大小静态结构，严禁在热路径动态大池分配；修改必须通过 `convert_bom.py` 维持 UTF-8 BOM 编码 |
| [**ADR-0185**](0185-transport-layer-eth-usb-wsk-performance-overhaul.md) | 传输层全模式（ETH / USB / TCP-WSK）微架构性能优化闭环 | ETH Direct Miniport / USB 全双工预挂接 / WSK 自旋与展开 / 性能优化 | **已采纳** | ETH 扩 `0x110000` 100% DirectOut、1024 槽常驻 NBL 零分配、2 槽 Ping-Pong 接收与 RDTSC 有界自旋；USB 升级双槽异步预挂接读、独立残片拼接缓冲、URB 模板复用与 `IO_NETWORK_INCREMENT`；WSK 升级 `IO_NETWORK_INCREMENT`、活跃窗口 20µs 短自旋、4 路纯整数 XOR 与 `LOW_REALTIME_PRIORITY` | 严守 Zero IAT（`Imports: []`）；USB 静态 MDL 恒从偏移 0 提交（ADR-0020）；WSK 完成例程先 `KeSetEvent` 后置 `Completed` 防栈 UAF；USB 异常/退出必须先 `UsbHub_CancelReadSlots` 排空 |
| [**ADR-0186**](0186-ollvm-string-obfus-phi-empty-category-fix.md) | 根除 OLLVM/Goron `--string-obfus` 合并 PHI 节点漏解密导致上报标题与类型为空 | OLLVM 负向知识 / 异常上报 / 字符串混淆 | **已采纳** | 合并 `GetReportCategoryTitle/Name/Tag` 为 `ResolveReportCategory` 在分支内就地 `SafeStrncpy` 规避 PHI 漏解密；将 `🔔 上报类型` 上移至分隔线上方 | 启用 `--string-obfus` 的编译单元严禁多分支 `if/else` 返回字符串字面量经 PHI 合并；须经 `ReleaseLLVM` 反汇编核验 `goron_decrypt_string` |
| [**ADR-0187**](ADR-0187-nondma-ecdsa-lease-and-zero-iat-crypto.md) | 非 DMA 模式主机驱动 ECDSA-P256 租约票据校验与纯 C 零 IAT 密码原语 | 非 DMA 安全 / 租约门禁 / 零 IAT 密码 | **已采纳** | 新增 `Utils::Sha256` 与 NIST P-256 `Utils::VerifyServerEcdsaP256`；`ApplyBootConfigAndStart` 校验 `Version==2`、时长、Unix 时间窗与 `CardKeyHash` 绑定后注入 `SessionDrvKey`；`ValidateToken` 基于 `KeQueryInterruptTime()` 强制执行租约有效期 | 严禁新增 `cng.lib`/`ksecdd.lib` 等 IAT 导入；租约过期判定严禁使用 `KeQuerySystemTime`；严禁跳过卡密绑定或修改 `DRV_BOOT_CONFIG` 基础头部 |
| [**ADR-0188**](ADR-0188-ecdsa-jacobian-projective-optimization.md) | 内核 ECDSA-P256 验签 Jacobian 射影坐标优化 | 性能优化 / 零 IAT 密码 | **已采纳** | 将 `Utils::VerifyServerEcdsaP256` 升级为 Jacobian 射影坐标（`EcDoubleJac`/`EcAddJac`/`EcMulJac`），仅末尾单次 `ModInv`；移除未使用的 `P256_PUB_X`/`P256_PUB_Y` | 保持零 IAT 约束，不引入 `cng.lib`/`ksecdd.lib` |
| [**ADR-0194**](0194-cloud-compute-lease-microvm-and-encrypted-offsets.md) | 三层抗 Dump 云端函数计算、MicroVM 动态字节码与全量内存加密偏移表架构 | 抗 Dump / 云端计算 / MicroVM / 加密偏移 | **已采纳** | 内核盲签 300s 短期租约 (`0x100E`~`0x1010` + Epoch 单调检查)；`VerifyUtils` MicroVM 与 `/api/compute/eval`；`DeltaForceVMMInterface` 双缓冲 `EncOff<FieldId>` 零明文表；`ENABLE_AUTH` 开关（`MapleStory` 设为 `0`）；`keySaleSystem` 数据库化与辅助设置管理界面 | 严禁修改 `Decrypt.cpp`；严禁偏移分阶段懒加载；热路径禁 Ultra VMP；VMP 标记单进单出无嵌套 |


---

## 二、 架构演进路线与替代关系

```mermaid

graph TD
    A["ADR-0002 (方案3: ExAllocatePool + Ghost Pool 源PTE清零解绑)"] --"存在 PoolBigPageTable 登记与 MmPfnDatabase 孤儿页暴露"--> B["ADR-0006 (全面废弃 Pool 申请，切换为 MmAllocatePagesForMdl 游离物理页)"]
    B --"用户态循环发 IOCTL 改写 PTE 触发 ZwMapViewOfSection 被 ACE 捕获"--> N["ADR-0015 (分支 2B: 内核原语改写 PTE + CR3 原生直读 rep movsb 直拷，消灭全部物理写)"]
    C["ADR-0001 (移除 PhysicalMemory 句柄，切入 System PTE)"] --"高频读写无缓存导致性能劣化100倍"--> D["ADR-0004 (64 槽 Direct-Mapped 驻留窗口 PTE 缓存)"]
    D --"提供纳秒级物理内存读写底座"--> E["ADR-0007 (LeechCore RPC 服务端协议 1:1 严格对齐与紧密打包)"]
    F["历史方案: KUSER_SHARED_DATA 0x800 Canary 写入"] --"触发 PatchGuard 0x109 (Arg3=0xfffff78000000720) 蓝屏"--> G["ADR-0008 (纯游离物理页 GUID 签名探测，仅限手动映射生效)"]
    E --"单TCP连接多线程串行化延时"--> H["ADR-0009 (方案A: 0系统线程流水线批处理与合并冲刷)"]
    H --"将优化成果泛化同步至所有传输栈"--> I["ADR-0010 (UDP/USB 零锁句柄直通、1MB DirectOut、常驻分片MDL)"]
    H --"256页(1MB)溢槽雪崩与大池争用"--> U["ADR-0021 (TCP 传输层槽位扩容至0x110000与散列读加速)"]
    U --"半开连接死锁与退出时序隐患"--> Z1["ADR-0022 (TCP 半开死锁根除与优雅退出闭环)"]
    Z1 --"FastRecvBuf尾部枯竭、分片动态IRP风暴与nng.lib串行瓶颈"--> Z2["ADR-0028 (原生WinSock2 64槽组提交、WSK滑动窗口前置归一化与常驻IRP超时重用)"]
    H --"客户端断线重连触发双向链表断裂崩溃"--> J["ADR-0011 (零链表架构、常驻单通信线程、消灭0x139蓝屏)"]
    J --"PVOID弱类型传递导致Socket被hLC踩踏误入IoDeleteDevice"--> K["ADR-0012 (传输上下文强类型化、IRP StackSize=4、消灭0xA蓝屏)"]
    K --"直通缓存绕过保活刷新触发后台看门狗30秒误杀hLC导致UAF"--> L["ADR-0013 (废除后台看门狗线程、槽位+签名双重强校验、消灭0x1E蓝屏)"]
    I --"USB 小包 8 线程停等延迟高达 2045ms"--> M["ADR-0014 (USB Flat-Combining 组提交 + 多帧流水线收割，消灭停等气泡提速10倍)"]
    M --"单锁串行与2.46包碎裂瓶颈"--> T["ADR-0020 (USB 全双工读写双锁流水线、单趟自适应微聚拢与静态MDL物理偏移修复)"]
    T --"直通大包吞包与512字节边界xHCI挂起"--> X["ADR-0026 (USB 单轨组提交流水线、ZLP-Avoidance 尾标与消灭假死)"]
    I --"UDP 协议断层导致大包100%失败与ABA串包"--> V["ADR-0023 (UDP 切片重组器与防串包闭环)"]
    V --"多线程停等延迟受限于单个网络RTT"--> W["ADR-0024 (UDP 64槽位组提交与MTU安全聚合发车)"]
    N --"双模分发与擦除PE头"--> P["ADR-0016 (跨机双模驱动分发与 NEAC 级 INIT 节区擦除)"]
    P --"系统级伪装闭环与内外特征脱节消除"--> Q["ADR-0017 (驱动体系化伪装 mswsk 与原生 WSK 符号链接契约)"]
    P --"通信线程硬编码盲删误报且无法命中随机命名"--> R["ADR-0018 (宿主自路径透传与驱动入口系统工作项精准粉碎)"]
    R --"调试模式下防止反复粉碎 Loader 与免鉴权测试"--> S["ADR-0019 (驱动 NoAuth 免认证与免删 Loader 调试开关)"]
    S --"两阶段打开与后续IOCTL交互繁琐暴露"--> Y["ADR-0027 (CreateFile 复合透传 Token 与参数载荷，消除后续全部 IOCTL)"]
    Y --"长Hex路径被MiniFilter捕获与内存明文残留"--> Z3["ADR-0029 (用户态内存锚点加密直读、动态Tag派生与Hex路径彻底淘汰)"]
    Z4 --"静态跳过入口鉴权时需内核多重深度防御兜底"--> Z5["ADR-0032 (内核深度防御四重门禁: 代码自完整性/数学不变量/DR0-DR7硬件断点/心跳保活)"]
    Z5 --"全工程全局开启OLLVM导致热路径函数膨胀118KB与动态下调栈指针击穿栈底"--> Z6["ADR-0037 (精细化分级混淆架构、反作弊与热路径原生豁免、彻底根除0x7F双重错误蓝屏)"]
```

---

## 三、 系统级核心负向知识速查 (Negative Knowledge)

在驱动与加载器开发中，以下为经全量推演与踩坑总结的**绝对禁忌操作**：

1. **蓝屏 BugCheck `0x109` (CRITICAL_STRUCTURE_CORRUPTION)**：
   - 严禁试图物理修改 `nt!MmPfnDatabase` 中的 `_MMPFN` 结构体来伪造页表归属；PatchGuard 会周期性做 DPC 校验。
   - **严禁向 `KUSER_SHARED_DATA`（`0xFFFFF78000000000`）写入任何数据**：现代 Windows 10/11 的 PatchGuard 会对整页 `_KUSER_SHARED_DATA` 进行加密哈希校验；在 `0x800` 等空闲偏移写入会导致运行约 20 分钟后触发 `0x109` 蓝屏（Arg3=0xfffff78000000720），必须采用 ADR-0008 游离物理页方案。
2. **蓝屏 BugCheck `0x1E` / `0x4E` (PFN_LIST_CORRUPT) / `0xBE` (ATTEMPTED_WRITE_TO_READONLY_MEMORY)**：
   - 现代 Windows 10/11 开启 HVCI 场景下，严禁通过修改 `CR0.WP` 强写只读内存；
   - 写入内核页前必须通过物理页表设置 `PTE.RW = 1`，并在写入后及时还原。
3. **蓝屏 BugCheck `0xFC` (ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY)**：
   - 代码执行落点所在的 PTE 必须物理清除最高位 `PTE.NX`（置 0）；
   - 挂接探针前必须使用 `ScopedThreadAffinity` 锁定单核，防止核间调度导致多核 TLB 视图不同步。
4. **蓝屏 BugCheck `0xD1` (DRIVER_IRQL_NOT_LESS_OR_EQUAL)**：
   - 严禁将函数的局部栈变量用作异步 IRP 完成例程的上下文参数（`IoSetCompletionRoutine` 中的 `Context`）；
5. **蓝屏 BugCheck `0x50` (PAGE_FAULT_IN_NONPAGED_AREA - Read/Write Fault)**：
   - **内核态 SEH（`__try / __except`）严禁用于防御系统空间（`VA >= 0xFFFF800000000000`）未映射页解引用**：
     * Windows 内存管理器（`nt!MiSystemFault`）设计公理：内核态 `__try / __except` 仅能防御用户空间地址缺页或已映射分页池换出缺页。对未映射的内核系统空间地址的访问属于系统级不可逆硬件故障，内核直接触发 `KeBugCheckEx(0x50)` 蓝屏停机，绝不会向驱动分发 SEH 异常；
     * **符号扩展伪指针与边界漏洞**：数组扫描时若仅使用 `> 0xFFFF800000000000ULL` 过滤指针，会将 32 位句柄/魔数符号扩展形成的非法地址（如 `0xFFFFFFFF00000001`）误判为有效内核指针；
     * **正确防范与规避准则 (ADR-0046)**：解引用任何未知的系统空间内部/DKOM 指针前，必须严格判定 `(ULONG_PTR)ptr > 0xFFFF800000000000ULL && (ULONG_PTR)ptr < 0xFFFFFF0000000000ULL`，且解引用前必须强制经 `MmIsAddressValid(ptr)` 探针校验通过，严禁盲目裸解引用。
   - **严禁在内核 Shellcode 中依赖硬编码栈偏移（如 `mov rcx, [rsp + 0xC0]`）企图自完成 IRP (Self-Complete IRP)**：
     * Windows x64 ABI 中，IRP 指针在寄存器 `rdx` 中传递；宿主白驱动或不同的编译器优化下，绝不会保证将 `rdx` 稳定溢出存入栈帧特定偏移槽位；
     * 脆弱的栈偏移常会读取到调用方（如 `nt!IofCallDriver+0x55`）留在栈上的返回地址。此时若盲写 `mov dword ptr [rcx+30h], 0`，等同于尝试修改 `ntoskrnl.exe` 只读代码段，立即引发硬件 MMU 保护违例（BugCheck `0x50`，Arg2=`0x03`）；
     * **正确防范与规避准则**：探针 Shellcode（`scAllocMdlProbe`）与加载 Shellcode（`scDirectExec`）必须严格遵循**跳回宿主现场（`hookReturnVA = site.kernVA + 5`）**，恢复所有寄存器并将执行结果状态码放入 `ebx`，由宿主原有的 WHQL 认证派遣流程自然提交并完成 IRP，严禁由外部 Shellcode 强行猜测宿主私有栈帧。
6. **蓝屏 BugCheck `0x3B` (SYSTEM_SERVICE_EXCEPTION - 0xC0000005 NULL Pointer Dereference)**：
   - **宿主白驱动（如 `Machenike.sys`）default 分支漏恢复设备扩展指针 `rdi` 陷阱**：
     * 宿主派遣函数的 IRP 完成清理例程通常依赖寄存器（如 `rdi`）持有 `DeviceExtension`，并通过 `[rdi + 0x40]` 调用宿主缓存的 `IofCompleteRequest` 函数指针；
     * 宿主白驱动在常规分支跳入 cleanup 前均有 `mov rdi, [rsp + 0x38]` 重载操作，但在未支持的未知 IOCTL `switch default` 分支处往往缺少此重载，导致 `rdi = 0` 进入清理流程时触发 `mov r8, [rdi+40h]` 空指针访问违例；
     * **防御修复准则**：在 Shellcode 跳回宿主 `site.kernVA + 5` 前，必须显式替宿主执行 `mov rdi, [rsp + 0x38]`（宿主栈上备份的 `DeviceExtension`，而 `[rsp + 0x50]` 在入口处被清零），保证宿主后续间接调用 `IofCompleteRequest` 时指针有效合法。
   - **内核 Shellcode 践踏 x64 非易失性寄存器（`rbp` / `ebp`）导致外层文件锁崩溃陷阱**：
     * x64 ABI 明确规定 `rbp` 属于非易失性寄存器（Callee-saved）；Windows 内热 I/O 管理器（`nt!IopSynchronousServiceTail`）在进入驱动派遣前，使用 `rbp` 寄存器长期持有 `FileObject` 指针；
     * Shellcode 严禁随手借用 `ebp` 作为临时状态码变量；一旦清零或覆写 `ebp`，驱动返回内核后 `IopReleaseFileObjectLock(FileObject)` 将获取到 `rcx = 0`，解引用 `[rbx + 0x74]` 必然引发崩溃；
   - **内核态清理栈上伪造对象时越界清零（Stack Smashing）导致寄存器全零与 IRP 崩溃陷阱**：
     * 手动映射执行 Shellcode（`scDirectExec`）通常在局部栈帧上伪造临时 `DRIVER_OBJECT`（`0x150` 字节）；核心驱动初始化完毕后若调用 `RtlZeroMemory(pDriverObj, 0x200)`，超出 `0x150` 字节边界的清零动作会直接向高地址栈帧越界践踏 136 字节；
     * 越界清零会直接将 Shellcode 压栈保护的 7 个非易失性寄存器（`r15..r12, rdi, rsi, rbx`）以及宿主白驱动栈上局部变量（`[rsp + 0x38]` 等）全量置零。Shellcode 平栈弹出后所有寄存器归零，跳回宿主执行 `mov [r15+30h], ebx` 时立即触发 `r15 = 0` 空指针崩溃（BugCheck `0x3B`，Arg2=`Machenike+0x17fc`）；
     * **防御修复准则**：对象擦除必须严格限制在 `sizeof(DRIVER_OBJECT)`（`0x150` 字节），严禁使用超出边界的硬编码尺寸（如 `0x200`）；同时 Shellcode 栈帧必须分配充足安全冗余（`sub rsp, 0x248`）形成纵深防御。
7. **蓝屏 BugCheck `0x1E` (KMODE_EXCEPTION_NOT_HANDLED - 0xC0000005 #GP) / x64 ABI 栈对齐与 SSE `movaps` 崩溃**：
   - **内核 Shellcode 调用 `DriverEntry` 违反 x64 ABI 16 字节栈对齐要求**：
     * Windows x64 ABI 明确规定：函数在发起 `CALL` 指令前，栈指针 `%rsp` 必须满足 16 字节对齐（`RSP % 16 == 0`）。进入被调用函数的第一条指令时，由于压入了 8 字节的返回地址，`RSP` 必然为 `0x...8`（`RSP % 16 == 8`）；
     * 宿主白驱动在 Hook 点处处于函数内部计算状态，其 `rsp_host` 严格以 16 字节对齐（`% 16 == 0`）；
     * `scDirectExec` 压入 7 个寄存器（56 字节，`56 % 16 == 8`），若紧接着使用 `sub rsp, 0x240`（576 字节，`576 % 16 == 0`），则总栈消耗为 632 字节（`632 % 16 == 8`）。此时在执行 `call rax`（调用 `DriverEntry`）前 `RSP % 16 == 8`，`call` 压栈后进入 `DriverEntry` 入口时 `RSP % 16 == 0`；
     * 这导致后续执行体所有函数的局部栈偏移全部错位 8 字节。当调用系统内部涉及 SSE 指令的内核例程（如 `nt!RtlpHpSegMgrCommit`、`nt!ExAllocatePoolWithTag` 中的 `movaps xmmword ptr [rbp-31h], xmm0`）时，目标内存地址以 8 结尾未对齐 16 字节，直接触发 CPU 硬件通用保护错误 `#GP`（BugCheck `0x1E`，参数1=`0xC0000005`，参数2=`nt!RtlpHpSegMgrCommit+0x14a`）；
     * **防御修复准则**：在保留 7 个压栈寄存器（56 字节）的前提下，局部栈帧分配量必须满足 `(56 + STACK_ALLOC) % 16 == 0`，即必须将 `sub/add rsp, 0x240` 调整为 **`sub/add rsp, 0x248`**（584 字节，`56 + 584 = 640 = 0x280`，严格为 16 的倍数），保证在 `call DriverEntry` 瞬间 `RSP % 16 == 0`，进入函数后 `RSP % 16 == 8`，彻底杜绝 SSE 指令 `#GP` 异常。
8. **反作弊检出靶点 (ACE / EAC / Vanguard)**：
   - **大池表**：任何大于 4KB 的 `ExAllocatePool*` 必然登记在 `nt!PoolBigPageTable` 中，不可作为隐蔽代码载体；
   - **系统线程创建**：严禁在内核态直接调用 `PsCreateSystemThread` 创建匿名工作线程池，会触发反作弊 `PsSetCreateThreadNotifyRoutine` 深度审计 StartAddress 归属；多线程并发吞吐必须通过 ADR-0009 流水线批处理与合并冲刷解决；
   - **PE 头篡改**：严禁篡改宿主白驱动的 DOS/NT 头部与 `.pdata` 异常表；必须采用 Leaf 纯叶子平栈退出；
   - **资源节**：严禁借用 `.rsrc` 节区（白驱动资源目录被文件完整性哈希严格校验）。
9. **蓝屏 BugCheck `0x139` (KERNEL_SECURITY_CHECK_FAILURE - Arg1=0x3 FAST_FAIL_CORRUPT_LIST_ENTRY)**：
   - **双向链表在断线重连竞态下的断裂与硬件断言崩溃**：
     * Windows 8 及以上内核中，执行 `InsertTailList` 或 `RemoveEntryList` 时内核内置硬件级完整性自检 `int 29h`（`FAST_FAIL_CORRUPT_LIST_ENTRY`）；
     * 在高频断线重连或多核调度场景下，若采用多线程各自在 worker 线程退出时解绑链表，极易因并发时序产生旧节点 `Blink->Flink != ListHead` 的悬挂自环断裂，瞬间引发系统不可拦截的 `0x139` 蓝屏；
     * **防御修复准则 (Zero-List 铁律)**：在以单一控制端为主的内核通道中，坚决废除 `LIST_ENTRY`、`ClientListLock` 与多客户端管理模型；切换为**单例预分配（5.2MB 一次性预分配）与常驻单系统线程（`WskServerThread` 串行 Accept/Session）架构**，从数据结构与数学层面上物理消灭 `BugCheck 0x139` 的所有触发路径。
10. **蓝屏 BugCheck `0xA` (IRQL_NOT_LESS_OR_EQUAL - Arg1=0x18, Arg2=0x2 DISPATCH_LEVEL)**：
    - **跨层接口 PVOID 弱类型强转导致相邻结构体首字段（Socket）被覆写踩踏**：
      * 严禁在内核模块间使用 `PVOID` 传递带有内部修改特权的通用上下文指针；
      * 若调用方传递父对象（`MK_WSK_CLIENT`），而被调用方无条件强转为子上下文（`MK_TRANSPORT_CONTEXT`）并执行赋值（`pTransCtx->Cached_hLC = hLC`），会直接将首字段 `Socket` 覆写为 `hLC`（`LC_CONTEXT*`）；
      * `WskSend` 读取篡改后的 `Socket->Dispatch`，实际读到了 `LC_CONTEXT` 偏移 0 的 `UserVar`，而 `UserVar` 偏移 `+0x30` 正好是 `IoDeleteDevice`，导致网络分发误入 `IoDeleteDevice`，并在 `DISPATCH_LEVEL` 解引用非法的 `DeviceObjectExtension` 触发不可挽回的 `0xA` 蓝屏；
      * **防御修复准则**：全面推行**强类型声明（`PMK_TRANSPORT_CONTEXT`）**，废除所有 `PVOID` 泛型上下文；嵌套结构体必须使用组合或联合体严格按成员取地址传递；分配 IRP 栈位置必须升级为 `StackSize >= 4`，杜绝任何栈下溢越界。
11. **蓝屏 BugCheck `0x1E` (KMODE_EXCEPTION_NOT_HANDLED - 0xC0000005 #GP at `LcReadScatter+0x1e`, Arg4=`0xFFFFFFFFFFFFFFFF`)**：
    - **直通缓存绕过保活时间戳更新，导致后台看门狗线程 30 秒后异步误杀 `hLC` 引发释放后重用 (UAF)**：
      * 若快路径直接返回 `pTransCtx->Cached_hLC` 而不更新全局表 `ClientList[i].qwLastTickCount64`，后台 `InactivityWatcherThread` 会在会话满 30 秒时误判客户端超时并调用 `LcClose(hLC)` 释放 `LC_CONTEXT`；
      * 释放后 `pTransCtx->Cached_hLC` 仍保留原地址（悬垂指针），单页读（`cMEMs == 1`）因未解引用 `hLC` 侥幸存活，一旦遇到多页散列读（`cMEMs > 1`）调用 `LcReadScatter` 读取已被内核复用的 `[rcx+0x398]`（非规范地址如 `0x402024548d48284f`）并执行 `call rax`，立即触发硬件 `#GP` 导致 `0x1E` 蓝屏；
12. **跨 URB 残片传输时误用静态常驻 MDL 导致底层 xHCI DMA 覆写残片内存踩踏**：
    - **DMA 忽略虚拟指针偏移陷阱**：
      * Windows USB 栈（USBPORT.SYS / USBHUB3.SYS / USBXHCI.SYS）在提交 URB 时，若 `TransferBufferMDL` 非空，底层 HCD DMA 控制器会直接根据 MDL 的物理页链（即虚拟基址为 0 的起始物理地址）执行内存搬运，完全忽略 `TransferBuffer`（即 `pBuf + cbRemain`）的虚拟指针偏移；
      * 在出现跨包/半包（`cbRemain > 0`）时，若仍传入常驻 `pFastRecvMdl`，底层 DMA 会将新到达的数据直接写入 `pFastRecvBuf` 头部（偏移 0），导致此前尚未拼接完成的 `cbRemain` 字节数据被严重冲毁覆写，引发协议报文错位断流甚至内存踩踏异常；
      * **防御修复准则**：当且仅当 `cbRemain == 0` 时才可使用常驻零分配 `pFastRecvMdl`；一旦 `cbRemain > 0`，必须安全降级回退到 `UsbServer_ReadPipe`（针对 `pFastRecvBuf + cbRemain` 动态构建带偏移的独立 MDL）；底层 `UsbHub_BulkReadFast` 内部必须增加 `pBuf != MmGetMdlVirtualAddress(pMdl)` 防御性断言自动回退，形成纵深防御闭环。
13. **退出清理时未决 IRP 与 Socket 关闭时序颠倒引发不可逆死锁；以及半开连接缺乏超时保护导致驱动通信线程永久假死**：
    - **时序与超时缺陷**：
      * 在网络通信驱动退出阶段，若先调用 Drain 等待异步发送槽位，而后才关闭 Socket，在对端断线/未发 ACK 场景下，未决 IRP 将无限期处于 `STATUS_PENDING`，导致 `KeWaitForSingleObject` 永久挂死；
      * 接收端在分包读取帧 Body 载荷与握手时，若调用无超时的接收原语，一旦客户端异常退出导致 TCP 半开（Half-Open），驱动服务端常驻线程将永久假死在接收循环中，无法处理后续任何新连接；
      * **防御修复准则**：退出时**必须先调用 `WskSyncCloseSocket` 强制协议栈取消未决 IRP，后调用 `WskDrainPendingSend`**；且 Drain 内部必须设置 5 秒超时与 `IoCancelIrp` 双重防死锁兜底；接收端在握手及所有分包接收阶段全面启用 10 秒超时（`WskSyncReceiveTimed`），超时后主动释放连接回到监听。
14. **无连接协议 (UDP) 切片传输中客户端严禁缺失重组协议**：
    - **协议断层隐患**：
      * 驱动端一旦在响应包超过安全 MTU（1400 字节）时使能 `MK_UDP_SLICE_HDR`（魔数 `'UDPS'`）切片协议，客户端必须按序列号与分片索引严格实现对等重组器；
      * 若客户端缺失重组器，会将首个分片头误读为常规 RPC 报文头部净荷长度，导致大包（包括单页 4KB 读取）100% 校验失败并不停重传，残留切片碎片彻底污染后续通信。
15. **UDP RPC 传输严禁使用随机 Nonce 回包**：
    - **无连接 ABA 串包缺陷**：
      * UDP 为离散无连接数据报，缺乏 TCP 连接状态机与序号确认；若驱动端使用随机 Nonce 回包，客户端在遭遇超时重传时，无法区分当前响应是最新重传的响应还是此前迟到的旧响应；
      * 驱动端必须严格原样回传请求 Nonce `qwReqNonce`；客户端接收时必须强制断言 `qwRspNonce == qwNonce`，主动丢弃所有迟到错包，彻底免疫 ABA 串包。
16. **驱动授权门禁单点依赖与通信层写死静态密钥导致入口被 Patch 即可通关**：
    - **单点守门人漏洞隐患**：
      * 若驱动仅在入口函数（如 `DispatchCreate`）校验 Token，而后方的网络/USB 传输层加密使用的是固定公开常量（如 `0x8899AABBCCDDEEFF`）；
      * 逆向破解者只需在入口处修改一条跳转指令（Patch），驱动即可无阻启动服务，攻击者直接使用写死密钥发起通信并随意调用内核读写原语；
17. **开启 OLLVM 混淆时严禁挂载 `__attribute__((optnone))`，且基础算力原语严禁置于混淆单元中**：
    - **混淆器与后端协同灾难 (BugCheck 0x7F #DF)**：
      * 在挂载了 Goron/OLLVM（BCF/MBA/Const）混淆的源文件中，若尝试使用 `__attribute__((optnone))` 豁免部分函数，由于混淆 Pass 运行在 IR 优化之前且不尊重 `optnone`，依然会注入大量混淆结构；
      * 而机器码后端看到 `optnone` 强制禁用一切优化（-O0），关闭寄存器分配与栈槽合并，导致所有混淆临时变量均转为动态栈分配（连续生成大量 `sub rsp, reg`），原本 100 字节的函数单帧栈深瞬间暴增至 24KB+，击穿内核线程栈底 Guard Page 直接触发 Double Fault (`BugCheck 0x7F`)；
      * **防御与架构规约**：混淆源文件严禁挂载 `optnone`；微秒级基础数学/密码学算法原语（`CalcAdler32`、`SipHash24`、`Rc4Encrypt`）必须全面下沉至零混淆的原生编译单元（`Utils.cpp`），确保纯寄存器高速运算与零动态栈开销。
18. **严禁在带长循环、大局部变量或 SEH 的业务函数中开启 OLLVM `--bcf` (虚假控制流)**：
    - **虚假基本块垃圾 alloca 在循环体内累加泄露击穿内核栈 (BugCheck 0x7F #DF)**：
      * Goron/OLLVM 的 `--bcf`（虚假控制流）在为带有不透明谓词（`x.15`, `y.16`）的虚假基本块生成垃圾代码时，会连续插入大量的动态局部变量分配（连续串联 10+ 条 `sub rsp, reg; mov rdx, rsp; mov [rdx], reg`）；
      * 当该虚假基本块被嵌入到复杂函数（如 `ScanAndDecryptUserPayload`）的节区与内存扫描循环中时，由于 C/LLVM 规范下 `alloca` 只能在函数退出时回收，导致 `sub rsp` 随循环迭代被反复执行，单帧直接吞噬 22.8KB 栈空间，击穿内核 28KB 线程栈底 `Limit` 警戒页触发不可挽回的 Double Fault (`0x7F`, Arg1=8)；
19. **进程寄生执行中严禁将可写数据区与 RingBuffer 放置在 `.text` 等只读代码段 (0xC0000005 #PF)**：
    - **只读代码段用户态写保护缺页故障 (`#PF` -> `0xC0000005`)**：
      * 驱动通过内核底层物理页映射能够直接改写任何物理页（不受 PTE 权限限制）；
      * 但目标进程在用户态（R3）执行 Thunk/Shellcode 时，CPU MMU 严格依据目标进程自身 CR3 页表权限校验。若将共享上下文、环形队列或发包缓存放置在 `.text` 节区（`PAGE_EXECUTE_READ`），一旦执行 `mov [mem], reg` 或 `rep movsb`，硬件 MMU 立即触发写保护缺页异常，用户态直接抛出 `0xC0000005: ACCESS_VIOLATION` 崩溃闪退；
      * **防御与架构规约 (ADR-0049)**：严格遵循《Shellcode通用规范》第八节“代码区与数据区物理硬隔离”铁律：纯代码段（`.text` 空洞）严禁混入任何可写变量；所有共享数据结构必须迁移至原生具有 `PAGE_READWRITE` 属性的数据节区（如 `.data` 纯零空洞 `0x03B7C000`）。同时 `COutPacket` 超过 1100 字节，严禁在局部栈小额分配踩踏寄存器，必须使用数据区静态对象或充足栈冗余。
20. **蓝屏 BugCheck `0x7E` (`SYSTEM_THREAD_EXCEPTION_NOT_HANDLED - 0xC0000005`) 与 `ZwSetInformationVirtualMemory(VmCfgCallTargetInformation)` 契约**：
    - **脱离 `KeStackAttachProcess` 后解引用目标进程用户空间地址陷阱**：
      * 在内核系统线程中，一旦调用 `KeUnstackDetachProcess(&apcState)`，当前线程 `CR3` 立即还原为 `System` 进程页表，此前在目标进程用户空间（`< 0x7FFFFFFF0000`）构造的任何指针（如 `*pNumOffsets`）在 `System` 地址空间下全属未映射无效页，任何裸读取（哪怕仅在 `DBG` 打印宏中传参）均会立即触发 `0xC0000005` 引发 `BugCheck 0x7E` 蓝屏；
      * **内核 `ZwSetInformationVirtualMemory` (`VmCfgCallTargetInformation = 2`) 原生契约 (ADR-0050)**：通过 `Zw*` 调用进入内核时 `KTHREAD->PreviousMode == KernelMode (0)`，`nt!NtSetInformationVirtualMemory` 自动跳过全部用户态地址上限探测，且支持直接传入目标进程句柄 `hProcess` 与内核栈参数（内部自动完成 `KeStackAttachProcess`/`KeUnstackDetachProcess`）。同时第 6 参数 `VmInformationLength` 必须严格等于 `0x28`（40 字节，否则返回 `0xC00000F4` `STATUS_INVALID_PARAMETER_6`），`CallTargets` 必须按 `Offset` 升序排列且所有导出目标 RVA 必须满足 16 字节对齐（`(RVA & 0xF) == 0`）。
21. **蓝屏 BugCheck `0xCE` (`DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS`) 与 Win32 线程 `UserMode` APC 滞留陷阱**：
    - **非 Alertable 消息线程 `UserMode` APC 滞留引发卸载后跳入野地址崩溃**：
      * Win32 窗口线程在 `GetMessageW` / `PeekMessageW` 中的内核等待恒为 `Alertable == FALSE`；若仅调用 `KeInsertQueueApc(UserMode)` + `KeAlertThread(UserMode)`，`nt!KiSignalThreadForApc` 不会置位 `UserApcPending`，导致 `KAPC` 长期滞留在目标线程 `ApcListHead[UserMode]` 中；一旦驱动卸载后目标线程偶发触发 `nt!KiDeliverApc`，内核调用已卸载的 `Apc->KernelRoutine` 立即触发 `BugCheck 0xCE` (Arg2=`0x10` 取指缺页)；
      * **防御与架构规约 (ADR-0050)**：采用静态 `KAPC` 槽位 + 伴随 `KernelMode` Booster APC 在目标线程内调用 `KeTestAlertThread(UserMode)` 强制置位 `UserApcPendingAll |= 2` 实现微秒级即时交付；并在初始化完成（`InitState == 2`）及 `Cleanup()` 时强制执行 `KeRemoveQueueApc` 原子撤销全部未决 `KAPC` 并等待在飞回调归零退栈。
22. **蓝屏 BugCheck `0x4E` (`PFN_LIST_CORRUPT - Arg1=0x99`) 与 Host 页表 `map_page` 漏克隆 PML4 就地污染系统页表陷阱**：
    - **共享内核 PML4E 未执行写时克隆（Copy-on-Write Clone）导致篡改真实 OS 页表与耗尽 `pages_max`**：
      * `prepare_host_page_tables()` 末尾通过 `copy_page_table` 将 `System CR3` 的高 256 个内核 PML4E 浅拷贝至 `host_page_tables.pml4`（此时 `pml4->flags != 0` 且 `pml4->page_frame_number` 指向 Windows 真实内核 PDPT 物理页）；
      * 随后 AMD SVM 初始化调用 `hv::map_host_virtual_range` -> `map_page(va)` 时，若仅检查 `if (!pml4->flags)` 而漏检查 `if (pml4->page_frame_number == page_entry.pml4.page_frame_number)`，`map_page` 将直接解引用并覆写 Windows 真实的内核 PDPT/PDE 条目；且由于下一 4KB 页重新遍历已被篡改的 `system_cr3` 导致 `pdpt/pd->page_frame_number == page_entry.pdpt/pdt.page_frame_number` 恒成立，每映射 1 个 4KB 页就虚耗 2 个 Host 表页，瞬间耗尽 `pages_max (0x1000)` 并在回滚调用 `ExFreePool` / `MiDeleteNonPagedPoolPte` 时因系统页表 PTE/PFN 损坏触发 `BugCheck 0x4E (Arg1=0x99)`；
      * **防御与架构规约 (ADR-0051)**：`map_page` 在 PML4、PDPT、PD 三级均必须强制校验 `entry->page_frame_number == page_entry.<level>.page_frame_number` 并先行克隆私有 Host 子表页，严禁修改任何共享的 `System CR3` 页表页；同时 AMD NPT 在 `#VMEXIT` (`host_cr3`) 下严禁调用 `MmGetPhysicalAddress` / `MmGetVirtualForPhysical`，统一在 `PASSIVE_LEVEL` 预计算 PFN 并使用 `hv::host_physical_to_virtual` 线性映射。
23. **AMD SVM 硬重启（Triple Fault）四大硬件契约红线 (`MSR_VM_HSAVE_PA` 复用 / `VMRUN` 前 `STGI` / Busy TSS `LTR` / `#BP` 重注入未推进 `RIP`)**：
    - **硬件微码与指令语义违例 (ADR-0051)**：
      * **严禁对 `MSR_VM_HSAVE_PA` 指向页执行 `VMSAVE`/`VMLOAD`**：`VMRUN` 微码在 `VM_HSAVE_PA` 中保存私有格式 Host 状态，必须分离独立的 `host_vmcb` 物理页供 `VMSAVE`/`VMLOAD` 使用；
      * **严禁在 `vmload guest` 后、`vmrun` 前执行 `stgi`**：`VMRUN` 硬件原子置 `GIF=1`，提前 `stgi` 会在 Host 模式 + Guest `GS.base` 下打开中断/NMI 窗口；且 AMD Host IDT 严禁调用 Intel VMX 的 `inject_nmi()` (`vmread`)；
      * **严禁在 SVM 停止/崩溃转储路径对 Windows Busy TSS 执行 `ltr` (`write_tr`)**：必须使用 `vmload` 硬件指令免检恢复 `FS/GS/TR/LDTR` 及 `KernelGSBase/STAR/LSTAR`；
      * **AMD `#BP` (`vmexit_excp3`) 反射回 Guest 前必须推进 `VMCB.RIP + 1`**：AMD `EVENTINJ` 原样压入当前 `VMCB.RIP`，不推进会导致 `KiBreakpointTrap` 栈帧 `Rip` 错位 1 字节破坏 KDNET 与断点分发；
      * **AMD `#VMEXIT` 入口必须显式执行 `lgdt` / `lidt` 恢复 Host `GDTR` 与 `IDTR`**：`VMRUN` / `#VMEXIT` 及 `VMSAVE` / `VMLOAD` 硬件均不保存也不恢复 Host 的 `GDTR`/`IDTR`；若 `#VMEXIT` 未显式恢复 `cpu->host_idt`，任何 `rdmsr_safe` / `wrmsr_safe`（如 `MSRPM` 覆盖范围外的扩展 MSR 访问）或 Host 异常都将跳入 Guest IDT 导致立即 Triple Fault 无转储硬重启。
24. **Stage10 ResidentPayload 映射严禁叠加超大固定栈帧 (`0x50` -> 次生 `0x7F`)**：
    - `DriverMain` 的 `0x4770` 固定栈帧上直接调用具有 `0x2B70` 栈帧的 `mapdriver_load_resident_payload`，会使 `__chkstk` 探测越过线程 `StackLimit`，先触发 `PAGE_FAULT_IN_NONPAGED_AREA (0x50)`，再在异常展开时形成 Double Fault；调试器中同时出现的其他驱动中断上下文不得误判为主因。
    - Stage10 与生产 ResidentPayload 映射必须统一通过 `mapdriver_load_resident_payload_expanded`，在 `PASSIVE_LEVEL` 使用 48 KiB `KeExpandKernelStackAndCalloutEx`；扩展失败必须终止加载，严禁 inline fallback。后续构建应继续收敛 `_XOR_` 临时对象形成的超大内核栈帧。
25. **External arena 必须在 payload 与 Hypervisor 双重静默后处置**：
    - `payloadArena` 同时服务 ResidentPayload 和 TestDriver/Hypervisor；`Utils::UnloadPayload()` 只允许停止 payload、释放 payload 自有 direct allocations 与映像，不得释放或清空 arena 身份。
    - arena disposition 只能发生在 payload 状态证明 `external_ref=0/direct=0/owned=0` 且生产 `hv::stop()` 全核 ACK 完成之后。Stage10.5 保持实际 free gate 关闭，仅验证首尾页、base/size 与跨阶段身份连续性。
26. **超大 DriverMain 必须整体运行在扩展内核栈**：
    - WinDbg 已确认 Stage10.5 完成后的最终 WdFilter trace 日志使 `RSP` 到达 `StackLimit`，随后 KDNET 调试输出触发 `0x7F/Arg1=8`；`kdcom` 是栈耗尽落点而非根因。
    - 导出 `DriverMain` 仅允许在 `PASSIVE_LEVEL` 调用 48 KiB `KeExpandKernelStackAndCalloutEx`，实际实现必须保持 noinline 并完全位于 callout 内。扩展失败直接返回，严禁 inline fallback；仅包裹某一个尾部 helper 不能覆盖其他早退和清理分支。
27. **External arena 实际释放只允许位于完整静默边界之后**：
    - Stage10.6 仅在 payload 引用归零、三次 arena audit 通过、Hypervisor 全核 stop ACK 完整且 TestDriver 映像释放后调用 `MmFreeIndependentPages`；释放成功后全局 arena base/size 必须同时清零。
    - 实际 free 与 quarantine 共用唯一的 `Utils::FreePayloadArena` disposition 入口，禁止在 `UnloadPayload` 或 vCPU 尚活动时增加第二条释放路径。释放测试必须保留 begin/freed/final 三段日志以区分进入前故障、释放内部故障和释放后故障。
28. **VM-exit 指针恢复必须先验证配置往返，再切换活动 Host 状态**：
    - Stage11 只允许把 `diag.vm_exit`、`diag.handle_vm_exit` 与完整 HV diag 缓存到 ResidentPayload，并通过 payload status 精确回读比对；该阶段禁止修改活动 VMCS/VMCB Host RIP/RSP、安装 Hook、隐藏内存或执行 one-key。
    - payload 映像必须先于 TestDriver/HV 停止前卸载，且本阶段不得让 Hypervisor 活动入口引用 payload。只有配置往返、完整停止与 arena 实际释放全部准出后，后续阶段才允许单独验证 Host RIP/bridge 切换。
29. **Stage12 合并 EPT-only Hook、迁移与完整隐藏，Machenike 必须最后验证**：
    - Stage11 实机通过后，后续测试直接运行同步 one-key 迁移并隐藏 payload image/direct/host-stack/resident-pools/full arena；完成后必须执行全范围 memcheck，visible/unknown/translate/verify 任一非零均判失败。
    - 测试配置只允许 `hook_mode=OBSERVE` 与 `ept_mode=HANDLE_TRAMP`，DWM Hook 显式关闭；Machenike 自动加载保持关闭并作为唯一最终集成阶段。
    - 工程命令行宏优先于 `base.h`：`VtBootstrapDriver.vcxproj` 的 `MapDriverAutoOneKey` 必须为 1；Stage12 loader 必须启用 `VT_STAGE12_SKIP_MACHENIKE`，否则会出现 payload 启动后未进入 one-key、随后立即加载 Machenike 的假测试。
30. **AMD 固定 VMRUN 后端不得套用 Intel HOST_RIP 迁移契约；旧映像保留结论已由 ADR-0055 替代**：
    - AMD `diag.flags=2` 且 `vmcs_host_rip=0` 是正常硬件后端状态；禁止伪造 HOST_RIP 或调用 Intel `hypercall_set_host_rip`。
    - AMD 改用 ADR-0055 的 per-vCPU live-frame 迁移与目的映像 ACK 契约；只有完整 ACK 和全引用扫描通过后才能释放 `VtHypervisor`。Intel 继续使用 resident bridge。
    - VT 三个目录、项目和生成物统一使用 `VtHypervisor`、`VtResidentPayload`、`VtBootstrapDriver` 名称；ProjectReference、include、打包脚本与解决方案路径必须同步，不保留旧 `vtcall-*` 工程路径。
31. **ResidentPayload RawPack 严禁只做节复制与重定位后直接调用入口**：
    - RawPack v1 未保留 PE 头且未解析 IAT，会让 `call [IAT]` 把 `IMAGE_IMPORT_BY_NAME` RVA 当作地址执行；当前实时现场的 `0x034A8508` 精确对应 `ExIsProcessorFeaturePresent` 导入名。
    - RawPack 必须使用 v2：保留 `SizeOfHeaders`、在打包端和内核端双重校验 Import Directory/INT/IAT，并在 payload 入口前将全部 IAT 槽解析为所属已加载内核模块内的规范地址。未知模块、ordinal import、越界或未终止记录一律 fail-closed。
32. **蓝屏 BugCheck `0xD4` (`SYSTEM_SCAN_AT_RAISED_IRQL_CAUGHT_IMPROPER_DRIVER_UNLOAD`) 与 UCXXRT/WDF `DriverUnload` 包装器旁路陷阱 (ADR-0065)**：
    - 链接 `UCXXRT` 与 `WDF` 的驱动（如 `VtBootstrapDriver.sys`）在 `DriverEntry` 阶段会对 `.data` 节静态 `ERESOURCE`（RVA `0x36AF70`）调用 `ExInitializeResourceLite` 挂入内核全局 `nt!ExpSystemResourcesList`，并将 `DriverObject->DriverUnload` 包装为 `WDF -> UCXXRT -> 业务 unload_driver` 调用链；
    - 严禁在运行期（如 `HANDOFF_DROPCTL`）直接将 `DriverObject->DriverUnload` 覆写为 `ResidentPayload` 的空叶函数 `release_bootstrap`：一旦绕过 `UCXXRT` 卸载包装器，静态 `ERESOURCE` 将未调用 `ExDeleteResourceLite` 而滞留在 `nt!ExpSystemResourcesList` 中，映像卸载后系统任意进程（如 `lsass.exe`）在 `DISPATCH_LEVEL` 释放相邻 `ERESOURCE` 时必然触发 `BugCheck 0xD4`；
    - 正确规约：保留 `WDF/UCXXRT` 安装的 `DriverUnload` 包装器链，在 `unload_driver` 内部判断 `(g_bootstrap_lightweight_unload_armed || g_payload_detached) && mapdriver_hv_ready()` 时仅执行控制设备删除并自然返回，由外层 `UCXXRT/WDF` 包装器配对完成 `__vcrt_uninitialize_locks`、`ExDeleteResourceLite` 与 framework unbind。
33. **蓝屏 BugCheck `0xDEAD000E` (`RIP/CR2 = 0x5B`, `PFEC = 0x10`) 与 Host CR3 直接写 Guest VA / 陈旧 `r10/r11` 伪异常恢复陷阱 (ADR-0068)**：
    - 在 SVM Root / Host CR3 (`g_ghv->host_page_tables.pml4_pfn`) 上下文中，动态分配的 Guest 虚拟地址（如 `MAPCTL_IOCTL_STATUS` 分配的 `ffffe781bfe89068`）在 Host 页表中 PTE 为 0；严禁将其直接传给 `PayloadGetStatus` 等 Host 函数解引用写入；
    - 严禁仅凭 `frame->r10 && frame->r11` 非零判定受保护探针异常：安全拷贝/MSR 探针（如 `PayloadMemcpySafe`）正常返回若未清零 `r10/r11`，后续任意非探针 `#PF` 会误跳入 `payload_memcpy_safe_ehandler` 在错误栈帧上执行 `pop rdi; pop rsi; ret`，将栈上 Hypercall 编号 `0x5B` 弹出到 `RIP` 触发二次取指 `#PF` (`0xDEAD000E`) 并掩盖首次写故障；
    - 正确规约：采用 Per-vCPU Host CR3 已映射 `status_scratch` + `copy_to_guest` 回写（失败向 Guest 注入 `#PF` 且不推进 RIP）；建立 Per-vCPU `active_probe` 描述符（校验 `active`、受保护指令区间 `[fault_rip_start, fault_rip_end)`、恢复点位于 `.text`、`exception_info` 位于当前 Host 栈且 8 字节对齐、`RSP` 范围），汇编探针正常返回前清零 `r10/r11`，并在首次异常时锁定诊断槽。


---



## 四、 维护与新增规范
当触发以下事件之一时，必须在此目录下新建 `XXXX-简要描述.md`，并同步更新本索引表：
1. 核心内核 API 族系增删与替换；
2. 跨环通信协议号、结构体字段或内存对齐变更；
3. 系统级负向知识（蓝屏 BugCheck 解决与死锁踩坑）；
4. 反作弊对抗机制重大重构。

- ADR-0051 入口二分进度：空入口实机不冻结；当前 stage=2 仅恢复 boot context + alloc API + external state，随后返回 STATUS_NOT_SUPPORTED，待实机验证。
- ADR-0051 入口二分进度：阶段 2 实机不冻结；当前 stage=3 仅追加 yvt_init_symbols_expanded() 后立即返回 STATUS_NOT_SUPPORTED，待实机验证。
- ADR-0051 入口二分进度：阶段 3 实机不冻结；当前 stage=4 仅追加 CPU/Hypervisor 厂商探测和映像基址、大小记录，然后返回 STATUS_NOT_SUPPORTED，待实机验证。
- ADR-0051 批量二分：当前 stage=5 一次恢复完整 hv::create（1/6～6/6 边界日志），成败均清理并返回诊断失败；逐核虚拟化/VMRUN 继续关闭。
- ADR-0051 批量二分：当前 stage=6 恢复 AMD 逐核启动/ping/逆序停止；全部停止状态及位图确认后释放；不完整停止触发 0xE2000A03 保留资源。
- ADR-0051 VMRUN 细化诊断：stage=6 流程不变；`virtualize_cpu` 增加安全阶段日志，`launch_vcpu` 在 IF/GIF/Host IDT 临界区仅写每 CPU 标记，watchdog BugCheck 前报告最后标记；Hook、ResidentPayload、VMB 与后台任务保持关闭。
- ADR-0051 阶段 10.5：阶段 10 已由实机日志准出；当前在相同隔离流程中验证 payload 自有分配归零、arena 身份跨 payload unload/HV stop 保持稳定，并把唯一 arena disposition 延后到全核 stop ACK 之后；实际 free gate 继续关闭。
- ADR-0051 Stage14：Bootstrap 收敛为 `bin/vt/VtBootstrapDriver.sys` 唯一构建输出；loader 优先该路径，Release 构建清理根目录旧别名，后续仅做离线回归。
- ADR-0051 Stage15：AMD 固定 VMRUN legacy handler 对 payload-owned 91/92/93 号 Hypercall 与 VMX 保持 fail-closed parity，返回 `RAX=0` 并推进 Guest RIP，阻断 Machenike 手动映射初始化时的 `VMMCALL #UD`；不伪造 payload resident 成功。
- ADR-0055：AMD 8 vCPU 实机日志已确认目的映像 ACK=8/8、旧 VtHypervisor 映像归零释放且引用为零；ABI 87 进一步把 Bootstrap 最终 DriverUnload 迁到 ResidentPayload，待实机确认 SCM 卸载后运行时继续存活。
- ADR-0055 最终门禁修正：AMD 用户态验证以 `payload_detached=1`、旧映像 `base/size=0`、`unloaded/quarantined=1` 和 legacy detach 完整标志为成功状态；迁移前的“旧映像仍存在”条件不得用于 Machenike 准入。
- ADR-0055 AMD RELEASE 后门禁修正：`vmexit_target` 与 `vmexit_bridge_target` 清零是旧映像无引用的成功状态；非零目标匹配只适用于 Intel resident bridge，AMD loader 门禁必须要求旧目标为零，避免在 `ack=8/8`、`phase=4`、Ping/Smoke 成功后误阻断 Machenike。
- ADR-0055 AMD DBG 分发修正：KDNET 现场确认合法 Hypercall 90/`PTE_SEAL` 在 Resident SVM handler 中漏分发并落入 `#UD`，且后续空桩导致静默伪成功；AMD 现通过 VMCB CR3 捕获缓冲区、在 `payload.cpp` 真实调用 `PayloadDbgExecutePteSeal(..., false)` 复用驻留 PTE seal 核心，以 `VMCB.TLB_CONTROL` 取代 VMX `INVVPID`，并在调用端强校验响应头与 `Done/Failed` 计数。
- ADR-0051 RawPack v2：KDNET 实时现场确认 ResidentPayload 启动时因未解析 IAT 跳转到 `0x034A8508`；现由打包器保留 PE 头并由 Bootstrap 在入口前严格解析 `ntoskrnl`/`NETIO` 导入。
- ADR-0062 HANDOFF_DROPCTL 第三阶段：大结构离栈后的实机已越过 DriverMain 与 Machenike 加载，但在安装 ResidentPayload `DriverUnload` 后无 BugCheck 硬复位；交接改为只逐 CPU 显现 `release_bootstrap` 单页并全成功后安装入口，删除控制前不再全量 unhide image/arena/pool，同时为后续隐藏步骤增加 enter/leave 边界日志。
- ADR-0084：AMD SVM Resident memcheck Hypercall 94 已补齐；请求经 per-vCPU `status_scratch` 和 `PayloadBridgeHandleMemcheck` 完成，Release 构建与回滚探针均通过。
- ADR-0086：WinDbg 确认 `ReleaseResidentBootstrap` 在 AMD VMMCALL 交接期间进入 `VtResidentPayload+0x11B6C VMREAD`，现以 CPU 厂商/AMD diag 双重判定阻断 VMX 指令，失败关闭并转入 SVM 专用路径。
- ADR-0087：Machenike 正常加载 mode=1 保持 `.text` 可见；仅手动映射 mode=2 安装 `.text` 双视图，Payload `.text` 隐藏继续独立生效。
- ADR-0089：AMD Resident memcheck 94 号请求改用已知 Host 范围统一校验，避免交接后合法 per-vCPU scratch 仅因 vcpus 区间失配而在入口返回 `0xC000000D`；仍保留固定长度、指针、溢出和结果门禁。
- ADR-0090：WinDbg 确认 AMD NPT 对约 992 GiB PFN 的页表遍历命中 512 GiB Host 线性窗口上限；NPT 自有 free-PT 页优先按 PFN 回查 Host VA，避免 `ensure_npt_mapped()` 失败后注入 `#GP(0)` 造成 0x7E。
- ADR-0091：实机日志确认双视图安装后 Payload PE 头读取变为读零，Resident hide memcheck 在 `checked=0` 返回 `STATUS_INVALID_PARAMETER`；现于双视图前缓存 `.text` 范围并在验证路径复用。
- ADR-0092：静态尺寸核对确认 `mapctl_memcheck=0x2258` 大于 `status_scratch=0x20B8`；Hypercall 94 改用独立 per-vCPU 扩展缓冲，避免覆盖 status tail canary 导致 `checked=0`。
- ADR-0093：实机日志确认 Scratch 修复后 `verify_fail=1`；根因是 AMD 仍读取 Intel EPT dummy PFN 偏移。现通过诊断 ABI 27 传递 `svm.npt` 指针与 dummy PFN 成员偏移，并由 Payload 按后端间接读取。
- ADR-0094：诊断 ABI 27 使 `mapctl_migration_check` 增长到 `0x2728`；旧 Loader 使用 `0x2718` 输出缓冲区会被驱动以 `STATUS_BUFFER_TOO_SMALL` 拒绝，导致 `ValidateRuntimeForMachenike` 提前失败。Loader 与 Bootstrap 已同步重建，并加入编译期尺寸断言和运行时版本日志。
- ADR-0096：`MigrateCheck` 检测到 `driver_diag != loader_diag` 后立即终止迁移，不再执行 100 次 Pre-Switch 重试；兼容路径副本必须替换为与 Loader 同批构建的 `bin\\vt\\VtBootstrapDriver.sys`。
- ADR-0097：AMD SVM Resident 诊断返回值不再硬编码版本 26，统一使用 `MAPCTL_HV_DIAG_LAYOUT_VERSION`；必须重建 Hypervisor 并重新嵌入 Bootstrap，避免 Loader 仍收到 ABI 26。
- ADR-0098：WinDbg 确认 `nvlddmkm+0xDD917E` 首个无效读取后的异常展开越过 64 KiB Host Stack 下界并形成二次 `0x7F`；Host Stack 与 Payload 槽位统一扩大到 `0x40000`，VtHypervisor/ResidentPayload/Bootstrap/Loader 必须同批重建。
- ADR-0099：USB 传输模式下免除 WFP Callout 替换与误报规避。USB 传输 100% 脱离操作系统网络过滤层，`NetMonitor::CheckWfpCallouts` 与 `WfpBypass::Init` 增设 `TransportManager::IsUsbMode()` 短路双重门禁，绝不触碰 `gCalloutTable`，杜绝 ACE 篡改告警与虚假 `WfpUnprotected` 误报。
- ADR-0100：宿主加载器(HostLoader)仅在 Ping 成功后延迟 5 秒粉碎。删除 `DriverEntry_ManualMap` 阶段无差别盲删，收敛至 `SetPendingHostLoaderCleanup`；`RpcDispatcher.cpp` 仅在 `MkRpc_HandleHeartbeat` 成功后触发；工作项例程入口通过 `KeDelayExecutionThread` 安全休眠 5 秒后执行进程终止与文件粉碎。
- ADR-0101：AMD NPT 隐藏 PFN 先行建立动态 PML4/PDPT/PD 路径再执行强制分裂，修复 992 GiB PFN 访问期间 `#GP(0)` 转换为 `BugCheck 0x7E` 的路径。
- ADR-0102：AMD Resident memcheck 改用 NPT PML4/PDPT/PD/PT 只读遍历，Pool manifest 优先 system CR3 物理读取并保留 Host VA 回退，修复交接后 `unknown=1024` 与 `valid=0/50`。
- ADR-0104：Resident 隐藏验证改为 Pool 快照缓存、memcheck 游标分页汇总，并显式兼容 Payload `.text` 执行原页/读取零页双视图；DIRECT、Arena、Host Stack、Pool 仍保持全隐藏门禁。
- ADR-0106：AMD 常驻迁移成功 ACK 在旧映像 freetest/quarantine 后由 Bootstrap 绑定 `ghv/vcpus/vcpu_count` 的快照恢复；最终释放前必须重新 Ping，避免可变旧诊断字段导致 `ack=0/8` 误阻断。
- ADR-0107：WinDbg 确认 `nvlddmkm+0x85b4b9` 经 `KiGeneralProtectionFault` 退出，根因指向 AMD NPT 高物理 MMIO 映射失败与隐藏 PFN 分裂容量不足；每个 vCPU PT 页池扩展至 `0x1000` 并记录容量失败计数。
- ADR-0109：传输层与 RPC 协议全失败路径异常上报闭环。在 `ExceptionReporter` 暴露纯 C 导出桥接函数；`TransportManager` 统一将 `SetLastErrorDesc` 与 `SetLastErrorFormat` 挂接至 `ExceptionReporter`；全量补齐 `wsk_server.c`、`usb_server.c`、`RpcDispatcher.cpp` 与 `DrvSecurity.cpp` 中原本静默丢弃、退出或拒绝的失败分支，并附带精确 NTSTATUS、Magic、Key、管道与偏移上下文，彻底终结网络与 USB 通信断联假死的可观测性黑盒。
- ADR-0110：AMD ResidentPayload 迁移与旧 Hypervisor 映像释放门禁。AMD handoff 必须验证 Payload 屏障、Resident SVM 诊断、全 VCPU Ping、quarantine 与旧映像 `base/size=0`；Debug 隐藏/双视图策略已由 ADR-0112 统一接管。
- ADR-0111：VT_DEBUG_RELOAD_MODE 专用卸载与重载命令。Debug 构建新增顶层 `--unload`/`--reload`，保留 Bootstrap 控制面并在 FullUnload 全量证据通过后才重载；生产构建仍执行一次性 handoff，不改变隐藏路径。
- ADR-0112：`VT_DEBUG_RELOAD_MODE` 由 `vt/common/vt_config.h` 手动控制，不与 Debug/Release 编译模式关联；Debug 模式只保留控制设备，隐藏、双视图、Arena/Pool/Host Stack 等生产功能保持开启；FullUnload 在 VT 仍活跃时统一解除隐藏，随后完成全核 stop ACK 与引用归零再释放运行时；Loader 与 Bootstrap 同时拒绝 DROPCTL，防止旧调用路径删除控制设备。
- ADR-0113：ExceptionReporter 可靠性加固与全监控引擎失败/异常遥测闭环。修复 ManualMap 漏设 `SetApiUrl`、同轮多点告警被 10s 单条限流器吞噬、同函数异构告警哈希碰撞、`_vsnprintf` 截断返回 `-1` 与 TLS 分片重复 Hash 五大缺陷；新增 8 槽早期暂存环；并为 `UsbMonitor`、`ApiMonitor`、`NetMonitor`、`WfpBypass`、`EtwMonitor` 与 `DriverCore` 全量补齐初始化失败、关键内核表缺失及 SEH 异常的云端遥测闭环。
- ADR-0115：Machenike 在 `Core/Common.h` 增加默认关闭的 `VT_DEBUG_NOTEPAD_NPT_TEST`；通过动态进程 API 找到 `notepad.exe`，从其可读非执行 `.rdata`/`.data` 页选取目标，调用既有 EH 接口安装执行原页/读取零页双视图，AMD 走 NPT、Intel 走 EPT，卸载前移除钩子并释放进程引用。
- ADR-0117：新增分阶段 R3 Hook/shellcode 双视图接口；先安装 shellcode 双视图，再通过 ShellcodeEntryVa 单独安装跳转 Hook，复用 EH 单字节 ABI 槽位表达 0/1/2 三种视图，Intel EPT 与 AMD NPT 均支持模式 2；独立 DebugShellcode 静态库提供无 CRT ASM 入口和项目专用初始化镜像。


- ADR-0120：恢复 DeltaForceDecrypt 风格的项目专用 XUserVarInit；初始化只负责 PEB/Ldr、导出哈希解析、Func/Offset/Data/Param/UserVar 分配与槽位写入，ASM 只负责现场保存/恢复和调用复制后的初始化入口，业务逻辑留在上层。
- ADR-0121：DebugShellcode 工程配置对齐 DeltaForceDecrypt，复制四组配置矩阵、MASM/MARMASM 扩展、编译/链接选项、过滤器和 user 配置；所有配置统一为 EXE，移除 C/C++ Main 依赖并使用现有 ASM X1 入口，仅保留本项目源文件与输出目录适配；当前 Release|x64 显式关闭 WholeProgramOptimization，禁止 `/GL`/`/LTCG`，规避 `memset` 库帮助器 C2268/LNK1257。
- ADR-0122：Debug/Release/XRelease/XLLVMRelease 的 EXE TargetName 统一为 `shellcode`，各配置目录分别生成 `shellcode.exe`。
- ADR-0123：DebugShellcode 在 Notepad 测试上下文中通过 `XUserVarSlot::input` 传入正文/标题，动态解析 USER32!MessageBoxW，ASM 增加独立 dispatch 槽位并保持 shellcode `.text` 双视图与 UserVar 数据页可读。


- ADR-0124：DebugShellcode 运行时结构统一为通用命名，清理未引用的 XorValInternal/XorVal 与 DynamicXor.h，保持 X1 无 CRT ABI、字段顺序、槽位与镜像布局不变。


- ADR-0125：X1 只调用统一 RuntimeDispatch；初始化与消息框编排迁移到 shellcode 内部，删除双 dispatch patch/offset 接口，保留 RuntimeSlot ABI 与 X1 镜像布局。
- ADR-0126：调试 Notepad 测试将 `shellcode.exe` 转为静态字节数组内嵌驱动；`RunNotepadNptTest` 在目标进程分配并复制 PE 节区，安装 Shellcode `.text/.xinit` 执行影子/读取零页视图，补丁化 RuntimeSlot/RuntimeDispatch 后通过 24 字节入口跳转直接安装 Hook，清理时恢复入口、移除视图并释放目标页。
- ADR-0127：消息正文、标题、字符数和 MessageBox 状态迁移到 Shellcode 的 `RuntimeInitWithInput` 栈内初始化并复制到运行时堆；正文和标题通过逐字符数值写入构造，UTF-16 字符串字面量不保留在源码或 PE 中。驱动侧不再复制 `RuntimeMessageBoxInput` 或正文/标题缓冲区，Shellcode x64 配置通过 `.data/.rdata -> .xconst` 合并确保最终 PE 不含 `.data` 与 `.rdata` 节。

- ADR-0128：Notepad 测试入口采用 HDE64 指令边界补丁与 Resume immediate，X1 保存 RFLAGS/原始 RCX 后跳回继续地址；RuntimeSlot 使用原子初始化状态，导出解析、哈希长度和失败清理完成加固，工程纳入 hde64.c。
- ADR-0129：Notepad 调试 Hook 从 PE 入口切换到经 CE 验证的 `notepad.exe + 0x9362` WndProc；新增 RVA 宏、可执行节校验和 WndProc 参数过滤约定。
- ADR-0130：Release `VtResidentPayload` 显式启用 `/utf-8`，修复无 BOM UTF-8 注释被 MSVC 误解析后引发的 C2065/C1075/C2601 级联编译错误；Release/Debug 全量构建与驱动签名只做离线验证，不执行本地加载。
- ADR-0131：Notepad Shellcode Hook 增加关键阶段 `DBG` 诊断日志，覆盖 WndProc 解析、指令解码、目标分配、节区复制、Runtime 补丁、双视图、Hook 安装及清理；仅调试路径启用，不触碰 VM-Exit 高频快路径。
- ADR-0132：新增 `VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW` 与 `VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW` 两个独立开关，默认均关闭；目标 Hook 页关闭时通过目标进程 CR3 直接修改/恢复原始页，Shellcode 页按独立开关选择原始页或执行影子/读取零页。
- ADR-0133：删除固定 `VT_DEBUG_NOTEPAD_WNDPROC_RVA`，改为在目标 Notepad 可执行节内按窗口过程入口与 `WM_COMMAND` 参数序列唯一签名动态解析；扫描前逐页预取可执行节，避免 NPT/EPT 对未驻留源页返回 0，避免版本变化或旧 RVA 导致 Hook 不触发。
- ADR-0134：关闭 Hook 双视图时禁止 Hypervisor 直接写映像共享 PFN，改为目标进程上下文内动态调用 `ZwProtectVirtualMemory` 完成进程私有 COW 写入与恢复，避免 Notepad 重启后继承被污染的 `.text` 页。

\n
- ADR-0135：X1 在运行时分发返回后进入 Shellcode 标记槽位，回放被覆盖的完整原始指令，再跳转到 ResumeVa；修复跳过 WndProc 序言导致的首触发崩溃。
- ADR-0136：Machenike x64 编译在 PrepareForBuild 前增量构建 DebugShellcode，并由项目内生成器解析当前 shellcode.exe、按 SHA-256 与 ABI 元数据原子刷新 Stealth\DebugShellcodeImage.h；生成失败终止驱动编译，避免使用陈旧内嵌数组。
- ADR-0137：DebugShellcode 将 `.xinit` 合并进 `.text`；Machenike 以 TextBase 作为 `.text` 首地址，只复制 `.text.RawSize`，入口、RuntimeDispatch、运行时补丁和双视图均改用相对 `.text` 偏移，其他 PE 节区不写入目标进程。

- ADR-0138：hv::Call/CallK 保留伪造 Guest 堆栈调用链，栈快照与恢复改为按页读写，补齐 VPID/目标 RIP/返回桩校验、单槽参数位打包与 XMM0 浮点返回；禁止将单页 gva2hva 误用为连续缓冲。
- ADR-0139：将 `hv::Call`/`hv::CallK` 重命名为 `hv::CallUser`/`hv::CallKernel`，全量同步当前项目调用点和诊断注释，禁止旧别名回流。
- ADR-0140：Machenike 通过 `VtEngine::CallUser`/`CallKernel` 和 `VT_HC_DBG_DISPATCH` `0x7000/0x7001` 子命令接入 ResidentPayload 的伪造 Guest 堆栈调用链；共享请求/响应固定宽度、8 字节对齐、最多 12 个参数，用户态与内核态返回桩严格分离。
- ADR-0141：DebugShellcode 方案1在可执行节扫描真实 `call rax; add rsp, 28h; ret` 与 `jmp [rbx]` Gadget；通过原生栈上下文和四参数 ABI 桥接调用 `MessageBoxW`，未找到完整 Gadget 对则初始化失败。
- ADR-0142：Notepad Shellcode 的 `RuntimeSlot::state == 3` 由驱动在既有 PASSIVE_LEVEL 工作项中轮询；失败后复用统一清理路径恢复原始入口、移除双视图、释放目标页并解除进程引用，读取失败不直接等同于初始化失败。
- ADR-0143：Notepad RuntimeSlot 轮询迁移到独立的通用维护工作项调度器；DPC 只投递、PASSIVE_LEVEL 工作项串行执行，卸载时通过停机标志、DPC 屏障和工作项排空保证不与 `VtEngine::Cleanup` 并发；不新增专用系统线程；`KeSetTimerEx` 返回值按旧信号状态处理，不作为启动错误码。
- ADR-0144：Notepad 调试路径的嵌入 `.text`、运行时补丁与 RuntimeSlot 状态读写统一进入目标进程私有地址视图；`ZwProtectVirtualMemory` 写入后在同一视图回读校验并恢复保护，避免内核 CR3 与 COW 私有页视图不一致导致 Hook/入口实际未修改。
- ADR-0145：方案1优先扫描目标模块原生 Gadget；缺少完整 `call rax; add rsp,28h; ret` / `jmp [rbx]` 对时回退到随嵌入 `.text` 复制的精确本地 Gadget，并在 Hook 私有 COW 写入后重新进入目标进程视图回读完整补丁，失败立即恢复原始字节。

- ADR-0146：Stolen Bytes 回放在 HDE64 解码后拒绝 F_RELATIVE 指令，避免搬移到独立代码区后 RIP/相对分支目标失真；后续如需支持必须引入经验证的重定位路径。

- ADR-0147：MessageBoxW 门禁改为原子 0→1 占位，阻止可阻塞调用期间的并发重入；成功置 2，失败回滚 0。
- ADR-0148：通过 `Core/StackSpoofConfig.h` 的 `VT_SHELLCODE_SPOOF_PLAN` 统一选择方案 1/2/3；方案3在 `X1` 入口保存 `RuntimeSlot::OriginalRsp` 并把 `RuntimeDispatch` 切换到数据页尾部私有栈，调用外部 R3 函数前恢复原生栈锚点并结合 `.pdata` 静态帧大小补偿；方案2增加 Ghost 桩与驱动侧 `GhostRetVa` 双视图安装门禁，缺失时失败关闭。
- ADR-0149：WinDbg KDNET 确认 `ExpWorkerThread` 在附加 Notepad 时读取已释放的 `RuntimeSlot::state` 页面；Notepad 轮询增加原子生命周期租约，清理先切换 `2 -> 3`、等待租约归零后再释放目标页，阻断 RuntimeSlot 轮询与清理之间的 use-after-free；同时修正方案3 `JmpFrameSize` 的真实偏移 `+0x48`。

- ADR-0150：方案1兼容已验证正常的提交 af540e6；X1 仅在方案3记录原生 RSP，SpoofNativeFixup 仅在方案3恢复私有栈，避免方案1被方案3的栈恢复逻辑改写。
- ADR-0151：Notepad Hook 用户态崩溃根因是 X1 首部未被 49 BB 补丁器替换的 1122334455667788h 占位地址被直接解引用；删除该入口访问，统一使用已补丁的 r11，方案3在保存区按 rsp+178h 记录入口栈。

- ADR-0152：方案2保留硬编码 GhostRet RVA；驱动读取 `.pdata/UNWIND_INFO` 计算 GhostFrameSize，X1 切换私有栈，Ghost 调用桩将 RSP 嫁接到 `OriginalRsp - GhostFrameSize - 8`，目标返回后经影子 `FF 23` 恢复私有栈并闭合深层展开。
- ADR-0153：Notepad PE 头、节表和 `.pdata` 预取禁止手工映射代码裸解引用，改用动态解析的 `MmCopyVirtualMemory` 跨进程安全复制，并持有进程退出生命周期租约；候选进程必须处于 `STATUS_PENDING`，租约失败由维护工作项重新枚举，避免无效用户页访问与退出竞态。
- ADR-0154：修复 `usb_server.c` 残片续读 512B 对齐引发的 USB 3.0 `USBD_STATUS_BABBLE_DETECTED` (`0xC0000001`)，恢复 `& ~0x3FFU` (1024B) 对齐；非超时错误执行 `ResetPipe + FlushPipe` 清除 xHCI Halted 状态并在上报中附带 `urb.Hdr.Status` (`usbd=0x%08X`)，连续 16 次失败自动转入热插拔重连。
- ADR-0155：将 `WskRegister`、`WskCaptureProviderNPI`、`WskSyncSocket` 与 `WskSyncBind` 从 IRP 调用线程迁移至 `WskServerThread` (`System` PID=4) 入口处执行并通过 `InitEvent` 同步返回，根除 `tcpip.sys` 将内核 WSK 监听端口归属到宿主加载器 `LeechLoader.exe` PID 名下的隐蔽性暴露问题。
- ADR-0156：ACE 模块加载时间戳间隔 (Delta Time)、DWM 截图链路与硬件 VT 状态只读监控规范。模块范围新增 FirstSeenTime 与全局 FirstAceDetectedTime，上报自动计算并追加相对 ACE 驱动运行时间差 [dt=+%llums]；只读监控 CR4.VMXE/EFER.SVME/CPUID 等硬件虚拟化状态；对 R0 内核图形栈与 R3 dwm.exe 实施 Adler32 基线比对与跨模块跳板扫描。
- ADR-0157：异常上报组件卸载排空屏障与彻底根除 WSK 完成例程 UAF 引发的 BugCheck 0xD1。引入 `s_ReporterClosing` 原子关闭闸门阻断卸载期新入队任务；引入 `s_ActiveReportsCount` 全链路跟踪等待/执行中的工作项；在 `DriverCore::DriverUnload` 首部前置挂接 `ExceptionReporter::Cleanup`，循环等待在途网络 I/O 归零并追加 20ms 流水线排空屏障，彻底根除驱动卸载后 `tcpip.sys` / `afd!WskProTLConnectComplete` 回调已释放代码页 `SyncCompletion` 触发的 0xD1 蓝屏。


- ADR-0158：方案2 X1 私有栈路径恢复保存区后不得再次消费公共影子空间；以 lea r12, [rsp-20h] 配合公共 add rsp,20h，修复返回栈上移 0x20 导致跳转到无效返回地址的问题。
- ADR-0159：基础调用仅保留 Native Gadget/Ghost 两种模式；统一由 VT_SHELLCODE_DEEP_UNWIND 控制私有栈与原生栈嫁接，RuntimeSlot +0x14 复用为 RuntimeFlags，方案1深层模式融合原方案3。
 - ADR-0160：CE 实测 Notepad 合法 Native Gadget 所在 `.pdata` 函数帧为 `0x1278`；方案1深层门禁接受帧低位 `0/8`，汇编仅在低位 `0` 时额外减 `8`，修复方案1+深层模式在进入 `MessageBoxW` 前的错误失败关闭并保持目标函数入口 ABI 对齐。
 - ADR-0161：新增 `VT_SHELLCODE_INVOKE_4(context, target, ...)`，调用点可直接传入 `userVar->Func->MessageBoxW`；宏负责写入 `TargetFunc (+0x28)` 并按现有模式/深层开关选择汇编入口，保持 RuntimeSlot 与调用上下文 ABI 不变。
 - ADR-0162：公开一键调用宏改名为 `SpoofCall(context, target, ...)`，内部选择器改为 `SpoofCallSelected4`；删除旧 `VT_SHELLCODE_INVOKE_4` 名称，保持四参数调用契约和现有汇编入口不变。
 - ADR-0163：`SpoofCall` 改为 C++14 兼容四参数模板，保留 Native/Ghost/Deep 三个汇编入口作为原始 ABI；模板统一完成函数指针写入、参数打包与返回值还原，汇编第 4 参数改为读取完整 64 位槽位。

- ADR-0164：以固定布局 SPOOF_CALL_FRAME 和 C++14 变参 SpoofCall 支持最多 12 个标量/指针参数及 loat/double 参数与返回值；Native 按栈参数数量选择合法清理 Gadget，Ghost/Deep 复制栈参数，Deep 按 JmpFrameSize 动态门禁；Native Deep 超过一个栈参数失败关闭。


- ADR-0165：将 SpoofCall 的 std::result_of 替换为 decltype(std::declval<TTarget>()(std::declval<TArgs>()...))，修复 C++20 下 
esult_of 缺失导致的级联语法错误，同时保持 C++14 测试和既有汇编调用 ABI。


- ADR-0166：新增 VT_SPOOF_CALL 通用宏与 SpoofMessageBoxW 类型化宏；宏仅展开到 SpoofCall 变参模板，不增加运行时包装层、不重定义系统 MessageBoxW。


- ADR-0167：删除 GENERIC_RUNTIME_DATA 中五个 MessageBox 文本/长度/类型字段；消息文本、标题和类型改在 RuntimeMessageBoxDispatch 调用栈局部构造，调用期间保持有效，保留 MessageShown 并发门禁。


- ADR-0168：将 SPOOF_CALL_CONTEXT 放入 GENERIC_RUNTIME_DATA::SpoofContext，增加 SpoofContextBusy 原子占用；由 PrepareSpoofCallContext(userVar, slot) 集中完成每次调用前的模式校验、瞬态清理与 Native/Ghost/Deep 字段准备，SpoofCall 和 SpoofMessageBoxW 只接收 UserVar，调用后清理共享上下文并释放占用。
- ADR-0169：绑定作用域调用对象方案，已被 ADR-0170 的显式 UserVar 调用宏替代。
- ADR-0170：恢复显式 `UserVar` 调用契约；删除 `BoundSpoofFunction`/`SpoofCallScope`，保留通用 `SpoofCall(userVar, target, ...)`，并以 `SpoofMessageBoxW(userVar, ...)` 宏提供干净调用点；部分被 ADR-0171 替代。
- ADR-0171：将 `RuntimeSlot*` 绑定到 `GENERIC_RUNTIME_CONTEXT::SpoofSlot`；`SpoofCall` 在获得 `SpoofContextBusy` 后自动执行 `PrepareSpoofCallContext(userVar)`，宏调用点不再传 Slot 或手动准备；当前约束为一对一 `UserVar/RuntimeSlot`，多挂钩场景需每槽独立上下文。
- ADR-0172：将 Shellcode 运行时上下文收敛至单页静态 Arena；X1 增加全模式 `EntryBusy` 重入门禁，深层路径把保存区复制到私有栈；宿主基址改读 PEB，函数表采用按槽位加盐 XOR，Native Frame 支持全部配置栈参数，并以 `/Gs9999999` 禁止 `__chkstk`；多挂钩仍必须为每槽独立上下文；2026-11-01 删除未使用的 `RuntimeTransform`、`Vector`、`TransformCacheStorage` 及相关初始化/释放状态。
- ADR-0173：修复方案1 Native 当前栈路径的 Windows x64 ABI 栈相位；`SpoofNativeUseCurrentStack` 与 `SpoofNativeFrameUseCurrentStack` 在压入返回 Gadget 前补 `8` 字节，并仅在 `OriginalRsp == 0` 的 Fixup 分支恢复；深层 Pivot 路径保持原有计算，避免 `MessageBoxW` 的 `movaps` 对齐异常。
- ADR-0174：修复 Native Gadget 深层模式 X1/X2 私有栈返回路径；在进入公共 `add rsp,20h` 清理前补回 `sub rsp,20h`，避免从保存帧 `+0x20` 错位恢复 XMM、非易失寄存器和返回地址。

- ADR-0171：USB 传输层直穿 `ucx01000` / `\Driver\USBXHCI` RootHub PDO（从 `PipeHandle` 经 `'Endp'`/`'Devi'` 双签名提取 `+0x38 -> +0x10` 处的 `UCXUSBDEVICE` 填入 `urb.Hdr.UsbdDeviceHandle`，彻底消除 `USBHUB3` 二跳 `IofCallDriver`）；废除 `UsbServer_QueryDeviceEndpoints` (`IOCTL_WINUSB_GET_DESCRIPTOR`) 改为 `UsbHub_AutoScanBulkPipes` 零 IOCTL 内存直扫，并在提取底层 PDO 后当场 `ZwClose(hDev)` 销毁顶层暴露句柄。

- ADR-0172: 消除 ApiMonitor::DxgkExports 运行时字符串指针，改用编译期预计算 ULONG Hash 常量与去重重试；规约客户端重登跳过 Canary 驱动重载导致会话密钥 SessionCryptKey 失步根因。
- ADR-0175：`HOOK_CPU_CONTEXT` 本体固定为 `0x180` 字节；该约束由 ADR-0177 补充为完整 Deep 入口复制长度 `0x31` 个 QWORD。
- ADR-0176：修复 Native 与 Native Frame Deep Pivot 误用当前栈 `sub rsp, 8` 导致的目标入口错位；两条 Deep 路径目标入口均恢复为 `RSP % 16 == 8`。
- ADR-0177：修复 X1/X2 Deep 私有栈复制遗漏入口原始返回地址槽导致 `RIP=0` 的二次 Hook 崩溃；三处循环统一复制 `0x31` 个 QWORD，保留 `TopShadow` 作为安全余量。
- ADR-0178：X1 Deep 私有栈路径在退出前将 `0x31` 个 QWORD 回写到 `OriginalRsp - 0x180` 的原生保存区，并以 `OriginalRsp - 0x20` 进入公共恢复路径，避免 ResumeVa 继续使用 data 页 RSP 导致 `RIP=0`。
- ADR-0179：VMCALL Hook 只在 Ring -1 入队固定宽度事件，由 Machenike 的 PASSIVE_LEVEL 维护工作项轮询并按 CallbackId 调用驱动侧回调；禁止跨 ABI 传递或执行原始驱动函数指针。
- ADR-0180：X2 中段挂钩不再复用 X1 的 `+0x180` 原生栈锚点；按已验证的 `+0x48` WndProc 序言偏移修正 `OriginalRsp`，释放时清零 `EntryReserved`，并输出最多 5 个原生栈可执行返回地址用于深层伪造验证。

- ADR-0181：AMD NPT 执行视图扩展为固定 32 槽 PDPT/PD/PT 池（安装期校验容量与 GPA < 512GiB），执行根一次放行全部活动 Hook 页并支持跨页取指；Hook 页读取固定走原始页，Shellcode `.text` 继续读取零页；X2 在影子视图已建立时按页同步补丁，尾部改为 6 字节 `FF 25 disp32` 跳板指向 `.text` 之外的预留页，配合 22 字节 stolen 槽消除 `.text` 自读且不写调用者 shadow space。
- ADR-0184：Win10/11 `ndis.sys` (`ndisUpdateMiniportBindings`) 从 `NetworkSetup2\Interfaces\{GUID}\Kernel\ProtocolList` 读取协议绑定列表，且 `NdisReEnumerateProtocolBindings` 仅在 `ProtChars.Flags & 0x20000000` 置位时调用 `ndisReEnumerateRefreshBindings`；`EthServer_Init` 固定使用 `i225v` 协议名、置位 `ProtChars.Flags = 0x20000000`、离栈备份并瞬时追加 `i225v` 至各活跃网卡 `ProtocolList`，枚举后同一毫秒内无痕还原；`StartBackgroundEngines` 延后至传输激活成功后再启动，`DispatchCreate` 失败分支严禁删除设备对象与符号链接。
- ADR-0182：USB 跨驱动/跨例程威胁级去重闭环与异常上报类型正文字段补齐。引入 `s_ReportedUsbAttachedGlobal` 与 16 槽 `s_ReportedUsbHandlers` 缓存池，解决 USB 栈分层挂钩导致 `usbccgp`/`USBHUB3`/`USBXHCI` 逐个刷屏以及同一 Handler 例程跨项重复报警；单轮 10s 巡检最多上报 1 条 Hook 告警阻断通知洪泛；在 `plainData` 正文列表追加显式 `🔔 上报类型` 字段并在 HTTP 表单中追加 `category` 参数。


## 最近增量

| ADR 编号 | 决策标题 | 核心领域 | 状态 | 核心技术要点 |
| :--- | :--- | :--- | :--- | :--- |
| ADR-0185 | 以太网组装竞态与 USB FIFO 失步恢复闭环 | 传输层并发 / USB 重同步 | 已采纳，待真机验证 | 锁内二次门禁、DirectMiniport 绑定顺序、三级过滤器降级、20ms Drain Read 与合法帧锚点恢复 |
| ADR-0186 | 驱动鉴权失败源点异常上报 | 安全校验 / 异常遥测 | 已采纳，待驱动运行验证 | ValidateToken 失败分支源点上报、上层拒绝状态透传、Token 不匹配去重 |
| `ADR-0188`（`0188-mouclass-mouse-ioctl-and-topmost-foreground.md`，位于 `maplestory` 分支） | `MouClass` 驱动级鼠标注入 IOCTL 与窗口置顶同步激活前台契约 | 驱动级鼠标 / 窗口置顶前台 / `OK12:DRV` | 已采纳，编译与 ABI 对齐通过 | `IOCTL_MK_SEND_MOUSE (0x912)`、`MouClass` 全量/RDP 广播、置顶默认设前台、`drv_key.py` 消除 `LLMHF_INJECTED` |
| [ADR-0191](0191-rpc-xpress-threshold-and-raweth-pipelining.md) | RPC XPRESS 压缩阈值提升、早期采样门禁与全协议并发流水线分层 | RPC 压缩门禁 / RawEth-TCP-USB 流水线 | 已采纳 | `< 16KB` 跳过 XPRESS 压缩、4KB 样本 15% 增益门禁；RawEth/TCP `<= 2` 页直入 16/64 槽流水线，TCP 仅 `cQueued > 0` 提前交棒、多页保留 `bSameBatch`；废除 `sendqueue` 与 `WaitForSingleObject(2)` 15.6ms 陷阱 |
| [ADR-0192](0192-usb-bounded-duplex-pipeline-and-streaming-flush.md) | USB 有界全双工流水线、小包直通跳过 XPRESS 与驱动端流式早发冲刷 | USB 全双工流控 / 256KB 流式切槽 | 已采纳 | 客户端引入 `2` 波次 / `1.875MB` 在飞信用免疫双槽死锁，解除半双工停等；USB `<= 2` 页旁路 `CombineNng` 直通 64 槽并消除 32KB XPRESS 压缩；驱动满 `256KB` 且后续有帧时异步早发切槽 |
| [ADR-0193](0193-vmp36-auto-pack-and-kernel-safety-hardening.md) | VMP 3.6.0 全链路自动加壳签名流水线与内核栈/IRQL/SEH 安全加固 | VMP 加壳自动化 / 内核安全 | 已采纳 | `ENABLE_VMP_PROTECTION=1` 自动 `VMProtect_Con.exe` + `CSignTool.exe`；`.vmp0` 非分页节替代 `PAGE`；剥离 4 个 Monitor 嵌套消减 24KB 栈溢出；`DrvSecurity`/`PayloadDecryptor` 单出口与 SEH 外提；0 警告收口 |
| [ADR-0194](0194-cloud-compute-lease-microvm-and-encrypted-offsets.md) | 三层抗 Dump 云端函数计算、MicroVM 动态字节码与全量内存加密偏移表架构 | 云端计算 / 抗 Dump / 全链路 `ENABLE_AUTH` | 已采纳 | `0x100E`~`0x1010` 300s 盲签租约与 `s_LeaseRenewMu` 并发防自毒化；20 指令动态 MicroVM 与 16-bit 分块无符号 64 位 PHP 模拟器；双缓冲 `EncOff` 全量 177 槽；全工程统一正向 `ENABLE_AUTH`（含 `MainDrv` 原 `NO_AUTH` 重构）；`keySaleSystem` 后台管理与安全码前置校验 |
| [ADR-0195](0195-vmp-encryption-engineering-standards.md) | 全栈 (R0/R3) VMProtect 3.6 加密标记、防嵌套与构建验收工程规范 | VMP 保护 / 防嵌套 / 验收门禁 | 已采纳 | 确立 `Ultra`/`Mutation`/`Virtualization`/热路径禁标分级；强制单入口单出口、`__declspec(noinline)`+前置早退防 Marker 地址冲突、严禁跨库 Ultra 嵌套、块内禁 SEH、内核禁 `PAGE` 节（用 `.ksec`）；出厂强校验 `VmpResidual=0` 与签名 `Valid` |
| [ADR-0196](0196-auth-lease-hardening-and-driver-lifecycle-gates.md) | 驱动鉴权租约硬化、扩展配置边界校验与生命周期原子门禁规范 | 鉴权租约 / 生命周期 / 内存边界 | 已采纳 | 新增 `DRV_BOOT_FLAG_EXTENDED_CONFIG` 严格门控 ManualMap 980B 强转；`KeQueryInterruptTime` 单调租约状态与防溢出 `120s` 容差；挑战应答移除 `0` 旁路并增加 3 次失败熔断；`s_AuthInvariantSeq` seqlock 与 `s_IntegrityState` 原子初始化；`IsValidUserRange` 用户态指针全量校验；`s_DeviceActivated`/`InterlockedExchangePointer` 根除 Double-Delete；RPC/WSK/UDP 零密钥与明文降级拒绝及日志密钥脱敏 |
| [ADR-0197](0197-eth-usb-transport-hardening-and-plain-payload-exemption.md) | ETH/USB 跨端稳定性加固、并发性能优化与明文载荷显式豁免规范 | ETH/USB 传输层 / RPC 并发 / 架构豁免 | 已采纳 | ETH/USB 显式豁免 `ADR-0031` 载荷流加密；`leechusb_client.c` 延后 `RAW_IO`/异步预读保持同步读；双端补全绑定/线程/TX/关闭排空屏障与代际槽位状态机（根除 UAF/ABA）；`eth_server.cpp` 消除裸 `ExFreePool`、`usb_hub.c` 消除内核 SEH 并收紧跨页校验；统一 1B `UCHAR` Pipe Policy、1024B 对齐续读、4 发送槽与 `ADR-0191` 压缩对齐 |
| [**ADR-0198**](0198-usb-instancepath-vidpid-identity-forgery.md) | USB 设备身份伪造：InstancePath VID/PID 等长原地覆写与设备栈描述符虚拟化 | 反作弊对抗 / USB 设备身份 / ACE 阻断子系统 | 已采纳 | ACE 实测 `InstancePath` 恒为 `_DEVICE_NODE + 0x28`（`0x140027645: lea 0x28(%rdi)`），解析锚点为 `VID_`/`&PID`/`PID_`/`&MI`/`\`；VID/PID 均为 4 位 hex，等长原地覆写零分配零释放；URB 完成例程内等长改写 `idVendor/idProduct` 补齐交叉校验 | 严禁改锚点本身与 `UNICODE_STRING` 三字段；严禁抢 `MajorFunction[0x1B]`（ACE 完整性校验）；严禁注册 PnP 类过滤器（服务常驻暴露）；`0x138` 扩展偏移必须带自学习回退与四重校验 |
| [**ADR-0199**](0199-per-cpu-pte-engine-and-rw-hardening.md) | Per-CPU 零锁 PTE 窗口、物理 RAM 白名单校验与驱动读写链路加固 | 内存读写引擎 / CR3 缓存 / RPC 分发 / VT Hypercall | 已采纳，编译与 IAT 核查通过 | 4096 槽 Per-CPU 独立零锁窗口 + 64B 对齐 + 16 页批升降 `DISPATCH_LEVEL` + 高位散列；CPUID `MAXPHYADDR` + $O(\log N)$ RAM 二分白名单移出热路径 SEH；修 Scatter $O(N^2)$/`WriteScatter` 脏 `f`/`cActiveRequests` UAF/池泄漏/Bytecode 溢出/VT 参数反转与 vCPU 死循环 |
| [**ADR-0200**](0200-vt-abi-ssot-warning-gates-and-core-p0-fixes.md) | VT 框架共享 ABI 单一真相源、编译警告门禁与核心 P0 止血规范（Batch 0 + Batch 1） | VT-x / AMD-SVM / ABI 治理 / 构建门禁 | 已采纳（构建与门禁通过，双平台实机待复测） | 清理 6 组 0 调用死代码并断链 `business_backup/pmo/`；新建 `vt/common/vt_abi.h` 统一 `MAPCTL_HV_DIAG_LAYOUT_VERSION (27)` 与三组正交 `diag.flags` 位；三份 VT `.vcxproj` 废除 `/W0` 启用 `/W3 /we4706 /we4715 /we4700 /we4701`；动态补入 `KeExpandKernelStackAndCalloutEx` 实现 24 KiB 扩栈 `ProbeHypervisorActive` 并移除 `CR4.VMXE` 误拦；修复物理读反序、AMD 崩溃 `sys_cr3 -> STGI -> HSAVE -> EFER` 安全序、`PAGE_SIZE=0x1000` + 首 2 MiB 静态预拆、Bootstrap `HANDOFF_DROPCTL` 8.8 KiB 离栈与状态 IOCTL 互斥及原子删设备 | 严禁恢复 `/W0` 或复用 `diag.flags` bit 1；严禁低栈裸发 `VMCALL`/`VMMCALL` 或在含 `__try` 函数内使用 RAII 析构锁（`C2712`）；`VtEngine` 读 IRQL 须用 `__readcr8()` 守 Zero IAT |
| [**ADR-0201**](0201-vt-ring-minus1-stability-and-multicore-concurrency.md) | VT 框架 Ring -1 稳定性与多核并发规范（Batch 2：`A-P0-07` ~ `A-P0-13`、`A-P0-15`） | VT-x / AMD-SVM / Ring -1 并发 / EPT & NPT 单所有者 | 已采纳（构建与 60 项门禁/Zero IAT 通过，双平台实机待复测） | 5 处 Hypercall 切换跨页安全原语并加 4096 步上限；补齐 Intel EPT 与 AMD `npt_exec_view` `>=512 GiB` 映射；修 MTF 直映校验、补 `INVEPT` 并改三套 MTF 为非短路协调器；64 页预分配宿主页表池消除 Ring -1 OS 分配与日志；修 `vmcall.asm`/`vm-exit.asm` 自停机与 `vmresume` 失败拦截、Host NMI 走 NMI-window、双端 `LMSW` 保 `CR0.PE=1`、跨平台扩展栈反查；补齐 `spin_lock::release` 屏障与页表无锁原子领用、严守每核 EPT/NPT 单所有者与 `vtcall-hook` 全核归零清槽；动态补入 `KeIpiGenericCall` 实现双端全核对称 `Eh*` 及进程退出前强制拆双视图；修复 Normal 模式清空宿主设备链、Intel 回滚漏判与 `vcpu_count <= 64` 边界防护 | 严禁跨 Ring 0/Ring -1 共享自旋锁；严禁跨核改写他核运行中 `ept`/`npt`/`probe_mtf`；`vcpu_ept_data` 禁在 `mmr[120]` 与 `mmr_mtf_pte` 间插字段（`struct vcpu` 仅尾增）；`vmresume` 后禁滑入 `stop_virtualization`；Host NMI 禁直写 VMCS 注入字段 |
| [**ADR-0202**](0202-vt-p1-parity-event-ring-worker-drain-and-trampoline-hardening.md) | VT 框架 P1 跨平台对齐、事件环无锁快照、维护工作项排空与跳板加固规范（Batch 3：`A-P1-01` ~ `A-P1-08`） | VT-x / AMD-SVM 对齐 / 事件环 / Zero IAT / 跳板安全 | 已采纳（构建与 60 项门禁/Zero IAT 通过，双平台实机待复测） | 修复 Intel MSR 位图整字节覆写；AMD 禁写 `tlb_control=0`、队列先清位再扫、3 态发布、每核 `memcheck` 缓冲与跨核 TLB 广播；事件环 32 条无锁快照拷贝、紧凑弹出、禁回退 `next_seq`；`GenericMaintenanceWorker` 生产启用 + 动态 `KeFlushQueuedDpcs` 无超时排空 + 回调自注销/在飞排空屏障；补齐 94~97 Hypercall、AMD 消费 `host_rsp_next`/开放 `{0x2005,0x5004,0x5005}`/推 HOOK 事件、双端 `eh_*` 归一化 `system_cr3`；Intel 停机/转储改 MSR 写 FS/GS 基址与 `DEBUGCTL`/PT/LBR 能力位门控；跳板读原页失败中止 + `hde64s` 拒 RIP 相对/相对分支 + 合并双静态锁；Bootstrap Payload 失败回滚及 `ReadVa` 规范地址/如实字节数校验 | 严禁在 `activate/deactivate_npt_exec_root` 写 `tlb_control=0`；严禁持事件锁访问 Guest 页表或回退 `next_seq`；Zero IAT 严禁调静态导入 `KeInitializeEvent` 的 `ExInitializeFastMutex` 宏；严禁为 RIP 相对或相对分支前导指令生成无重定位跳板 |
| [**ADR-0203**](0203-vt-p2-leak-bounds-and-header-pack-cleanup.md) | VT 框架 P2 回滚泄漏、边界回绕、并发发布序与头文件对齐收口规范（Batch 4：`A-P2-01` ~ `A-P2-04`） | VT-x / AMD-SVM 回滚清理 / 边界与并发发布序 / 头文件 ABI | 已采纳（全 5 二进制构建、60 项门禁/SHA-256 与 Zero IAT 通过，双平台实机待复测） | AMD `rollback_started_vcpus` 两阶段释放全量 `0..vcpu_count-1` 预分配 `svm_vcpu_state`（根除 ~18.3 MiB/核泄漏）；`RpcDispatcher::Init` 失败补调 `VtEngine::Cleanup`、`VtEmbeddedAllocate` 判空 `ZwFreeVirtualMemory`；`apply_pages.inl` 顶端页计数循环防回绕、`EhRemoveAllByProcess` 32 PFN 分批全量清空、`FindBlank*` 上限 `0x100000`、`VhTramp`/待隐藏队列先填字段 + `_ReadWriteBarrier()` 后发布 `count` 与 `_InterlockedExchange` 解锁、`hook_dispatch.inl` 消除死分支；`loader_common.h` 补齐 `#pragma pack(pop)` | 多核预分配资源回滚须按 `vcpu_count` 释放；Ring -1 扩表严禁先增 `count` 后写字段；头文件 `#pragma pack(push, 1)` 必须就近 `pop` 严禁跨越 `<winioctl.h>` 泄漏 |
| [**ADR-0204**](0204-strict-clientid-challenge-handshake-and-keepalive-resync.md) | 严格 ClientId 心跳挑战握手状态机、单槽重置与 USB 级联告警降噪 | 鉴权心跳 / 挑战应答 / USB 降噪 | 已采纳（双端编译通过，待配套发布） | 挑战槽扩容至 16 对齐 `RpcDispatcher`；`MkRpc_HandleClose` 改调 `ResetChallengeSlot`；`VerifyAndRefreshChallenge` 加 `noinline`、拒绝 `ClientId=0`、仅允许 `PING_REQ(qwResponse=0)` 建握、未初始化槽拒绝并返回 `Init=0/1` 诊断字段；`usb_server.c` 跳过心跳 `STATUS_ACCESS_DENIED` 重复上报 | 驱动 2.0 必须与含 `leech-core-vmm` `ADR-0002` 的新 `leechcore.lib` 配套发布；VMP 块内禁 `return`/SEH/持锁上报/嵌套 VMP |
| [**ADR-0205**](0205-transport-init-single-root-alert-and-pre-card-format.md) | 传输层初始化单一根因上报收敛与异常卡片纯 `<pre>` 格式规范 | 异常遥测 / 传输层初始化 / 卡片格式 | 已采纳（修订 `ADR-0109`） | 移除 `SetLastError*` 隐式 `STATUS_UNSUCCESSFUL` 上报并新增 `HasLastErrorDesc`；`Eth`/`Wsk`/`Usb` 初始化失败统一只写描述，由 `StartTransportByIo` 单次上报根因；`EthServer_DmFatal` 仅运行期上报；驱动与加载器卡片去除 `<code class="language-text">` 改用纯 `<pre>` | 严禁在 `SetLastError*` 重新挂接隐式上报；严禁在告警卡片嵌套 `<code class="language-text">` |

- ADR-0198：USB 设备身份伪造通道确立。ACE-CORE302706.sys 反汇编实证 `InstancePath` 恒为 `_DEVICE_NODE + 0x28`（所有支持 build 收敛到 `lea 0x28(%rdi)`），VID/PID 解析锚点常量为 `VID_`(0x140055B60)/`&PID`(0x140055B70)/`PID_`(0x140055B80)/`&MI`(0x140055B90)/`\`(0x140055200)，大小写敏感；设备对象到 devnode 路径为 `*(DevObj+0x138) → +0x28`。据此采用"InstancePath 缓存等长原地覆写（主）+ 运行期 PDO 过滤设备 URB 描述符等长改写（辅）"双通道，禁止 PnP 类过滤器与 `MajorFunction[0x1B]` 争抢。

---

## 补齐索引（历史未挂链 ADR 全量清单）

> 以下 **52 篇**磁盘 ADR 文件在先前索引中遗漏链接（含 33 篇无前缀 `NNNN-*.md` 与 19 篇 `ADR-NNNN-*.md`），现按文件名提取原文首个 `# ` 标题补齐挂链，确保磁盘全部 **203 篇** ADR 100% 覆盖且 **0 断链**。

### 历史编号格式混用与同号冲突备注

- **命名格式混用**：磁盘同时存在 `NNNN-<slug>.md`（180 篇）与 `ADR-NNNN-<slug>.md`（23 篇：`ADR-0164`~`ADR-0188`）。按历史不可篡改规范，均保留原文件名。
- **同号冲突清单**：
  - `0051`：`0051-driver-plaintext-and-pe-metadata-stripping.md` 与 `0051-vt-hypervisor-framework-integration.md`
  - `0065`：`0065-bootstrap-ucxxrt-wdf-unload-wrapper-preservation-bsod-0xd4.md` 与 `0065-persistent-module-list-anchor-and-worker-av.md`
  - `ADR-0171`：`ADR-0171-auto-prepare-spoofcall.md` 与 `ADR-0171-ucx-roothub-pdo-direct-urb-and-handleless-winusb.md`
  - `0172` / `ADR-0172`：`0172-dxgk-hash-resolution-and-session-crypt-key-sync.md` 与 `ADR-0172-shellcode-static-arena-and-reentry-gate.md`
  - `0181` / `ADR-0181`：`0181-amd-npt-multi-page-exec-view-and-x2-sync.md` 与 `ADR-0181-x2-deep-unwind-failsafe.md`
  - `0182` / `ADR-0182`：`0182-usb-cross-driver-dedup-and-report-category-enrichment.md` 与 `ADR-0182-x2-shared-log-page.md`
  - `0185` / `ADR-0185`：`0185-transport-layer-eth-usb-wsk-performance-overhaul.md` 与 `ADR-0185-eth-usb-reassembly-desync-recovery.md`
  - `0186` / `ADR-0186`：`0186-ollvm-string-obfus-phi-empty-category-fix.md` 与 `ADR-0186-driver-auth-failure-reporting.md`

| 文件名 / 链接 | 文档标题 |
| :--- | :--- |
| [0008-headless-physical-canary-and-kuser-shared-data-removal.md](0008-headless-physical-canary-and-kuser-shared-data-removal.md) | ADR-0008: 纯游离物理页(MDL)防重复加载暗桩与废除KUSER_SHARED_DATA写入架构决策 |
| [0096-migrate-check-abi-terminal-gate.md](0096-migrate-check-abi-terminal-gate.md) | ADR-0096: MigrateCheck ABI 不匹配终止重试 |
| [0097-amd-resident-diag-version-source-of-truth.md](0097-amd-resident-diag-version-source-of-truth.md) | ADR-0097: AMD Resident 诊断版本使用 ABI 宏 |
| [0099-usb-mode-skip-wfp-callout-replacement.md](0099-usb-mode-skip-wfp-callout-replacement.md) | ADR-0099: USB 传输模式下免除 WFP Callout 替换与误报规避规范 |
| [0100-host-loader-cleanup-ping-gated-5s-delay.md](0100-host-loader-cleanup-ping-gated-5s-delay.md) | ADR-0100: 宿主加载器(HostLoader)仅在 Ping 成功后延迟 5 秒粉碎规范 |
| [0110-amd-resident-migration-release-gate.md](0110-amd-resident-migration-release-gate.md) | ADR-0110: AMD ResidentPayload 迁移与旧 Hypervisor 映像释放门禁 |
| [0117-shellcode-dual-view-interface.md](0117-shellcode-dual-view-interface.md) | ADR-0117: R3 Hook 与 shellcode 的 EPT 双视图接口 |
| [0120-project-specific-xuservar-init.md](0120-project-specific-xuservar-init.md) | ADR-0120: 项目专用 XUserVarInit 初始化镜像 |
| [0121-debug-shellcode-project-config-replica.md](0121-debug-shellcode-project-config-replica.md) | ADR-0121: DebugShellcode 项目配置对齐 DeltaForceDecrypt |
| [0122-shellcode-executable-target-name.md](0122-shellcode-executable-target-name.md) | ADR-0122: Shellcode EXE 产物命名 |
| [0123-shellcode-notepad-messagebox-init.md](0123-shellcode-notepad-messagebox-init.md) | ADR-0123: DebugShellcode Notepad 消息框初始化与动态解析 |
| [0124-generic-runtime-shellcode-types.md](0124-generic-runtime-shellcode-types.md) | ADR-0124: DebugShellcode 运行时结构通用命名与 XOR 依赖清理 |
| [0125-shellcode-unified-dispatch.md](0125-shellcode-unified-dispatch.md) | ADR-0125: Shellcode 统一 dispatch 入口 |
| [0126-embedded-shellcode-notepad-hook.md](0126-embedded-shellcode-notepad-hook.md) | ADR-0126: Notepad 调试用 Shellcode.exe 内嵌与直接 Hook |
| [0127-shellcode-internal-message-init.md](0127-shellcode-internal-message-init.md) | ADR-0127: Shellcode 内部完成调试消息初始化 |
| [0128-notepad-hook-continuation-and-runtime-hardening.md](0128-notepad-hook-continuation-and-runtime-hardening.md) | ADR-0128: Notepad 影子入口透明继续执行与运行时初始化加固 |
| [0129-notepad-wndproc-hook-target.md](0129-notepad-wndproc-hook-target.md) | ADR-0129: Notepad 调试 Hook 目标切换为窗口过程 |
| [0130-release-vtresident-utf8-build-fix.md](0130-release-vtresident-utf8-build-fix.md) | ADR-0130: Release VtResidentPayload UTF-8 编译选项修复 |
| [0131-notepad-shellcode-hook-diagnostics.md](0131-notepad-shellcode-hook-diagnostics.md) | ADR-0131: Notepad Shellcode Hook 关键阶段诊断日志 |
| [0132-notepad-hook-dual-view-switch.md](0132-notepad-hook-dual-view-switch.md) | ADR-0132: Notepad Hook 点双视图独立开关 |
| [0134-notepad-hook-copy-on-write-isolation.md](0134-notepad-hook-copy-on-write-isolation.md) | ADR-0134: Notepad Hook 进程私有 COW 写入隔离 |
| [0135-notepad-hook-stolen-byte-trampoline.md](0135-notepad-hook-stolen-byte-trampoline.md) | ADR-0135: Notepad Hook 被覆盖指令回放跳板 |
| [0136-machenike-automatic-shellcode-embedding.md](0136-machenike-automatic-shellcode-embedding.md) | ADR-0136: Machenike 编译前自动更新内嵌 DebugShellcode 镜像 |
| [0137-shellcode-text-only-copy-base.md](0137-shellcode-text-only-copy-base.md) | ADR-0137: Shellcode 仅复制 `.text` 并以 TextBase 作为首地址 |
| [0144-notepad-private-process-view-writeback.md](0144-notepad-private-process-view-writeback.md) | ADR-0144: Notepad 私有进程视图写入与回读校验 |
| [0145-plan1-local-gadget-fallback-and-hook-readback.md](0145-plan1-local-gadget-fallback-and-hook-readback.md) | ADR-0145: 方案1本地 Gadget 兜底与 Hook 私有视图回读门禁 |
| [0146-stolen-byte-relative-instruction-fail-closed.md](0146-stolen-byte-relative-instruction-fail-closed.md) | ADR-0146: Stolen Bytes 拒绝 RIP 相对与相对分支指令 |
| [0147-messagebox-reentrancy-gate.md](0147-messagebox-reentrancy-gate.md) | ADR-0147: MessageBoxW 调用的并发重入门禁 |
| [0157-exception-reporter-drain-and-wsk-completion-uaf-bsod-0xd1.md](0157-exception-reporter-drain-and-wsk-completion-uaf-bsod-0xd1.md) | ADR-0157: 异常上报组件卸载排空屏障与彻底根除 WSK 完成例程 UAF 引发的 BugCheck 0xD1 |
| [0158-plan2-x1-stack-shadow-space-restore.md](0158-plan2-x1-stack-shadow-space-restore.md) | ADR-0158: 方案2 X1 私有栈恢复与公共影子空间补偿 |
| [0159-shellcode-mode-and-unified-deep-unwind-switch.md](0159-shellcode-mode-and-unified-deep-unwind-switch.md) | ADR-0159: Shellcode 调用模式与统一深层展开开关 |
| [0172-dxgk-hash-resolution-and-session-crypt-key-sync.md](0172-dxgk-hash-resolution-and-session-crypt-key-sync.md) | ADR-0172: dxgkrnl 导出表数值哈希解算与会话密钥失步根因规约 |
| [0181-amd-npt-multi-page-exec-view-and-x2-sync.md](0181-amd-npt-multi-page-exec-view-and-x2-sync.md) | ADR-0181：AMD NPT 多页执行视图与 X2 补丁一致性修复 |
| [ADR-0164-spoofcall-extended-abi-frame.md](ADR-0164-spoofcall-extended-abi-frame.md) | ADR-0164: SpoofCall 扩展参数帧与浮点 ABI |
| [ADR-0165-spoofcall-cxx20-result-type.md](ADR-0165-spoofcall-cxx20-result-type.md) | ADR-0165: SpoofCall 返回类型推导兼容 C++20 |
| [ADR-0166-spoofcall-convenience-macro.md](ADR-0166-spoofcall-convenience-macro.md) | ADR-0166: SpoofCall 便捷调用宏 |
| [ADR-0167-message-text-stack-lifetime.md](ADR-0167-message-text-stack-lifetime.md) | ADR-0167: MessageBox 文本与类型改为调用栈局部状态 |
| [ADR-0168-context-in-runtime-data.md](ADR-0168-context-in-runtime-data.md) | ADR-0168: 将 SpoofCall 上下文绑定到 UserVar 运行时数据 |
| [ADR-0169-bound-spoof-function-scope.md](ADR-0169-bound-spoof-function-scope.md) | ADR-0169: 绑定作用域的通用 SpoofCall 函数对象 |
| [ADR-0170-explicit-uservar-spoof-call-macro.md](ADR-0170-explicit-uservar-spoof-call-macro.md) | ADR-0170: 恢复显式 UserVar 的 SpoofCall 调用宏 |
| [ADR-0171-auto-prepare-spoofcall.md](ADR-0171-auto-prepare-spoofcall.md) | ADR-0171: SpoofCall 自动准备运行时上下文 |
| [ADR-0171-ucx-roothub-pdo-direct-urb-and-handleless-winusb.md](ADR-0171-ucx-roothub-pdo-direct-urb-and-handleless-winusb.md) | ADR-0171: USB 传输层零 IOCTL 内存管道扫描与 WinUsb 句柄电源状态机修正 |
| [ADR-0172-shellcode-static-arena-and-reentry-gate.md](ADR-0172-shellcode-static-arena-and-reentry-gate.md) | ADR-0172: Shellcode 单页静态 Arena、深层保存区隔离与按槽位函数表加密 |
| [ADR-0173-shellcode-native-current-stack-alignment-fix.md](ADR-0173-shellcode-native-current-stack-alignment-fix.md) | ADR-0173: Shellcode Native 当前栈路径 ABI 对齐修复 |
| [ADR-0174-shellcode-deep-unwind-return-stack-restore-fix.md](ADR-0174-shellcode-deep-unwind-return-stack-restore-fix.md) | ADR-0174: Shellcode Deep Unwind 返回路径栈帧恢复修复 |
| [ADR-0178-x1-private-stack-frame-copyback.md](ADR-0178-x1-private-stack-frame-copyback.md) | ADR-0178: X1 深层私有栈返回前回写原生保存帧 |
| [ADR-0179-vmcall-hook-deferred-driver-events.md](ADR-0179-vmcall-hook-deferred-driver-events.md) | ADR-0179：VMCALL Hook 延迟事件回调到 Machenike 驱动 |
| [ADR-0180-x2-midfunction-original-rsp-anchor.md](ADR-0180-x2-midfunction-original-rsp-anchor.md) | ADR-0180: X2 中段挂钩的原生栈锚点与返回地址诊断修复 |
| [ADR-0181-x2-deep-unwind-failsafe.md](ADR-0181-x2-deep-unwind-failsafe.md) | ADR-0181：X2 深度模式崩溃隔离门禁 |
| [ADR-0182-x2-shared-log-page.md](ADR-0182-x2-shared-log-page.md) | ADR-0182：X2 共享区无锁环形日志队列 |
| [ADR-0185-eth-usb-reassembly-desync-recovery.md](ADR-0185-eth-usb-reassembly-desync-recovery.md) | ADR-0185：以太网组装竞态与 USB FIFO 失步恢复闭环 |
| [ADR-0186-driver-auth-failure-reporting.md](ADR-0186-driver-auth-failure-reporting.md) | ADR-0186：驱动鉴权失败源点异常上报 |
