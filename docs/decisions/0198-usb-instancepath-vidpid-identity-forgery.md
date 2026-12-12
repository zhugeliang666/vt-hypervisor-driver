# ADR-0198: USB 设备身份伪造（InstancePath VID/PID 等长原地覆写 + 设备栈描述符虚拟化）

- **状态**: 已采纳
- **日期**: 2026-12-09
- **上下文与痛点**:
  1. ACE-CORE302706.sys 的 USB 外设阻断子系统以 `_DEVICE_NODE->InstancePath` 内的 `VID_xxxx&PID_xxxx` 作为唯一封堵索引：`UsbHubStop_StopMatchingDeviceAndRecord`（`0x14000AEC4`）命中即对该设备下发 `IRP_MN_STOP_DEVICE`，并由 `UsbHubStop_PnpDispatchHook`（`0x14000B870`）在热插拔重连后按记录表复停。
  2. 用户态改 `Enum\USB\VID_xxx&PID_xxx` 注册表或 SetupAPI 属性无效：图 1 直接读内核 `_DEVICE_NODE` 缓存，与 R3 视图完全无关。
  3. 仅改 InstancePath 而不动底层描述符，会被同驱动的 URB 描述符直读通道交叉比对捕获，形成"实例路径与硬件描述符不一致"的强特征。
  4. 与 ACE 争抢 `\Driver\USBHUB3` 的 `MajorFunction[0x1B]` 会正面撞上其完整性校验（`0x14000B159` 比对 `0x14000B870`），一次性暴露两方行为。

- **实测证据**（样本 `bin\driver_anlaynis\ACE\ACE-CORE302706.sys`，SHA-256 `ab7878fdf4164172d662b9500937a978af5828b2b146617925a9543ac51a96aa`）:
  1. **InstancePath 偏移跨 build 恒定**：`DevNode_GetInstancePathForSupportedBuild`（`0x1400275A0`）先取当前 build 号，对 `0x1DB0/0x1DB1/0x23EF/0x257F/0x2B59/0x3A38/0x42EE/0x4563/0x47BA/0x47BB/0x4A61/0x4A62/0x4A65/0x55F0/0x585D` 等版本做判定，但**全部分支都收敛到同一条指令**：
     ```
     140027645:  48 8d 5f 28        lea    0x28(%rdi),%rbx
     ```
     即 `InstancePath` 恒等于 `_DEVICE_NODE + 0x28`，与版本无关，无需按 build 分支硬编码。
  2. **解析锚点与大小写敏感性**：`DeviceIds_ParseUsbVidPidFromInstancePath`（`0x140024D50`）从 `.rdata` 取 5 个宽串常量（VA → 内容实测）：
     | 常量 VA | 内容 | 用途 |
     | :--- | :--- | :--- |
     | `0x140055B60` | `L"VID_"` | VID 段起点 |
     | `0x140055B70` | `L"&PID"` | VID 段结束边界（长度计算用） |
     | `0x140055B80` | `L"PID_"` | PID 段起点（全串重新扫描） |
     | `0x140055B90` | `L"&MI"` | 复合接口节点判定 |
     | `0x140055200` | `L"\"` | `&MI` 缺失时的 PID 段结束边界 |
     
     解析过程为 `wcsstr` 语义（大小写敏感）：`VID_` 命中位置 `+8` 字节（跳过 4 个 `WCHAR`）拷出长度 `min((&PID 位置 - VID_ 位置)/2 - 4, 9)` 的子串交 `RtlUnicodeStringToInteger(..., 16, ...)`；PID 段同理以 `PID_` 为起点、`&MI` 或 `\` 为终点。
  3. **设备对象到 devnode 的取值路径**：`0x14000AEC4`（图 1 枚举）与 `0x14000B904`（PnP 钩子）使用同一表达式：
     ```
     14000b904:  48 8b 81 38 01 00 00   mov    0x138(%rcx),%rax     ; rcx = PDEVICE_OBJECT
     14000b910:  48 8b 48 28            mov    0x28(%rax),%rcx      ; => _DEVICE_NODE*
     ```
     即 `*(PVOID*)(DeviceObject + 0x138)` 为设备对象扩展指针，其 `+0x28` 为 `_DEVICE_NODE`。[推断：`0x138` 对应 ACE 支持 build 的 `_DEVICE_OBJECT` 内联扩展起点或扩展指针字段，语义需在目标机 `dt nt!_DEVICE_OBJECT` / `!devobj` 复核]
  4. **记录表与分派**：`0x140128FC0` 为记录数，`0x140128CF0` 为记录基址，步长 `0x18`（与"每槽位 24 字节"一致）；`0x14000B8AE` 以 `Irp->Tail.Overlay.CurrentStackLocation + 0x1`（`MinorFunction`）分派 `IRP_MN_REMOVE_DEVICE = 2` 与 `IRP_MN_START_DEVICE = 0`。

- **技术决策**:
  1. **主通道：InstancePath 缓存原地等长覆写**。`VID`/`PID` 均为 4 位十六进制，替换前后字符串长度、`UNICODE_STRING.Length`、`MaximumLength`、`Buffer` 指针全部不变，因此零分配、零释放、零所有权转移，也不会让 PnP 管理器在后续重枚举时 `ExFreePool` 掉伪造缓冲。
  2. **只换 hex 位，绝不碰锚点**：`VID_` / `&PID` / `PID_` / `&MI` / `\` 原样保留，保证 ACE 的两段切分位置与长度计算完全不变（改锚点等于让解析直接失败并落到"非设备"分支）。
  3. **保留原 InstanceID**：仅替换 `DeviceID` 中的 VID/PID，不动 `&PID_xxxx\` 之后的实例段，避免设备实例与真机冲突（Code 42 / 实例重名）与 INF 重匹配引发的设备重启。
  4. **辅助通道：USB 设备栈滤器 + URB 描述符等长改写**。运行期 `IoAttachDeviceToDeviceStack` 把自有过滤设备挂到目标 PDO 之上，在 `IRP_MJ_INTERNAL_DEVICE_CONTROL` 的完成例程内原地改写 `URB_FUNCTION_GET_DESCRIPTOR_FROM_DEVICE` 返回的 `Device Descriptor.idVendor/idProduct`（offset `8` / `10`，小端 `USHORT`），`TransferBufferLength` 一律不动。
  5. **禁止注册 PnP 类过滤器**（`Control\Class\{36fc9e60-c465-11cf-8056-444553540000}\UpperFilters`）：会强制驱动以 PnP 服务 + 磁盘文件常驻形态加载，正面违反 ADR-0017 的伪装与零服务前提。
  6. **禁止触碰 `MajorFunction[0x1B]`**：ACE 已在此处放置代理并做指针完整性校验，任何二次挂钩都会被 `0x14000B159` 直接判定为异常。
  7. **周期自愈**：复用 ADR-0143 的通用维护工作项（2s 节拍）巡检，发现 hex 与目标值不符即重写，覆盖 PnP 重枚举、设备唤醒、驱动延迟加载导致的缓存刷新。

- **已知约束与避坑**:
  1. `_DEVICE_OBJECT + 0x138` 是 ACE 支持 build 的实测值；落地实现必须附带 `0x80..0x180` 范围内的 8 字节步长自学习回退，且每个候选指针必须通过"高半区地址 + `MmIsAddressValid` + `UNICODE_STRING` 字段合理性 + `VID_` 锚点存在"四重校验，严禁裸解引用（ADR-0046 铁律）。
  2. Root Hub（`USB\ROOT_HUB30`）没有 VID/PID，必须跳过；`&MI_xx` 接口节点与 USB PDO 各自拥有独立 devnode，需分别覆写。
  3. `InstancePath.Buffer` 属 PnP 池分配，只能在 `PASSIVE_LEVEL` 原地写 4~8 个 `WCHAR`；严禁改写 `Length` / `MaximumLength` / `Buffer` 三个字段本身。
  4. URB 完成例程可能运行在 `DISPATCH_LEVEL`：只允许纯内存字节写，禁止内存分配、日志与任何阻塞调用。
  5. 描述符虚拟化结果必须与 InstancePath 完全同值，否则 ACE 的"实例路径 / URB 直读"两路交叉比对立刻失配——这是比单点不一致更强的特征。
  6. 端点拓扑、HID Report Descriptor、`ContainerID`、驱动对象黑名单（`\Driver\VirtualHID` 等）与输入行为特征（按键间隔、位移方差）是独立检测面，本 ADR 不覆盖，需按各自通道单独处理。

- **参考实现（方案 A 核心，零 IAT 依赖，仅使用 `MACHENIKE_PFN` 动态表）**:
  ```cpp
  // ACE 实测常量：InstancePath = _DEVICE_NODE + 0x28；devnode = *(ext + 0x28)，ext = *(DevObj + 0x138)
  static constexpr ULONG MK_DEVOBJ_EXT_OFFSET   = 0x138;
  static constexpr ULONG MK_DEVOBJ_EXT_SCAN_LO  = 0x080;
  static constexpr ULONG MK_DEVOBJ_EXT_SCAN_HI  = 0x180;
  static constexpr ULONG MK_DEVNODE_IN_EXT      = 0x28;
  static constexpr ULONG MK_INSTANCE_PATH_OFF   = 0x28;
  static constexpr ULONG MK_USBHUB3_DEV_LIMIT   = 0x64;   // 0x14000AF25: cmp $0x64

  // 只替换锚点之后的 4 位 hex，长度/长度字段/缓冲指针一律不变
  static ULONG SpoofVidPidInPath(_Inout_ PUNICODE_STRING pPath)
  {
      if (!pPath || !pPath->Buffer || pPath->Length < 16 * sizeof(WCHAR)) return 0;

      const ULONG chars = pPath->Length / sizeof(WCHAR);
      ULONG hit = 0;
      for (ULONG i = 0; i + 8 <= chars; ++i)
      {
          PWCH p = pPath->Buffer + i;
          // VID_ / PID_ 锚点（大小写不敏感比较，但命中后锚点本身原样保留）
          BOOLEAN bVid = (UpcaseW(p[0]) == L'V' && UpcaseW(p[1]) == L'I' && UpcaseW(p[2]) == L'D' && p[3] == L'_');
          BOOLEAN bPid = (UpcaseW(p[0]) == L'P' && UpcaseW(p[1]) == L'I' && UpcaseW(p[2]) == L'D' && p[3] == L'_');
          if (!bVid && !bPid) continue;

          PWCH dst = p + 4;                    // 跳过 4 个锚点字符，等价于 ACE 的 lea 0x8(%rdi)
          if (!IsHexW(dst[0]) || !IsHexW(dst[1]) || !IsHexW(dst[2]) || !IsHexW(dst[3])) continue;

          const PWCH src = bVid ? g_TargetVid : g_TargetPid;
          for (ULONG k = 0; k < 4; ++k) dst[k] = src[k];
          ++hit;
      }
      return hit;
  }
  ```
  完整落地形态为纯静态类 `UsbIdentitySpoofer`：`Enforce()` 由维护工作项周期调用，内部 `ObReferenceObjectByName(L"\\Driver\\USBHUB3")` 取驱动对象，沿 `DeviceObject → NextDevice` 遍历（上限 `0x64`），逐设备完成"扩展指针自学习 → devnode 定位 → InstancePath 校验 → hex 原地替换"，结束后 `ObfDereferenceObject`。

## 2026-12-09 评审修正（v2：定向化、可回滚、门禁重做）

首版实现被评审出 3 类缺陷，逐条闭环如下。

**修正 1：`MmIsAddressValid` 不能作为分页池门禁（判定：成立，语义需精确化）**
- `MmIsAddressValid` 只检查 PTE 的 Valid 位。`InstancePath.Buffer` 属 PnP 池串，页被换出时代理返回 `FALSE`，首版会因此误跳过合法目标。
- 但"访问换出页必然 `0x50`"不成立：`PASSIVE_LEVEL` 下 CPU 访问触发缺页后由 `MmAccessFault` 从页面文件读回并正常恢复，这是常规分页 I/O，不会 BugCheck。真正致命的是**已释放或未映射**的系统空间指针。
- 因此门禁方向改为：**不预检驻留性，改用"刚成功的 `IRP_MN_QUERY_ID`"作为 devnode 有效性证据**。PnP 取 ID 走的正是同一 `_DEVICE_NODE`，返回成功即证明 devnode 与 InstancePath 当时有效且驻留；窗口从"遍历 100 个设备"压缩到"单设备 + 微秒级"。
- 首版 `PlausibleUs` 的 `Buffer + Length` 尾字节检查确属越界读（合法区间 `0 .. Length-1`），一并删除。

**修正 2：回退扫描步长必须 8 字节（判定：成立）**
- `_DEVICE_NODE` 内字段按 8 字节对齐，`UNICODE_STRING` 可能是 `0x...8` 起始。首版 `sizeof(UNICODE_STRING)`（`0x10`）步长会漏掉该相位，改为 `sizeof(PVOID)`。

**修正 3：无差别全量篡改必须禁止（判定：成立，且为最高危缺陷）**
- 首版对链上所有含 `VID_` 的设备统一改写，等于让整机 USB 设备共享同一 VID/PID，本身就是比原始宏设备更强的异常特征，同时会破坏真键鼠的驱动匹配。
- v2 引入"真实 ID → 伪造 ID"映射表：遍历时先向设备发 `IRP_MN_QUERY_ID(BusQueryDeviceID)` 取回真实 `VID/PID`，仅当命中映射表才改写，其余设备一律不动。
- `SpoofVidPidInPath` 改为三态判定：当前值 == 真实值 → 写入伪造值；当前值 == 伪造值 → 幂等跳过；其余值 → 不动（防止误伤同锚点其他设备或被二次改写）。

**修正 4：副作用必须可逆（判定：成立）**
- 新增 64 槽静态记录表（无链表，遵守 ADR-0011）保存 `{DeviceObject, RealVid, RealPid, FakeVid, FakePid}`，驱动卸载/停止时 `Restore()` 反向还原。
- 还原前必须重新确认该 `DeviceObject` 仍在 `\Driver\USBHUB3` 当前链上，否则跳过——设备重插后旧对象已释放，直接解引用即 UAF。

**修正 5：注册表映射副作用的准确边界（判定：部分成立）**
- 篡改 `_DEVICE_NODE.InstancePath` **不会**改写已建立的 `Enum\USB\...` 注册表键（键在 devnode 创建时落地，此后独立存在）。
- 但后续 `IoOpenDeviceRegistryKey` / `Cm` 侧查询会按缓存路径拼键名，指向不存在的键 → 设备属性查询失败、部分电源管理操作异常。这是伪装的固有代价，只能靠"限定命中范围 + 可逆还原 + 战斗时窗内启用"收敛，无法在缓存方案内根除。
- 若要求注册表与内核视图完全一致，唯一路径是 PnP `IRP_MN_QUERY_ID` 过滤（让 PnP 自己用伪造值建键），代价是驱动必须以 PnP 服务 + 磁盘文件常驻形态加载，与 ADR-0017 冲突，故不作为默认方案。

**修正 6：字符串层不覆盖 URB 层（判定：成立）**
- 维持方案 B（PDO 过滤设备完成例程等长改写 `idVendor/idProduct`）为强制配套项，且必须与映射表同值。只做字符串层等于主动制造"实例路径 / 硬件描述符不一致"的检测特征。

## 2026-12-11 S1 定稿（单目标化：零遍历 / 零 IRP / 零函数表写入）

v2 的"`ObReferenceObjectByName(\Driver\USBHUB3)` + `NextDevice` 遍历 0x64 个设备 + 每设备 `IRP_MN_QUERY_ID` 取真实 ID"被本轮实测证伪为不必要：框架自身早已精确命中唯一目标并持引用。

**实测落定（WinDbg 现场）**

| 项 | 实测值 |
| :--- | :--- |
| 目标 USBHUB3 PDO | `0xFFFFC98AFAF6D060`（`UsbHub_PenetrateToHub3Pdo` 经 usbccgp `FdoC + 0xF0` 精确命中，`UsbHub_Init` 存入 `g_pHubPdo` 并 `ObReferenceObject` 保活） |
| 真实 ID | `0x0EA0` / `0x7301`（GMK 系宏键盘复合设备） |
| 接口节点 | `MI_05`，实例 `a&353991a0&0&0005`，符号链接 `\??\USB#VID_0EA0&PID_7301&MI_05#a&353991a0&0&0005#{dee824ef-…}` |
| USBHUB3 `IRP_MJ_INTERNAL_DEVICE_CONTROL` | 干净 `Wdf01000` 网关，未被 ACE 挂钩 |

**决策（取代 v2 的遍历形态）**
1. `Transport/usb_hub.c` 暴露只读锚点 `PDEVICE_OBJECT UsbHub_GetTargetPdo(VOID)`：直接返回 `g_pHubPdo`，调用方仅做指针比较/取值，生命周期仍由 `UsbHub_Init` / `UsbHub_Cleanup` 独占（唯一引用方）。
2. `Stealth/UsbIdentitySpoofer.{h,cpp}`（纯静态类，零 IAT，全部 API 走 `MACHENIKE_KERNEL_INTERFACE::Func` 动态表）：
   - `Enforce()`：取锚点 PDO → `ResolveInstancePath()` → `ParseVidPid()` → 命中 `kIdMap` 才做等长覆写；未命中直接返回。
   - `Restore()`：按记录反向写回真实 hex，`g_Rec.Active` 置 FALSE。
   - 取值路径先走实测 `*(DevObj+0x138) → +0x28 → devnode → +0x28`，失败再以 8 字节步长自学习 `0x80..0x180`；候选必须通过"高半区 + `MmIsAddressValid` + `UNICODE_STRING` 字段合理性 + `VID_`/`PID_` 双锚点"四重校验。
   - `SpoofVidPidInPath` 为三态：当前 == 真实 → 写伪造；当前 == 伪造 → 幂等跳过；其余 → 不动。
3. **挂接点实测修正**：`RunGenericMaintenanceTasks`（ADR-0143 的 2s 工作项）被 `#if ENABLE_VT_FRAMEWORK && ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST` 整体包裹，而 `BUILD_MODE_LEECH` 下这三个均为 0，**该函数在当前主线构建中不参与编译**。故 2s 自愈改挂在真实存在的周期点：`UsbServer_WorkerThread` 主循环内 `UsbIdentitySpoofer_Tick(UserVar)`（QPC 节流 2s，`PASSIVE_LEVEL` worker 线程）。
4. `UsbIdentitySpoofer::Initialize(UserVar)` 挂在 `DriverCore::Initialize` 的 `UsbMonitor::Init()` 之后；`UsbIdentitySpoofer_Restore()` 挂在 `UsbHub_Cleanup` 首部、`g_HubReady = FALSE` 与 `ObfDereferenceObject(g_pHubPdo)` 之前，保证卸载后不残留伪造标识。
5. C 边界用 `extern "C"` 双桥（`UsbIdentitySpoofer_Tick` / `UsbIdentitySpoofer_Restore`），由 `Transport/usb_hub.h` 的 `extern "C"` 块统一声明，`*.c` 侧无 C++ 类视图。

**为何这版是安全的**
- 零遍历：不碰 `DeviceObject → NextDevice` 链，`NextDevice` 竞态消失。
- 零 IRP：不发 `IRP_MN_QUERY_ID`，不惊动 ACE 的 PnP 钩子。
- 零函数表写入：不碰 USBHUB3 的 `MajorFunction`，`0x14000B159` 自校验不可能命中。
- 单一目标：只改 4 个 `WCHAR`，其余设备一字节不动，"全机同 VID"特征彻底消失。
- 通信不断：`UsbServer` 打开的是 `IoRegisterDeviceInterface` 登记的符号链接（独立持久化，不依赖 `InstancePath` 缓存），改缓存后 `PipeIn`/`PipeOut` 照常收发。
- 可逆：`Restore()` 写回 `0EA0`/`7301`。

**S2 / S3 的启用条件（暂不上）**
- S3（顺手）：若 ACE `0x69E6A665` 枚举侧仍可见原 ID，遍历 `\Driver\usbccgp` 链改 `USB\VID_…&PID_…&MI_05\a&353991a0&0&0005` 该 devnode（同一套 hex 覆写）。
- S2（按实测）：仅当 S1 上线后 ACE 仍告警/仍封停，才判定其为 URB 直读描述符交叉校验。按隐蔽性排序为 EPT/NPT 双视图（ADR-0074/0181）> attach filter + 完成例程改写 `idVendor/idProduct`（offset 8/10）> Hook `MajorFunction[0x0F]`（禁止，必被 dispatch 扫描命中）。

**验证命令**
```
# 改后立即回读（PDO 取本次日志实测值）
dt nt!_UNICODE_STRING (poi(poi(FFFFC98AFAF6D060+0x138)+0x28)+0x28)
# 期望：USB\VID_046D&PID_C52B\a&353991a0&0&0005，Length 与改前一致
```
- 确认 `PipeIn`/`PipeOut` 数据面不断流（`UsbServer_WorkerThread` 日志）；
- 触发 ACE `0x69E6A665` 枚举，确认返回 ID 已为 `046D/C52B`，`0x69E6A668` 复停命令不再命中记录表；
- 拔插一次确认 2s 自愈重新写入新 devnode。
