# ADR-0204: 严格 ClientId 心跳挑战握手状态机、单槽重置与 USB 级联告警降噪

- **状态**: 已采纳
- **日期**: 2026-12-29
- **关联模块**: `Security/DrvSecurity.h`, `Security/DrvSecurity.cpp`, `Memory/RpcDispatcher.cpp`, `Transport/usb_server.c`
- **关联决策**: `ADR-0032`, `ADR-0053`, `ADR-0196`, 跨端配套 `leech-core-vmm` `ADR-0002`

## 一、 背景与问题根因

线上 `VK_PRO`（驱动 2.0）出现成对安全告警：`UsbServer_Dispatch` 报 `MkRpc_DispatchCommandEx failed (tpMsg=0x00000011, status=0xC0000022)`，随后 `DrvSecurity::VerifyAndRefreshChallenge` 报 `Challenge mismatch: ClientId=2109891751 Fail=2 ... KeySet=1`。排查 `origin/main`（`8e4ebf0`）与 `leech-core-vmm` 确认以下联动根因：

1. **客户端 `ClientId` 生命周期割裂**：客户端先以 `dwRpcClientId=0` 发送 `PING_REQ` 建握，直到 `OPEN_REQ` 才生成随机非零 `dwRpcClientId`，后续 `KEEPALIVE_REQ` 携带新 ID 与旧挑战应答；RawEth 探测包同样未填 `dwRpcClientID`。
2. **驱动端挑战槽容错掩盖契约并存在并发串扰**：
   - `kMaxChallengeSlots=8` 小于 `LEECHAGENT_CLIENTKEEPALIVE_MAX_CLIENTS=16`；
   - `MkRpc_HandleClose` 调用全局 `ResetChallengeState()` 清空全部会话槽位，关闭单一连接会误杀其他并发会话；
   - `!slot->HandshakeInitialized` 分支允许任意包（含 `KEEPALIVE_REQ`）隐式重新初始化槽位，违背仅 `PING_REQ(qwResponse=0)` 可建握的安全契约。
3. **传输层绕过源点降噪**：`UsbServer_WorkerThread` 在 `MkRpc_DispatchCommandEx` 返回失败时无条件调用 `ExceptionReporter_ReportFormat("UsbServer_Dispatch", ...)`，导致心跳软拒（如 `Fail=1`）绕过 `DrvSecurity` 的 `failCount >= 2` 门禁，产生级联二报。

## 二、 架构决策与修复规范

1. **扩大挑战槽并新增单槽重置 (`Security/DrvSecurity.h/.cpp`, `Memory/RpcDispatcher.cpp`)**：
   - `kMaxChallengeSlots` 扩容至 `16`，与 `RpcDispatcher` 客户端槽容量 1:1 对齐；
   - 新增 `DrvSecurity::ResetChallengeSlot(ULONG dwRpcClientID)`，在 `MkRpc_HandleClose` 中仅清理目标槽位；保留 `ResetChallengeState()` 仅供会话密钥派生/重置时使用。
2. **严格建握与拒绝 `ClientId=0`（不兼容老客户端）**：
   - `DrvSecurity::VerifyAndRefreshChallenge` 增加 `__declspec(noinline)`，严格遵守 VMP 单入口单出口、零嵌套 VMP、零持锁上报规范；
   - `ENABLE_AUTH=1` 下：
     - `dwRpcClientID == 0` 直接拒绝并上报 `STATUS_ACCESS_DENIED`；
     - 仅 `fAllowNewHandshake && qwClientResponse == 0`（即 `PING_REQ` 首包/重握手）允许建握或重置当前槽；
     - 未初始化槽收到非新握手包时递增 `FailCount` 并返回 `FALSE`（`FailCount>=2` 上报带 `Init=0` 的失配详情，`FailCount>=3` 仅清空当前槽），促使客户端立即以同 `ClientId` 发起 `PING_REQ(qwResponse=0)` 自愈；
     - 已初始化槽保留 `PrevChallenge` 滑动窗口以宽容回包丢失引发的幂等重传，真实失配同样 `>=2` 上报（带 `Init=1`）、`>=3` 仅清空当前槽。
3. **传输层心跳源点唯一上报 (`Transport/usb_server.c`)**：
   - 对 `(PING_REQ || KEEPALIVE_REQ) && status == STATUS_ACCESS_DENIED` 跳过 `UsbServer_Dispatch` 重复上报，但照常构造并回发 `hdrErr`（`fMsgResult=FALSE`），确保客户端即刻触发重握手自愈。

## 三、 约束与红线

- **双端配套发布**：本次移除了 `ClientId=0` 与非 `PING_REQ` 隐式建握兼容，驱动 2.0 必须与含 `leech-core-vmm` `ADR-0002` 的新 `leechcore.lib` 配套发布。
- **VMP/锁安全红线**：`VMProtectBeginUltra("DrvSecurity::VerifyAndRefreshChallenge")` 块内严禁 `return`、`goto`、SEH、日志/上报调用及调用带 VMP 的 `ComputeChallengeResponse`（仅允许 `ComputeChallengeResponseRaw`）。
