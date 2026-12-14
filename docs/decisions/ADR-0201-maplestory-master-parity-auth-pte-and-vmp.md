# ADR-0201: `maplestory` 分支对标 `master` 鉴权租约、Per-CPU PTE 读写引擎与 `ReleaseWithVmp` 构建同步

- **状态**: 已采纳 (Accepted)
- **日期**: 2026-12-13
- **关联模块**: `Core/{Common.h,Shm.cpp}`, `Security/{Auth.h,Auth.cpp,CryptoPrimitives.cpp,PayloadDecryptor.cpp,Utils.h}`, `Memory/LeechCoreEngine.cpp`, `Stealth/VtEngine.cpp`, `vt/VtHypervisor/vt/hypercalls.cpp`, `vt/VtBootstrapDriver/vt/vmx.asm`, `Machenike.{vcxproj,sln}`, `i225v.sys.vmp`, `loader/{loader_common.h,main.cpp}`, `MapleStory/r3_core/{security/AuthManager.*,drv/DrvBridge.cpp}`

---

## 1. 上下文与目标
将 `vt-hypervisor-driver` 的 `maplestory` 独立零 IOCTL 分支对标 `master` 分支最新安全与性能基线（`ADR-0187`/`0188`/`0193`/`0195`/`0196`/`0199`），同时保留 `maplestory` 独有的 4-Lane SHM 通信与静默毒化掩码（`ADR-0200`）。

## 2. 核心变更
1. **零 IAT ECDSA-P256 租约验签与鉴权加固**：
   - `Core/Common.h` 与 `loader_common.h`、`MapleStory/r3_core/drv/DrvBridge.cpp` 统一对齐 136 字节 `DRV_LEASE_TICKET_DATA` 与精简后的 `DRV_BOOT_CONFIG_EX`；
   - `Security/CryptoPrimitives.cpp` 同步零 IAT 纯 C `Sha256` 与 Jacobian 射影坐标 `VerifyServerEcdsaP256`；
   - `Security/PayloadDecryptor.cpp` 同步 `IsValidUserRange` 边界校验与 `__declspec(noinline)` 纯栈解密隔离（SEH 位于 VMP 之外）；
   - `Security/Auth.cpp` 新增 `VerifyAndApplyLeaseTicket`、`IsLeaseAlive`，引入 `s_SessionSipKey[16]` 会话级密钥隔离、`s_AuthInvariantSeq` seqlock、单次 `s_IntegrityState`、移除零值心跳旁路并实施 3 次失败熔断。
2. **Per-CPU 零锁 PTE 引擎与 SHM 硬件屏障**：
   - 全量同步 `Memory/LeechCoreEngine.cpp`（4096 槽 Per-CPU 零锁窗口、CPUID `MAXPHYADDR` + $O(\log N)$ RAM 二分白名单、CR3 低 12 位 PCID 屏蔽、`NonPagedPoolNx`、`LcClose` 防 Double-Free 等）；
   - `Core/Shm.cpp` 将关键序列号与请求读取屏障由 `_ReadWriteBarrier()` 升级为硬件 `MemoryBarrier()`；
   - 同步 `VtEngine::ReadPhysicalMemory` 参数顺序修复、`hypercalls.cpp` 缺页 `skip_instruction()` 与 `vmx.asm` 段对齐。
3. **三配置构建隔离 (`Machenike.vcxproj` / `Machenike.sln`)**：
   - `Debug|x64`（`ENABLE_VMP_PROTECTION=0`）：仅签名不加壳；
   - `Release|x64`（`ENABLE_VMP_PROTECTION=0`）：默认仅编译 + `CSignTool.exe` 签名，不加壳；
   - `ReleaseWithVmp|x64`（`ENABLE_VMP_PROTECTION=1`）：编译 -> `VMProtect_Con.exe (v3.6.0)` 加壳（`.ksec0` 非分页节）-> `CSignTool.exe` 签名。
