#pragma once
#include "Common.h"
#include "ShmAbi.h"

// ============================================================
// Auth: MapleDrv 独立零耦合内核鉴权与共享内存挑战心跳类
// 严格遵循 ADR-0030 (纯静态类) 与 ADR-0034 (100% Zero-IAT)
// ============================================================
class Auth
{
  public:
    static constexpr ULONG64 kAuthInvariantMagic = 0x6D70323032364155ULL; // 'mp2026AU'
    static constexpr ULONG64 kHeartbeatTimeout100ns = 60ULL * 10000000ULL;

    static VOID Initialize(VOID);
    static VOID Reset(VOID);

    // 动态 Token 校验 (ENABLE_AUTH=0 时直接放行)
    static ULONG CalcToken(IN ULONGLONG counter, IN ULONG pid);
    static BOOLEAN ValidateDynamicToken(IN ULONG token, IN ULONG pid);

    // 共享内存会话授权激活与查询 (零 FileObject / 零 IOCTL)
    static BOOLEAN VerifyAndApplyLeaseTicket(IN const DRV_LEASE_TICKET_DATA *ticket, IN const CHAR *cardKey);
    static BOOLEAN IsLeaseAlive(VOID);
    static BOOLEAN ActivatePrimarySession(IN ULONG pid, IN ULONG64 cookie, IN const DRV_BOOT_CONFIG_EX *cfgEx);
    static ULONG AuthorizedPid(VOID) { return (ULONG)s_AuthorizedPid; }
    static ULONG64 AuthorizedCookie(VOID) { return s_AuthorizedCookie; }

    // 共享内存通道双向密码学挑战应答心跳
    static NTSTATUS HandleShmHeartbeat(IN ULONG pid, IN const MK_SHM_AUTH_HEARTBEAT_REQ *req,
                                       OUT MK_U64 *outDrvChallenge, OUT MK_U64 *outDrvResponse,
                                       OUT MK_U32 *outFlags);

    // ExecuteLaneRequest 无锁无分支热路径校验 (< 5ns)：正常返回 0ULL，失效/超时返回非零动态混淆掩码
    static __forceinline ULONG64 GetSilentPoisonMask(IN ULONG ownerPid, IN ULONG64 channelCookie)
    {
#if !ENABLE_AUTH
        UNREFERENCED_PARAMETER(ownerPid);
        UNREFERENCED_PARAMETER(channelCookie);
        return 0ULL;
#else
        ULONG64 invFail = 0ULL;
        for (ULONG spin = 0; spin < 8; spin++)
        {
            LONG seq1 = _InterlockedCompareExchange(&s_AuthInvariantSeq, 0, 0);
            if ((seq1 & 1L) != 0)
            {
                _mm_pause();
                continue;
            }
            ULONG64 a = s_AuthInvariantA;
            ULONG64 b = s_AuthInvariantB;
            _ReadWriteBarrier();
            LONG seq2 = _InterlockedCompareExchange(&s_AuthInvariantSeq, 0, 0);
            if (seq1 == seq2)
            {
                invFail = (a ^ b) ^ kAuthInvariantMagic;
                break;
            }
            invFail = 1ULL;
        }
        ULONG64 leaseFail = (ULONG64)(_InterlockedCompareExchange(&s_LeaseVerified, 1, 1) ^ 1);
        ULONG64 pidFail = (ULONG64)(ownerPid == 0) | (ULONG64)((ULONG)ownerPid ^ (ULONG)s_AuthorizedPid);
        ULONG64 cookieFail = (ULONG64)(channelCookie == 0) | (channelCookie ^ s_AuthorizedCookie);
        ULONG64 hbFail = (ULONG64)(_InterlockedCompareExchange(&s_HeartbeatOk, 1, 1) ^ 1);
        ULONG64 now100ns = ReadInterruptTime100ns();
        ULONG64 last100ns = (ULONG64)s_LastHeartbeat100ns;
        ULONG64 elapsed = (now100ns > last100ns) ? (now100ns - last100ns) : 0ULL;
        ULONG64 timeFail = (ULONG64)(last100ns == 0) | (ULONG64)(elapsed > kHeartbeatTimeout100ns);
        ULONG64 anyFail = invFail | leaseFail | pidFail | cookieFail | hbFail | timeFail;
        ULONG64 maskAll = (ULONG64)(-(LONGLONG)(anyFail != 0ULL));
        ULONG64 entropy = (__rdtsc() ^ now100ns ^ channelCookie ^ ((ULONG64)ownerPid << 17)) | 1ULL;
        return maskAll & entropy;
#endif
    }

  private:
    static __forceinline ULONG64 ReadInterruptTime100ns(VOID)
    {
        volatile const ULONG *p = (volatile const ULONG *)0xFFFFF78000000008ULL;
        for (;;)
        {
            ULONG h1 = p[1];
            ULONG lo = p[0];
            ULONG h2 = p[2];
            if (h1 == h2)
                return (((ULONG64)h1) << 32) | lo;
            _mm_pause();
        }
    }

    static volatile ULONG64 s_AuthInvariantA;
    static volatile ULONG64 s_AuthInvariantB;
    static volatile LONG s_AuthInvariantSeq;
    static volatile LONG s_AuthorizedPid;
    static ULONG64 s_AuthorizedCookie;
    static volatile LONG s_HeartbeatOk;
    static volatile LONG s_HandshakeInitialized;
    static volatile LONG64 s_LastHeartbeat100ns;
    static ULONG64 s_SessionCryptKey;
    static UCHAR s_SessionSipKey[16];
    static volatile LONG s_LeaseVerified;
    static volatile LONG64 s_LeaseStart100ns;
    static volatile LONG s_LeaseDurationSec;
    static volatile LONG s_ChallengeFailCount;
    static volatile LONG s_IntegrityState;
    static ULONG64 s_CurrentDriverChallenge;
    static ULONG64 s_ChallengeSeq;
    static ULONG s_GoldenCodeHash;
    static CHAR s_CardKey[64];
};
