#include "Common.h"
#include "DriverCore.h"
#include "DrvSecurity.h"
#include "ExceptionReporter.h"
#include "TransportManager.h"
#include "Utils.h"
#include <intrin.h>
#include <ntstrsafe.h>

// 标准 REPORT_SECRET_KEY ("135D03095D2743445D") 9 字节二进制
static const UCHAR s_ReportSecretKeyBin[9] = {0x13, 0x5D, 0x03, 0x09, 0x5D, 0x27, 0x43, 0x44, 0x5D};

static __forceinline BOOLEAN Security_CharToNibble(WCHAR c, UCHAR *n)
{
    if (c >= L'0' && c <= L'9')
    {
        *n = (UCHAR)(c - L'0');
        return TRUE;
    }
    if (c >= L'a' && c <= L'f')
    {
        *n = (UCHAR)(c - L'a' + 10);
        return TRUE;
    }
    if (c >= L'A' && c <= L'F')
    {
        *n = (UCHAR)(c - L'A' + 10);
        return TRUE;
    }
    return FALSE;
}

static __forceinline VOID Security_BytesToHex(const UCHAR *inBytes, ULONG inLen, CHAR *outHex)
{
    static const char hexChars[] = "0123456789ABCDEF";
    for (ULONG i = 0; i < inLen; i++)
    {
        outHex[i * 2] = hexChars[(inBytes[i] >> 4) & 0x0F];
        outHex[i * 2 + 1] = hexChars[inBytes[i] & 0x0F];
    }
    outHex[inLen * 2] = '\0';
}

// ============================================================
// 1. 验证 (Verification / Validation)
// ============================================================

NTSTATUS DrvSecurity::ParseTokenFromFileName(IN PUNICODE_STRING FileName, OUT ULONG *outToken)
{
    NTSTATUS status = STATUS_INVALID_PARAMETER;
    VMProtectBeginUltra("DrvSecurity::ParseTokenFromFileName");

    do
    {
        if (!FileName || FileName->Length < (9 * sizeof(WCHAR)) || !FileName->Buffer || FileName->Buffer[0] != L'\\')
            break;

        if (FileName->Length > (9 * sizeof(WCHAR)))
        {
            WCHAR sep = FileName->Buffer[9];
            if (sep != L'_' && sep != L'\\')
                break;
        }

        ULONG v = 0;
        BOOLEAN ok = TRUE;
        for (int i = 0; i < 8; i++)
        {
            UCHAR nib = 0;
            if (!Security_CharToNibble(FileName->Buffer[1 + i], &nib))
            {
                ok = FALSE;
                break;
            }
            v = (v << 4) | nib;
        }
        if (!ok)
            break;

        if (outToken)
            *outToken = v;
        status = STATUS_SUCCESS;
    } while (FALSE);

    VMProtectEnd();
    return status;
}

static ULONG CalcTokenRaw(IN MACHENIKE_KERNEL_INTERFACE *UserVar, IN ULONGLONG Counter, IN ULONG ProcessId)
{
    ULONG token = 0;
    if (UserVar)
    {
        UCHAR msg[16] = {0};
        memcpy(&msg[0], &Counter, 8);
        memcpy(&msg[8], &ProcessId, 4);
        memcpy(&msg[12], &UserVar->Salt4, 4);

        UINT64 Hash = Utils::SipHash24(UserVar->SipHashKey, msg, sizeof(msg));
        token = (ULONG)(Hash ^ (Hash >> 32));
    }
    return token;
}

ULONG DrvSecurity::CalcToken(IN MACHENIKE_KERNEL_INTERFACE *UserVar, IN ULONGLONG Counter, IN ULONG ProcessId)
{
    ULONG token = 0;
    VMProtectBeginUltra("DrvSecurity::CalcToken");
    token = CalcTokenRaw(UserVar, Counter, ProcessId);
    VMProtectEnd();
    return token;
}

// 原子租约状态
static volatile LONG s_LeaseVerified = 0;
static volatile ULONG64 s_LeaseStartInterruptTime = 0;
static volatile ULONG s_LeaseDurationSec = 0;

BOOLEAN DrvSecurity::IsLeaseVerified()
{
#if !ENABLE_AUTH
    return TRUE;
#else
    return (InterlockedCompareExchange(&s_LeaseVerified, 0, 0) != 0) ? TRUE : FALSE;
#endif
}

BOOLEAN DrvSecurity::IsLeaseAlive()
{
#if !ENABLE_AUTH
    return TRUE;
#else
    if (!IsLeaseVerified())
    {
        return FALSE;
    }
    ULONG64 startTime = (ULONG64)InterlockedCompareExchange64((volatile LONG64 *)&s_LeaseStartInterruptTime, 0, 0);
    ULONG durSec = (ULONG)InterlockedCompareExchange((volatile LONG *)&s_LeaseDurationSec, 0, 0);
    ULONG64 nowTime = KeQueryInterruptTime();
    ULONG64 elapsedSec = (nowTime >= startTime) ? ((nowTime - startTime) / 10000000ULL) : 0;
    return (elapsedSec <= (ULONG64)durSec + 120ULL) ? TRUE : FALSE;
#endif
}

BOOLEAN DrvSecurity::ValidateToken(IN MACHENIKE_KERNEL_INTERFACE *UserVar, IN ULONGLONG Counter, IN ULONG ProcessId,
                                   IN ULONG CurrentToken, IN int window)
{
#if !ENABLE_AUTH
    UNREFERENCED_PARAMETER(UserVar);
    UNREFERENCED_PARAMETER(Counter);
    UNREFERENCED_PARAMETER(ProcessId);
    UNREFERENCED_PARAMETER(CurrentToken);
    UNREFERENCED_PARAMETER(window);
    return TRUE;
#else
    if (InterlockedCompareExchange(&s_LeaseVerified, 0, 0) != 0 && !IsLeaseAlive())
    {
        DBG("[-] DrvSecurity::ValidateToken: Lease expired");
        return FALSE;
    }
    BOOLEAN result = FALSE;
    VMProtectBeginUltra("DrvSecurity::ValidateToken");
    if (!UserVar)
    {
        DBG("[-] DrvSecurity::ValidateToken failed: UserVar is NULL");
        ExceptionReporter::Report("DrvSecurity::ValidateToken", STATUS_DEVICE_NOT_READY,
                                  "Authentication failed: UserVar is NULL");
    }
    else
    {
        for (LONGLONG i = -window; i <= window; i++)
        {
            if (CalcTokenRaw(UserVar, (ULONGLONG)((LONGLONG)Counter + i), ProcessId) == CurrentToken)
            {
                result = TRUE;
                break;
            }
        }

        if (!result)
        {
            DBG("[-] DrvSecurity::ValidateToken: Mismatch! PID=%u, ReceivedToken=0x%08X, CenterCounter=%llu, Window=%d",
                ProcessId, CurrentToken, Counter, window);
            ExceptionReporter::ReportFormat("DrvSecurity::ValidateToken", STATUS_ACCESS_DENIED,
                                            "Authentication failed: token mismatch PID=%u ReceivedToken=0x%08X "
                                            "CenterCounter=%llu Window=%d",
                                            ProcessId, CurrentToken, Counter, window);
            for (LONGLONG i = -window; i <= window; i++)
            {
                ULONG expToken = CalcTokenRaw(UserVar, (ULONGLONG)((LONGLONG)Counter + i), ProcessId);
                DBG("    -> Candidate Token[offset %lld, counter %llu]: 0x%08X", i, (ULONGLONG)((LONGLONG)Counter + i),
                    expToken);
                UNREFERENCED_PARAMETER(expToken);
            }
        }
    }
    VMProtectEnd();
    return result;
#endif
}

BOOLEAN DrvSecurity::ValidateToken(IN MACHENIKE_KERNEL_INTERFACE *UserVar, IN ULONG ProcessId, IN ULONG CurrentToken,
                                   IN int window)
{
#if !ENABLE_AUTH
    UNREFERENCED_PARAMETER(UserVar);
    UNREFERENCED_PARAMETER(ProcessId);
    UNREFERENCED_PARAMETER(CurrentToken);
    UNREFERENCED_PARAMETER(window);
    return TRUE;
#else
    if (!UserVar)
    {
        DBG("[-] DrvSecurity::ValidateToken failed: UserVar is NULL");
        ExceptionReporter::Report("DrvSecurity::ValidateToken", STATUS_DEVICE_NOT_READY,
                                  "Authentication failed: UserVar is NULL");
        return FALSE;
    }
    if (UserVar->Step == 0)
    {
        DBG("[-] DrvSecurity::ValidateToken failed: UserVar->Step is 0");
        ExceptionReporter::Report("DrvSecurity::ValidateToken", STATUS_INVALID_DEVICE_STATE,
                                  "Authentication failed: token step is zero");
        return FALSE;
    }
    LARGE_INTEGER curTime;
    KeQuerySystemTime(&curTime);
    ULONGLONG sec = (ULONGLONG)curTime.QuadPart / 10000000ULL;
    ULONGLONG unixSec = (sec >= 11644473600ULL) ? (sec - 11644473600ULL) : 0;
    ULONGLONG counter = unixSec / UserVar->Step;

    return ValidateToken(UserVar, counter, ProcessId, CurrentToken, window);
#endif
}



ULONG DrvSecurity::EncryptReportData(const char *plainStr, CHAR *outHexBuf, ULONG maxHexLen)
{
    if (!plainStr || !outHexBuf || maxHexLen < 32)
        return 0;
    ULONG plainLen = (ULONG)strlen(plainStr);
    if (plainLen == 0 || plainLen > 1024)
        return 0;

    ULONG A = (ULONG)__rdtsc();
    ULONG B = (ULONG)(__rdtsc() ^ 0x5A5A5A5A);
    ULONG AndValue = ~(A ^ B);

    UCHAR outBin[1024 + 8];
    if (plainLen + 8 > sizeof(outBin))
        return 0;

    memcpy(&outBin[0], &A, 4);
    memcpy(&outBin[4], &B, 4);

    UCHAR KeyTime[4];
    memcpy(KeyTime, &B, 4);

    UCHAR TimeKey[4];
    for (int i = 0; i < 4; i++)
        TimeKey[i] = (UCHAR)(KeyTime[i] ^ (UCHAR)AndValue);

    UCHAR KeyCopy[9];
    memcpy(KeyCopy, s_ReportSecretKeyBin, 9);
    UCHAR finalKeyXor = 0;
    ULONG currentIdx = 0;

    for (ULONG i = 0; i < 9; i++)
    {
        if (currentIdx >= 4)
            currentIdx = 0;
        KeyCopy[i] ^= KeyTime[currentIdx];
        finalKeyXor ^= KeyCopy[i];
        currentIdx++;
    }

    UCHAR *pOut = &outBin[8];
    const UCHAR *pPlain = (const UCHAR *)plainStr;
    for (ULONG i = 0; i < plainLen; i++)
    {
        if (currentIdx >= 4)
            currentIdx = 0;
        pOut[i] = (UCHAR)(pPlain[i] ^ TimeKey[currentIdx] ^ finalKeyXor);
        currentIdx++;
    }

    ULONG totalCipherLen = 8 + plainLen;
    if (totalCipherLen * 2 + 1 > maxHexLen)
        return 0;
    Security_BytesToHex(outBin, totalCipherLen, outHexBuf);
    return totalCipherLen * 2;
}


// ============================================================
// 4. 深度防御与抗逆向四大机制落地实现
// ============================================================
// ------------------------------------------------------------
// 方案二：内存代码自完整性交叉校验 (In-Memory .text Hash Check)
// ------------------------------------------------------------
#define INTEGRITY_SAMPLE_SIZE 64
static volatile ULONG s_FuncHashBaseline[4] = {0};
static volatile LONG s_IntegrityState = 0; // 0: 未初始化, 1: 初始化中, 2: 已初始化

VOID DrvSecurity::InitTextIntegrity()
{
    if (InterlockedCompareExchange(&s_IntegrityState, 1, 0) != 0)
        return;

    BOOLEAN (*pfnValidate)(MACHENIKE_KERNEL_INTERFACE *, ULONG, ULONG, int) = &DrvSecurity::ValidateToken;
    const PVOID targetFuncs[4] = {(PVOID)pfnValidate, (PVOID)&DrvSecurity::ScanAndDecryptUserPayload,
                                  (PVOID)&DriverCore::DispatchCreate, (PVOID)&TransportManager::GetSessionCryptKey};

    for (int i = 0; i < 4; i++)
    {
        if (targetFuncs[i])
        {
            s_FuncHashBaseline[i] = Utils::CalcAdler32((const UCHAR *)targetFuncs[i], INTEGRITY_SAMPLE_SIZE);
        }
    }
    InterlockedExchange(&s_IntegrityState, 2);
}

BOOLEAN DrvSecurity::VerifyTextIntegrity()
{
#if !ENABLE_AUTH
    return TRUE;
#else
    VMProtectBeginUltra("DrvSecurity::VerifyTextIntegrity");
    volatile BOOLEAN ok = TRUE;
    LONG state = InterlockedCompareExchange(&s_IntegrityState, 0, 0);
    if (state == 0)
    {
        InitTextIntegrity();
    }
    else if (state == 2)
    {
        BOOLEAN (*pfnValidate)(MACHENIKE_KERNEL_INTERFACE *, ULONG, ULONG, int) = &DrvSecurity::ValidateToken;
        const PVOID targetFuncs[4] = {(PVOID)pfnValidate, (PVOID)&DrvSecurity::ScanAndDecryptUserPayload,
                                      (PVOID)&DriverCore::DispatchCreate, (PVOID)&TransportManager::GetSessionCryptKey};

        for (int i = 0; i < 4; i++)
        {
            if (targetFuncs[i])
            {
                ULONG curHash = Utils::CalcAdler32((const UCHAR *)targetFuncs[i], INTEGRITY_SAMPLE_SIZE);
                if (curHash != s_FuncHashBaseline[i])
                {
                    DBG("[-] DrvSecurity::VerifyTextIntegrity: Integrity check failed! func[%d] at %p hash=0x%08X "
                        "(baseline=0x%08X)",
                        i, targetFuncs[i], curHash, s_FuncHashBaseline[i]);
                    ExceptionReporter::ReportFormat("DrvSecurity::VerifyTextIntegrity", STATUS_IMAGE_CHECKSUM_MISMATCH,
                        "Integrity check failed: func[%d] at %p hash=0x%08X baseline=0x%08X",
                        i, targetFuncs[i], curHash, s_FuncHashBaseline[i]);
                    // 检测到内存被 Patch (如 0xCC, 0x90, 0xEB, 0xE9)，彻底置空动态密钥，使传输链路静默瘫痪
                    TransportManager::SetSessionCryptKey(0);
                    ok = FALSE;
                    break;
                }
            }
        }
    }
    VMProtectEnd();
    return ok;
#endif
}

// ------------------------------------------------------------
// 方案三：控制流数学不变量 (Invariants Verification)
// ------------------------------------------------------------
static volatile ULONG64 s_AuthInvariantA = 0;
static volatile ULONG64 s_AuthInvariantB = 0;
static volatile LONG s_AuthInvariantSeq = 0;
#define AUTH_INVARIANT_TARGET 0xC001CAFEF00D1122ULL
#define AUTH_INVARIANT_MULT 0x5DEECE66DULL
#define AUTH_INVARIANT_ADD 0x00000000BULL

VOID DrvSecurity::SetAuthStateInvariant(ULONG64 seed)
{
    VMProtectBeginUltra("DrvSecurity::SetAuthStateInvariant");
    InterlockedIncrement(&s_AuthInvariantSeq); // 奇数：写入中
    if (seed == 0)
    {
        InterlockedExchange64((volatile LONG64 *)&s_AuthInvariantA, 0);
        InterlockedExchange64((volatile LONG64 *)&s_AuthInvariantB, 0);
    }
    else
    {
        ULONG64 a = seed ^ 0xA5A5A5A5A5A5A5A5ULL;
        ULONG64 b = ((a * AUTH_INVARIANT_MULT + AUTH_INVARIANT_ADD) ^ AUTH_INVARIANT_TARGET);
        InterlockedExchange64((volatile LONG64 *)&s_AuthInvariantA, (LONG64)a);
        InterlockedExchange64((volatile LONG64 *)&s_AuthInvariantB, (LONG64)b);
    }
    InterlockedIncrement(&s_AuthInvariantSeq); // 偶数：写入完成
    VMProtectEnd();
}

BOOLEAN DrvSecurity::VerifyAuthStateInvariant()
{
#if !ENABLE_AUTH
    return TRUE;
#else
    BOOLEAN result = FALSE;
    VMProtectBeginUltra("DrvSecurity::VerifyAuthStateInvariant");
    ULONG64 a = 0;
    ULONG64 b = 0;
    BOOLEAN seqConsistent = FALSE;
    for (int retry = 0; retry < 64; retry++)
    {
        LONG seq1 = InterlockedCompareExchange(&s_AuthInvariantSeq, 0, 0);
        if (seq1 & 1)
        {
            _mm_pause();
            continue;
        }
        a = (ULONG64)InterlockedCompareExchange64((volatile LONG64 *)&s_AuthInvariantA, 0, 0);
        b = (ULONG64)InterlockedCompareExchange64((volatile LONG64 *)&s_AuthInvariantB, 0, 0);
        LONG seq2 = InterlockedCompareExchange(&s_AuthInvariantSeq, 0, 0);
        if (seq1 == seq2)
        {
            seqConsistent = TRUE;
            break;
        }
    }

    if (!seqConsistent)
    {
        DBG("[-] DrvSecurity::VerifyAuthStateInvariant: Seqlock read contention");
    }
    else if (a == 0 && b == 0)
    {
        DBG("[-] DrvSecurity::VerifyAuthStateInvariant: Auth invariant not initialized (A=0, B=0)");
    }
    else if (((a * AUTH_INVARIANT_MULT + AUTH_INVARIANT_ADD) ^ b) != AUTH_INVARIANT_TARGET)
    {
        DBG("[-] DrvSecurity::VerifyAuthStateInvariant: Math invariant violated! A=0x%016llX, B=0x%016llX", a, b);
        ExceptionReporter::ReportFormat("DrvSecurity::VerifyAuthStateInvariant", STATUS_INVALID_SECURITY_DESCR,
            "Math invariant violated: A=0x%016llX B=0x%016llX", a, b);
        TransportManager::SetSessionCryptKey(0);
    }
    else
    {
        result = TRUE;
    }
    VMProtectEnd();
    return result;
#endif
}

// ------------------------------------------------------------
// 方案四：内核硬件断点自检 (DR0-DR7 Hardware Breakpoint Auditing)
// ------------------------------------------------------------
static volatile LONG64 s_LastHwbpFingerprint = 0;

BOOLEAN DrvSecurity::AuditHardwareBreakpoints()
{
#if !ENABLE_AUTH
    return TRUE;
#else
    // 读取全部断点控制寄存器 DR7
    ULONG64 dr7 = __readdr(7);

    // x86/x64 架构铁律：DR7 低 8 位为局部/全局断点使能位 (L0~L3, G0~G3)。
    // 若低 8 位全为 0 (如系统空闲默认值 DR7=0x400)，说明所有断点均处于停用/关闭状态。
    if ((dr7 & 0xFF) == 0)
    {
        // 断点全部解除时，原子复位指纹缓存，确保下次再次激活或切换断点时能即时重新上报
        if (s_LastHwbpFingerprint != 0)
        {
            InterlockedExchange64(&s_LastHwbpFingerprint, 0);
        }
        return TRUE;
    }

    // 断点处于激活状态：采集全部寄存器并计算 64 位状态组合指纹
    ULONG64 dr0 = __readdr(0);
    ULONG64 dr1 = __readdr(1);
    ULONG64 dr2 = __readdr(2);
    ULONG64 dr3 = __readdr(3);

    ULONG64 regs[5] = { dr0, dr1, dr2, dr3, dr7 };
    ULONG64 fp = 0xCBF29CE484222325ULL;
    for (int i = 0; i < 5; i++)
    {
        fp ^= regs[i];
        fp *= 0x100000001B3ULL;
    }
    if (fp == 0)
    {
        fp = 1; // 避免为 0 与未激活复位态冲突
    }

    LONG64 lastFp = s_LastHwbpFingerprint;
    // 仅在首次激活或寄存器配置发生实质变动时触发上报，状态未变时静默不刷屏
    if ((LONG64)fp != lastFp)
    {
        if (InterlockedCompareExchange64(&s_LastHwbpFingerprint, (LONG64)fp, lastFp) == lastFp)
        {
            DBG("[-] DrvSecurity::AuditHardwareBreakpoints: HWBP State Changed/Active! DR0=0x%llX DR1=0x%llX DR2=0x%llX DR3=0x%llX DR7=0x%llX (FP=0x%llX)",
                dr0, dr1, dr2, dr3, dr7, fp);
            ExceptionReporter::ReportFormat("AuditHardwareBreakpoints", STATUS_BREAKPOINT,
                                            "DR0=0x%llX DR1=0x%llX DR2=0x%llX DR3=0x%llX DR7=0x%llX",
                                            dr0, dr1, dr2, dr3, dr7);
        }
    }

    return FALSE;
#endif
}

// ------------------------------------------------------------
// 方案五：双向挑战应答握手 (Mutual Challenge-Response Handshake)
// ------------------------------------------------------------
struct DRV_CHALLENGE_SLOT
{
    ULONG   ClientId;
    LONG    InUse;
    LONG    HandshakeInitialized;
    LONG    FailCount;
    ULONG64 CurChallenge;
    ULONG64 PrevChallenge;
    ULONG64 LastTick;
};

static constexpr ULONG kMaxChallengeSlots = 16;
static DRV_CHALLENGE_SLOT s_ChallengeSlots[kMaxChallengeSlots] = {};
static volatile LONG s_ChallengeSlotLock = 0;

static __forceinline VOID AcquireChallengeSlotLock()
{
    while (InterlockedCompareExchange(&s_ChallengeSlotLock, 1, 0) != 0)
    {
        _mm_pause();
    }
}

static __forceinline VOID ReleaseChallengeSlotLock()
{
    InterlockedExchange(&s_ChallengeSlotLock, 0);
}

static DRV_CHALLENGE_SLOT *FindOrAllocChallengeSlotLocked(ULONG dwRpcClientID, ULONG64 nowTick)
{
    DRV_CHALLENGE_SLOT *freeSlot = NULL;
    DRV_CHALLENGE_SLOT *oldestSlot = &s_ChallengeSlots[0];

    for (ULONG i = 0; i < kMaxChallengeSlots; ++i)
    {
        DRV_CHALLENGE_SLOT *s = &s_ChallengeSlots[i];
        if (s->InUse && s->ClientId == dwRpcClientID)
        {
            s->LastTick = nowTick;
            return s;
        }
        if (!s->InUse && !freeSlot)
        {
            freeSlot = s;
        }
        if (s->LastTick < oldestSlot->LastTick)
        {
            oldestSlot = s;
        }
    }

    DRV_CHALLENGE_SLOT *chosen = freeSlot ? freeSlot : oldestSlot;
    RtlZeroMemory(chosen, sizeof(*chosen));
    chosen->ClientId = dwRpcClientID;
    chosen->InUse = 1;
    chosen->LastTick = nowTick;
    return chosen;
}

VOID DrvSecurity::ResetChallengeState()
{
    AcquireChallengeSlotLock();
    RtlZeroMemory(s_ChallengeSlots, sizeof(s_ChallengeSlots));
    ReleaseChallengeSlotLock();
}

VOID DrvSecurity::ResetChallengeSlot(ULONG dwRpcClientID)
{
    if (dwRpcClientID == 0)
    {
        return;
    }
    AcquireChallengeSlotLock();
    for (ULONG i = 0; i < kMaxChallengeSlots; ++i)
    {
        DRV_CHALLENGE_SLOT *s = &s_ChallengeSlots[i];
        if (s->InUse && s->ClientId == dwRpcClientID)
        {
            RtlZeroMemory(s, sizeof(*s));
            break;
        }
    }
    ReleaseChallengeSlotLock();
}

static ULONG64 ComputeChallengeResponseRaw(ULONG64 qwChallenge, ULONG64 qwKey)
{
    // 基于 SipHash-2-4 轮函数的非线性映射单向哈希
    UINT64 k0 = qwKey;
    UINT64 k1 = qwKey ^ 0x736f6d6570736575ULL;
    UINT64 v0 = k0 ^ 0x736f6d6570736575ULL;
    UINT64 v1 = k1 ^ 0x646f72616e646f6dULL;
    UINT64 v2 = k0 ^ 0x6c65797367656e65ULL;
    UINT64 v3 = k1 ^ 0x7465646279746573ULL;

    UINT64 m = qwChallenge;
    v3 ^= m;
    SIPROUND;
    SIPROUND;
    v0 ^= m;

    v2 ^= 0xFF;
    SIPROUND;
    SIPROUND;
    SIPROUND;
    SIPROUND;

    return (v0 ^ v1 ^ v2 ^ v3);
}

ULONG64 DrvSecurity::ComputeChallengeResponse(ULONG64 qwChallenge, ULONG64 qwKey)
{
    UINT64 resp = 0;
    VMProtectBeginUltra("DrvSecurity::ComputeChallengeResponse");
    resp = ComputeChallengeResponseRaw(qwChallenge, qwKey);
    VMProtectEnd();
    return resp;
}

static __forceinline ULONG64 GetRandomChallengeSeed()
{
    ULONG64 qpc = (g_pGlobalUserVar && g_pGlobalUserVar->Func.KeQueryPerformanceCounter)
                      ? g_pGlobalUserVar->Func.KeQueryPerformanceCounter(NULL).QuadPart
                      : 0;
    return (qpc ^ __rdtsc()) | 1;
}

__declspec(noinline) BOOLEAN DrvSecurity::VerifyAndRefreshChallenge(ULONG64 qwClientChallenge, ULONG64 qwClientResponse,
                                                                     ULONG64 *pqwDriverChallengeOut, ULONG64 *pqwDriverResponseOut,
                                                                     BOOLEAN fAllowNewHandshake, ULONG dwRpcClientID)
{
#if !ENABLE_AUTH
    UNREFERENCED_PARAMETER(qwClientResponse);
    UNREFERENCED_PARAMETER(fAllowNewHandshake);
    ULONG64 curKey = TransportManager::GetSessionCryptKey();
    ULONG64 newDriverChallenge = GetRandomChallengeSeed();

    if (dwRpcClientID != 0)
    {
        AcquireChallengeSlotLock();
        DRV_CHALLENGE_SLOT *slot = FindOrAllocChallengeSlotLocked(dwRpcClientID, __rdtsc());
        slot->PrevChallenge = slot->CurChallenge;
        slot->CurChallenge = newDriverChallenge;
        slot->HandshakeInitialized = 1;
        slot->FailCount = 0;
        ReleaseChallengeSlotLock();
    }

    if (pqwDriverChallengeOut)
        *pqwDriverChallengeOut = newDriverChallenge;
    if (pqwDriverResponseOut)
        *pqwDriverResponseOut =
            curKey ? ComputeChallengeResponse(qwClientChallenge, curKey) : (qwClientChallenge ^ 0xA5A5A5A5A5A5A5A5ULL);

    return TRUE;
#else
    BOOLEAN result = FALSE;
    BOOLEAN fReportKeyZero = FALSE;
    BOOLEAN fReportInvalidClientId = FALSE;
    BOOLEAN fReportMismatch = FALSE;
    BOOLEAN fSlotUninitialized = FALSE;
    ULONG64 expectedClientRsp = 0;
    ULONG64 outDriverChallenge = 0;
    ULONG64 outDriverResponse = 0;
    LONG reportedFailCount = 0;

    VMProtectBeginUltra("DrvSecurity::VerifyAndRefreshChallenge");
    ULONG64 curKey = TransportManager::GetSessionCryptKey();
    if (curKey == 0)
    {
        fReportKeyZero = TRUE;
    }
    else if (dwRpcClientID == 0)
    {
        fReportInvalidClientId = TRUE;
    }
    else
    {
        ULONG64 nowTick = __rdtsc();
        ULONG64 nextSeed = GetRandomChallengeSeed();

        AcquireChallengeSlotLock();
        DRV_CHALLENGE_SLOT *slot = FindOrAllocChallengeSlotLocked(dwRpcClientID, nowTick);

        // 分支 A：唯一合法建握/重握手入口（PING_REQ 且 qwClientResponse == 0）
        if (fAllowNewHandshake && qwClientResponse == 0)
        {
            slot->PrevChallenge = 0;
            slot->CurChallenge = nextSeed;
            slot->HandshakeInitialized = 1;
            slot->FailCount = 0;

            outDriverChallenge = nextSeed;
            outDriverResponse = ComputeChallengeResponseRaw(qwClientChallenge, curKey);
            result = TRUE;
        }
        // 分支 B：未初始化槽收到非新握手包（如跳过 PING_REQ 或槽位被重置后到达的旧 KEEPALIVE_REQ）
        else if (!slot->HandshakeInitialized)
        {
            LONG failCount = ++slot->FailCount;
            reportedFailCount = failCount;
            fSlotUninitialized = TRUE;
            if (failCount >= 2)
            {
                fReportMismatch = TRUE;
            }
            if (failCount >= 3)
            {
                RtlZeroMemory(slot, sizeof(*slot));
            }
            result = FALSE;
        }
        // 分支 C：已初始化槽校验
        else
        {
            expectedClientRsp = ComputeChallengeResponseRaw(slot->CurChallenge, curKey);
            if (qwClientResponse == expectedClientRsp)
            {
                // 正常验证通过，滑动保存 PrevChallenge 以宽容回包丢失后的幂等重传
                slot->PrevChallenge = slot->CurChallenge;
                slot->CurChallenge = nextSeed;
                slot->FailCount = 0;

                outDriverChallenge = nextSeed;
                outDriverResponse = ComputeChallengeResponseRaw(qwClientChallenge, curKey);
                result = TRUE;
            }
            else if (slot->PrevChallenge != 0 &&
                     qwClientResponse == ComputeChallengeResponseRaw(slot->PrevChallenge, curKey))
            {
                // 幂等重传宽容：回包丢失导致的上一轮应答重传，不推进挑战值、不上报安全告警
                slot->FailCount = 0;
                outDriverChallenge = slot->CurChallenge;
                outDriverResponse = ComputeChallengeResponseRaw(qwClientChallenge, curKey);
                result = TRUE;
            }
            else
            {
                // 真正失配：递增当前槽 FailCount，满 3 次仅清空当前失步槽位
                LONG failCount = ++slot->FailCount;
                reportedFailCount = failCount;
                if (failCount >= 2)
                {
                    fReportMismatch = TRUE;
                }
                if (failCount >= 3)
                {
                    RtlZeroMemory(slot, sizeof(*slot));
                }
                result = FALSE;
            }
        }
        ReleaseChallengeSlotLock();
    }
    VMProtectEnd();

    // 严禁持有自旋锁或在 VMP 块内调用日志/上报例程
    if (fReportKeyZero)
    {
        DBG("[-] DrvSecurity::VerifyAndRefreshChallenge: SessionCryptKey is 0");
        ExceptionReporter::ReportFormat("DrvSecurity::VerifyAndRefreshChallenge", STATUS_INVALID_DEVICE_STATE,
            "SessionCryptKey is 0 during handshake challenge");
    }
    else if (fReportInvalidClientId)
    {
        DBG("[-] DrvSecurity::VerifyAndRefreshChallenge: Invalid ClientId=0 during heartbeat challenge");
        ExceptionReporter::ReportFormat("DrvSecurity::VerifyAndRefreshChallenge", STATUS_ACCESS_DENIED,
            "Invalid ClientId=0 during heartbeat challenge");
    }
    else if (fReportMismatch)
    {
        DBG("[-] DrvSecurity::VerifyAndRefreshChallenge: Challenge response mismatch! ClientId=%u Fail=%ld Init=%d Got=0x%016llX Expected=0x%016llX",
            dwRpcClientID, reportedFailCount, fSlotUninitialized ? 0 : 1, qwClientResponse, expectedClientRsp);
        ExceptionReporter::ReportFormat("DrvSecurity::VerifyAndRefreshChallenge", STATUS_WRONG_PASSWORD,
            "Challenge mismatch: ClientId=%u Fail=%ld Init=%d Got=0x%016llX Expected=0x%016llX KeySet=%d",
            dwRpcClientID, reportedFailCount, fSlotUninitialized ? 0 : 1, qwClientResponse, expectedClientRsp, (curKey != 0) ? 1 : 0);
    }

    if (result)
    {
        if (pqwDriverChallengeOut)
            *pqwDriverChallengeOut = outDriverChallenge;
        if (pqwDriverResponseOut)
            *pqwDriverResponseOut = outDriverResponse;
    }
    return result;
#endif
}

BOOLEAN DrvSecurity::VerifyAndApplyLeaseTicket(IN MACHENIKE_KERNEL_INTERFACE *UserVar,
                                               IN const DRV_LEASE_TICKET_DATA *Ticket,
                                               IN const CHAR *CardKey)
{
#if !ENABLE_AUTH
    UNREFERENCED_PARAMETER(UserVar);
    UNREFERENCED_PARAMETER(Ticket);
    UNREFERENCED_PARAMETER(CardKey);
    return TRUE;
#else
    volatile BOOLEAN verified = FALSE;
    ULONG failCode = 0;

    VMProtectBeginUltra("DrvSecurity::VerifyAndApplyLeaseTicket");
    do
    {
        if (!UserVar || !Ticket)
        {
            failCode = 1;
            break;
        }

        if (Ticket->Magic != DRV_LEASE_MAGIC ||
            Ticket->Version != 2 ||
            Ticket->DurationSec == 0 ||
            Ticket->DurationSec > 300)
        {
            failCode = 2;
            break;
        }

        if (!CardKey || CardKey[0] == '\0')
        {
            failCode = 3;
            break;
        }

        UCHAR cardDigest[32] = { 0 };
        SIZE_T keyLen = 0;
        while (keyLen < 64 && CardKey[keyLen] != '\0')
            keyLen++;
        Utils::Sha256(reinterpret_cast<const UCHAR *>(CardKey), keyLen, cardDigest);
        if (RtlCompareMemory(cardDigest, Ticket->CardKeyHash, 16) != 16)
        {
            failCode = 4;
            break;
        }

        LARGE_INTEGER sysNow = { 0 };
        KeQuerySystemTime(&sysNow);
        const ULONGLONG kNtToUnixDiffSec = 11644473600ULL;
        ULONGLONG sysSec = static_cast<ULONGLONG>(sysNow.QuadPart) / 10000000ULL;
        if (sysSec <= kNtToUnixDiffSec)
        {
            failCode = 5;
            break;
        }
        ULONGLONG nowUnix = sysSec - kNtToUnixDiffSec;
        if (nowUnix < 1700000000ULL)
        {
            failCode = 5;
            break;
        }
        if (nowUnix >= Ticket->IssueTs)
        {
            if ((nowUnix - Ticket->IssueTs) > (static_cast<ULONGLONG>(Ticket->DurationSec) + 120ULL))
            {
                failCode = 5;
                break;
            }
        }
        else
        {
            if ((Ticket->IssueTs - nowUnix) > 120ULL)
            {
                failCode = 5;
                break;
            }
        }

        const SIZE_T signedLen = FIELD_OFFSET(DRV_LEASE_TICKET_DATA, EcdsaSig);
        if (!Utils::VerifyServerEcdsaP256(reinterpret_cast<const UCHAR *>(Ticket), signedLen, Ticket->EcdsaSig))
        {
            failCode = 6;
            break;
        }

        RtlCopyMemory(UserVar->SipHashKey, Ticket->SessionDrvKey, sizeof(UserVar->SipHashKey));
        InterlockedExchange64((volatile LONG64 *)&s_LeaseStartInterruptTime, (LONG64)KeQueryInterruptTime());
        InterlockedExchange((volatile LONG *)&s_LeaseDurationSec, (LONG)Ticket->DurationSec);
        InterlockedExchange(&s_LeaseVerified, 1);
        verified = TRUE;
    } while (FALSE);
    VMProtectEnd();

    if (!verified)
    {
        if (failCode == 4)
        {
            DBG("[-] DrvSecurity::VerifyAndApplyLeaseTicket: CardKey hash mismatch");
            ExceptionReporter::Report("DrvSecurity::VerifyAndApplyLeaseTicket", STATUS_ACCESS_DENIED,
                                      "Driver lease ticket CardKey binding mismatch");
        }
        else if (failCode == 5)
        {
            DBG("[-] DrvSecurity::VerifyAndApplyLeaseTicket: Lease ticket expired or clock skewed");
            ExceptionReporter::Report("DrvSecurity::VerifyAndApplyLeaseTicket", STATUS_ACCESS_DENIED,
                                      "Driver lease ticket outside valid time window");
        }
        else if (failCode == 6)
        {
            DBG("[-] DrvSecurity::VerifyAndApplyLeaseTicket: ECDSA-P256 signature verification failed");
            ExceptionReporter::Report("DrvSecurity::VerifyAndApplyLeaseTicket", STATUS_ACCESS_DENIED,
                                      "Driver lease ticket ECDSA signature invalid");
        }
        return FALSE;
    }

    DBG("[+] DrvSecurity::VerifyAndApplyLeaseTicket: Non-DMA lease verified (Duration=%u s)",
        Ticket->DurationSec);
    return TRUE;
#endif
}
