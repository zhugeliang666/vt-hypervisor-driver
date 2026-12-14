#include "Auth.h"
#include "Utils.h"
#include <intrin.h>

volatile ULONG64 Auth::s_AuthInvariantA = 0;
volatile ULONG64 Auth::s_AuthInvariantB = 0;
volatile LONG Auth::s_AuthInvariantSeq = 0;
volatile LONG Auth::s_AuthorizedPid = 0;
ULONG64 Auth::s_AuthorizedCookie = 0;
volatile LONG Auth::s_HeartbeatOk = 0;
volatile LONG Auth::s_HandshakeInitialized = 0;
volatile LONG64 Auth::s_LastHeartbeat100ns = 0;
ULONG64 Auth::s_SessionCryptKey = 0;
UCHAR Auth::s_SessionSipKey[16] = {};
volatile LONG Auth::s_LeaseVerified = 0;
volatile LONG64 Auth::s_LeaseStart100ns = 0;
volatile LONG Auth::s_LeaseDurationSec = 0;
volatile LONG Auth::s_ChallengeFailCount = 0;
volatile LONG Auth::s_IntegrityState = 0;
ULONG64 Auth::s_CurrentDriverChallenge = 0;
ULONG64 Auth::s_ChallengeSeq = 0;
ULONG Auth::s_GoldenCodeHash = 0;
CHAR Auth::s_CardKey[64] = {};

static VOID DeriveSessionSipKey(IN ULONG64 sessionCryptKey, IN const UCHAR baseSipKey[16], OUT UCHAR outKey16[16])
{
    ULONG64 k0 = sessionCryptKey;
    ULONG64 k1 = sessionCryptKey ^ 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 8; i++)
    {
        outKey16[i] = (UCHAR)((k0 >> (i * 8)) & 0xFFU) ^ baseSipKey[i];
        outKey16[8 + i] = (UCHAR)((k1 >> (i * 8)) & 0xFFU) ^ baseSipKey[8 + i];
    }
}

static ULONG64 ComputeRoleResponse(IN ULONG64 sessionCryptKey, IN const UCHAR baseSipKey[16], IN ULONG64 challenge,
                                   IN ULONG pid, IN ULONG tag32)
{
    UCHAR key16[16] = {};
    DeriveSessionSipKey(sessionCryptKey, baseSipKey, key16);
    UCHAR msg[16] = {};
    for (int i = 0; i < 8; i++)
        msg[i] = (UCHAR)((challenge >> (i * 8)) & 0xFFU);
    msg[8] = (UCHAR)(tag32 & 0xFFU);
    msg[9] = (UCHAR)((tag32 >> 8) & 0xFFU);
    msg[10] = (UCHAR)((tag32 >> 16) & 0xFFU);
    msg[11] = (UCHAR)((tag32 >> 24) & 0xFFU);
    msg[12] = (UCHAR)(pid & 0xFFU);
    msg[13] = (UCHAR)((pid >> 8) & 0xFFU);
    msg[14] = (UCHAR)((pid >> 16) & 0xFFU);
    msg[15] = (UCHAR)((pid >> 24) & 0xFFU);
    ULONG64 res = Utils::SipHash24(key16, msg, sizeof(msg));
    RtlSecureZeroMemory(key16, sizeof(key16));
    return res;
}

static ULONG CalcTokenRaw(IN ULONGLONG counter, IN ULONG pid)
{
    UCHAR msg[16] = {};
    for (int i = 0; i < 8; i++)
        msg[i] = (UCHAR)((counter >> (i * 8)) & 0xFFU);
    for (int i = 0; i < 4; i++)
        msg[8 + i] = (UCHAR)((pid >> (i * 8)) & 0xFFU);
    ULONG salt = g_pGlobalUserVar ? g_pGlobalUserVar->Salt4 : 0x4D43484EU;
    for (int i = 0; i < 4; i++)
        msg[12 + i] = (UCHAR)((salt >> (i * 8)) & 0xFFU);
    return (ULONG)(Utils::SipHash24(g_SipHashKey, msg, sizeof(msg)) & 0xFFFFFFFFULL);
}

VOID Auth::Initialize(VOID)
{
    Reset();
    if (_InterlockedCompareExchange(&s_IntegrityState, 1, 0) == 0)
    {
        s_GoldenCodeHash = Utils::CalcAdler32((const UCHAR *)&Auth::HandleShmHeartbeat, 64);
        _InterlockedExchange(&s_IntegrityState, 2);
    }
    else
    {
        while (_InterlockedCompareExchange(&s_IntegrityState, 2, 2) != 2)
            _mm_pause();
    }
}

VOID Auth::Reset(VOID)
{
    _InterlockedExchange(&s_HeartbeatOk, 0);
    _InterlockedExchange(&s_HandshakeInitialized, 0);
    _InterlockedExchange(&s_AuthorizedPid, 0);
    _InterlockedExchange(&s_LeaseVerified, 0);
    _InterlockedExchange(&s_ChallengeFailCount, 0);
    _InterlockedExchange(&s_LeaseDurationSec, 0);
    _InterlockedExchange64(&s_LeaseStart100ns, 0);
    _InterlockedIncrement(&s_AuthInvariantSeq);
    s_AuthInvariantA = 0;
    s_AuthInvariantB = 0;
    _InterlockedIncrement(&s_AuthInvariantSeq);
    s_AuthorizedCookie = 0;
    s_LastHeartbeat100ns = 0;
    s_SessionCryptKey = 0;
    s_CurrentDriverChallenge = 0;
    s_ChallengeSeq = 0;
    RtlSecureZeroMemory(s_SessionSipKey, sizeof(s_SessionSipKey));
    RtlSecureZeroMemory(s_CardKey, sizeof(s_CardKey));
}

ULONG Auth::CalcToken(IN ULONGLONG counter, IN ULONG pid)
{
    return CalcTokenRaw(counter, pid);
}

BOOLEAN Auth::ValidateDynamicToken(IN ULONG token, IN ULONG pid)
{
#if !ENABLE_AUTH
    UNREFERENCED_PARAMETER(token);
    UNREFERENCED_PARAMETER(pid);
    return TRUE;
#else
    BOOLEAN valid = FALSE;
    VMProtectBeginUltra("Auth::ValidateDynamicToken");
    if (g_pGlobalUserVar && g_pGlobalUserVar->Func.KeQuerySystemTimePrecise && pid != 0)
    {
        LARGE_INTEGER sysTime = {};
        g_pGlobalUserVar->Func.KeQuerySystemTimePrecise(&sysTime);
        ULONGLONG sec = (ULONGLONG)sysTime.QuadPart / 10000000ULL;
        if (sec >= 11644473600ULL)
            sec -= 11644473600ULL;
        ULONG step = (g_pGlobalUserVar->Step != 0) ? (ULONG)g_pGlobalUserVar->Step : 30U;
        ULONGLONG counter = sec / step;

        for (LONGLONG d = -1; d <= 1; d++)
        {
            if (d < 0 && counter == 0)
                continue;
            if (CalcTokenRaw((ULONGLONG)((LONGLONG)counter + d), pid) == token)
            {
                valid = TRUE;
                break;
            }
        }
    }
    VMProtectEnd();
    return valid;
#endif
}

BOOLEAN Auth::VerifyAndApplyLeaseTicket(IN const DRV_LEASE_TICKET_DATA *ticket, IN const CHAR *cardKey)
{
#if !ENABLE_AUTH
    UNREFERENCED_PARAMETER(ticket);
    UNREFERENCED_PARAMETER(cardKey);
    return TRUE;
#else
    volatile BOOLEAN verified = FALSE;

    VMProtectBeginUltra("Auth::VerifyAndApplyLeaseTicket");
    do
    {
        if (!g_pGlobalUserVar || !g_pGlobalUserVar->Func.KeQuerySystemTimePrecise || !ticket)
            break;

        if (ticket->Magic != DRV_LEASE_MAGIC || ticket->Version != 2 || ticket->DurationSec == 0 ||
            ticket->DurationSec > 300)
            break;

        if (!cardKey || cardKey[0] == '\0')
            break;

        UCHAR cardDigest[32] = {};
        SIZE_T keyLen = 0;
        while (keyLen < 64 && cardKey[keyLen] != '\0')
            keyLen++;
        Utils::Sha256(reinterpret_cast<const UCHAR *>(cardKey), keyLen, cardDigest);
        if (RtlCompareMemory(cardDigest, ticket->CardKeyHash, 16) != 16)
            break;

        LARGE_INTEGER sysNow = {};
        g_pGlobalUserVar->Func.KeQuerySystemTimePrecise(&sysNow);
        ULONGLONG nowUnixSec = (sysNow.QuadPart > 116444736000000000LL)
                                   ? ((ULONGLONG)(sysNow.QuadPart - 116444736000000000LL) / 10000000ULL)
                                   : 0ULL;
        if (nowUnixSec + 600ULL < ticket->IssueTs ||
            nowUnixSec > ticket->IssueTs + (ULONGLONG)ticket->DurationSec + 1800ULL)
            break;

        if (!Utils::VerifyServerEcdsaP256(reinterpret_cast<const UCHAR *>(ticket),
                                          FIELD_OFFSET(DRV_LEASE_TICKET_DATA, EcdsaSig), ticket->EcdsaSig))
            break;

        for (SIZE_T i = 0; i < sizeof(s_SessionSipKey); i++)
            s_SessionSipKey[i] = ticket->SessionDrvKey[i];
        _InterlockedExchange64(&s_LeaseStart100ns, (LONG64)ReadInterruptTime100ns());
        _InterlockedExchange(&s_LeaseDurationSec, (LONG)ticket->DurationSec);
        _InterlockedExchange(&s_LeaseVerified, 1);
        verified = TRUE;
    } while (FALSE);
    VMProtectEnd();

    return verified;
#endif
}

BOOLEAN Auth::IsLeaseAlive(VOID)
{
#if !ENABLE_AUTH
    return TRUE;
#else
    if (_InterlockedCompareExchange(&s_LeaseVerified, 0, 0) == 0)
        return FALSE;
    ULONG64 startTime = (ULONG64)_InterlockedCompareExchange64(&s_LeaseStart100ns, 0, 0);
    ULONG durSec = (ULONG)_InterlockedCompareExchange(&s_LeaseDurationSec, 0, 0);
    ULONG64 nowTime = ReadInterruptTime100ns();
    ULONG64 elapsedSec = (nowTime >= startTime) ? ((nowTime - startTime) / 10000000ULL) : 0ULL;
    return (elapsedSec <= (ULONG64)durSec + 120ULL) ? TRUE : FALSE;
#endif
}

BOOLEAN Auth::ActivatePrimarySession(IN ULONG pid, IN ULONG64 cookie, IN const DRV_BOOT_CONFIG_EX *cfgEx)
{
    if (pid == 0 || cookie == 0 || !cfgEx || cfgEx->Base.Magic != DRV_BOOT_CONFIG_MAGIC)
        return FALSE;

#if ENABLE_AUTH
    if (!VerifyAndApplyLeaseTicket(&cfgEx->LeaseTicket, cfgEx->CardKey))
    {
        Reset();
        return FALSE;
    }
#else
    for (SIZE_T i = 0; i < sizeof(s_SessionSipKey); i++)
        s_SessionSipKey[i] = g_SipHashKey[i];
#endif

    BOOLEAN nonZeroToken = FALSE;
    for (int i = 0; i < 16; i++)
    {
        if (cfgEx->Base.SessionToken[i] != 0)
        {
            nonZeroToken = TRUE;
            break;
        }
    }
    if (!nonZeroToken)
    {
        Reset();
        return FALSE;
    }

    const UCHAR *activeSipKey = (_InterlockedCompareExchange(&s_LeaseVerified, 0, 0) != 0) ? s_SessionSipKey : g_SipHashKey;
    ULONG64 sessKey = Utils::SipHash24(activeSipKey, cfgEx->Base.SessionToken, 16);
    if (sessKey == 0)
        sessKey = 0x517CC1B727220A95ULL;

    ULONG64 seed = __rdtsc() ^ cookie ^ ((ULONG64)pid << 21);
    s_SessionCryptKey = sessKey;
    s_AuthorizedCookie = cookie;
    _InterlockedIncrement(&s_AuthInvariantSeq);
    s_AuthInvariantA = seed;
    s_AuthInvariantB = seed ^ kAuthInvariantMagic;
    _InterlockedIncrement(&s_AuthInvariantSeq);
    _InterlockedExchange(&s_AuthorizedPid, (LONG)pid);
    _InterlockedExchange(&s_HandshakeInitialized, 0);
    _InterlockedExchange(&s_ChallengeFailCount, 0);
    // 强制在建连 SHM 后先通过首轮 MK_SHM_OP_AUTH_HEARTBEAT 才放行内存读写业务 Op
    _InterlockedExchange(&s_HeartbeatOk, 0);
    s_LastHeartbeat100ns = (LONG64)ReadInterruptTime100ns();
    s_CurrentDriverChallenge = 0;

    for (SIZE_T i = 0; i < sizeof(s_CardKey); i++)
        s_CardKey[i] = cfgEx->CardKey[i];
    s_CardKey[sizeof(s_CardKey) - 1] = '\0';
    return TRUE;
}

NTSTATUS Auth::HandleShmHeartbeat(IN ULONG pid, IN const MK_SHM_AUTH_HEARTBEAT_REQ *req,
                                  OUT MK_U64 *outDrvChallenge, OUT MK_U64 *outDrvResponse,
                                  OUT MK_U32 *outFlags)
{
    if (outDrvChallenge)
        *outDrvChallenge = 0;
    if (outDrvResponse)
        *outDrvResponse = 0;
    if (outFlags)
        *outFlags = 0;
    if (!req)
        return STATUS_INVALID_PARAMETER;

#if !ENABLE_AUTH
    const UCHAR *baseKey = (_InterlockedCompareExchange(&s_LeaseVerified, 0, 0) != 0) ? s_SessionSipKey : g_SipHashKey;
    ULONG64 key = s_SessionCryptKey ? s_SessionCryptKey : 0x517CC1B727220A95ULL;
    ULONG64 drvResp = ComputeRoleResponse(key, baseKey, req->ClientChallenge, pid, 0x21433244U); // 'D2C!'
    ULONG64 nextCh = __rdtsc() ^ (ReadInterruptTime100ns() << 7) ^ (++s_ChallengeSeq);
    if (nextCh == 0)
        nextCh = 1;
    if (outDrvChallenge)
        *outDrvChallenge = nextCh;
    if (outDrvResponse)
        *outDrvResponse = drvResp;
    if (outFlags)
        *outFlags = 0x3U; // bit0=HeartbeatOk, bit1=NoAuthMode
    return STATUS_SUCCESS;
#else
    NTSTATUS status = STATUS_ACCESS_DENIED;
    MK_U64 resChallenge = 0;
    MK_U64 resResponse = 0;
    MK_U32 resFlags = 0;
    BOOLEAN needReset = FALSE;

    VMProtectBeginUltra("Auth::HandleShmHeartbeat");
    do
    {
        if (pid == 0 || pid != (ULONG)s_AuthorizedPid ||
            _InterlockedCompareExchange(&s_LeaseVerified, 0, 0) == 0 ||
            (s_AuthInvariantA ^ s_AuthInvariantB) != kAuthInvariantMagic)
        {
            break;
        }

        if ((__readdr(7) & 0xFFULL) != 0)
        {
            resFlags |= 0x4U;
            needReset = TRUE;
            break;
        }

        if (_InterlockedCompareExchange(&s_IntegrityState, 2, 2) == 2 && s_GoldenCodeHash != 0)
        {
            ULONG curHash = Utils::CalcAdler32((const UCHAR *)&Auth::HandleShmHeartbeat, 64);
            if (curHash != s_GoldenCodeHash)
            {
                resFlags |= 0x8U;
                needReset = TRUE;
                break;
            }
        }

        const UCHAR *baseKey = s_SessionSipKey;
        if (_InterlockedCompareExchange(&s_HandshakeInitialized, 1, 1) == 1)
        {
            ULONG64 expectedClientResp =
                ComputeRoleResponse(s_SessionCryptKey, baseKey, s_CurrentDriverChallenge, pid, 0x21443243U); // 'C2D!'
            if (req->ClientResponse == 0 || req->ClientResponse != expectedClientResp)
            {
                LONG fails = _InterlockedIncrement(&s_ChallengeFailCount);
                if (fails >= 3)
                    needReset = TRUE;
                break;
            }
        }

        _InterlockedExchange(&s_ChallengeFailCount, 0);
        ULONG64 now100ns = ReadInterruptTime100ns();
        ULONG64 drvResp = ComputeRoleResponse(s_SessionCryptKey, baseKey, req->ClientChallenge, pid, 0x21433244U); // 'D2C!'
        UCHAR entropy[24] = {};
        ULONG64 tsc = __rdtsc();
        ULONG64 seq = ++s_ChallengeSeq;
        for (int i = 0; i < 8; i++)
        {
            entropy[i] = (UCHAR)((tsc >> (i * 8)) & 0xFFU);
            entropy[8 + i] = (UCHAR)((now100ns >> (i * 8)) & 0xFFU);
            entropy[16 + i] = (UCHAR)((seq >> (i * 8)) & 0xFFU);
        }
        UCHAR key16[16] = {};
        DeriveSessionSipKey(s_SessionCryptKey, baseKey, key16);
        ULONG64 nextChallenge = Utils::SipHash24(key16, entropy, sizeof(entropy));
        RtlSecureZeroMemory(key16, sizeof(key16));
        if (nextChallenge == 0)
            nextChallenge = 0x123456789ABCDEF0ULL;

        s_CurrentDriverChallenge = nextChallenge;
        s_LastHeartbeat100ns = (LONG64)now100ns;
        _InterlockedExchange(&s_HandshakeInitialized, 1);
        _InterlockedExchange(&s_HeartbeatOk, 1);

        resChallenge = nextChallenge;
        resResponse = drvResp;
        resFlags = 0x1U; // bit0=HeartbeatOk
        status = STATUS_SUCCESS;
    } while (FALSE);
    VMProtectEnd();

    if (needReset)
        Reset();
    if (outDrvChallenge)
        *outDrvChallenge = resChallenge;
    if (outDrvResponse)
        *outDrvResponse = resResponse;
    if (outFlags)
        *outFlags = resFlags;
    return status;
#endif
}
