// ============================================================
// main.cpp — i225v / Machenike 加载器主程序 (支持 Release / MapleDrv 双模式)
//
// 功能：
//   1. 检查管理员权限
//   2. SCM / VT 驱动加载，MapleDrv 下接入 4-Lane SHM + FastIo 零降级通讯验证
//   3. 输入 / 窗口置顶 / SHM 页表缓存端到端诊断测试
#include "loader_common.h"
#include "shm_client.h"
#if ENABLE_VT_FRAMEWORK
#include "vt_loader.h"
#endif

#include "scm_loader.h"
#if MODE_MANUAL_MAP_CAVE
#include "shellcode_builder.h"
#elif MODE_MANUAL_MAP
#include "pool_mapper.h"
#endif

#if ENABLE_WECHAT_PARSER_TEST
#include "wechat_parser.h"
#endif

#include <cstdio>

#ifndef DEFAULT_TEST_SESSION_TOKEN
#define DEFAULT_TEST_SESSION_TOKEN 0x8899AABBCCDDEEFFULL
#endif

static char g_TestCardKey[64] = {};

static void FillTestBootConfig(DRV_BOOT_CONFIG_EX &cfgEx)
{
    memset(&cfgEx, 0, sizeof(cfgEx));
    cfgEx.Base.Magic = DRV_BOOT_CONFIG_MAGIC;
    cfgEx.Base.TransportMode = 0;
    cfgEx.Base.Port = 0;
    uint64_t k1 = DEFAULT_TEST_SESSION_TOKEN;
    uint64_t k2 = ~DEFAULT_TEST_SESSION_TOKEN;
    if (g_TestCardKey[0] != '\0')
    {
        size_t len = strlen(g_TestCardKey);
        k1 = SipHash24(g_SipHashKey, reinterpret_cast<const uint8_t *>(g_TestCardKey), len);
        if (k1 == 0)
            k1 = DEFAULT_TEST_SESSION_TOKEN;
        k2 = ~k1;
        strcpy_s(cfgEx.CardKey, sizeof(cfgEx.CardKey), g_TestCardKey);
    }
    memcpy(&cfgEx.Base.SessionToken[0], &k1, 8);
    memcpy(&cfgEx.Base.SessionToken[8], &k2, 8);
}

// Final integration profile: the VT runtime must pass its backend-aware
// validation before the embedded Machenike image is started.
#ifndef VT_STAGE12_SKIP_MACHENIKE
#define VT_STAGE12_SKIP_MACHENIKE 0
#endif

// ---- 检查当前进程是否以管理员权限运行 ----
static bool IsRunAsAdmin()
{
    BOOL isAdmin = FALSE;
    PSID adminGroup = NULL;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;

    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &adminGroup))
    {
        CheckTokenMembership(NULL, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    return isAdmin != FALSE;
}

// ---- 提升权限（重新启动自身为管理员）----
static bool ElevateAndRestart(int argc, wchar_t *argv[])
{
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(NULL, exePath, MAX_PATH);

    // 构造命令行参数（除 argv[0] 外的所有参数）
    std::wstring params;
    for (int i = 1; i < argc; i++)
    {
        if (i > 1)
            params += L" ";
        params += L"\"";
        params += argv[i];
        params += L"\"";
    }

    SHELLEXECUTEINFOW sei = {};
    sei.cbSize = sizeof(sei);
    sei.lpVerb = L"runas"; // 请求管理员权限
    sei.lpFile = exePath;
    sei.lpParameters = params.empty() ? NULL : params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    sei.fMask = SEE_MASK_NOASYNC;

    if (!ShellExecuteExW(&sei))
    {
        DWORD gle = GetLastError();
        if (gle == ERROR_CANCELLED)
        {
            LOG_ERR("User declined privilege elevation");
        }
        else
        {
            LOG_ERR("ShellExecuteExW failed, GLE=%lu", gle);
        }
        return false;
    }
    return true;
}

#ifndef MK_KEY_FLAG_CLICK
#define MK_KEY_FLAG_MAKE  0x0000
#define MK_KEY_FLAG_BREAK 0x0001
#define MK_KEY_FLAG_E0    0x0002
#define MK_KEY_FLAG_E1    0x0004
#define MK_KEY_FLAG_CLICK 0x8000

#define MK_KEY_MOD_LCTRL  0x01
#define MK_KEY_MOD_LSHIFT 0x02
#define MK_KEY_MOD_LALT   0x04
#define MK_KEY_MOD_LWIN   0x08
#define MK_KEY_MOD_RCTRL  0x10
#define MK_KEY_MOD_RSHIFT 0x20
#define MK_KEY_MOD_RALT   0x40
#define MK_KEY_MOD_RWIN   0x80

#pragma pack(push, 8)
typedef struct _MK_KEY_INPUT_REQ
{
    USHORT MakeCode;
    USHORT Flags;
    USHORT UnitId;
    UCHAR  ModifierMask;
    UCHAR  Reserved;
    ULONG  HoldMs;
    ULONG  ExtraInformation;
} MK_KEY_INPUT_REQ, *PMK_KEY_INPUT_REQ;
#pragma pack(pop)
static_assert(sizeof(MK_KEY_INPUT_REQ) == 16, "MK_KEY_INPUT_REQ ABI mismatch");
#endif

#ifndef MK_WND_FLAG_TOPMOST
static constexpr ULONG MK_WND_FLAG_TOPMOST    = 0x0001;
static constexpr ULONG MK_WND_FLAG_NOTOPMOST  = 0x0002;
static constexpr ULONG MK_WND_FLAG_FOREGROUND = 0x0004;
static constexpr ULONG MK_WND_FLAG_NOACTIVATE = 0x0008;
#endif

#ifndef MK_MOUSE_INPUT_REQ_DEFINED
#define MK_MOUSE_INPUT_REQ_DEFINED
#pragma pack(push, 8)
typedef struct _MK_MOUSE_INPUT_REQ
{
    LONG   LastX;
    LONG   LastY;
    USHORT Flags;
    USHORT ButtonFlags;
    USHORT ButtonData;
    USHORT UnitId;
    ULONG  HoldMs;
    ULONG  ExtraInformation;
} MK_MOUSE_INPUT_REQ, *PMK_MOUSE_INPUT_REQ;
#pragma pack(pop)
static_assert(sizeof(MK_MOUSE_INPUT_REQ) == 24, "MK_MOUSE_INPUT_REQ ABI mismatch");
#endif

static bool VerifyShmHandshake(const DRV_BOOT_CONFIG_EX *pBootConfigEx, bool verbose)
{
    MK_LOADER_SHM_CTX ctx{};
    if (!ShmClient::Open(&ctx, pBootConfigEx, 0))
    {
        LOG_ERR("[SHM] Zero-IOCTL 4-Lane SHM Mailbox handshake failed (verify i225v driver is loaded).");
        return false;
    }

    if (!ShmClient::AuthHeartbeat(&ctx))
    {
        LOG_ERR("[SHM] MK_SHM_OP_AUTH_HEARTBEAT failed for selfPid=%lu.", GetCurrentProcessId());
        ShmClient::Close(&ctx);
        return false;
    }

    uint64_t cr3 = 0, secBase = 0;
    const DWORD selfPid = GetCurrentProcessId();
    if (!ShmClient::QueryCr3(&ctx, selfPid, &cr3, &secBase) || cr3 == 0 || secBase == 0)
    {
        LOG_ERR("[SHM] MK_SHM_OP_QUERY_CR3 failed for selfPid=%lu.", selfPid);
        ShmClient::Close(&ctx);
        return false;
    }

    uint16_t mz = 0;
    uint64_t walkUs = 0;
    if (!ShmClient::ReadVirt(&ctx, cr3, selfPid, secBase, &mz, sizeof(mz), MK_SHM_FLAG_BYPASS_CACHE, &walkUs) ||
        mz != 0x5A4DU)
    {
        LOG_ERR("[SHM] MK_SHM_OP_READ_VIRT self MZ header check failed (mz=0x%04X).", mz);
        ShmClient::Close(&ctx);
        return false;
    }

    if (verbose)
    {
        uint64_t ops = 0, items = 0, l1 = 0, l2 = 0, walks = 0;
        ShmClient::QueryStats(&ctx, &ops, &items, &l1, &l2, &walks);
        LOG_OK("[SHM] Zero-IOCTL 4-Lane handshake verified (PID=%lu, CR3=0x%llX, Base=0x%llX, MZ=0x%04X, Walk=%lluus, Ops=%llu, Walks=%llu).",
               selfPid, cr3, secBase, mz, walkUs, ops, walks);
    }

    ShmClient::Close(&ctx);
    return true;
}

static bool RunShmDiagnosticsTest(bool shmModeActive, uint64_t targetPid)
{
    (void)shmModeActive;
    printf("\n=======================================================\n");
    printf(" [Test] MapleDrv Zero-IOCTL 4-Lane SHM + PT-Cache Diagnostics\n");
    printf("=======================================================\n");

    DRV_BOOT_CONFIG_EX cfgEx = {};
    cfgEx.Base.Magic = DRV_BOOT_CONFIG_MAGIC;
    uint64_t k1 = DEFAULT_TEST_SESSION_TOKEN;
    uint64_t k2 = ~DEFAULT_TEST_SESSION_TOKEN;
    memcpy(&cfgEx.Base.SessionToken[0], &k1, 8);
    memcpy(&cfgEx.Base.SessionToken[8], &k2, 8);

    MK_LOADER_SHM_CTX ctx{};
    if (!ShmClient::Open(&ctx, &cfgEx, 0))
    {
        LOG_ERR("[SHM] ShmClient::Open failed (verify i225v MapleDrv Control Mailbox is active).");
        return false;
    }
    LOG_OK("[SHM] Connected via Zero-IOCTL Control Mailbox (Cookie=0x%llX, BootId=0x%llX, Total=%uB).",
           ctx.Cookie, ctx.BootId, ctx.TotalBytes);

    const uint64_t pid = (targetPid != 0) ? targetPid : static_cast<uint64_t>(GetCurrentProcessId());
    if (!ShmClient::AuthHeartbeat(&ctx))
    {
        LOG_ERR("[SHM] MK_SHM_OP_AUTH_HEARTBEAT failed for selfPid=%lu.", GetCurrentProcessId());
        ShmClient::Close(&ctx);
        return false;
    }

    uint64_t cr3 = 0, secBase = 0;
    if (!ShmClient::QueryCr3(&ctx, pid, &cr3, &secBase) || cr3 == 0 || secBase == 0)
    {
        LOG_ERR("[SHM] QueryCr3 failed for PID=%llu.", pid);
        ShmClient::Close(&ctx);
        return false;
    }
    LOG_OK("[SHM] QueryCr3 PID=%llu -> CR3=0x%llX SectionBase=0x%llX", pid, cr3, secBase);

    // 1. 强制绕过缓存 vs L1/L2 页表缓存命中对比读 PE 头
    IMAGE_DOS_HEADER dos{};
    uint64_t walkUs = 0;
    if (!ShmClient::ReadVirt(&ctx, cr3, pid, secBase, &dos, sizeof(dos), MK_SHM_FLAG_BYPASS_CACHE, &walkUs) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE)
    {
        LOG_ERR("[SHM] Bypass-cache PE DOS read failed.");
        ShmClient::Close(&ctx);
        return false;
    }

    uint32_t ntSig = 0;
    uint64_t cachedUs = 0;
    for (int iter = 0; iter < 5; iter++)
    {
        if (!ShmClient::ReadVirt(&ctx, cr3, pid, secBase + static_cast<uint32_t>(dos.e_lfanew), &ntSig,
                                       sizeof(ntSig), 0, &cachedUs) ||
            ntSig != IMAGE_NT_SIGNATURE)
        {
            LOG_ERR("[SHM] Cached NT signature read failed (iter=%d, sig=0x%08X).", iter, ntSig);
            ShmClient::Close(&ctx);
            return false;
        }
    }
    LOG_OK("[SHM] PE Header verified (e_lfanew=0x%X, NT=0x%08X, BypassWalk=%lluus, CachedSHM=%lluus).",
           dos.e_lfanew, ntSig, walkUs, cachedUs);

    // 2. READ_BATCH 散列批读验证
    MK_SHM_BATCH_ITEM bItems[2] = {
        {secBase, 4u, 0u},
        {secBase + static_cast<uint32_t>(dos.e_lfanew), 8u, 0u},
    };
    uint32_t bOk[2]{};
    uint8_t bData[12]{};
    if (!ShmClient::ReadBatch(&ctx, cr3, pid, bItems, 2u, bOk, bData, sizeof(bData)) || bOk[0] == 0 ||
        bOk[1] == 0)
    {
        LOG_ERR("[SHM] MK_SHM_OP_READ_BATCH failed.");
        ShmClient::Close(&ctx);
        return false;
    }
    LOG_OK("[SHM] MK_SHM_OP_READ_BATCH 2/2 passed.");

    // 3. 当目标为当前进程时：实测 WRITE_VIRT 后 L1 失效 + READ_CHAIN_BATCH 3 跳追踪 + 无等待鼠标移动
    if (pid == static_cast<uint64_t>(GetCurrentProcessId()))
    {
        volatile uint64_t probeVal = 0x1122334455667788ULL;
        const volatile uint64_t *p1 = &probeVal;
        const volatile uint64_t **p2 = &p1;
        const uint64_t expectedNew = 0xAABBCCDDEEFF0011ULL;
        uint64_t readBack = 0;

        // 先缓存读取让目标 VA 进入 L1
        ShmClient::ReadVirt(&ctx, cr3, pid, reinterpret_cast<uint64_t>(&probeVal), &readBack, sizeof(readBack));
        if (!ShmClient::WriteVirt(&ctx, cr3, pid, reinterpret_cast<uint64_t>(&probeVal), &expectedNew,
                                        sizeof(expectedNew)) ||
            !ShmClient::ReadVirt(&ctx, cr3, pid, reinterpret_cast<uint64_t>(&probeVal), &readBack,
                                       sizeof(readBack)) ||
            readBack != expectedNew)
        {
            LOG_ERR("[SHM] WriteVirt + L1-invalidation verification failed (got=0x%llX, want=0x%llX).",
                    readBack, expectedNew);
            ShmClient::Close(&ctx);
            return false;
        }

        MK_SHM_CHAIN_ITEM cItem{};
        cItem.BaseVa = reinterpret_cast<uint64_t>(&p2);
        cItem.Depth = 3;
        cItem.ReadSize = 8;
        uint32_t cOk = 0;
        uint64_t cOut = 0;
        if (!ShmClient::ReadChainBatch(&ctx, cr3, pid, &cItem, 1u, &cOk, reinterpret_cast<uint8_t *>(&cOut),
                                             sizeof(cOut)) ||
            cOk == 0 || cOut != expectedNew)
        {
            LOG_ERR("[SHM] MK_SHM_OP_READ_CHAIN_BATCH 3-hop trace failed (ok=%u, val=0x%llX).", cOk, cOut);
            ShmClient::Close(&ctx);
            return false;
        }
        LOG_OK("[SHM] Write-Invalidation (0x%llX) & 3-Hop READ_CHAIN_BATCH passed.", cOut);

        MK_MOUSE_INPUT_REQ mZero{};
        if (!ShmClient::SendMouse(&ctx, &mZero, false))
        {
            LOG_ERR("[SHM] MK_SHM_OP_SEND_MOUSE_NOWAIT failed.");
            ShmClient::Close(&ctx);
            return false;
        }
        LOG_OK("[SHM] MK_SHM_OP_SEND_MOUSE_NOWAIT (Lane2 SHM) passed.");
    }

    uint64_t ops = 0, items = 0, l1 = 0, l2 = 0, walks = 0;
    ShmClient::QueryStats(&ctx, &ops, &items, &l1, &l2, &walks);
    LOG_OK("[SHM] Telemetry Stats: Ops=%llu, Items=%llu, L1Hits=%llu, L2Hits=%llu, FullWalks=%llu",
           ops, items, l1, l2, walks);

    ShmClient::Close(&ctx);
    return true;
}

static bool ParseKeyToken(const char *tok, USHORT *outScanCode, USHORT *outExtFlags)
{
    if (!tok || !*tok || !outScanCode || !outExtFlags)
        return false;

    *outScanCode = 0;
    *outExtFlags = 0;

    // 支持直接输入十六进制扫描码 (如 0x1E)
    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X'))
    {
        unsigned long v = strtoul(tok, nullptr, 16);
        if (v > 0 && v <= 0xFFFF)
        {
            *outScanCode = (USHORT)v;
            return true;
        }
        return false;
    }

    UINT vk = 0;
    bool isE0 = false;

    if (strlen(tok) == 1)
    {
        char ch = tok[0];
        if (ch >= 'a' && ch <= 'z')
            vk = (UINT)('A' + (ch - 'a'));
        else if (ch >= 'A' && ch <= 'Z')
            vk = (UINT)ch;
        else if (ch >= '0' && ch <= '9')
            vk = (UINT)ch;
    }
    else if (_stricmp(tok, "enter") == 0)
        vk = VK_RETURN;
    else if (_stricmp(tok, "space") == 0)
        vk = VK_SPACE;
    else if (_stricmp(tok, "esc") == 0 || _stricmp(tok, "escape") == 0)
        vk = VK_ESCAPE;
    else if (_stricmp(tok, "tab") == 0)
        vk = VK_TAB;
    else if (_stricmp(tok, "backspace") == 0 || _stricmp(tok, "bksp") == 0)
        vk = VK_BACK;
    else if (_stricmp(tok, "up") == 0)
    {
        vk = VK_UP;
        isE0 = true;
    }
    else if (_stricmp(tok, "down") == 0)
    {
        vk = VK_DOWN;
        isE0 = true;
    }
    else if (_stricmp(tok, "left") == 0)
    {
        vk = VK_LEFT;
        isE0 = true;
    }
    else if (_stricmp(tok, "right") == 0)
    {
        vk = VK_RIGHT;
        isE0 = true;
    }
    else if (_stricmp(tok, "ctrl") == 0 || _stricmp(tok, "lctrl") == 0)
        vk = VK_LCONTROL;
    else if (_stricmp(tok, "shift") == 0 || _stricmp(tok, "lshift") == 0)
        vk = VK_LSHIFT;
    else if (_stricmp(tok, "alt") == 0 || _stricmp(tok, "lalt") == 0)
        vk = VK_LMENU;
    else if (_stricmp(tok, "win") == 0 || _stricmp(tok, "lwin") == 0)
    {
        vk = VK_LWIN;
        isE0 = true;
    }
    else if ((tok[0] == 'f' || tok[0] == 'F') && tok[1] >= '1' && tok[1] <= '9')
    {
        int fn = atoi(tok + 1);
        if (fn >= 1 && fn <= 12)
            vk = (UINT)(VK_F1 + fn - 1);
    }

    if (vk == 0)
        return false;

    UINT sc = MapVirtualKeyW(vk, MAPVK_VK_TO_VSC);
    if (sc == 0)
        return false;

    *outScanCode = (USHORT)(sc & 0xFF);
    *outExtFlags = isE0 ? MK_KEY_FLAG_E0 : 0;
    return true;
}

static bool RunKeyboardInputTest(bool interactive, bool shmModeActive)
{
    (void)shmModeActive;
    printf("\n=======================================================\n");
    printf(" [Test] Driver-Level Keyboard Input Test (Zero-IOCTL Lane2 SHM)\n");
    printf("=======================================================\n");

    DRV_BOOT_CONFIG_EX cfgEx = {};
    FillTestBootConfig(cfgEx);

    MK_LOADER_SHM_CTX shmCtx{};
    if (!ShmClient::Open(&shmCtx, &cfgEx, 0))
    {
        LOG_ERR("[SHM] ShmClient::Open failed (verify MapleDrv driver is loaded and Control Mailbox is ready).");
        return false;
    }
    LOG_OK("[SHM] Connected + AuthHeartbeat verified (Lane2 SHM input ready, Cookie=0x%llX).", shmCtx.Cookie);

    while (true)
    {
        printf("\n Enter key (e.g. a, enter, space, f1, up, 0x1E) or 'q' to quit: ");
        fflush(stdout);

        char keyBuf[64] = {};
        if (!fgets(keyBuf, sizeof(keyBuf), stdin))
            break;
        char *p = keyBuf;
        while (*p == ' ' || *p == '\t')
            p++;
        char *end = p + strlen(p);
        while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            *(--end) = '\0';

        if (*p == '\0')
            continue;
        if (_stricmp(p, "q") == 0 || _stricmp(p, "quit") == 0 || _stricmp(p, "exit") == 0)
            break;

        USHORT scanCode = 0, extFlags = 0;
        if (!ParseKeyToken(p, &scanCode, &extFlags))
        {
            LOG_WARN("Unrecognized key '%s'. Try single char (a-z,0-9), name (enter/space/up/f1), or hex (0x1E).", p);
            continue;
        }

        printf(" Select action: [1] Click(Default)  [2] Hold(ms)  [3] Make(Down)  [4] Break(Up)  [5] Ctrl+Key\n");
        printf(" Action [1-5]: ");
        fflush(stdout);

        char actBuf[32] = {};
        if (!fgets(actBuf, sizeof(actBuf), stdin))
            break;
        int action = atoi(actBuf);
        if (action < 1 || action > 5)
            action = 1;

        MK_KEY_INPUT_REQ req = {};
        req.MakeCode = scanCode;
        req.UnitId = 0; // 单键盘主索引，避免存在远程桌面键盘时按两次

        if (action == 1)
        {
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_CLICK);
        }
        else if (action == 2)
        {
            printf(" Hold duration in ms (default 500): ");
            fflush(stdout);
            char msBuf[32] = {};
            ULONG holdMs = 500;
            if (fgets(msBuf, sizeof(msBuf), stdin) && atoi(msBuf) > 0)
                holdMs = (ULONG)atoi(msBuf);
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_CLICK);
            req.HoldMs = holdMs;
        }
        else if (action == 3)
        {
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_MAKE);
        }
        else if (action == 4)
        {
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_BREAK);
        }
        else if (action == 5)
        {
            req.Flags = (USHORT)(extFlags | MK_KEY_FLAG_CLICK);
            req.ModifierMask = MK_KEY_MOD_LCTRL;
        }

        printf(" [*] Sending in 2 seconds (switch focus to Notepad/target window)...\n");
        Sleep(2000);

        BOOL ok = ShmClient::SendKey(&shmCtx, &req, req.HoldMs, req.Flags) ? TRUE : FALSE;
        if (ok)
        {
            LOG_OK("SHM_SEND_KEY (Lane2 SHM) succeeded! (MakeCode=0x%02X Flags=0x%04X Mod=0x%02X HoldMs=%lu)",
                   req.MakeCode, req.Flags, req.ModifierMask, req.HoldMs);
        }
        else
        {
            LOG_ERR("SHM_SEND_KEY (Lane2 SHM) failed (GLE=%lu)", GetLastError());
        }

        if (!interactive)
            break;
    }

    ShmClient::CloseInputDevice(&shmCtx);
    ShmClient::Close(&shmCtx);
    return true;
}

static bool ContainsSubstrI(const wchar_t *haystack, const wchar_t *needle)
{
    if (!haystack || !needle || !*needle)
        return false;

    size_t hLen = wcslen(haystack);
    size_t nLen = wcslen(needle);
    if (hLen < nLen)
        return false;

    for (size_t i = 0; i <= hLen - nLen; i++)
    {
        if (_wcsnicmp(&haystack[i], needle, nLen) == 0)
            return true;
    }
    return false;
}

static void WideToConsoleMb(const wchar_t *wstr, char *out, size_t outSize)
{
    if (!out || outSize == 0)
        return;
    out[0] = '\0';
    if (!wstr || !*wstr)
        return;

    UINT cp = GetConsoleOutputCP();
    if (cp == 0)
        cp = CP_ACP;

    int written = WideCharToMultiByte(cp, 0, wstr, -1, out, (int)outSize, nullptr, nullptr);
    if (written <= 0 && cp != CP_ACP)
        written = WideCharToMultiByte(CP_ACP, 0, wstr, -1, out, (int)outSize, nullptr, nullptr);
    if (written <= 0)
        out[0] = '\0';
}

static bool GetWindowProcessBaseName(HWND hwnd, wchar_t *outName, DWORD outChars)
{
    if (!outName || outChars == 0)
        return false;
    outName[0] = L'\0';

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0)
        return false;

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc)
        return false;

    wchar_t fullPath[MAX_PATH] = {};
    DWORD pathLen = _countof(fullPath);
    BOOL ok = QueryFullProcessImageNameW(hProc, 0, fullPath, &pathLen);
    CloseHandle(hProc);
    if (!ok || pathLen == 0)
        return false;

    const wchar_t *base = wcsrchr(fullPath, L'\\');
    base = base ? (base + 1) : fullPath;
    wcscpy_s(outName, outChars, base);
    return true;
}

struct NOTEPAD_SEARCH_CTX
{
    HWND consoleHwnd;
    HWND bestHwnd;
    int  bestScore;
};

static BOOL CALLBACK EnumNotepadWindowProc(HWND hwnd, LPARAM lParam)
{
    NOTEPAD_SEARCH_CTX *ctx = reinterpret_cast<NOTEPAD_SEARCH_CTX *>(lParam);
    if (hwnd == ctx->consoleHwnd || !IsWindowVisible(hwnd))
        return TRUE;

    bool isMainTop = (GetWindow(hwnd, GW_OWNER) == nullptr) &&
                     ((GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW) == 0);

    wchar_t procName[MAX_PATH] = {};
    GetWindowProcessBaseName(hwnd, procName, _countof(procName));

    wchar_t clsName[128] = {};
    GetClassNameW(hwnd, clsName, _countof(clsName));

    wchar_t title[256] = {};
    GetWindowTextW(hwnd, title, _countof(title));

    int score = 0;
    if (_wcsicmp(procName, L"notepad.exe") == 0 && isMainTop)
    {
        score = 3;
    }
    else if ((_wcsicmp(clsName, L"Notepad") == 0 || _wcsicmp(clsName, L"Notepad++") == 0) && isMainTop)
    {
        score = 2;
    }
    else if (_wcsicmp(procName, L"notepad.exe") == 0 || _wcsicmp(procName, L"notepad++.exe") == 0 ||
             ContainsSubstrI(title, L"Notepad") || ContainsSubstrI(title, L"记事本") ||
             ContainsSubstrI(title, L"記事本"))
    {
        score = 1;
    }

    if (score > ctx->bestScore)
    {
        ctx->bestScore = score;
        ctx->bestHwnd = hwnd;
        if (score == 3)
            return FALSE;
    }
    return TRUE;
}

static LRESULT CALLBACK DummyNotepadWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_CREATE:
    {
        LPCREATESTRUCTW cs = reinterpret_cast<LPCREATESTRUCTW>(lParam);
        HWND hEdit = CreateWindowExW(
            0, L"EDIT", L"",
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_LEFT | ES_MULTILINE | ES_AUTOVSCROLL,
            0, 0, 0, 0,
            hwnd, reinterpret_cast<HMENU>(static_cast<ULONG_PTR>(1001)),
            cs ? cs->hInstance : GetModuleHandleW(nullptr), nullptr);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(hEdit));
        return 0;
    }
    case WM_SIZE:
    {
        HWND hEdit = reinterpret_cast<HWND>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (hEdit)
            MoveWindow(hEdit, 0, 0, LOWORD(lParam), HIWORD(lParam), TRUE);
        return 0;
    }
    case WM_SETFOCUS:
    {
        HWND hEdit = reinterpret_cast<HWND>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (hEdit)
            SetFocus(hEdit);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

static int RunDummyNotepadWindow()
{
    HINSTANCE hInst = GetModuleHandleW(nullptr);
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DummyNotepadWndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, IDC_IBEAM);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"Notepad";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(
        0, L"Notepad", L"Test Notepad - Built-in",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        CW_USEDEFAULT, CW_USEDEFAULT, 640, 420,
        nullptr, nullptr, hInst, nullptr);
    if (!hwnd)
        return 1;

    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

static HWND FindNotepadWindow()
{
    NOTEPAD_SEARCH_CTX ctx = {};
    ctx.consoleHwnd = GetConsoleWindow();
    ctx.bestHwnd = nullptr;
    ctx.bestScore = 0;
    EnumWindows(EnumNotepadWindowProc, reinterpret_cast<LPARAM>(&ctx));
    return ctx.bestHwnd;
}

static bool TryLaunchProcessPath(const wchar_t *exePath, const wchar_t *args, DWORD creationFlags)
{
    if (!exePath || !*exePath || GetFileAttributesW(exePath) == INVALID_FILE_ATTRIBUTES)
        return false;

    wchar_t cmdLine[MAX_PATH * 2] = {};
    if (args && *args)
        swprintf_s(cmdLine, L"\"%s\" %s", exePath, args);
    else
        swprintf_s(cmdLine, L"\"%s\"", exePath);

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(exePath, cmdLine, nullptr, nullptr, FALSE, creationFlags, nullptr, nullptr, &si, &pi))
        return false;

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

static HWND LaunchAndWaitNotepad()
{
    bool launched = false;
    wchar_t candidate[MAX_PATH] = {};

    UINT sysLen = GetSystemDirectoryW(candidate, _countof(candidate));
    if (sysLen > 0 && sysLen < _countof(candidate))
    {
        wchar_t path[MAX_PATH] = {};
        swprintf_s(path, L"%s\\notepad.exe", candidate);
        launched = TryLaunchProcessPath(path, nullptr, 0);
    }

    if (!launched)
    {
        UINT winLen = GetWindowsDirectoryW(candidate, _countof(candidate));
        if (winLen > 0 && winLen < _countof(candidate))
        {
            wchar_t path[MAX_PATH] = {};
            swprintf_s(path, L"%s\\notepad.exe", candidate);
            launched = TryLaunchProcessPath(path, nullptr, 0);
            if (!launched)
            {
                swprintf_s(path, L"%s\\SysWOW64\\notepad.exe", candidate);
                launched = TryLaunchProcessPath(path, nullptr, 0);
            }
        }
    }

    if (!launched)
    {
        DWORD appLen = GetEnvironmentVariableW(L"LOCALAPPDATA", candidate, _countof(candidate));
        if (appLen > 0 && appLen < _countof(candidate))
        {
            wchar_t path[MAX_PATH] = {};
            swprintf_s(path, L"%s\\Microsoft\\WindowsApps\\notepad.exe", candidate);
            launched = TryLaunchProcessPath(path, nullptr, 0);
        }
    }

    if (!launched)
    {
        HINSTANCE ret = ShellExecuteW(nullptr, L"open", L"notepad.exe", nullptr, nullptr, SW_SHOWNORMAL);
        launched = (reinterpret_cast<INT_PTR>(ret) > 32);
    }

    if (!launched)
    {
        printf(" [*] System notepad.exe not found; launching built-in Notepad test window...\n");
        wchar_t selfPath[MAX_PATH] = {};
        if (GetModuleFileNameW(nullptr, selfPath, _countof(selfPath)) > 0)
            launched = TryLaunchProcessPath(selfPath, L"--dummy-notepad", DETACHED_PROCESS);
    }

    if (!launched)
    {
        LOG_ERR("Failed to launch notepad.exe or built-in test window (GLE=%lu).", GetLastError());
        return nullptr;
    }

    for (int i = 0; i < 50; i++)
    {
        Sleep(100);
        HWND hwnd = FindNotepadWindow();
        if (hwnd)
            return hwnd;
    }
    return nullptr;
}

struct VISIBLE_WINDOW_PRINT_CTX
{
    HWND consoleHwnd;
    int  printed;
    int  maxCount;
};

static BOOL CALLBACK EnumPrintVisibleWindowsProc(HWND hwnd, LPARAM lParam)
{
    VISIBLE_WINDOW_PRINT_CTX *ctx = reinterpret_cast<VISIBLE_WINDOW_PRINT_CTX *>(lParam);
    if (ctx->printed >= ctx->maxCount)
        return FALSE;
    if (hwnd == ctx->consoleHwnd || !IsWindowVisible(hwnd))
        return TRUE;

    wchar_t title[256] = {};
    if (GetWindowTextW(hwnd, title, _countof(title)) <= 0)
        return TRUE;

    wchar_t clsName[128] = {};
    GetClassNameW(hwnd, clsName, _countof(clsName));

    wchar_t procName[MAX_PATH] = {};
    if (!GetWindowProcessBaseName(hwnd, procName, _countof(procName)))
        wcscpy_s(procName, L"?");

    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);

    char titleMb[512] = {};
    char clsMb[256] = {};
    char procMb[260] = {};
    WideToConsoleMb(title, titleMb, sizeof(titleMb));
    WideToConsoleMb(clsName, clsMb, sizeof(clsMb));
    WideToConsoleMb(procName, procMb, sizeof(procMb));

    printf("   [%2d] HWND=0x%p PID=%lu Proc=%s Class=%s Title=\"%s\"\n",
           ctx->printed + 1, reinterpret_cast<void *>(hwnd), pid, procMb, clsMb, titleMb);
    ctx->printed++;
    return TRUE;
}

static void PrintVisibleWindows(int maxCount)
{
    printf(" [*] Visible top-level windows (up to %d):\n", maxCount);
    VISIBLE_WINDOW_PRINT_CTX ctx = {};
    ctx.consoleHwnd = GetConsoleWindow();
    ctx.printed = 0;
    ctx.maxCount = maxCount;
    EnumWindows(EnumPrintVisibleWindowsProc, reinterpret_cast<LPARAM>(&ctx));
    if (ctx.printed == 0)
        printf("   (none)\n");
}

struct KEYWORD_SEARCH_CTX
{
    HWND    consoleHwnd;
    wchar_t Keyword[128];
    HWND    FoundHwnd;
};

static BOOL CALLBACK EnumKeywordWindowProc(HWND hwnd, LPARAM lParam)
{
    KEYWORD_SEARCH_CTX *ctx = reinterpret_cast<KEYWORD_SEARCH_CTX *>(lParam);
    if (hwnd == ctx->consoleHwnd || !IsWindowVisible(hwnd))
        return TRUE;

    wchar_t title[256] = {};
    GetWindowTextW(hwnd, title, _countof(title));
    if (ContainsSubstrI(title, ctx->Keyword))
    {
        ctx->FoundHwnd = hwnd;
        return FALSE;
    }

    wchar_t clsName[128] = {};
    GetClassNameW(hwnd, clsName, _countof(clsName));
    if (ContainsSubstrI(clsName, ctx->Keyword))
    {
        ctx->FoundHwnd = hwnd;
        return FALSE;
    }

    wchar_t procName[MAX_PATH] = {};
    if (GetWindowProcessBaseName(hwnd, procName, _countof(procName)) &&
        ContainsSubstrI(procName, ctx->Keyword))
    {
        ctx->FoundHwnd = hwnd;
        return FALSE;
    }

    return TRUE;
}

static HWND FindNotepadOrByTitle(const char *keyword)
{
    if (!keyword || !*keyword)
    {
        HWND hwnd = FindNotepadWindow();
        if (hwnd)
            return hwnd;

        printf(" [*] Notepad is not running; launching notepad.exe automatically...\n");
        return LaunchAndWaitNotepad();
    }

    if (strcmp(keyword, "0") == 0)
        return GetConsoleWindow();

    if (keyword[0] == '0' && (keyword[1] == 'x' || keyword[1] == 'X'))
    {
        char *endPtr = nullptr;
        unsigned long long raw = strtoull(keyword, &endPtr, 16);
        if (endPtr != keyword && *endPtr == '\0' && raw != 0)
        {
            HWND h = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(raw));
            if (IsWindow(h))
                return h;
        }
    }

    KEYWORD_SEARCH_CTX ctx = {};
    ctx.consoleHwnd = GetConsoleWindow();
    UINT cp = GetConsoleCP();
    if (cp == 0)
        cp = CP_ACP;
    if (MultiByteToWideChar(cp, 0, keyword, -1, ctx.Keyword, _countof(ctx.Keyword)) <= 0 && cp != CP_ACP)
        MultiByteToWideChar(CP_ACP, 0, keyword, -1, ctx.Keyword, _countof(ctx.Keyword));

    EnumWindows(EnumKeywordWindowProc, reinterpret_cast<LPARAM>(&ctx));
    return ctx.FoundHwnd;
}

static bool RunWindowTopmostTest(bool shmModeActive)
{
    (void)shmModeActive;
    printf("\n=======================================================\n");
    printf(" [Test] Notepad Topmost & Foreground Activation (Kernel APC Lane2 SHM)\n");
    printf("=======================================================\n");

    DRV_BOOT_CONFIG_EX cfgEx = {};
    FillTestBootConfig(cfgEx);

    MK_LOADER_SHM_CTX shmCtx{};
    if (!ShmClient::Open(&shmCtx, &cfgEx, 0))
    {
        LOG_ERR("Driver Zero-IOCTL SHM connect failed; kernel topmost requires active driver.");
        return false;
    }
    LOG_OK("Connected + AuthHeartbeat verified (Cookie=0x%llX).", shmCtx.Cookie);

    while (true)
    {
        printf("\n Enter window title/process keyword or 0xHWND (Enter=auto-find/launch Notepad, '0'=console, 'q'=quit): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (!fgets(inputBuf, sizeof(inputBuf), stdin))
            break;

        char *p = inputBuf;
        while (*p == ' ' || *p == '\t')
            p++;
        char *end = p + strlen(p);
        while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            *(--end) = '\0';

        if (_stricmp(p, "q") == 0 || _stricmp(p, "quit") == 0 || _stricmp(p, "exit") == 0)
            break;

        HWND targetHwnd = FindNotepadOrByTitle(p);
        if (!targetHwnd || !IsWindow(targetHwnd))
        {
            LOG_WARN("Target window not found (keyword='%s').", *p ? p : "Notepad");
            PrintVisibleWindows(15);
            continue;
        }

        wchar_t title[256] = {};
        GetWindowTextW(targetHwnd, title, _countof(title));
        char titleMb[512] = {};
        WideToConsoleMb(title, titleMb, sizeof(titleMb));
        bool isCurTopmost = (GetWindowLongPtrW(targetHwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
        bool isCurFg = (GetForegroundWindow() == targetHwnd);

        printf(" Target HWND=0x%p Title=\"%s\" (Topmost=%s, Foreground=%s)\n",
               reinterpret_cast<void *>(targetHwnd), titleMb, isCurTopmost ? "YES" : "NO", isCurFg ? "YES" : "NO");
        printf(" Action: [1] Topmost+Foreground(Default)  [2] Topmost Only  [3] Unset Topmost  [4] Foreground Only: ");
        fflush(stdout);

        char actBuf[32] = {};
        if (!fgets(actBuf, sizeof(actBuf), stdin))
            break;
        int action = atoi(actBuf);
        if (action < 1 || action > 4)
            action = 1;

        ULONG flags = 0;
        if (action == 1)
            flags = MK_WND_FLAG_TOPMOST | MK_WND_FLAG_FOREGROUND;
        else if (action == 2)
            flags = MK_WND_FLAG_TOPMOST | MK_WND_FLAG_NOACTIVATE;
        else if (action == 3)
            flags = MK_WND_FLAG_NOTOPMOST;
        else
            flags = MK_WND_FLAG_FOREGROUND;

        int32_t ntSt = 0;
        bool ok = ShmClient::SetWindowTopmost(&shmCtx, targetHwnd, flags, &ntSt);
        Sleep(50);

        bool isNowTopmost = (GetWindowLongPtrW(targetHwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
        bool isNowFg = (GetForegroundWindow() == targetHwnd);

        if (ok)
        {
            LOG_OK("Kernel SHM Topmost succeeded! Verified Topmost=%s, Foreground=%s",
                   isNowTopmost ? "YES" : "NO", isNowFg ? "YES" : "NO");
        }
        else
        {
            LOG_ERR("Kernel SHM Topmost failed (NTSTATUS=0x%08X)", static_cast<uint32_t>(ntSt));
        }
    }

    ShmClient::CloseInputDevice(&shmCtx);
    ShmClient::Close(&shmCtx);
    return true;
}

int wmain(int argc, wchar_t *argv[])
{
    for (int i = 1; i < argc; i++)
    {
        if (_wcsicmp(argv[i], L"--dummy-notepad") == 0)
            return RunDummyNotepadWindow();
    }

    bool interactive = true;
    bool forceReload = false;
    bool forceRequested = false;
    bool reloadRequested = false;
    bool unloadRequested = false;
    bool unloadAll = false;
    bool shmMode = true;
    bool directExplicit = false;
    bool testShmRequested = false;
    uint64_t testShmPid = 0;
    bool testKeyRequested = false;
    bool testTopmostRequested = false;
    for (int i = 1; i < argc; i++)
    {
        if (wcscmp(argv[i], L"--non-interactive") == 0 || wcscmp(argv[i], L"-n") == 0)
        {
            interactive = false;
        }
        else if (wcscmp(argv[i], L"--force") == 0 || wcscmp(argv[i], L"-f") == 0)
        {
            forceReload = true;
            forceRequested = true;
        }
        else if (_wcsicmp(argv[i], L"--reload") == 0)
        {
            forceReload = true;
            forceRequested = true;
            reloadRequested = true;
            interactive = false;
        }
        else if (_wcsicmp(argv[i], L"--single") == 0 || _wcsicmp(argv[i], L"-s") == 0)
        {
            shmMode = true;
            directExplicit = true;
        }
        else if (_wcsicmp(argv[i], L"--test-shm") == 0)
        {
            testShmRequested = true;
            interactive = false;
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                testShmPid = _wcstoui64(argv[++i], nullptr, 0);
            }
        }
        else if (_wcsicmp(argv[i], L"--test-key") == 0)
        {
            testKeyRequested = true;
            interactive = false;
        }
        else if (_wcsicmp(argv[i], L"--test-topmost") == 0)
        {
            testTopmostRequested = true;
            interactive = false;
        }
        else if (_wcsicmp(argv[i], L"--card-key") == 0 && i + 1 < argc)
        {
            WideCharToMultiByte(CP_UTF8, 0, argv[++i], -1, g_TestCardKey, sizeof(g_TestCardKey), nullptr, nullptr);
            g_TestCardKey[sizeof(g_TestCardKey) - 1] = '\0';
        }
        else if (_wcsicmp(argv[i], L"--unload") == 0)
        {
            unloadRequested = true;
            interactive = false;
        }
        else if (_wcsicmp(argv[i], L"--unload-all") == 0 || _wcsicmp(argv[i], L"-u") == 0)
        {
            unloadAll = true;
            interactive = false;
        }
    }

    // 静默模式与中性输出，避免明文特征暴露于进程内存中
    (void)interactive;
    (void)forceRequested;
    (void)directExplicit;

    // ---- 1. 检查管理员权限 ----
    if (!IsRunAsAdmin())
    {
        LOG_ERR("Process is not running with administrative privileges");
        LOG_INFO("Requesting administrative elevation...");
        if (ElevateAndRestart(argc, argv))
        {
            // 重启成功，当前进程退出
            return 0;
        }
        else
        {
            LOG_ERR("Privilege elevation failed, exiting");
            printf("\nPress any key to exit...");
            getchar();
            return 1;
        }
    }
    LOG_OK("Administrative privileges verified");

    if (unloadRequested || unloadAll)
    {
        if (reloadRequested)
        {
            LOG_ERR("--unload/--unload-all cannot be combined with --reload");
            return 1;
        }
        LOG_INFO("Unload requested: stopping driver services (i225v / Machenike)...");
#if ENABLE_VT_FRAMEWORK
        if (!shmMode)
        {
            bool const unloaded = VtLoader::UnloadAllDrivers();
            return unloaded ? 0 : 1;
        }
#endif
        SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
        if (hScm)
        {
            StopAndRemoveService(hScm, SPOOF_I225_SERVICE_NAME);
            CloseServiceHandle(hScm);
            LOG_OK("Successfully stopped and removed service 'i225v'.");
        }
        return 0;
    }

    if (testShmRequested)
    {
        bool const res = RunShmDiagnosticsTest(shmMode, testShmPid);
        return res ? 0 : 1;
    }
    if (testKeyRequested)
    {
        bool const res = RunKeyboardInputTest(false, shmMode);
        return res ? 0 : 1;
    }
    if (testTopmostRequested)
    {
        bool const res = RunWindowTopmostTest(shmMode);
        return res ? 0 : 1;
    }

#if ENABLE_WECHAT_PARSER_TEST
    for (int i = 1; i < argc; i++)
    {
        if (_wcsicmp(argv[i], L"--test-wx") == 0 || _wcsicmp(argv[i], L"-wx") == 0)
        {
            char logFile[MAX_PATH] = "weixin.log";
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                WideCharToMultiByte(CP_UTF8, 0, argv[++i], -1, logFile, sizeof(logFile), NULL, NULL);
            }
            bool res = WeChatParser::RunWeChatParserTestAuto(logFile);
            if (interactive)
            {
                printf("\nPress any key to exit...");
                fflush(stdout);
                getchar();
            }
            return res ? 0 : 1;
        }
    }
#endif

    // ---- 2. 解析命令行参数并确定驱动路径 ----
    wchar_t drvPath[MAX_PATH] = {};
    wchar_t hostDrvName[MAX_PATH] = L"nvlddmkm.sys"; // 默认首选 NVIDIA 显卡驱动宿主 (体积极大/节区充裕/规避审计)
    bool hostExplicit = false;
#if ENABLE_TRANSPORT_MODES
    bool modeExplicit = false;
    bool portExplicit = false;
#endif

    DRV_BOOT_CONFIG_EX bootConfigEx = {};
    bootConfigEx.Base.Magic = DRV_BOOT_MAGIC;
#if ENABLE_TRANSPORT_MODES
    bootConfigEx.Base.TransportMode = DRV_TRANSPORT_TCP; // 默认 TCP 通信
    bootConfigEx.Base.Port = 10001;                      // 默认 10001 端口
#endif
    bootConfigEx.Base.Flags = 0;
#if ENABLE_VT_FRAMEWORK
    bool enableVt = !shmMode;
    if (enableVt)
        bootConfigEx.Base.Flags |= DRV_BOOT_FLAG_ENABLE_VT;
    payload_u64 mkLoadMode = MAPCTL_MK_MODE_NORMAL;
    bool mkLoadModeExplicit = false;
    const wchar_t *vtCmd = nullptr;
    const wchar_t *vtCmdArg = nullptr;
#endif
    GetModuleFileNameW(NULL, bootConfigEx.HostLoaderPath, 260);

    // ---- 默认带动态防伪 Token 启动 ----
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    uint64_t ft64 = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    uint64_t sec = ft64 / 10000000ULL;
    if (sec >= 11644473600ULL)
        sec -= 11644473600ULL;
    uint64_t counter = sec / g_Step;
    bootConfigEx.Base.AuthToken = CalcToken(counter, GetCurrentProcessId());

    // 默认填充 16 字节防伪会话鉴权熵 (支持 --card-key 覆盖)
    DRV_BOOT_CONFIG_EX authSrc = {};
    FillTestBootConfig(authSrc);
    memcpy(bootConfigEx.Base.SessionToken, authSrc.Base.SessionToken, sizeof(bootConfigEx.Base.SessionToken));
    if (authSrc.CardKey[0] != '\0')
        strcpy_s(bootConfigEx.CardKey, sizeof(bootConfigEx.CardKey), authSrc.CardKey);

    // ---- 默认传入上报 URL 参数 ----
    strcpy_s(bootConfigEx.LoginUrl, sizeof(bootConfigEx.LoginUrl), "https://112.5.37.106:4000");

    for (int i = 1; i < argc; i++)
    {
        if (_wcsicmp(argv[i], L"-h") == 0 || _wcsicmp(argv[i], L"--host") == 0)
        {
            if (i + 1 < argc)
            {
                wcscpy_s(hostDrvName, argv[++i]);
                hostExplicit = true;
            }
        }
#if ENABLE_TRANSPORT_MODES
        else if (_wcsicmp(argv[i], L"--tcp") == 0)
        {
            bootConfigEx.Base.TransportMode = DRV_TRANSPORT_TCP;
            modeExplicit = true;
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                int p = _wtoi(argv[++i]);
                if (p > 0 && p <= 65535)
                {
                    bootConfigEx.Base.Port = (uint16_t)p;
                    portExplicit = true;
                }
            }
            else if (bootConfigEx.Base.Port == 0 || bootConfigEx.Base.Port == 10002)
            {
                bootConfigEx.Base.Port = 10001;
            }
        }
        else if (_wcsicmp(argv[i], L"--udp") == 0)
        {
            bootConfigEx.Base.TransportMode = DRV_TRANSPORT_UDP;
            modeExplicit = true;
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                int p = _wtoi(argv[++i]);
                if (p > 0 && p <= 65535)
                {
                    bootConfigEx.Base.Port = (uint16_t)p;
                    portExplicit = true;
                }
            }
            else
            {
                bootConfigEx.Base.Port = 10002;
            }
        }
        else if (_wcsicmp(argv[i], L"--usb") == 0)
        {
            bootConfigEx.Base.TransportMode = DRV_TRANSPORT_USB;
            modeExplicit = true;
            bootConfigEx.Base.Port = 0;
            portExplicit = true;
        }
        else if (_wcsicmp(argv[i], L"--eth") == 0 || _wcsicmp(argv[i], L"--raweth") == 0)
        {
            bootConfigEx.Base.TransportMode = DRV_TRANSPORT_RAW_ETH;
            modeExplicit = true;
            bootConfigEx.Base.Port = 0;
            portExplicit = true;
        }
        else if (_wcsicmp(argv[i], L"-p") == 0 || _wcsicmp(argv[i], L"--port") == 0)
        {
            if (i + 1 < argc)
            {
                int p = _wtoi(argv[++i]);
                if (p > 0 && p <= 65535)
                {
                    bootConfigEx.Base.Port = (uint16_t)p;
                    portExplicit = true;
                }
            }
        }
#endif
        else if (_wcsicmp(argv[i], L"-t") == 0 || _wcsicmp(argv[i], L"--token") == 0)
        {
            if (i + 1 < argc)
            {
                bootConfigEx.Base.AuthToken = (uint32_t)wcstoul(argv[++i], nullptr, 0);
            }
        }
        else if (_wcsicmp(argv[i], L"-st") == 0 || _wcsicmp(argv[i], L"--session-token") == 0)
        {
            if (i + 1 < argc)
            {
                uint64_t st = _wcstoui64(argv[++i], nullptr, 0);
                memcpy(&bootConfigEx.Base.SessionToken[0], &st, 8);
                uint64_t st2 = ~st;
                memcpy(&bootConfigEx.Base.SessionToken[8], &st2, 8);
            }
        }
        else if (_wcsicmp(argv[i], L"--api-url") == 0 || _wcsicmp(argv[i], L"--login-url") == 0 ||
                 _wcsicmp(argv[i], L"--report-url") == 0)
        {
            if (i + 1 < argc)
            {
                WideCharToMultiByte(CP_UTF8, 0, argv[++i], -1, bootConfigEx.LoginUrl, sizeof(bootConfigEx.LoginUrl),
                                    NULL, NULL);
            }
        }
        else if (_wcsicmp(argv[i], L"--delete-loader") == 0 || _wcsicmp(argv[i], L"-del-loader") == 0)
        {
            bootConfigEx.Base.Flags |= DRV_BOOT_FLAG_ENABLE_HOST_LOADER_CLEANUP;
#if ENABLE_VT_FRAMEWORK
        }
        else if (_wcsicmp(argv[i], L"--vt") == 0)
        {
            enableVt = true;
            bootConfigEx.Base.Flags |= DRV_BOOT_FLAG_ENABLE_VT;
        }
        else if (_wcsicmp(argv[i], L"--no-vt") == 0)
        {
            enableVt = false;
            bootConfigEx.Base.Flags &= ~DRV_BOOT_FLAG_ENABLE_VT;
        }
        else if (_wcsicmp(argv[i], L"--vt-cmd") == 0 && i + 1 < argc)
        {
            vtCmd = argv[++i];
            if (i + 1 < argc && argv[i + 1][0] != L'-')
            {
                vtCmdArg = argv[++i];
            }
            interactive = false;
        }
        else if (_wcsicmp(argv[i], L"--normal") == 0 || _wcsicmp(argv[i], L"--scm") == 0)
        {
            mkLoadMode = MAPCTL_MK_MODE_NORMAL;
            mkLoadModeExplicit = true;
        }
        else if (_wcsicmp(argv[i], L"--map") == 0 || _wcsicmp(argv[i], L"--manual-map") == 0)
        {
            mkLoadMode = MAPCTL_MK_MODE_MANUAL_MAP;
            mkLoadModeExplicit = true;
#endif
        }
        else if (argv[i][0] != L'-')
        {
            if (drvPath[0] == 0)
            {
                wcscpy_s(drvPath, argv[i]);
            }
            else if (!hostExplicit)
            {
                wcscpy_s(hostDrvName, argv[i]);
                hostExplicit = true;
            }
        }
    }

#if ENABLE_VT_FRAMEWORK
    if (reloadRequested && !enableVt)
    {
        LOG_ERR("[VT] --reload requires VT mode; remove --no-vt");
        return 1;
    }
    if (enableVt && forceRequested)
    {
#if !VT_DEBUG_RELOAD_MODE
        LOG_ERR("[VT] --force/--reload are debug-only; build with VT_DEBUG_RELOAD_MODE=1");
        return 1;
#else
        LOG_INFO("[VT] Debug reload mode enabled: --force=%d --reload=%d", forceRequested ? 1 : 0,
                 reloadRequested ? 1 : 0);
#endif
    }
#endif

    bool menuUnload = false;
    bool menuShmTest = false;
    bool menuKeyTest = false;
    bool menuTopmostTest = false;
#if ENABLE_VT_FRAMEWORK
    if (interactive && !mkLoadModeExplicit && !vtCmd && !directExplicit)
    {
        printf("\n=======================================================\n");
        printf(" [?] Select Driver Pipeline Mode:\n");
        printf("     1. SCM Spoof Mode [Recommended] (Intel I225-V Miniport, No Device/Symlink)\n");
        printf("     2. VT Hypervisor Hidden Mode (Intel VT-x / AMD-SVM + Memory Hidden)\n");
        printf("     3. MapleDrv Driver (Zero-IOCTL 4-Lane SHM Load + Handshake Verify)\n");
        printf("     4. Unload Driver & Cleanup Services (Stop and remove i225v / Machenike services)\n");
        printf("     5. SHM Zero-IOCTL Self-Test (4-Lane SHM + QueryCr3 + PT-Cache + ChainBatch + Mouse)\n");
        printf("     6. Keyboard Input Test (Lane2 SHM Hold/Click/Make/Break)\n");
        printf("     7. Notepad Topmost & Foreground Test (Kernel APC Lane2 SHM)\n");
        printf(" Enter option [1-7] (Press Enter for default: 1. SCM Spoof Mode): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (fgets(inputBuf, sizeof(inputBuf), stdin))
        {
            char *p = inputBuf;
            while (*p == ' ' || *p == '\t')
                p++;
            char *end = p + strlen(p);
            while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            {
                *(--end) = '\0';
            }

            if (*p == '\0' || strcmp(p, "1") == 0 || _stricmp(p, "scm") == 0 || _stricmp(p, "normal") == 0)
            {
                enableVt = false;
                bootConfigEx.Base.Flags &= ~DRV_BOOT_FLAG_ENABLE_VT;
                mkLoadMode = MAPCTL_MK_MODE_NORMAL;
            }
            else if (strcmp(p, "2") == 0 || _stricmp(p, "vt") == 0 || _stricmp(p, "map") == 0)
            {
                enableVt = true;
                bootConfigEx.Base.Flags |= DRV_BOOT_FLAG_ENABLE_VT;
                mkLoadMode = MAPCTL_MK_MODE_MANUAL_MAP;
            }
            else if (strcmp(p, "3") == 0 || _stricmp(p, "single") == 0)
            {
                shmMode = true;
                enableVt = false;
                bootConfigEx.Base.Flags &= ~DRV_BOOT_FLAG_ENABLE_VT;
                mkLoadMode = MAPCTL_MK_MODE_NORMAL;
            }
            else if (strcmp(p, "4") == 0 || _stricmp(p, "unload") == 0)
            {
                menuUnload = true;
            }
            else if (strcmp(p, "5") == 0 || _stricmp(p, "shm") == 0)
            {
                menuShmTest = true;
            }
            else if (strcmp(p, "6") == 0 || _stricmp(p, "key") == 0)
            {
                menuKeyTest = true;
            }
            else if (strcmp(p, "7") == 0 || _stricmp(p, "topmost") == 0)
            {
                menuTopmostTest = true;
            }
            else
            {
                enableVt = false;
                bootConfigEx.Base.Flags &= ~DRV_BOOT_FLAG_ENABLE_VT;
                mkLoadMode = MAPCTL_MK_MODE_NORMAL;
            }
        }
    }
#else
    if (interactive)
    {
        printf("\n=======================================================\n");
        if (shmMode)
            printf(" [?] Select Operation [MapleDrv Zero-IOCTL 4-Lane SHM]:\n");
        else
            printf(" [?] Select Operation:\n");
        printf("     1. Install & Start Driver [Default] (%s)\n",
               shmMode ? "MapleDrv i225v + Zero-IOCTL 4-Lane SHM Handshake" : "Intel I225-V Miniport Mode");
        printf("     2. Unload Driver & Cleanup (Stop and remove i225v service)\n");
        printf("     3. SHM Zero-IOCTL Self-Test (4-Lane SHM + QueryCr3 + PT-Cache + ChainBatch + Mouse)\n");
        printf("     4. Keyboard Input Test (Lane2 SHM Hold/Click/Make/Break)\n");
        printf("     5. Notepad Topmost & Foreground Test (Kernel APC Lane2 SHM)\n");
        printf(" Enter option [1-5] (Press Enter for default: 1. Install & Start): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (fgets(inputBuf, sizeof(inputBuf), stdin))
        {
            char *p = inputBuf;
            while (*p == ' ' || *p == '\t')
                p++;
            char *end = p + strlen(p);
            while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            {
                *(--end) = '\0';
            }

            if (strcmp(p, "2") == 0 || _stricmp(p, "unload") == 0)
            {
                menuUnload = true;
            }
            else if (strcmp(p, "3") == 0 || _stricmp(p, "shm") == 0)
            {
                menuShmTest = true;
            }
            else if (strcmp(p, "4") == 0 || _stricmp(p, "key") == 0)
            {
                menuKeyTest = true;
            }
            else if (strcmp(p, "5") == 0 || _stricmp(p, "topmost") == 0)
            {
                menuTopmostTest = true;
            }
        }
    }
#endif
    if (menuShmTest)
    {
        bool const ok = RunShmDiagnosticsTest(shmMode, 0);
        if (interactive)
        {
            printf("\nPress any key to exit...");
            fflush(stdout);
            getchar();
        }
        return ok ? 0 : 1;
    }
    if (menuTopmostTest)
    {
        bool const ok = RunWindowTopmostTest(shmMode);
        return ok ? 0 : 1;
    }
    if (menuKeyTest)
    {
        bool const ok = RunKeyboardInputTest(interactive, shmMode);
        return ok ? 0 : 1;
    }
    if (menuUnload)
    {
        LOG_INFO("Unload driver selected: stopping driver services (i225v / Machenike)...");
        bool unloaded = true;
#if ENABLE_VT_FRAMEWORK
        if (!shmMode)
        {
            unloaded = VtLoader::UnloadAllDrivers();
        }
        else
#endif
        {
            SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
            if (hScm)
            {
                StopAndRemoveService(hScm, SPOOF_I225_SERVICE_NAME);
                CloseServiceHandle(hScm);
                LOG_OK("Successfully stopped and removed service 'i225v'.");
            }
        }
        if (interactive)
        {
            printf("\nPress any key to exit...");
            getchar();
        }
        return unloaded ? 0 : 1;
    }
#if ENABLE_TRANSPORT_MODES
    // Interactive user prompt for selecting transport mode & port
    if (interactive && !modeExplicit && !shmMode)
    {
        printf("\n=======================================================\n");
        printf(" [?] Select Transport Protocol:\n");
        printf("     1. Raw Ethernet [Recommended] (NDIS 0x8844 raw frames - WFP Bypass, No Ports)\n");
        printf("     2. TCP Protocol (WSK Kernel Sockets)\n");
        printf("     3. UDP Protocol (WSK Kernel Sockets)\n");
        printf("     4. USB Protocol (USB Virtual Bus)\n");
        printf(" Enter option [1-4] (Press Enter for default: 1. Raw Ethernet): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (fgets(inputBuf, sizeof(inputBuf), stdin))
        {
            char *p = inputBuf;
            while (*p == ' ' || *p == '\t')
                p++;
            char *end = p + strlen(p);
            while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            {
                *(--end) = '\0';
            }

            if (*p == '\0' || strcmp(p, "1") == 0 || _stricmp(p, "eth") == 0 || _stricmp(p, "raweth") == 0)
            {
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_RAW_ETH;
                bootConfigEx.Base.Port = 0;
                portExplicit = true;
            }
            else if (strcmp(p, "2") == 0 || _stricmp(p, "tcp") == 0)
            {
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_TCP;
            }
            else if (strcmp(p, "3") == 0 || _stricmp(p, "udp") == 0)
            {
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_UDP;
                if (!portExplicit)
                    bootConfigEx.Base.Port = 10001;
            }
            else if (strcmp(p, "4") == 0 || _stricmp(p, "usb") == 0)
            {
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_USB;
                bootConfigEx.Base.Port = 0;
                portExplicit = true;
            }
            else
            {
                printf(" [*] Unknown option \"%s\", defaulting to 1. Raw Ethernet\n", p);
                bootConfigEx.Base.TransportMode = DRV_TRANSPORT_RAW_ETH;
                bootConfigEx.Base.Port = 0;
                portExplicit = true;
            }
        }
    }

    // Interactive user prompt for port configuration (TCP / UDP)
    if (interactive && !portExplicit && !shmMode && bootConfigEx.Base.TransportMode != DRV_TRANSPORT_USB &&
        bootConfigEx.Base.TransportMode != DRV_TRANSPORT_RAW_ETH)
    {
        printf(" [?] Enter Communication Port [1-65535] (Press Enter for default: 10001): ");
        fflush(stdout);

        char inputBuf[128] = {};
        if (fgets(inputBuf, sizeof(inputBuf), stdin))
        {
            char *p = inputBuf;
            while (*p == ' ' || *p == '\t')
                p++;
            char *end = p + strlen(p);
            while (end > p && (*(end - 1) == '\r' || *(end - 1) == '\n' || *(end - 1) == ' ' || *(end - 1) == '\t'))
            {
                *(--end) = '\0';
            }

            if (*p == '\0')
            {
                bootConfigEx.Base.Port = 10001;
            }
            else
            {
                int pNum = atoi(p);
                if (pNum > 0 && pNum <= 65535)
                {
                    bootConfigEx.Base.Port = (uint16_t)pNum;
                }
                else
                {
                    printf(" [*] Invalid port \"%s\", using default 10001\n", p);
                    bootConfigEx.Base.Port = 10001;
                }
            }
        }
        else
        {
            bootConfigEx.Base.Port = 10001;
        }
        printf("=======================================================\n\n");
    }
#endif
    wchar_t exeDir[MAX_PATH] = {};
    GetModuleFileNameW(NULL, exeDir, MAX_PATH);
    wchar_t *lastSlashEarly = wcsrchr(exeDir, L'\\');
    if (lastSlashEarly)
        *(lastSlashEarly + 1) = 0;
#if ENABLE_VT_FRAMEWORK
    if (vtCmd)
    {
        return VtLoader::RunCliCommand(exeDir, vtCmd, vtCmdArg) ? 0 : 1;
    }
#endif
    wchar_t *lastSlash = wcsrchr(exeDir, L'\\');
    if (lastSlash)
        *(lastSlash + 1) = 0;

    if (drvPath[0] == 0)
    {
        swprintf_s(drvPath, L"%si225v.sys", exeDir);
    }
    if (!shmMode)
    {
        const wchar_t *pTargetHost = hostDrvName;
        LOG_INFO("Target host driver: %ls%s", pTargetHost, hostExplicit ? " (Explicit)" : " (Default: NVIDIA)");

#if ENABLE_TRANSPORT_MODES
        const wchar_t *modeStr = L"TCP";
        if (bootConfigEx.Base.TransportMode == DRV_TRANSPORT_UDP)
            modeStr = L"UDP";
        else if (bootConfigEx.Base.TransportMode == DRV_TRANSPORT_USB)
            modeStr = L"USB";
        else if (bootConfigEx.Base.TransportMode == DRV_TRANSPORT_RAW_ETH)
            modeStr = L"RawEthernet (0x8844)";

        LOG_INFO("Boot Transport: %ls (Port=%u, Token=0x%08X)", modeStr, bootConfigEx.Base.Port,
                 bootConfigEx.Base.AuthToken);
#else
        LOG_INFO("Boot Transport: [Disabled] (Token=0x%08X)", bootConfigEx.Base.AuthToken);
#endif
        LOG_INFO("Boot URL: Login=%s", bootConfigEx.LoginUrl);
    }
    else
    {
        (void)hostExplicit;
        (void)hostDrvName;
        LOG_INFO("Pipeline Target: [MapleDrv] (i225v.sys, 4-Lane SHM + FastIo, Zero Legacy IOCTL Fallback)");
    }

    // ---- 3. 根据模式宏分流执行加载流程（优先支持 VT 三合一单驱动内嵌加载与防重复加载检测） ----
    bool ok = false;
#if ENABLE_VT_FRAMEWORK
    if (enableVt)
    {
        mapctl_status vtSt = {};
        if (VtLoader::IsAlreadyLoaded(&vtSt))
        {
            if (!forceReload)
            {
                LOG_OK("[VT] 3-in-1 driver (VT + Payload + Machenike) is already loaded! (hv_ready=%llu, mode=%llu, machenike_base=0x%llX, size=0x%llX)",
                       vtSt.hv_ready, vtSt.machenike_mode, vtSt.machenike_base, vtSt.machenike_size);
                if (vtSt.machenike_mode == MAPCTL_MK_MODE_MANUAL_MAP)
                {
                    LOG_INFO("[VT] Machenike is running in ManualMap mode (No SymbolicLink, Memory Hidden); duplicate load skipped.");
                    ok = true;
                }
                else
                {
                    LOG_INFO("[VT] Machenike is running in Normal mode; directly synchronizing transport config via SymbolicLink...");
                    ok = ActivateDriverTransport(&bootConfigEx.Base, &bootConfigEx);
                }
            }
            else
            {
                LOG_WARN("[VT] Force reload (--force) requested: unloading existing 3-in-1 runtime (Machenike -> Payload -> Hypervisor)...");
                if (!VtLoader::UnloadAllDrivers())
                {
                    LOG_ERR("[VT] Force reload aborted: complete debug unload was not verified.");
                    return 1;
                }
                Sleep(200);
            }
        }

        if (!ok)
        {
#if VT_STAGE12_SKIP_MACHENIKE
            LOG_INFO("[VT] Stage12: bootstrapping EPT-only resident/hide pipeline; Machenike deferred to final test...");
            if (VtLoader::EnsureVtOneKeyActive(exeDir, false))
            {
                LOG_OK("[VT] Stage12 resident EPT/hide pipeline active; Machenike load skipped by test profile.");
                ok = true;
            }
            else
            {
                LOG_ERR("[VT] Stage12 resident EPT/hide pipeline failed.");
                if (interactive)
                {
                    printf("Press any key to exit...");
                    fflush(stdout);
                    getchar();
                }
                return 1;
            }
#else
            LOG_INFO("[VT] Bootstrapping VT + ResidentPayload and loading Machenike in mode=%llu (%s)...",
                     mkLoadMode,
                     (mkLoadMode == MAPCTL_MK_MODE_MANUAL_MAP)
                         ? "ManualMap: No SymbolicLink, Hide Memory"
                         : "Normal: Create SymbolicLink, No Memory Hide");
            if (VtLoader::EnsureVtOneKeyActive(exeDir, false))
            {
                mapctl_status currentSt = {};
                if (VtLoader::QueryStatus(&currentSt) && currentSt.machenike_loaded != 0)
                {
                    if (!forceReload)
                    {
                        LOG_OK("[VT] 3-in-1 driver (VT + Payload + Machenike) is already resident in memory! (hv_ready=%llu, mode=%llu, base=0x%llX, size=0x%llX)",
                               currentSt.hv_ready, currentSt.machenike_mode, currentSt.machenike_base, currentSt.machenike_size);
                        if (currentSt.machenike_mode == MAPCTL_MK_MODE_MANUAL_MAP)
                        {
                            LOG_INFO("[VT] Machenike is running in ManualMap mode (No SymbolicLink, Memory Hidden); duplicate load skipped.");
                            ok = true;
                        }
                        else
                        {
                            LOG_INFO("[VT] Machenike is running in Normal mode; synchronizing transport config via SymbolicLink...");
                            ok = ActivateDriverTransport(&bootConfigEx.Base, &bootConfigEx);
                        }
                    }
                    else
                    {
                        LOG_WARN("[VT] Force reload (--force) requested for resident Machenike: unloading runtime...");
                        if (!VtLoader::UnloadAllDrivers())
                        {
                            LOG_ERR("[VT] Force reload aborted: resident runtime unload was not verified.");
                            return 1;
                        }
                        Sleep(200);
                        if (!VtLoader::EnsureVtOneKeyActive(exeDir, false))
                        {
                            LOG_ERR("[VT] Failed to re-activate VT after full unload.");
                            return 1;
                        }
                    }
                }

                if (!ok)
                {
                    if (!VtLoader::ValidateRuntimeForMachenike())
                    {
                        LOG_ERR("[VT] VT runtime validation failed before Machenike load.");
                        return 1;
                    }

                    if (VtLoader::LoadEmbeddedMachenike(mkLoadMode, &bootConfigEx) &&
                        VtLoader::ValidateMachenikeLoaded(mkLoadMode))
                    {
                        if (mkLoadMode == MAPCTL_MK_MODE_MANUAL_MAP)
                        {
                            LOG_OK("[VT] Machenike ManualMap complete: transport server started directly in DriverEntry "
                                   "(No SymbolicLink; runtime loaded. Hide coverage requires explicit MEMCHECK evidence).");
                            ok = true;
                        }
                        else
                        {
                            LOG_OK("[VT] Machenike Normal Load complete: activating transport config via SymbolicLink...");
                            ok = ActivateDriverTransport(&bootConfigEx.Base, &bootConfigEx);
                        }
                    }
                    else
                    {
                        LOG_ERR("[VT] LoadEmbeddedMachenike failed. Strict VT mode: Aborting execution without fallback.");
                        if (interactive)
                        {
                            printf("Press any key to exit...");
                            fflush(stdout);
                            getchar();
                        }
                        return 1;
                    }
                }
            }
            else
            {
                LOG_ERR("[VT] 3-in-1 VT bootstrap failed or unavailable. Strict VT mode: Aborting execution without fallback.");
                if (interactive)
                {
                    printf("Press any key to exit...");
                    fflush(stdout);
                    getchar();
                }
                return 1;
            }
        }

        // Debug 重载模式必须保留控制设备和 Bootstrap 服务，使后续
        // --unload/--reload 能够通过 FullUnloadVt() 完整停止运行时。
#if VT_DEBUG_RELOAD_MODE
        if (ok)
            LOG_INFO("[VT] Debug reload mode: retaining Bootstrap control device for --unload/--reload.");
#else
        // 生产模式沿用一次性 handoff：控制面不再参与业务运行，
        // ResidentPayload 独立持有 AMD-SVM/VMX 状态和 VMEXIT 热路径。
        if (ok && !VtLoader::ReleaseResidentBootstrap())
        {
            LOG_ERR("[VT] Resident runtime is active, but VtBootstrapDriver release failed.");
            return 1;
        }
#endif
#endif
    }
#endif

    if (!ok)
    {
        DWORD attr = GetFileAttributesW(drvPath);
        if (attr == INVALID_FILE_ATTRIBUTES)
        {
            LOG_ERR("Driver file not found: %ls (GLE=%lu)", drvPath, GetLastError());
            printf("\nUsage: loader.exe [i225v.sys] [--force] [--reload] [--unload] [--unload-all] "
                   "[--test-shm [pid]] [--test-key] [--test-topmost] [--non-interactive]\n");
            if (interactive)
            {
                printf("Press any key to exit...");
                fflush(stdout);
                getchar();
            }
            return 1;
        }

        if (shmMode)
        {
            LOG_INFO("Pipeline Mode: [MapleDrv SCM] (Intel I225-V Miniport + Zero-IOCTL 4-Lane SHM, Zero Fallback)");
            ok = LoadDrvWskViaSCM(drvPath, SPOOF_I225_SERVICE_NAME, forceReload, nullptr, nullptr);
            if (ok)
            {
                ok = VerifyShmHandshake(&bootConfigEx, true);
                if (!ok)
                {
                    LOG_ERR("[MapleDrv] Strict 4-Lane SHM handshake failed; rolling back i225v service...");
                    SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
                    if (hScm)
                    {
                        StopAndRemoveService(hScm, SPOOF_I225_SERVICE_NAME);
                        CloseServiceHandle(hScm);
                    }
                }
            }
        }
        else
        {
#if MODE_MANUAL_MAP_CAVE || MODE_MANUAL_MAP
            wchar_t machenikePath[MAX_PATH] = {};
            swprintf_s(machenikePath, L"%sMachenike.sys", exeDir);
            if (GetFileAttributesW(machenikePath) == INVALID_FILE_ATTRIBUTES)
            {
                LOG_ERR("Machenike.sys not found in program directory: %ls (GLE=%lu)", machenikePath, GetLastError());
                printf("\n[Error] Machenike.sys not found in program directory. Please place Machenike.sys beside loader.exe.\n");
                if (interactive)
                {
                    printf("Press any key to exit...");
                    fflush(stdout);
                    getchar();
                }
                return 1;
            }
#endif

/* [CAVE DISABLED] Code Cave 模式已全部注释
#if MODE_MANUAL_MAP_CAVE
            LOG_INFO("Pipeline Mode: [ManualMapCave] (PTE Remap & Host Code Cave Hijack)");
            ok = LoadDrvWskViaCave(drvPath, L"Machenike.sys", pTargetHost, forceReload, &bootConfigEx.Base);
#endif
*/
#if MODE_MANUAL_MAP
            LOG_INFO("Pipeline Mode: [ManualMap] (Kernel Allocated Pool Memory)");
            ok = LoadDrvWskViaPool(drvPath, L"Machenike.sys", forceReload, &bootConfigEx.Base);
#else
            LOG_INFO("Pipeline Mode: [Normal SCM] (Standard Windows Service Control Manager)");
            ok = LoadDrvWskViaSCM(drvPath, SPOOF_I225_SERVICE_NAME, forceReload, &bootConfigEx.Base, &bootConfigEx);
#endif
        }
    }

    if (ok)
    {
        LOG_OK("Initialization complete.");
    }
    else
    {
        LOG_ERR("Initialization failed (code=1).");
    }
    if (interactive)
    {
        printf("Press any key to exit...");
        fflush(stdout);
        getchar();
    }
    fflush(stdout);
    fflush(stderr);
    return ok ? 0 : 1;
}
