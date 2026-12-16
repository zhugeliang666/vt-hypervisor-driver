#include "common.h"
#include "BsodCollector.h"

#include <winhttp.h>
#include <zlib.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <memory>
#include <mutex>
#include <random>
#include <string>
#include <unordered_set>
#include <vector>

namespace
{
// 服务端 ECDH P-256 公钥（与 key-core/src/crypto.rs:26 及 client-verify-sdk/ecdh.cpp:16 逐字节一致）
constexpr char kServerPublicKeyHex[] =
    "04c984178a12baaa3996d049ccff8f3e96a9218be81fab898cc6e2c96592ada3569b98d03d5d81cfa75812befa2d4d68282fb02777aca682e62fc6555543e42f5b";

constexpr size_t kIoChunkSize = 64 * 1024;            // 64KB 流式分块（常驻内存 < 512KB）
constexpr size_t kMaxPersistedMd5Count = 2000;        // 本地去重索引上限
constexpr size_t kMaxEnumFiles = 4096;                // Minidump 目录枚举上限
constexpr size_t kMaxTopCandidates = 8;               // 按 mtime 降序选取最新 8 份
constexpr int64_t kDumpCooldownSeconds = 10;          // 10s mtime 冷却防读取写入中 dump
constexpr int64_t kDumpMaxAgeSeconds = 7LL * 86400LL; // 仅扫描最近 7 天内文件
constexpr uint32_t kDefaultMaxSizeMb = 50;
constexpr uint32_t kHardMaxSizeMb = 200;
constexpr uint64_t kLowSpeedLimitBps = 4096;          // 等价 CURLOPT_LOW_SPEED_LIMIT=4096
constexpr ULONGLONG kLowSpeedTimeMs = 30000ULL;       // 等价 CURLOPT_LOW_SPEED_TIME=30s
constexpr ULONGLONG kUploadTimeoutMs = 180000ULL;     // 等价 CURLOPT_TIMEOUT=180s
constexpr ULONGLONG kProbeRetryCooldownMs = 60000ULL; // 探针网络失败后最小退避间隔

// ============================================================
// 动态系统 API 解析表（零新增静态 IAT 污染）
// ============================================================
struct KernelDynApi
{
    using pfnDeleteFileW = BOOL(WINAPI *)(LPCWSTR);
    using pfnGetWindowsDirectoryW = UINT(WINAPI *)(LPWSTR, UINT);
    using pfnGetTempPathW = DWORD(WINAPI *)(DWORD, LPWSTR);
    using pfnGetEnvironmentVariableW = DWORD(WINAPI *)(LPCWSTR, LPWSTR, DWORD);
    using pfnExpandEnvironmentStringsW = DWORD(WINAPI *)(LPCWSTR, LPWSTR, DWORD);
    using pfnFileTimeToLocalFileTime = BOOL(WINAPI *)(const FILETIME *, LPFILETIME);
    using pfnFileTimeToDosDateTime = BOOL(WINAPI *)(const FILETIME *, LPWORD, LPWORD);
    using pfnRegOpenKeyExW = LSTATUS(WINAPI *)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
    using pfnRegSetValueExW = LSTATUS(WINAPI *)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
    using pfnRtlGetVersion = LONG(WINAPI *)(PRTL_OSVERSIONINFOW);

    pfnDeleteFileW DeleteFileW = nullptr;
    pfnGetWindowsDirectoryW GetWindowsDirectoryW = nullptr;
    pfnGetTempPathW GetTempPathW = nullptr;
    pfnGetEnvironmentVariableW GetEnvironmentVariableW = nullptr;
    pfnExpandEnvironmentStringsW ExpandEnvironmentStringsW = nullptr;
    pfnFileTimeToLocalFileTime FileTimeToLocalFileTime = nullptr;
    pfnFileTimeToDosDateTime FileTimeToDosDateTime = nullptr;
    pfnRegOpenKeyExW RegOpenKeyExW = nullptr;
    pfnRegSetValueExW RegSetValueExW = nullptr;
    pfnRtlGetVersion RtlGetVersion = nullptr;
    bool ok = false;

    KernelDynApi()
    {
        HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
        if (!hK32) hK32 = LoadLibraryW(L"kernel32.dll");
        if (hK32)
        {
            DeleteFileW = reinterpret_cast<pfnDeleteFileW>(GetProcAddress(hK32, "DeleteFileW"));
            GetWindowsDirectoryW = reinterpret_cast<pfnGetWindowsDirectoryW>(GetProcAddress(hK32, "GetWindowsDirectoryW"));
            GetTempPathW = reinterpret_cast<pfnGetTempPathW>(GetProcAddress(hK32, "GetTempPathW"));
            GetEnvironmentVariableW = reinterpret_cast<pfnGetEnvironmentVariableW>(GetProcAddress(hK32, "GetEnvironmentVariableW"));
            ExpandEnvironmentStringsW = reinterpret_cast<pfnExpandEnvironmentStringsW>(GetProcAddress(hK32, "ExpandEnvironmentStringsW"));
            FileTimeToLocalFileTime = reinterpret_cast<pfnFileTimeToLocalFileTime>(GetProcAddress(hK32, "FileTimeToLocalFileTime"));
            FileTimeToDosDateTime = reinterpret_cast<pfnFileTimeToDosDateTime>(GetProcAddress(hK32, "FileTimeToDosDateTime"));
        }

        HMODULE hAdv = GetModuleHandleW(L"advapi32.dll");
        if (!hAdv) hAdv = LoadLibraryW(L"advapi32.dll");
        if (hAdv)
        {
            RegOpenKeyExW = reinterpret_cast<pfnRegOpenKeyExW>(GetProcAddress(hAdv, "RegOpenKeyExW"));
            RegSetValueExW = reinterpret_cast<pfnRegSetValueExW>(GetProcAddress(hAdv, "RegSetValueExW"));
        }

        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        if (hNtdll)
        {
            RtlGetVersion = reinterpret_cast<pfnRtlGetVersion>(GetProcAddress(hNtdll, "RtlGetVersion"));
        }

        ok = (DeleteFileW && GetWindowsDirectoryW && GetTempPathW &&
              GetEnvironmentVariableW && ExpandEnvironmentStringsW);
    }
};

struct BCryptDynApi
{
    using pfnOpenAlg = NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
    using pfnCloseAlg = NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE, ULONG);
    using pfnGenKeyPair = NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, ULONG, ULONG);
    using pfnFinalizeKeyPair = NTSTATUS(WINAPI *)(BCRYPT_KEY_HANDLE, ULONG);
    using pfnExportKey = NTSTATUS(WINAPI *)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
    using pfnImportKeyPair = NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, LPCWSTR, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, ULONG);
    using pfnDestroyKey = NTSTATUS(WINAPI *)(BCRYPT_KEY_HANDLE);
    using pfnSecretAgreement = NTSTATUS(WINAPI *)(BCRYPT_KEY_HANDLE, BCRYPT_KEY_HANDLE, BCRYPT_SECRET_HANDLE *, ULONG);
    using pfnDeriveKey = NTSTATUS(WINAPI *)(BCRYPT_SECRET_HANDLE, LPCWSTR, BCryptBufferDesc *, PUCHAR, ULONG, ULONG *, ULONG);
    using pfnDestroySecret = NTSTATUS(WINAPI *)(BCRYPT_SECRET_HANDLE);
    using pfnCreateHash = NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    using pfnHashData = NTSTATUS(WINAPI *)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
    using pfnFinishHash = NTSTATUS(WINAPI *)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
    using pfnDestroyHash = NTSTATUS(WINAPI *)(BCRYPT_HASH_HANDLE);
    using pfnGenRandom = NTSTATUS(WINAPI *)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);

    pfnOpenAlg OpenAlgorithmProvider = nullptr;
    pfnCloseAlg CloseAlgorithmProvider = nullptr;
    pfnGenKeyPair GenerateKeyPair = nullptr;
    pfnFinalizeKeyPair FinalizeKeyPair = nullptr;
    pfnExportKey ExportKey = nullptr;
    pfnImportKeyPair ImportKeyPair = nullptr;
    pfnDestroyKey DestroyKey = nullptr;
    pfnSecretAgreement SecretAgreement = nullptr;
    pfnDeriveKey DeriveKey = nullptr;
    pfnDestroySecret DestroySecret = nullptr;
    pfnCreateHash CreateHash = nullptr;
    pfnHashData HashData = nullptr;
    pfnFinishHash FinishHash = nullptr;
    pfnDestroyHash DestroyHash = nullptr;
    pfnGenRandom GenRandom = nullptr;
    bool ok = false;

    BCryptDynApi()
    {
        HMODULE hMod = LoadLibraryW(L"bcrypt.dll");
        if (!hMod) return;
        OpenAlgorithmProvider = reinterpret_cast<pfnOpenAlg>(GetProcAddress(hMod, "BCryptOpenAlgorithmProvider"));
        CloseAlgorithmProvider = reinterpret_cast<pfnCloseAlg>(GetProcAddress(hMod, "BCryptCloseAlgorithmProvider"));
        GenerateKeyPair = reinterpret_cast<pfnGenKeyPair>(GetProcAddress(hMod, "BCryptGenerateKeyPair"));
        FinalizeKeyPair = reinterpret_cast<pfnFinalizeKeyPair>(GetProcAddress(hMod, "BCryptFinalizeKeyPair"));
        ExportKey = reinterpret_cast<pfnExportKey>(GetProcAddress(hMod, "BCryptExportKey"));
        ImportKeyPair = reinterpret_cast<pfnImportKeyPair>(GetProcAddress(hMod, "BCryptImportKeyPair"));
        DestroyKey = reinterpret_cast<pfnDestroyKey>(GetProcAddress(hMod, "BCryptDestroyKey"));
        SecretAgreement = reinterpret_cast<pfnSecretAgreement>(GetProcAddress(hMod, "BCryptSecretAgreement"));
        DeriveKey = reinterpret_cast<pfnDeriveKey>(GetProcAddress(hMod, "BCryptDeriveKey"));
        DestroySecret = reinterpret_cast<pfnDestroySecret>(GetProcAddress(hMod, "BCryptDestroySecret"));
        CreateHash = reinterpret_cast<pfnCreateHash>(GetProcAddress(hMod, "BCryptCreateHash"));
        HashData = reinterpret_cast<pfnHashData>(GetProcAddress(hMod, "BCryptHashData"));
        FinishHash = reinterpret_cast<pfnFinishHash>(GetProcAddress(hMod, "BCryptFinishHash"));
        DestroyHash = reinterpret_cast<pfnDestroyHash>(GetProcAddress(hMod, "BCryptDestroyHash"));
        GenRandom = reinterpret_cast<pfnGenRandom>(GetProcAddress(hMod, "BCryptGenRandom"));

        ok = (OpenAlgorithmProvider && CloseAlgorithmProvider && GenerateKeyPair &&
              FinalizeKeyPair && ExportKey && ImportKeyPair && DestroyKey &&
              SecretAgreement && DeriveKey && DestroySecret && CreateHash &&
              HashData && FinishHash && DestroyHash && GenRandom);
    }
};

struct WinHttpDynApi
{
    using pfnOpen = HINTERNET(WINAPI *)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    using pfnConnect = HINTERNET(WINAPI *)(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
    using pfnOpenRequest = HINTERNET(WINAPI *)(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
    using pfnAddHeaders = BOOL(WINAPI *)(HINTERNET, LPCWSTR, DWORD, DWORD);
    using pfnSendRequest = BOOL(WINAPI *)(HINTERNET, LPCWSTR, DWORD, LPVOID, DWORD, DWORD, DWORD_PTR);
    using pfnWriteData = BOOL(WINAPI *)(HINTERNET, LPCVOID, DWORD, LPDWORD);
    using pfnReceiveResponse = BOOL(WINAPI *)(HINTERNET, LPVOID);
    using pfnQueryHeaders = BOOL(WINAPI *)(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
    using pfnQueryDataAvailable = BOOL(WINAPI *)(HINTERNET, LPDWORD);
    using pfnReadData = BOOL(WINAPI *)(HINTERNET, LPVOID, DWORD, LPDWORD);
    using pfnCloseHandle = BOOL(WINAPI *)(HINTERNET);
    using pfnSetOption = BOOL(WINAPI *)(HINTERNET, DWORD, LPVOID, DWORD);
    using pfnSetTimeouts = BOOL(WINAPI *)(HINTERNET, int, int, int, int);
    using pfnCrackUrl = BOOL(WINAPI *)(LPCWSTR, DWORD, DWORD, LPURL_COMPONENTS);

    pfnOpen Open = nullptr;
    pfnConnect Connect = nullptr;
    pfnOpenRequest OpenRequest = nullptr;
    pfnAddHeaders AddRequestHeaders = nullptr;
    pfnSendRequest SendRequest = nullptr;
    pfnWriteData WriteData = nullptr;
    pfnReceiveResponse ReceiveResponse = nullptr;
    pfnQueryHeaders QueryHeaders = nullptr;
    pfnQueryDataAvailable QueryDataAvailable = nullptr;
    pfnReadData ReadData = nullptr;
    pfnCloseHandle CloseHandle = nullptr;
    pfnSetOption SetOption = nullptr;
    pfnSetTimeouts SetTimeouts = nullptr;
    pfnCrackUrl CrackUrl = nullptr;
    bool ok = false;

    WinHttpDynApi()
    {
        HMODULE hMod = LoadLibraryW(L"winhttp.dll");
        if (!hMod) return;
        Open = reinterpret_cast<pfnOpen>(GetProcAddress(hMod, "WinHttpOpen"));
        Connect = reinterpret_cast<pfnConnect>(GetProcAddress(hMod, "WinHttpConnect"));
        OpenRequest = reinterpret_cast<pfnOpenRequest>(GetProcAddress(hMod, "WinHttpOpenRequest"));
        AddRequestHeaders = reinterpret_cast<pfnAddHeaders>(GetProcAddress(hMod, "WinHttpAddRequestHeaders"));
        SendRequest = reinterpret_cast<pfnSendRequest>(GetProcAddress(hMod, "WinHttpSendRequest"));
        WriteData = reinterpret_cast<pfnWriteData>(GetProcAddress(hMod, "WinHttpWriteData"));
        ReceiveResponse = reinterpret_cast<pfnReceiveResponse>(GetProcAddress(hMod, "WinHttpReceiveResponse"));
        QueryHeaders = reinterpret_cast<pfnQueryHeaders>(GetProcAddress(hMod, "WinHttpQueryHeaders"));
        QueryDataAvailable = reinterpret_cast<pfnQueryDataAvailable>(GetProcAddress(hMod, "WinHttpQueryDataAvailable"));
        ReadData = reinterpret_cast<pfnReadData>(GetProcAddress(hMod, "WinHttpReadData"));
        CloseHandle = reinterpret_cast<pfnCloseHandle>(GetProcAddress(hMod, "WinHttpCloseHandle"));
        SetOption = reinterpret_cast<pfnSetOption>(GetProcAddress(hMod, "WinHttpSetOption"));
        SetTimeouts = reinterpret_cast<pfnSetTimeouts>(GetProcAddress(hMod, "WinHttpSetTimeouts"));
        CrackUrl = reinterpret_cast<pfnCrackUrl>(GetProcAddress(hMod, "WinHttpCrackUrl"));

        ok = (Open && Connect && OpenRequest && AddRequestHeaders && SendRequest &&
              WriteData && ReceiveResponse && QueryHeaders && QueryDataAvailable &&
              ReadData && CloseHandle && SetOption && SetTimeouts && CrackUrl);
    }
};

const KernelDynApi &GetKernelApi()
{
    static KernelDynApi *s_api = new KernelDynApi();
    return *s_api;
}

const BCryptDynApi &GetBCryptApi()
{
    static BCryptDynApi *s_api = new BCryptDynApi();
    return *s_api;
}

const WinHttpDynApi &GetWinHttpApi()
{
    static WinHttpDynApi *s_api = new WinHttpDynApi();
    return *s_api;
}

// ============================================================
// RAII 资源守护
// ============================================================
struct ScopedHandle
{
    HANDLE h = INVALID_HANDLE_VALUE;
    ScopedHandle() = default;
    explicit ScopedHandle(HANDLE handle) : h(handle) {}
    ~ScopedHandle() { Reset(); }
    ScopedHandle(const ScopedHandle &) = delete;
    ScopedHandle &operator=(const ScopedHandle &) = delete;

    void Reset(HANDLE newHandle = INVALID_HANDLE_VALUE)
    {
        if (h != INVALID_HANDLE_VALUE && h != nullptr)
        {
            ::CloseHandle(h);
        }
        h = newHandle;
    }

    bool Valid() const { return h != INVALID_HANDLE_VALUE && h != nullptr; }
};

struct ScopedTempFile
{
    std::wstring path;
    ScopedHandle handle;

    ~ScopedTempFile() { Cleanup(); }

    void Cleanup()
    {
        handle.Reset();
        if (!path.empty())
        {
            const auto &k = GetKernelApi();
            if (k.DeleteFileW)
            {
                k.DeleteFileW(path.c_str());
            }
            path.clear();
        }
    }
};

// ============================================================
// 线程共享状态（彻底消除跨 TU 静态析构顺序 UB）
// ============================================================
struct WorkerState
{
    std::atomic<bool> stop{false};

    std::mutex ctxMutex;
    std::string apiBase;
    std::string cardKey;
    std::string hwid;
    std::string appVersion;

    std::mutex cancelMutex;
    HINTERNET activeRequest = nullptr;

    std::mutex ecdhMutex;
    std::string clientPkHex;
    std::string sessionKeyHex;

    std::mutex idxMutex;
    bool idxLoaded = false;
    std::unordered_set<std::string> md5Set;
    std::vector<std::string> md5Order;

    ~WorkerState()
    {
        if (!sessionKeyHex.empty())
        {
            RtlSecureZeroMemory(&sessionKeyHex[0], sessionKeyHex.size());
            sessionKeyHex.clear();
        }
    }

    bool RegisterRequest(HINTERNET hReq)
    {
        std::lock_guard<std::mutex> lk(cancelMutex);
        if (stop.load(std::memory_order_acquire))
        {
            return false;
        }
        activeRequest = hReq;
        return true;
    }

    // 工作线程正常收尾关闭请求句柄（若已被 CancelActiveRequest 关闭则不重复关）
    void CloseRegisteredRequest(HINTERNET hReq)
    {
        bool shouldClose = false;
        {
            std::lock_guard<std::mutex> lk(cancelMutex);
            if (activeRequest == hReq)
            {
                activeRequest = nullptr;
                shouldClose = true;
            }
        }
        if (shouldClose && hReq)
        {
            const auto &http = GetWinHttpApi();
            if (http.CloseHandle)
            {
                http.CloseHandle(hReq);
            }
        }
    }

    // Shutdown() 调用：毫秒级中断在飞 WinHTTP 请求
    void CancelActiveRequest()
    {
        HINTERNET hReq = nullptr;
        {
            std::lock_guard<std::mutex> lk(cancelMutex);
            hReq = activeRequest;
            activeRequest = nullptr;
        }
        if (hReq)
        {
            const auto &http = GetWinHttpApi();
            if (http.CloseHandle)
            {
                http.CloseHandle(hReq);
            }
        }
    }
};

struct ControllerSlot
{
    std::mutex shutdownMu;
    std::mutex mu;
    std::shared_ptr<WorkerState> activeState;
    HANDLE hThread = nullptr;
    bool stopping = false;
    bool completedOnce = false;
    ULONGLONG lastAttemptTickMs = 0;
};

ControllerSlot &GetController()
{
    static ControllerSlot *s_slot = new ControllerSlot();
    return *s_slot;
}

// ============================================================
// 基础字符串、时间与路径校验工具
// ============================================================
std::string TrimCopy(const std::string &s)
{
    size_t l = 0;
    while (l < s.size() && (s[l] == ' ' || s[l] == '\t' || s[l] == '\r' || s[l] == '\n')) ++l;
    size_t r = s.size();
    while (r > l && (s[r - 1] == ' ' || s[r - 1] == '\t' || s[r - 1] == '\r' || s[r - 1] == '\n')) --r;
    return s.substr(l, r - l);
}

std::string NormalizeApiBase(std::string s)
{
    s = TrimCopy(s);
    while (!s.empty() && (s.back() == '/' || s.back() == '\\'))
    {
        s.pop_back();
    }
    return s;
}

std::string ToLowerAscii(std::string s)
{
    for (char &ch : s)
    {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }
    return s;
}

std::wstring ToLowerWide(std::wstring s)
{
    for (wchar_t &ch : s)
    {
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    return s;
}

bool IsValidMd5Hex(const std::string &s)
{
    if (s.size() != 32) return false;
    for (char c : s)
    {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

std::string BytesToLowerHex(const uint8_t *data, size_t len)
{
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i)
    {
        out[i * 2] = kHex[(data[i] >> 4) & 0x0F];
        out[i * 2 + 1] = kHex[data[i] & 0x0F];
    }
    return out;
}

std::vector<uint8_t> HexToBytesNoThrow(const std::string &hex)
{
    std::vector<uint8_t> out;
    if (hex.size() % 2 != 0) return out;
    out.reserve(hex.size() / 2);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2)
    {
        int hi = nibble(hex[i]);
        int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0)
        {
            out.clear();
            return out;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string WideToUtf8(const std::wstring &ws)
{
    if (ws.empty()) return "";
    int len = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return "";
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), &out[0], len, nullptr, nullptr);
    return out;
}

std::wstring Utf8ToWide(const std::string &s)
{
    if (s.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return L"";
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &out[0], len);
    return out;
}

int64_t FileTimeToUnixSeconds(const FILETIME &ft)
{
    ULARGE_INTEGER u = {};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
    if (u.QuadPart <= kEpochDiff100ns) return 0;
    return static_cast<int64_t>((u.QuadPart - kEpochDiff100ns) / 10000000ULL);
}

int64_t GetCurrentUnixSeconds()
{
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToUnixSeconds(ft);
}

std::string GetWindowsOsVersionString()
{
    const auto &k = GetKernelApi();
    if (!k.RtlGetVersion) return "";
    RTL_OSVERSIONINFOW osvi = {};
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    if (k.RtlGetVersion(&osvi) != 0) return "";
    return "Windows " + std::to_string(osvi.dwMajorVersion) + "." +
           std::to_string(osvi.dwMinorVersion) + "." +
           std::to_string(osvi.dwBuildNumber);
}

std::wstring ExpandEnvStringW(const std::wstring &raw)
{
    if (raw.empty()) return L"";
    const auto &k = GetKernelApi();
    if (!k.ExpandEnvironmentStringsW) return raw;
    DWORD needed = k.ExpandEnvironmentStringsW(raw.c_str(), nullptr, 0);
    if (needed == 0 || needed > 32768) return L"";
    std::wstring out(needed, L'\0');
    DWORD written = k.ExpandEnvironmentStringsW(raw.c_str(), &out[0], needed);
    if (written == 0 || written > needed) return L"";
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

wchar_t GetSystemDriveLetterW()
{
    const auto &k = GetKernelApi();
    if (k.GetWindowsDirectoryW)
    {
        wchar_t winDir[MAX_PATH] = {};
        UINT len = k.GetWindowsDirectoryW(winDir, MAX_PATH);
        if (len >= 2 && winDir[1] == L':')
        {
            return static_cast<wchar_t>(std::towupper(winDir[0]));
        }
    }
    return L'C';
}

// 严格本地常规路径校验：拒绝 UNC (\\...)、设备路径、相对路径与 ".." 穿越
bool IsSafeLocalPathW(const std::wstring &path)
{
    if (path.size() < 3) return false;
    if (path[0] == L'\\' || path[0] == L'/') return false;
    bool isAlpha = (path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z');
    if (!isAlpha || path[1] != L':' || (path[2] != L'\\' && path[2] != L'/')) return false;

    size_t i = 3;
    while (i <= path.size())
    {
        size_t sep = path.find_first_of(L"\\/", i);
        size_t end = (sep == std::wstring::npos) ? path.size() : sep;
        if (end > i)
        {
            std::wstring seg = path.substr(i, end - i);
            if (seg == L".." || seg == L".") return false;
        }
        if (sep == std::wstring::npos) break;
        i = sep + 1;
    }
    return true;
}

bool IsPathReparsePointW(const std::wstring &path)
{
    WIN32_FILE_ATTRIBUTE_DATA fad = {};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad))
    {
        return false;
    }
    return (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

// 校验目录及其上级非盘符路径链不包含 Reparse Point
bool IsSafeLocalDirChainW(const std::wstring &dirPath)
{
    if (!IsSafeLocalPathW(dirPath)) return false;
    std::wstring norm = dirPath;
    for (wchar_t &ch : norm)
    {
        if (ch == L'/') ch = L'\\';
    }
    while (norm.size() > 3 && norm.back() == L'\\') norm.pop_back();

    size_t pos = 3;
    while (pos <= norm.size())
    {
        size_t sep = norm.find(L'\\', pos);
        std::wstring prefix = (sep == std::wstring::npos) ? norm : norm.substr(0, sep);
        if (prefix.size() > 3)
        {
            WIN32_FILE_ATTRIBUTE_DATA fad = {};
            if (GetFileAttributesExW(prefix.c_str(), GetFileExInfoStandard, &fad))
            {
                if ((fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                {
                    return false;
                }
            }
        }
        if (sep == std::wstring::npos) break;
        pos = sep + 1;
    }
    return true;
}

bool EnsureDirectoryTreeW(const std::wstring &dirPath)
{
    if (!IsSafeLocalPathW(dirPath)) return false;
    std::wstring norm = dirPath;
    for (wchar_t &ch : norm)
    {
        if (ch == L'/') ch = L'\\';
    }
    while (norm.size() > 3 && norm.back() == L'\\') norm.pop_back();

    size_t pos = 3;
    while (pos <= norm.size())
    {
        size_t sep = norm.find(L'\\', pos);
        std::wstring prefix = (sep == std::wstring::npos) ? norm : norm.substr(0, sep);
        if (prefix.size() > 3)
        {
            WIN32_FILE_ATTRIBUTE_DATA fad = {};
            if (GetFileAttributesExW(prefix.c_str(), GetFileExInfoStandard, &fad))
            {
                if ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
                    (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                {
                    return false;
                }
            }
            else
            {
                CreateDirectoryW(prefix.c_str(), nullptr);
            }
        }
        if (sep == std::wstring::npos) break;
        pos = sep + 1;
    }
    return true;
}

// ============================================================
// ECDH P-256 + HMAC-SHA256 跨端鉴权（与 key-core/src/crypto.rs 逐字节对齐）
// ============================================================
bool ComputeSha256Raw(const uint8_t *data, size_t len, uint8_t outHash[32])
{
    memset(outHash, 0, 32);
    const auto &bc = GetBCryptApi();
    if (!bc.ok) return false;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCRYPT_SUCCESS(bc.OpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(bc.CreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0)))
    {
        uint8_t dummy = 0;
        PUCHAR pIn = (data && len > 0) ? const_cast<PUCHAR>(data) : &dummy;
        if (BCRYPT_SUCCESS(bc.HashData(hHash, pIn, static_cast<ULONG>(len), 0)) &&
            BCRYPT_SUCCESS(bc.FinishHash(hHash, outHash, 32, 0)))
        {
            ok = true;
        }
    }
    if (hHash) bc.DestroyHash(hHash);
    if (hAlg) bc.CloseAlgorithmProvider(hAlg, 0);
    return ok;
}

std::string GenerateNonceHex()
{
    uint8_t rnd[16] = {};
    bool ok = false;
    const auto &bc = GetBCryptApi();
    if (bc.ok)
    {
        BCRYPT_ALG_HANDLE hRng = nullptr;
        if (BCRYPT_SUCCESS(bc.OpenAlgorithmProvider(&hRng, BCRYPT_RNG_ALGORITHM, nullptr, 0)))
        {
            if (BCRYPT_SUCCESS(bc.GenRandom(hRng, rnd, sizeof(rnd), 0))) ok = true;
            bc.CloseAlgorithmProvider(hRng, 0);
        }
        if (!ok && BCRYPT_SUCCESS(bc.GenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
        {
            ok = true;
        }
    }
    if (!ok)
    {
        std::random_device rd;
        std::mt19937_64 gen(rd());
        uint64_t r1 = gen();
        uint64_t r2 = gen();
        memcpy(rnd, &r1, 8);
        memcpy(rnd + 8, &r2, 8);
    }
    return BytesToLowerHex(rnd, sizeof(rnd));
}

bool InitEcdhSession(const std::shared_ptr<WorkerState> &state, std::string &outClientPk, std::string &outSessionKey)
{
    {
        std::lock_guard<std::mutex> lk(state->ecdhMutex);
        if (!state->clientPkHex.empty() && !state->sessionKeyHex.empty())
        {
            outClientPk = state->clientPkHex;
            outSessionKey = state->sessionKeyHex;
            return true;
        }
    }

    const auto &bc = GetBCryptApi();
    if (!bc.ok) return false;

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hClientKey = nullptr;
    BCRYPT_KEY_HANDLE hServerKey = nullptr;
    BCRYPT_SECRET_HANDLE hSecret = nullptr;
    std::string localClientPk;
    std::string localSessionKey;
    bool ok = false;

    do
    {
        if (!BCRYPT_SUCCESS(bc.OpenAlgorithmProvider(&hAlg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0))) break;
        if (!BCRYPT_SUCCESS(bc.GenerateKeyPair(hAlg, &hClientKey, 256, 0))) break;
        if (!BCRYPT_SUCCESS(bc.FinalizeKeyPair(hClientKey, 0))) break;

        DWORD cbBlob = 0;
        if (!BCRYPT_SUCCESS(bc.ExportKey(hClientKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cbBlob, 0)) ||
            cbBlob < sizeof(BCRYPT_ECCKEY_BLOB) + 64)
        {
            break;
        }
        std::vector<uint8_t> clientBlob(cbBlob);
        DWORD cbExported = 0;
        if (!BCRYPT_SUCCESS(bc.ExportKey(hClientKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, clientBlob.data(), cbBlob, &cbExported, 0)) ||
            cbExported < sizeof(BCRYPT_ECCKEY_BLOB) + 64)
        {
            break;
        }
        uint8_t clientUncompressed[65];
        clientUncompressed[0] = 0x04;
        memcpy(clientUncompressed + 1, clientBlob.data() + sizeof(BCRYPT_ECCKEY_BLOB), 64);
        localClientPk = BytesToLowerHex(clientUncompressed, sizeof(clientUncompressed));

        std::vector<uint8_t> srvBytes = HexToBytesNoThrow(kServerPublicKeyHex);
        if (srvBytes.size() != 65 || srvBytes[0] != 0x04) break;

        std::vector<uint8_t> srvBlob(sizeof(BCRYPT_ECCKEY_BLOB) + 64);
        auto *pSrvHeader = reinterpret_cast<BCRYPT_ECCKEY_BLOB *>(srvBlob.data());
        pSrvHeader->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
        pSrvHeader->cbKey = 32;
        memcpy(srvBlob.data() + sizeof(BCRYPT_ECCKEY_BLOB), srvBytes.data() + 1, 64);

        if (!BCRYPT_SUCCESS(bc.ImportKeyPair(hAlg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &hServerKey,
                                             srvBlob.data(), static_cast<ULONG>(srvBlob.size()), 0)))
        {
            break;
        }
        if (!BCRYPT_SUCCESS(bc.SecretAgreement(hClientKey, hServerKey, &hSecret, 0))) break;

        DWORD cbSecret = 0;
        if (!BCRYPT_SUCCESS(bc.DeriveKey(hSecret, BCRYPT_KDF_RAW_SECRET, nullptr, nullptr, 0, &cbSecret, 0)) || cbSecret == 0)
        {
            break;
        }
        std::vector<uint8_t> rawSecret(cbSecret);
        DWORD cbDerived = 0;
        if (!BCRYPT_SUCCESS(bc.DeriveKey(hSecret, BCRYPT_KDF_RAW_SECRET, nullptr, rawSecret.data(), cbSecret, &cbDerived, 0)) ||
            cbDerived == 0)
        {
            if (!rawSecret.empty()) RtlSecureZeroMemory(rawSecret.data(), rawSecret.size());
            break;
        }
        rawSecret.resize(cbDerived);

        // Windows CNG 返回小端原始秘密，反转为大端以对齐 Rust p256 / OpenSSL
        std::reverse(rawSecret.begin(), rawSecret.end());

        uint8_t digest[32] = {};
        bool hashOk = ComputeSha256Raw(rawSecret.data(), rawSecret.size(), digest);
        RtlSecureZeroMemory(rawSecret.data(), rawSecret.size());
        if (!hashOk)
        {
            RtlSecureZeroMemory(digest, sizeof(digest));
            break;
        }
        localSessionKey = BytesToLowerHex(digest, sizeof(digest));
        RtlSecureZeroMemory(digest, sizeof(digest));
        ok = true;
    } while (false);

    if (hSecret) bc.DestroySecret(hSecret);
    if (hServerKey) bc.DestroyKey(hServerKey);
    if (hClientKey) bc.DestroyKey(hClientKey);
    if (hAlg) bc.CloseAlgorithmProvider(hAlg, 0);

    if (!ok) return false;
    {
        std::lock_guard<std::mutex> lk(state->ecdhMutex);
        state->clientPkHex = localClientPk;
        state->sessionKeyHex = localSessionKey;
    }
    outClientPk = std::move(localClientPk);
    outSessionKey = std::move(localSessionKey);
    return true;
}

std::string ComputeHmacSha256Hex(const std::string &payload, const std::string &sessionKeyHex)
{
    const auto &bc = GetBCryptApi();
    if (!bc.ok || sessionKeyHex.empty()) return "";

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHmac = nullptr;
    std::string out;
    if (BCRYPT_SUCCESS(bc.OpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
    {
        std::vector<uint8_t> keyBytes(sessionKeyHex.begin(), sessionKeyHex.end());
        uint8_t digest[32] = {};
        if (BCRYPT_SUCCESS(bc.CreateHash(hAlg, &hHmac, nullptr, 0,
                                         keyBytes.data(), static_cast<ULONG>(keyBytes.size()), 0)))
        {
            uint8_t dummy = 0;
            PUCHAR pMsg = !payload.empty() ? reinterpret_cast<PUCHAR>(const_cast<char *>(payload.data())) : &dummy;
            if (BCRYPT_SUCCESS(bc.HashData(hHmac, pMsg, static_cast<ULONG>(payload.size()), 0)) &&
                BCRYPT_SUCCESS(bc.FinishHash(hHmac, digest, sizeof(digest), 0)))
            {
                out = BytesToLowerHex(digest, sizeof(digest));
            }
            bc.DestroyHash(hHmac);
        }
        if (!keyBytes.empty()) RtlSecureZeroMemory(keyBytes.data(), keyBytes.size());
        RtlSecureZeroMemory(digest, sizeof(digest));
        bc.CloseAlgorithmProvider(hAlg, 0);
    }
    return out;
}

bool BuildSignedSampleQuery(const std::shared_ptr<WorkerState> &state, const std::string &md5Hex, std::string &outQuery)
{
    std::string clientPk;
    std::string sessionKey;
    if (!InitEcdhSession(state, clientPk, sessionKey)) return false;

    int64_t ts = GetCurrentUnixSeconds();
    std::string nonce = GenerateNonceHex();
    if (nonce.empty()) return false;

    // 与 key-server client_sample_controller.rs:48,108-109 及 SampleCollector.cpp:588-598 逐字节对齐
    const std::string category = "bsod";
    std::string signPayload = std::to_string(ts) + "|" + nonce + "|" + category + "|" + md5Hex;
    std::string sign = ComputeHmacSha256Hex(signPayload, sessionKey);
    if (!sessionKey.empty()) RtlSecureZeroMemory(&sessionKey[0], sessionKey.size());
    if (sign.empty()) return false;

    outQuery = "category=" + category +
               "&md5=" + md5Hex +
               "&client_pk=" + clientPk +
               "&ts=" + std::to_string(ts) +
               "&nonce=" + nonce +
               "&sign=" + sign;
    return true;
}

// ============================================================
// 宿主机本地去重索引（%ProgramData%\Microsoft\Crypto\HostLoader\bsod_md5.idx，原子替换）
// ============================================================
std::wstring GetHostIndexPathW()
{
    const auto &k = GetKernelApi();
    wchar_t progData[MAX_PATH] = {};
    DWORD len = k.GetEnvironmentVariableW ? k.GetEnvironmentVariableW(L"ProgramData", progData, MAX_PATH) : 0;
    std::wstring baseDir = (len > 0 && len < MAX_PATH) ? std::wstring(progData, len) : std::wstring(L"C:\\ProgramData");
    std::wstring dir = baseDir + L"\\Microsoft\\Crypto\\HostLoader";
    if (!EnsureDirectoryTreeW(dir)) return L"";
    return dir + L"\\bsod_md5.idx";
}

void EnsureIndexLoadedLocked(const std::shared_ptr<WorkerState> &state)
{
    if (state->idxLoaded) return;
    state->idxLoaded = true;
    std::wstring idxPath = GetHostIndexPathW();
    if (idxPath.empty()) return;

    std::ifstream ifs(idxPath, std::ios::in);
    if (!ifs.is_open()) return;

    std::string line;
    while (std::getline(ifs, line))
    {
        std::string m = ToLowerAscii(TrimCopy(line));
        if (!IsValidMd5Hex(m)) continue;
        if (state->md5Set.insert(m).second)
        {
            state->md5Order.push_back(m);
        }
    }
    if (state->md5Order.size() > kMaxPersistedMd5Count)
    {
        size_t dropCount = state->md5Order.size() - kMaxPersistedMd5Count;
        for (size_t i = 0; i < dropCount; ++i)
        {
            state->md5Set.erase(state->md5Order[i]);
        }
        state->md5Order.erase(state->md5Order.begin(), state->md5Order.begin() + static_cast<ptrdiff_t>(dropCount));
    }
}

bool IsMd5Recorded(const std::shared_ptr<WorkerState> &state, const std::string &md5Hex)
{
    std::lock_guard<std::mutex> lk(state->idxMutex);
    EnsureIndexLoadedLocked(state);
    return state->md5Set.find(md5Hex) != state->md5Set.end();
}

bool WriteAllToHandle(HANDLE hFile, const void *data, size_t len)
{
    const uint8_t *p = reinterpret_cast<const uint8_t *>(data);
    size_t done = 0;
    while (done < len)
    {
        DWORD chunk = static_cast<DWORD>((std::min<size_t>)(len - done, 1024 * 1024));
        DWORD written = 0;
        if (!WriteFile(hFile, p + done, chunk, &written, nullptr) || written == 0)
        {
            return false;
        }
        done += written;
    }
    return true;
}

void RecordMd5Atomic(const std::shared_ptr<WorkerState> &state, const std::string &md5Hex)
{
    if (!IsValidMd5Hex(md5Hex)) return;
    std::lock_guard<std::mutex> lk(state->idxMutex);
    EnsureIndexLoadedLocked(state);
    if (!state->md5Set.insert(md5Hex).second) return;
    state->md5Order.push_back(md5Hex);

    if (state->md5Order.size() > kMaxPersistedMd5Count)
    {
        size_t dropCount = state->md5Order.size() - kMaxPersistedMd5Count;
        for (size_t i = 0; i < dropCount; ++i)
        {
            state->md5Set.erase(state->md5Order[i]);
        }
        state->md5Order.erase(state->md5Order.begin(), state->md5Order.begin() + static_cast<ptrdiff_t>(dropCount));
    }

    std::wstring idxPath = GetHostIndexPathW();
    if (idxPath.empty()) return;

    std::string content;
    content.reserve(state->md5Order.size() * 33);
    for (const auto &item : state->md5Order)
    {
        content.append(item);
        content.push_back('\n');
    }

    static std::atomic<uint64_t> s_idxSeq{1};
    std::wstring tmpPath;
    ScopedHandle hTmp;
    for (int attempt = 0; attempt < 8; ++attempt)
    {
        uint64_t seq = s_idxSeq.fetch_add(1, std::memory_order_relaxed);
        tmpPath = idxPath + L"." + std::to_wstring(GetCurrentProcessId()) +
                  L"." + std::to_wstring(GetCurrentThreadId()) +
                  L"." + std::to_wstring(seq) + L".tmp";
        hTmp.Reset(CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (hTmp.Valid()) break;
        if (GetLastError() != ERROR_FILE_EXISTS) return;
    }
    if (!hTmp.Valid()) return;

    bool writeOk = WriteAllToHandle(hTmp.h, content.data(), content.size()) && FlushFileBuffers(hTmp.h);
    hTmp.Reset();

    if (writeOk)
    {
        if (!MoveFileExW(tmpPath.c_str(), idxPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            const auto &k = GetKernelApi();
            if (k.DeleteFileW) k.DeleteFileW(tmpPath.c_str());
        }
    }
    else
    {
        const auto &k = GetKernelApi();
        if (k.DeleteFileW) k.DeleteFileW(tmpPath.c_str());
    }
}

// ============================================================
// 系统崩溃转储配置检测与无破坏补齐（绝不设为 2 / 绝不写 AlwaysKeepMemoryDump）
// ============================================================
std::wstring ReadRegStringW(HKEY hKey, const wchar_t *name)
{
    DWORD type = 0;
    DWORD bytes = 0;
    if (RegQueryValueExW(hKey, name, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(wchar_t))
    {
        return L"";
    }
    std::wstring buf(bytes / sizeof(wchar_t) + 1, L'\0');
    DWORD bufBytes = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&buf[0]), &bufBytes) != ERROR_SUCCESS)
    {
        return L"";
    }
    buf.resize(wcsnlen(buf.c_str(), buf.size()));
    return buf;
}

bool ReadRegDwordW(HKEY hKey, const wchar_t *name, DWORD &outVal)
{
    DWORD type = 0;
    DWORD bytes = sizeof(DWORD);
    DWORD val = 0;
    if (RegQueryValueExW(hKey, name, nullptr, &type, reinterpret_cast<LPBYTE>(&val), &bytes) == ERROR_SUCCESS &&
        type == REG_DWORD && bytes == sizeof(DWORD))
    {
        outVal = val;
        return true;
    }
    return false;
}

void EnsureRegDwordIfMissingOrZero(HKEY hKey, bool canWrite, const wchar_t *name, DWORD desired)
{
    if (!canWrite) return;
    const auto &k = GetKernelApi();
    if (!k.RegSetValueExW) return;

    DWORD cur = 0;
    bool exists = ReadRegDwordW(hKey, name, cur);
    if (!exists || cur == 0)
    {
        k.RegSetValueExW(hKey, name, 0, REG_DWORD, reinterpret_cast<const BYTE *>(&desired), sizeof(DWORD));
    }
}

void EnsureRegExpandStrIfMissing(HKEY hKey, bool canWrite, const wchar_t *name, const std::wstring &desired)
{
    if (!canWrite) return;
    const auto &k = GetKernelApi();
    if (!k.RegSetValueExW) return;

    if (!ReadRegStringW(hKey, name).empty()) return;
    DWORD bytes = static_cast<DWORD>((desired.size() + 1) * sizeof(wchar_t));
    k.RegSetValueExW(hKey, name, 0, REG_EXPAND_SZ, reinterpret_cast<const BYTE *>(desired.c_str()), bytes);
}

std::vector<std::wstring> ParseMultiSzW(const std::vector<wchar_t> &buf)
{
    std::vector<std::wstring> items;
    size_t i = 0;
    while (i < buf.size() && buf[i] != L'\0')
    {
        size_t start = i;
        while (i < buf.size() && buf[i] != L'\0') ++i;
        if (i > start) items.emplace_back(&buf[start], i - start);
        if (i < buf.size()) ++i;
    }
    return items;
}

void EnsureSafeCrashDumpConfig(std::wstring &outDumpFile, std::wstring &outMinidumpDir)
{
    const std::wstring defaultDumpFile = ExpandEnvStringW(L"%SystemRoot%\\MEMORY.DMP");
    const std::wstring defaultMinidumpDir = ExpandEnvStringW(L"%SystemRoot%\\Minidump");
    outDumpFile = defaultDumpFile;
    outMinidumpDir = defaultMinidumpDir;

    const auto &k = GetKernelApi();
    if (k.RegOpenKeyExW)
    {
        // 1. HKLM\SYSTEM\CurrentControlSet\Control\CrashControl (带 KEY_WOW64_64KEY)
        HKEY hCrash = nullptr;
        bool canWriteCrash = false;
        LSTATUS st = k.RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\CrashControl",
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
            &hCrash);
        if (st == ERROR_SUCCESS)
        {
            canWriteCrash = true;
        }
        else
        {
            st = k.RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\CrashControl",
                0,
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                &hCrash);
        }

        if (st == ERROR_SUCCESS && hCrash)
        {
            // 仅当 CrashDumpEnabled 缺失或为 0 时设为 3 (Small Memory Dump)，绝不覆盖已有配置，严禁写 2 或 AlwaysKeepMemoryDump
            EnsureRegDwordIfMissingOrZero(hCrash, canWriteCrash, L"CrashDumpEnabled", 3);
            EnsureRegExpandStrIfMissing(hCrash, canWriteCrash, L"MinidumpDir", L"%SystemRoot%\\Minidump");
            EnsureRegDwordIfMissingOrZero(hCrash, canWriteCrash, L"MinidumpsCount", 50);
            EnsureRegDwordIfMissingOrZero(hCrash, canWriteCrash, L"LogEvent", 1);

            std::wstring regMini = ExpandEnvStringW(ReadRegStringW(hCrash, L"MinidumpDir"));
            if (!regMini.empty() && IsSafeLocalDirChainW(regMini))
            {
                outMinidumpDir = std::move(regMini);
            }
            std::wstring regDump = ExpandEnvStringW(ReadRegStringW(hCrash, L"DumpFile"));
            if (!regDump.empty() && IsSafeLocalPathW(regDump) && !IsPathReparsePointW(regDump))
            {
                outDumpFile = std::move(regDump);
            }
            RegCloseKey(hCrash);
        }

        // 2. HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management -> PagingFiles
        HKEY hMem = nullptr;
        bool canWriteMem = false;
        LSTATUS memSt = k.RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
            &hMem);
        if (memSt == ERROR_SUCCESS)
        {
            canWriteMem = true;
        }
        else
        {
            memSt = k.RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
                0,
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                &hMem);
        }

        if (memSt == ERROR_SUCCESS && hMem)
        {
            DWORD type = 0;
            DWORD bytes = 0;
            std::vector<std::wstring> entries;
            if (RegQueryValueExW(hMem, L"PagingFiles", nullptr, &type, nullptr, &bytes) == ERROR_SUCCESS &&
                type == REG_MULTI_SZ && bytes >= sizeof(wchar_t))
            {
                std::vector<wchar_t> buf(bytes / sizeof(wchar_t) + 2, L'\0');
                DWORD readBytes = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
                if (RegQueryValueExW(hMem, L"PagingFiles", nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &readBytes) == ERROR_SUCCESS)
                {
                    entries = ParseMultiSzW(buf);
                }
            }

            const wchar_t sysDrive = GetSystemDriveLetterW();
            const std::wstring sysPagePrefix = std::wstring(1, sysDrive) + L":\\pagefile.sys";
            const std::wstring sysPagePrefixLower = ToLowerWide(sysPagePrefix);
            bool hasValidSysPagefile = false;
            bool modifiedPaging = false;

            for (auto &entry : entries)
            {
                std::wstring lower = ToLowerWide(entry);
                if (lower.rfind(L"?:\\pagefile.sys", 0) == 0)
                {
                    hasValidSysPagefile = true;
                    break;
                }
                if (lower.rfind(L"?\\pagefile.sys", 0) == 0)
                {
                    // 修复历史遗留漏冒号非法项
                    entry = L"?:\\pagefile.sys";
                    modifiedPaging = true;
                    hasValidSysPagefile = true;
                    break;
                }
                if (lower.rfind(sysPagePrefixLower, 0) == 0)
                {
                    hasValidSysPagefile = true;
                    break;
                }
            }

            if (!hasValidSysPagefile)
            {
                if (entries.empty())
                {
                    entries.push_back(L"?:\\pagefile.sys");
                }
                else
                {
                    entries.push_back(sysPagePrefix + L" 0 0");
                }
                modifiedPaging = true;
            }

            if (modifiedPaging && canWriteMem && k.RegSetValueExW)
            {
                std::vector<wchar_t> outBuf;
                for (const auto &e : entries)
                {
                    outBuf.insert(outBuf.end(), e.begin(), e.end());
                    outBuf.push_back(L'\0');
                }
                outBuf.push_back(L'\0');
                DWORD outBytes = static_cast<DWORD>(outBuf.size() * sizeof(wchar_t));
                k.RegSetValueExW(hMem, L"PagingFiles", 0, REG_MULTI_SZ, reinterpret_cast<const BYTE *>(outBuf.data()), outBytes);
            }
            RegCloseKey(hMem);
        }
    }

    if (!outMinidumpDir.empty())
    {
        if (IsSafeLocalDirChainW(outMinidumpDir))
        {
            CreateDirectoryW(outMinidumpDir.c_str(), nullptr);
            if (IsPathReparsePointW(outMinidumpDir))
            {
                outMinidumpDir.clear();
            }
        }
        else
        {
            outMinidumpDir.clear();
        }
    }

    if (!outDumpFile.empty() && (!IsSafeLocalPathW(outDumpFile) || IsPathReparsePointW(outDumpFile)))
    {
        outDumpFile.clear();
    }
}

// ============================================================
// 单句柄流式 MD5 与零 OOM 单文件临时 ZIP 生成
// ============================================================
bool ComputeHandleMd5Streaming(
    HANDLE hFile,
    uint64_t expectedSize,
    const std::shared_ptr<WorkerState> &state,
    std::string &outMd5Hex,
    DWORD &outLastErr)
{
    outLastErr = ERROR_SUCCESS;
    const auto &bc = GetBCryptApi();
    if (!bc.ok) return false;

    LARGE_INTEGER zero = {};
    if (!SetFilePointerEx(hFile, zero, nullptr, FILE_BEGIN))
    {
        outLastErr = GetLastError();
        return false;
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    bool ok = false;
    if (BCRYPT_SUCCESS(bc.OpenAlgorithmProvider(&hAlg, BCRYPT_MD5_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(bc.CreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0)))
    {
        std::vector<uint8_t> buf(kIoChunkSize);
        uint64_t totalRead = 0;
        bool readOk = true;
        for (;;)
        {
            if (state->stop.load(std::memory_order_acquire))
            {
                readOk = false;
                break;
            }
            DWORD got = 0;
            if (!ReadFile(hFile, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr))
            {
                outLastErr = GetLastError();
                readOk = false;
                break;
            }
            if (got == 0) break;
            totalRead += got;
            if (totalRead > expectedSize)
            {
                readOk = false;
                break;
            }
            if (!BCRYPT_SUCCESS(bc.HashData(hHash, buf.data(), got, 0)))
            {
                readOk = false;
                break;
            }
        }

        uint8_t digest[16] = {};
        if (readOk && totalRead == expectedSize && BCRYPT_SUCCESS(bc.FinishHash(hHash, digest, sizeof(digest), 0)))
        {
            outMd5Hex = BytesToLowerHex(digest, sizeof(digest));
            ok = true;
        }
    }

    if (hHash) bc.DestroyHash(hHash);
    if (hAlg) bc.CloseAlgorithmProvider(hAlg, 0);
    return ok;
}

void WriteLe16(uint8_t *p, uint16_t v)
{
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

void WriteLe32(uint8_t *p, uint32_t v)
{
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

bool CreateUniqueTempZipFile(ScopedTempFile &outTempZip)
{
    static std::atomic<uint64_t> s_zipSeq{1};
    const auto &k = GetKernelApi();
    wchar_t tempDir[MAX_PATH] = {};
    DWORD len = k.GetTempPathW ? k.GetTempPathW(MAX_PATH, tempDir) : 0;
    if (len == 0 || len >= MAX_PATH) return false;
    std::wstring dir(tempDir, len);
    if (!dir.empty() && dir.back() != L'\\') dir.push_back(L'\\');
    if (!IsSafeLocalDirChainW(dir)) return false;

    outTempZip.Cleanup();
    const DWORD pid = GetCurrentProcessId();
    const DWORD tid = GetCurrentThreadId();
    for (int attempt = 0; attempt < 16; ++attempt)
    {
        uint64_t seq = s_zipSeq.fetch_add(1, std::memory_order_relaxed);
        std::wstring candidate = dir + L"hl_bsod_" + std::to_wstring(pid) + L"_" +
                                 std::to_wstring(tid) + L"_" + std::to_wstring(seq) + L".zip.tmp";
        HANDLE h = CreateFileW(
            candidate.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY,
            nullptr);
        if (h != INVALID_HANDLE_VALUE)
        {
            outTempZip.path = std::move(candidate);
            outTempZip.handle.Reset(h);
            return true;
        }
        if (GetLastError() != ERROR_FILE_EXISTS)
        {
            return false;
        }
    }
    return false;
}

// 从已打开的源 dump 句柄流式生成单文件 ZIP 临时文件（常驻内存 < 256KB，复验大小与 MD5 根除 TOCTOU）
bool BuildTempZipFromHandle(
    HANDLE hSrc,
    const FILETIME &ftLastWrite,
    uint64_t expectedOrigSize,
    const std::string &expectedMd5Hex,
    const std::string &entryNameUtf8,
    uint64_t maxCompressedBytes,
    const std::shared_ptr<WorkerState> &state,
    ScopedTempFile &outTempZip)
{
    if (expectedOrigSize == 0 || expectedOrigSize > static_cast<uint64_t>(kHardMaxSizeMb) * 1024ULL * 1024ULL)
    {
        return false;
    }
    if (entryNameUtf8.empty() || entryNameUtf8.size() > 65535)
    {
        return false;
    }

    const auto &bc = GetBCryptApi();
    if (!bc.ok) return false;

    if (!CreateUniqueTempZipFile(outTempZip))
    {
        return false;
    }

    LARGE_INTEGER zero = {};
    if (!SetFilePointerEx(hSrc, zero, nullptr, FILE_BEGIN))
    {
        outTempZip.Cleanup();
        return false;
    }

    WORD dosDate = 0x5821;
    WORD dosTime = 0;
    const auto &k = GetKernelApi();
    if (k.FileTimeToLocalFileTime && k.FileTimeToDosDateTime)
    {
        FILETIME ftLocal = {};
        if (k.FileTimeToLocalFileTime(&ftLastWrite, &ftLocal))
        {
            k.FileTimeToDosDateTime(&ftLocal, &dosDate, &dosTime);
        }
    }

    const uint16_t nameLen = static_cast<uint16_t>(entryNameUtf8.size());
    const uint16_t gpFlags = 0x0800; // UTF-8 filename，且不用 data descriptor（LFH 精确回填）

    uint8_t lfh[30] = {};
    if (!WriteAllToHandle(outTempZip.handle.h, lfh, sizeof(lfh)) ||
        !WriteAllToHandle(outTempZip.handle.h, entryNameUtf8.data(), nameLen))
    {
        outTempZip.Cleanup();
        return false;
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    z_stream zs = {};
    bool zInit = false;
    bool deflateOk = false;
    uint32_t crcVal = static_cast<uint32_t>(crc32(0L, Z_NULL, 0));
    uint64_t compSize64 = 0;
    uint64_t totalRead = 0;
    std::string actualMd5Hex;

    if (BCRYPT_SUCCESS(bc.OpenAlgorithmProvider(&hAlg, BCRYPT_MD5_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(bc.CreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0)) &&
        deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY) == Z_OK)
    {
        zInit = true;
        std::vector<uint8_t> inBuf(kIoChunkSize);
        std::vector<uint8_t> outBuf(kIoChunkSize);
        bool streamOk = true;
        bool reachedEof = false;

        while (!reachedEof)
        {
            if (state->stop.load(std::memory_order_acquire))
            {
                streamOk = false;
                break;
            }
            DWORD got = 0;
            if (!ReadFile(hSrc, inBuf.data(), static_cast<DWORD>(inBuf.size()), &got, nullptr))
            {
                streamOk = false;
                break;
            }
            if (got == 0)
            {
                reachedEof = true;
            }
            else
            {
                totalRead += got;
                if (totalRead > expectedOrigSize)
                {
                    streamOk = false;
                    break;
                }
                if (!BCRYPT_SUCCESS(bc.HashData(hHash, inBuf.data(), got, 0)))
                {
                    streamOk = false;
                    break;
                }
                crcVal = static_cast<uint32_t>(crc32(crcVal, inBuf.data(), got));
            }

            zs.next_in = inBuf.data();
            zs.avail_in = got;
            const int flush = reachedEof ? Z_FINISH : Z_NO_FLUSH;

            for (;;)
            {
                if (state->stop.load(std::memory_order_acquire))
                {
                    streamOk = false;
                    break;
                }
                zs.next_out = outBuf.data();
                zs.avail_out = static_cast<uInt>(outBuf.size());
                int zret = deflate(&zs, flush);
                if (zret == Z_STREAM_ERROR)
                {
                    streamOk = false;
                    break;
                }
                size_t have = outBuf.size() - zs.avail_out;
                if (have > 0)
                {
                    compSize64 += have;
                    if (compSize64 > maxCompressedBytes + 1024ULL * 1024ULL)
                    {
                        streamOk = false;
                        break;
                    }
                    if (!WriteAllToHandle(outTempZip.handle.h, outBuf.data(), have))
                    {
                        streamOk = false;
                        break;
                    }
                }
                if (reachedEof)
                {
                    if (zret == Z_STREAM_END) break;
                    if (zs.avail_out != 0)
                    {
                        streamOk = false;
                        break;
                    }
                }
                else if (zs.avail_in == 0 && zs.avail_out != 0)
                {
                    break;
                }
            }
            if (!streamOk) break;
        }

        uint8_t digest[16] = {};
        if (streamOk && totalRead == expectedOrigSize && BCRYPT_SUCCESS(bc.FinishHash(hHash, digest, sizeof(digest), 0)))
        {
            actualMd5Hex = BytesToLowerHex(digest, sizeof(digest));
            deflateOk = (actualMd5Hex == expectedMd5Hex);
        }
    }

    if (zInit) deflateEnd(&zs);
    if (hHash) bc.DestroyHash(hHash);
    if (hAlg) bc.CloseAlgorithmProvider(hAlg, 0);

    if (!deflateOk)
    {
        outTempZip.Cleanup();
        return false;
    }

    uint16_t method = 8; // Deflate
    // 若压缩后反而变大，同句柄流式回退为 Store (method = 0)
    if (compSize64 >= expectedOrigSize)
    {
        LARGE_INTEGER payloadOff = {};
        payloadOff.QuadPart = static_cast<LONGLONG>(30u + nameLen);
        if (!SetFilePointerEx(outTempZip.handle.h, payloadOff, nullptr, FILE_BEGIN) ||
            !SetEndOfFile(outTempZip.handle.h) ||
            !SetFilePointerEx(hSrc, zero, nullptr, FILE_BEGIN))
        {
            outTempZip.Cleanup();
            return false;
        }

        std::vector<uint8_t> copyBuf(kIoChunkSize);
        uint64_t copied = 0;
        uint32_t crcCheck = static_cast<uint32_t>(crc32(0L, Z_NULL, 0));
        for (;;)
        {
            if (state->stop.load(std::memory_order_acquire))
            {
                outTempZip.Cleanup();
                return false;
            }
            DWORD got = 0;
            if (!ReadFile(hSrc, copyBuf.data(), static_cast<DWORD>(copyBuf.size()), &got, nullptr))
            {
                outTempZip.Cleanup();
                return false;
            }
            if (got == 0) break;
            copied += got;
            if (copied > expectedOrigSize)
            {
                outTempZip.Cleanup();
                return false;
            }
            crcCheck = static_cast<uint32_t>(crc32(crcCheck, copyBuf.data(), got));
            if (!WriteAllToHandle(outTempZip.handle.h, copyBuf.data(), got))
            {
                outTempZip.Cleanup();
                return false;
            }
        }
        if (copied != expectedOrigSize || crcCheck != crcVal)
        {
            outTempZip.Cleanup();
            return false;
        }
        method = 0;
        compSize64 = expectedOrigSize;
    }

    if (compSize64 > maxCompressedBytes || compSize64 > 0xFFFFFFFFULL ||
        (30ULL + nameLen + compSize64) > 0xFFFFFFFFULL)
    {
        outTempZip.Cleanup();
        return false;
    }

    const uint32_t compSize = static_cast<uint32_t>(compSize64);
    const uint32_t uncompSize = static_cast<uint32_t>(expectedOrigSize);
    const uint32_t cdOffset = 30u + nameLen + compSize;
    const uint32_t cdSize = 46u + nameLen;

    // 写入 Central Directory Header
    uint8_t cdh[46] = {};
    WriteLe32(cdh + 0, 0x02014b50u);
    WriteLe16(cdh + 4, 20);
    WriteLe16(cdh + 6, 20);
    WriteLe16(cdh + 8, gpFlags);
    WriteLe16(cdh + 10, method);
    WriteLe16(cdh + 12, dosTime);
    WriteLe16(cdh + 14, dosDate);
    WriteLe32(cdh + 16, crcVal);
    WriteLe32(cdh + 20, compSize);
    WriteLe32(cdh + 24, uncompSize);
    WriteLe16(cdh + 28, nameLen);
    // 其余字段（extra/comment/disk/attr/lfh_offset）均为 0

    // 写入 End of Central Directory
    uint8_t eocd[22] = {};
    WriteLe32(eocd + 0, 0x06054b50u);
    WriteLe16(eocd + 8, 1);
    WriteLe16(eocd + 10, 1);
    WriteLe32(eocd + 12, cdSize);
    WriteLe32(eocd + 16, cdOffset);

    if (!WriteAllToHandle(outTempZip.handle.h, cdh, sizeof(cdh)) ||
        !WriteAllToHandle(outTempZip.handle.h, entryNameUtf8.data(), nameLen) ||
        !WriteAllToHandle(outTempZip.handle.h, eocd, sizeof(eocd)))
    {
        outTempZip.Cleanup();
        return false;
    }

    // 精确回填 Local File Header
    WriteLe32(lfh + 0, 0x04034b50u);
    WriteLe16(lfh + 4, 20);
    WriteLe16(lfh + 6, gpFlags);
    WriteLe16(lfh + 8, method);
    WriteLe16(lfh + 10, dosTime);
    WriteLe16(lfh + 12, dosDate);
    WriteLe32(lfh + 14, crcVal);
    WriteLe32(lfh + 18, compSize);
    WriteLe32(lfh + 22, uncompSize);
    WriteLe16(lfh + 26, nameLen);
    WriteLe16(lfh + 28, 0);

    if (!SetFilePointerEx(outTempZip.handle.h, zero, nullptr, FILE_BEGIN) ||
        !WriteAllToHandle(outTempZip.handle.h, lfh, sizeof(lfh)) ||
        !FlushFileBuffers(outTempZip.handle.h))
    {
        outTempZip.Cleanup();
        return false;
    }

    // 关闭写句柄，保留路径等待流式上传与 RAII 清理
    outTempZip.handle.Reset();
    return true;
}

// ============================================================
// WinHTTP 通用工具（动态调用、可毫秒级取消、低速与总超时控制）
// ============================================================
struct ParsedUrlW
{
    std::wstring host;
    std::wstring pathAndQuery;
    INTERNET_PORT port = 0;
    bool isHttps = false;
};

bool ParseUrlWinHttp(const std::string &urlUtf8, ParsedUrlW &out)
{
    const auto &http = GetWinHttpApi();
    if (!http.ok || urlUtf8.empty()) return false;

    std::wstring wUrl = Utf8ToWide(urlUtf8);
    if (wUrl.empty()) return false;

    URL_COMPONENTSW comp = {};
    comp.dwStructSize = sizeof(comp);
    std::vector<wchar_t> hostBuf(512, L'\0');
    std::vector<wchar_t> pathBuf(2048, L'\0');
    std::vector<wchar_t> extraBuf(2048, L'\0');
    comp.lpszHostName = hostBuf.data();
    comp.dwHostNameLength = static_cast<DWORD>(hostBuf.size());
    comp.lpszUrlPath = pathBuf.data();
    comp.dwUrlPathLength = static_cast<DWORD>(pathBuf.size());
    comp.lpszExtraInfo = extraBuf.data();
    comp.dwExtraInfoLength = static_cast<DWORD>(extraBuf.size());

    if (!http.CrackUrl(wUrl.c_str(), static_cast<DWORD>(wUrl.size()), 0, &comp))
    {
        return false;
    }
    if (comp.nScheme != INTERNET_SCHEME_HTTP && comp.nScheme != INTERNET_SCHEME_HTTPS)
    {
        return false;
    }
    out.isHttps = (comp.nScheme == INTERNET_SCHEME_HTTPS);
    out.port = (comp.nPort != 0) ? comp.nPort : (out.isHttps ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT);
    out.host.assign(comp.lpszHostName, comp.dwHostNameLength);
    out.pathAndQuery.assign(comp.lpszUrlPath, comp.dwUrlPathLength);
    if (comp.dwExtraInfoLength > 0)
    {
        out.pathAndQuery.append(comp.lpszExtraInfo, comp.dwExtraInfoLength);
    }
    if (out.pathAndQuery.empty()) out.pathAndQuery = L"/";
    return !out.host.empty();
}

bool ReadHttpResponseBody(
    HINTERNET hRequest,
    const std::shared_ptr<WorkerState> &state,
    DWORD &outHttpStatus,
    std::string &outBody)
{
    const auto &http = GetWinHttpApi();
    outHttpStatus = 0;
    outBody.clear();

    DWORD statusLen = sizeof(outHttpStatus);
    if (!http.QueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                           WINHTTP_HEADER_NAME_BY_INDEX, &outHttpStatus, &statusLen, WINHTTP_NO_HEADER_INDEX))
    {
        return false;
    }

    constexpr size_t kMaxRespBytes = 64 * 1024;
    std::vector<char> chunk(8192);
    for (;;)
    {
        if (state->stop.load(std::memory_order_acquire)) return false;
        DWORD avail = 0;
        if (!http.QueryDataAvailable(hRequest, &avail)) return false;
        if (avail == 0) break;

        DWORD toRead = (std::min<DWORD>)(avail, static_cast<DWORD>(chunk.size()));
        DWORD got = 0;
        if (!http.ReadData(hRequest, chunk.data(), toRead, &got)) return false;
        if (got == 0) break;
        if (outBody.size() + got <= kMaxRespBytes)
        {
            outBody.append(chunk.data(), got);
        }
    }
    return true;
}

bool HttpGetJsonStrict(
    const std::shared_ptr<WorkerState> &state,
    const std::string &url,
    DWORD &outStatus,
    std::string &outBody)
{
    const auto &http = GetWinHttpApi();
    if (!http.ok || state->stop.load(std::memory_order_acquire)) return false;

    ParsedUrlW parsed;
    if (!ParseUrlWinHttp(url, parsed)) return false;

    HINTERNET hSession = http.Open(L"HostLoader/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;
    http.SetTimeouts(hSession, 10000, 10000, 15000, 15000);

    HINTERNET hConnect = http.Connect(hSession, parsed.host.c_str(), parsed.port, 0);
    if (!hConnect)
    {
        http.CloseHandle(hSession);
        return false;
    }

    DWORD flags = parsed.isHttps ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest = http.OpenRequest(hConnect, L"GET", parsed.pathAndQuery.c_str(),
                                          nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest)
    {
        http.CloseHandle(hConnect);
        http.CloseHandle(hSession);
        return false;
    }

    if (parsed.isHttps)
    {
        DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                         SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                         SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                         SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        http.SetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
    }

    bool ok = false;
    if (state->RegisterRequest(hRequest))
    {
        if (http.SendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            http.ReceiveResponse(hRequest, nullptr))
        {
            ok = ReadHttpResponseBody(hRequest, state, outStatus, outBody);
        }
        state->CloseRegisteredRequest(hRequest);
    }
    else
    {
        http.CloseHandle(hRequest);
    }

    http.CloseHandle(hConnect);
    http.CloseHandle(hSession);
    return ok;
}

// 预检接口：严格校验 HTTP 2xx + code == 0 + 显式布尔 enabled
bool CheckExistsRemote(
    const std::shared_ptr<WorkerState> &state,
    const std::string &apiBase,
    const std::string &md5Hex,
    bool &outEnabled,
    bool &outExists,
    uint32_t &outMaxSizeMb)
{
    outEnabled = false;
    outExists = false;
    outMaxSizeMb = 0;

    std::string signedQuery;
    if (!BuildSignedSampleQuery(state, md5Hex, signedQuery)) return false;

    std::string url = apiBase + "/api/client/sample/exists?" + signedQuery;
    DWORD httpStatus = 0;
    std::string respBody;
    if (!HttpGetJsonStrict(state, url, httpStatus, respBody)) return false;
    if (httpStatus < 200 || httpStatus >= 300 || respBody.empty()) return false;

    auto j = nlohmann::json::parse(respBody, nullptr, false);
    if (j.is_discarded() || !j.is_object()) return false;
    if (!j.contains("code") || !j["code"].is_number_integer() || j["code"].get<int>() != 0)
    {
        return false;
    }

    const auto &node = (j.contains("data") && j["data"].is_object()) ? j["data"] : j;
    if (!node.contains("enabled") || !node["enabled"].is_boolean())
    {
        return false;
    }

    outEnabled = node["enabled"].get<bool>();
    outExists = node.contains("exists") && node["exists"].is_boolean() && node["exists"].get<bool>();
    outMaxSizeMb = (node.contains("max_size_mb") && node["max_size_mb"].is_number_unsigned())
                       ? node["max_size_mb"].get<uint32_t>()
                       : 0u;
    return true;
}

std::string SanitizeMultipartHeaderValue(const std::string &s)
{
    std::string out;
    out.reserve(s.size());
    for (char c : s)
    {
        if (c == '\r' || c == '\n' || c == '"' || c == '\0')
        {
            out.push_back('_');
        }
        else
        {
            out.push_back(c);
        }
    }
    return out;
}

// 流式分块上传临时 ZIP（64KB 读盘 -> WinHttpWriteData，低速 4096B/s 30s + 总超时 180s + 毫秒级取消）
bool UploadTempZipStreaming(
    const std::shared_ptr<WorkerState> &state,
    const std::string &apiBase,
    const std::string &md5Hex,
    const std::string &origFilenameUtf8,
    const std::string &origPathUtf8,
    uint64_t origSize,
    int64_t fileMtimeSec,
    const std::string &cardKey,
    const std::string &hwid,
    const std::string &appVersion,
    const std::wstring &tempZipPath)
{
    const auto &http = GetWinHttpApi();
    if (!http.ok || state->stop.load(std::memory_order_acquire)) return false;

    ScopedHandle hZip(CreateFileW(
        tempZipPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr));
    if (!hZip.Valid()) return false;

    LARGE_INTEGER liZipSize = {};
    if (!GetFileSizeEx(hZip.h, &liZipSize) || liZipSize.QuadPart <= 0)
    {
        return false;
    }
    const uint64_t zipSize = static_cast<uint64_t>(liZipSize.QuadPart);

    std::string signedQuery;
    if (!BuildSignedSampleQuery(state, md5Hex, signedQuery)) return false;

    std::string url = apiBase + "/api/client/sample/upload?" + signedQuery;
    ParsedUrlW parsed;
    if (!ParseUrlWinHttp(url, parsed)) return false;

    const std::string boundary = "----HostLoaderBsodBoundary" + GenerateNonceHex();
    std::string prefix;
    prefix.reserve(2048);

    auto appendTextPart = [&](const char *name, const std::string &value) {
        prefix.append("--").append(boundary).append("\r\n");
        prefix.append("Content-Disposition: form-data; name=\"").append(name).append("\"\r\n\r\n");
        prefix.append(value).append("\r\n");
    };

    appendTextPart("category", "bsod");
    appendTextPart("md5", md5Hex);
    appendTextPart("orig_filename", origFilenameUtf8);
    appendTextPart("orig_path", origPathUtf8);
    appendTextPart("orig_size", std::to_string(origSize));
    if (fileMtimeSec > 0)
    {
        appendTextPart("file_mtime", std::to_string(fileMtimeSec));
        appendTextPart("dump_created_at", std::to_string(fileMtimeSec));
    }
    const std::string osVer = GetWindowsOsVersionString();
    if (!osVer.empty()) appendTextPart("os_version", osVer);
    appendTextPart("hit_type", "bsod");
    appendTextPart("hit_rule", "bsod_dump");
    appendTextPart("hit_detail", "host_loader_bsod:" + origFilenameUtf8);
    if (!cardKey.empty())
    {
        // report-center bsod_dump_files 落库读取 username，同时附带 card_key 兼容
        appendTextPart("username", cardKey);
        appendTextPart("card_key", cardKey);
    }
    if (!hwid.empty()) appendTextPart("hwid", hwid);
    appendTextPart("app_version", !appVersion.empty() ? appVersion : std::string(HOST_LOADER_VERSION));

    const std::string safeZipName = SanitizeMultipartHeaderValue(origFilenameUtf8) + ".zip";
    prefix.append("--").append(boundary).append("\r\n");
    prefix.append("Content-Disposition: form-data; name=\"file\"; filename=\"").append(safeZipName).append("\"\r\n");
    prefix.append("Content-Type: application/zip\r\n\r\n");

    const std::string suffix = "\r\n--" + boundary + "--\r\n";
    const uint64_t totalLen64 = static_cast<uint64_t>(prefix.size()) + zipSize + static_cast<uint64_t>(suffix.size());
    if (totalLen64 > 0xFFFFFFFFULL) return false;

    HINTERNET hSession = http.Open(L"HostLoader/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;
    http.SetTimeouts(hSession, 10000, 10000, 30000, 30000);

    HINTERNET hConnect = http.Connect(hSession, parsed.host.c_str(), parsed.port, 0);
    if (!hConnect)
    {
        http.CloseHandle(hSession);
        return false;
    }

    DWORD flags = parsed.isHttps ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hRequest = http.OpenRequest(hConnect, L"POST", parsed.pathAndQuery.c_str(),
                                          nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hRequest)
    {
        http.CloseHandle(hConnect);
        http.CloseHandle(hSession);
        return false;
    }

    if (parsed.isHttps)
    {
        DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA |
                         SECURITY_FLAG_IGNORE_CERT_DATE_INVALID |
                         SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                         SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        http.SetOption(hRequest, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
    }

    std::wstring contentTypeHdr = L"Content-Type: multipart/form-data; boundary=" + Utf8ToWide(boundary) + L"\r\n";
    http.AddRequestHeaders(hRequest, contentTypeHdr.c_str(), static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);

    bool uploadSuccess = false;
    if (state->RegisterRequest(hRequest))
    {
        const ULONGLONG startTick = GetTickCount64();
        ULONGLONG windowStartTick = startTick;
        uint64_t windowBytes = 0;
        ULONGLONG lowSpeedStartTick = 0;

        auto writeChunkTracked = [&](const uint8_t *data, size_t len) -> bool {
            size_t sent = 0;
            while (sent < len)
            {
                if (state->stop.load(std::memory_order_acquire)) return false;
                ULONGLONG nowTick = GetTickCount64();
                if (nowTick - startTick > kUploadTimeoutMs) return false;

                DWORD toWrite = static_cast<DWORD>((std::min<size_t>)(len - sent, kIoChunkSize));
                DWORD written = 0;
                if (!http.WriteData(hRequest, data + sent, toWrite, &written) || written == 0)
                {
                    return false;
                }
                sent += written;
                windowBytes += written;

                nowTick = GetTickCount64();
                if (nowTick - startTick > kUploadTimeoutMs) return false;
                ULONGLONG elapsedWindow = nowTick - windowStartTick;
                if (elapsedWindow >= 1000ULL)
                {
                    uint64_t bps = (windowBytes * 1000ULL) / elapsedWindow;
                    if (bps < kLowSpeedLimitBps)
                    {
                        if (lowSpeedStartTick == 0)
                        {
                            lowSpeedStartTick = windowStartTick;
                        }
                        if (nowTick - lowSpeedStartTick >= kLowSpeedTimeMs)
                        {
                            return false;
                        }
                    }
                    else
                    {
                        lowSpeedStartTick = 0;
                    }
                    windowStartTick = nowTick;
                    windowBytes = 0;
                }
            }
            return true;
        };

        bool sentOk = http.SendRequest(
            hRequest,
            WINHTTP_NO_ADDITIONAL_HEADERS,
            0,
            WINHTTP_NO_REQUEST_DATA,
            0,
            static_cast<DWORD>(totalLen64),
            0) != FALSE;

        if (sentOk)
        {
            sentOk = writeChunkTracked(reinterpret_cast<const uint8_t *>(prefix.data()), prefix.size());
        }

        if (sentOk)
        {
            std::vector<uint8_t> buf(kIoChunkSize);
            uint64_t fileSent = 0;
            for (;;)
            {
                if (state->stop.load(std::memory_order_acquire))
                {
                    sentOk = false;
                    break;
                }
                DWORD got = 0;
                if (!ReadFile(hZip.h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr))
                {
                    sentOk = false;
                    break;
                }
                if (got == 0) break;
                if (!writeChunkTracked(buf.data(), got))
                {
                    sentOk = false;
                    break;
                }
                fileSent += got;
            }
            if (sentOk && fileSent != zipSize) sentOk = false;
        }

        if (sentOk)
        {
            sentOk = writeChunkTracked(reinterpret_cast<const uint8_t *>(suffix.data()), suffix.size());
        }

        // 大包传完后等待 key-server -> report-center(解压校验) -> file-vault 归档响应：
        // 按总上限剩余预算动态放宽接收超时（夹紧 [30000, 180000] ms），Shutdown 关闭句柄仍可毫秒级中断
        if (sentOk && !state->stop.load(std::memory_order_acquire))
        {
            ULONGLONG nowTick = GetTickCount64();
            ULONGLONG elapsed = (nowTick >= startTick) ? (nowTick - startTick) : 0ULL;
            if (elapsed >= kUploadTimeoutMs)
            {
                sentOk = false;
            }
            else
            {
                ULONGLONG remaining = kUploadTimeoutMs - elapsed;
                DWORD recvTimeoutMs = static_cast<DWORD>((std::max<ULONGLONG>)(30000ULL, (std::min<ULONGLONG>)(remaining, kUploadTimeoutMs)));
                http.SetOption(hRequest, WINHTTP_OPTION_RECEIVE_TIMEOUT, &recvTimeoutMs, sizeof(recvTimeoutMs));
            }
        }

        DWORD httpStatus = 0;
        std::string respBody;
        if (sentOk &&
            !state->stop.load(std::memory_order_acquire) &&
            http.ReceiveResponse(hRequest, nullptr) &&
            ReadHttpResponseBody(hRequest, state, httpStatus, respBody) &&
            httpStatus >= 200 && httpStatus < 300)
        {
            auto j = nlohmann::json::parse(respBody, nullptr, false);
            if (!j.is_discarded() && j.is_object() &&
                j.contains("code") && j["code"].is_number_integer() && j["code"].get<int>() == 0)
            {
                const auto &node = (j.contains("data") && j["data"].is_object()) ? j["data"] : j;
                bool uploaded = node.contains("uploaded") && node["uploaded"].is_boolean() && node["uploaded"].get<bool>();
                bool exists = node.contains("exists") && node["exists"].is_boolean() && node["exists"].get<bool>();
                uploadSuccess = (uploaded || exists);
            }
        }

        state->CloseRegisteredRequest(hRequest);
    }
    else
    {
        http.CloseHandle(hRequest);
    }

    http.CloseHandle(hConnect);
    http.CloseHandle(hSession);
    return uploadSuccess;
}

// ============================================================
// 宿主机蓝屏扫描与上传主流程
// ============================================================
struct DumpCandidate
{
    std::wstring wPath;
    int64_t mtimeSec = 0;
};

void InsertTopCandidate(std::vector<DumpCandidate> &top, DumpCandidate &&cand)
{
    const std::wstring candLower = ToLowerWide(cand.wPath);
    for (const auto &existing : top)
    {
        if (ToLowerWide(existing.wPath) == candLower) return;
    }
    if (top.size() < kMaxTopCandidates)
    {
        top.push_back(std::move(cand));
        return;
    }
    size_t minIdx = 0;
    for (size_t i = 1; i < top.size(); ++i)
    {
        if (top[i].mtimeSec < top[minIdx].mtimeSec) minIdx = i;
    }
    if (cand.mtimeSec > top[minIdx].mtimeSec)
    {
        top[minIdx] = std::move(cand);
    }
}

bool RunScanAndUpload(const std::shared_ptr<WorkerState> &state)
{
    std::string apiBase, cardKey, hwid, appVersion;
    {
        std::lock_guard<std::mutex> lk(state->ctxMutex);
        apiBase = state->apiBase;
        cardKey = state->cardKey;
        hwid = state->hwid;
        appVersion = state->appVersion;
    }
    if (apiBase.empty() || state->stop.load(std::memory_order_acquire))
    {
        return false;
    }

    // 1. 远端探针：确认服务端开关与大小上限（失败返回 false 允许退避重试）
    bool enabled = false;
    bool probeExists = false;
    uint32_t maxSizeMb = 0;
    if (!CheckExistsRemote(state, apiBase, "00000000000000000000000000000000", enabled, probeExists, maxSizeMb))
    {
        return false;
    }
    if (!enabled || state->stop.load(std::memory_order_acquire))
    {
        return !state->stop.load(std::memory_order_acquire);
    }

    // 2. 无破坏检查/补齐系统崩溃转储配置（仅未开启时设 Small Dump=3，绝不设 2 或 AlwaysKeepMemoryDump）
    std::wstring dumpFilePath;
    std::wstring minidumpDir;
    EnsureSafeCrashDumpConfig(dumpFilePath, minidumpDir);

    const uint32_t clampedMaxMb = (std::min<uint32_t>)(maxSizeMb > 0 ? maxSizeMb : kDefaultMaxSizeMb, kHardMaxSizeMb);
    const uint64_t effectiveMaxBytes = static_cast<uint64_t>(clampedMaxMb) * 1024ULL * 1024ULL;
    const int64_t nowSec = GetCurrentUnixSeconds();

    std::vector<DumpCandidate> topCandidates;
    topCandidates.reserve(kMaxTopCandidates);

    auto inspectCandidate = [&](const std::wstring &wPath) {
        if (wPath.empty() || !IsSafeLocalPathW(wPath)) return;
        WIN32_FILE_ATTRIBUTE_DATA fad = {};
        if (!GetFileAttributesExW(wPath.c_str(), GetFileExInfoStandard, &fad)) return;
        if ((fad.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) return;

        ULARGE_INTEGER sz = {};
        sz.LowPart = fad.nFileSizeLow;
        sz.HighPart = fad.nFileSizeHigh;
        if (sz.QuadPart == 0 || sz.QuadPart > effectiveMaxBytes) return;

        int64_t mtimeSec = FileTimeToUnixSeconds(fad.ftLastWriteTime);
        if (mtimeSec <= 0 || mtimeSec > nowSec) return;
        int64_t ageSec = nowSec - mtimeSec;
        if (ageSec < kDumpCooldownSeconds || ageSec > kDumpMaxAgeSeconds) return;

        InsertTopCandidate(topCandidates, DumpCandidate{wPath, mtimeSec});
    };

    // 3. 扫描 %SystemRoot%\Minidump\*.dmp（枚举最多 4096 项，Top-8 按 mtime 实时筛选）及 MEMORY.DMP
    inspectCandidate(dumpFilePath);

    if (!minidumpDir.empty() && !state->stop.load(std::memory_order_acquire))
    {
        std::wstring dirNorm = minidumpDir;
        if (dirNorm.back() != L'\\') dirNorm.push_back(L'\\');
        WIN32_FIND_DATAW fd = {};
        HANDLE hFind = FindFirstFileW((dirNorm + L"*.dmp").c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE)
        {
            size_t enumCount = 0;
            do
            {
                if (state->stop.load(std::memory_order_acquire)) break;
                if ((fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0)
                {
                    inspectCandidate(dirNorm + fd.cFileName);
                }
                ++enumCount;
            } while (enumCount < kMaxEnumFiles && FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
    }

    if (topCandidates.empty() || state->stop.load(std::memory_order_acquire))
    {
        return !state->stop.load(std::memory_order_acquire);
    }

    std::sort(topCandidates.begin(), topCandidates.end(), [](const DumpCandidate &a, const DumpCandidate &b) {
        return a.mtimeSec > b.mtimeSec;
    });

    // 4. 逐个单句柄流式处理候选 dump（绝不删除用户系统 .dmp）
    for (const auto &cand : topCandidates)
    {
        if (state->stop.load(std::memory_order_acquire)) return false;

        // 刷新可能新到达的卡密/HWID 上下文
        {
            std::lock_guard<std::mutex> lk(state->ctxMutex);
            if (!state->apiBase.empty()) apiBase = state->apiBase;
            if (!state->cardKey.empty()) cardKey = state->cardKey;
            if (!state->hwid.empty()) hwid = state->hwid;
            if (!state->appVersion.empty()) appVersion = state->appVersion;
        }

        // 从宽字符路径提取文件名转 UTF-8，绝不按多字节劈断 GBK 汉字
        size_t slash = cand.wPath.find_last_of(L"\\/");
        std::wstring fnameW = (slash == std::wstring::npos) ? cand.wPath : cand.wPath.substr(slash + 1);
        if (fnameW.empty() || fnameW == L"." || fnameW == L"..") continue;
        std::string origFilenameUtf8 = WideToUtf8(fnameW);
        std::string origPathUtf8 = WideToUtf8(cand.wPath);
        if (origFilenameUtf8.empty() || origPathUtf8.empty()) continue;

        // 单次打开文件句柄（带 FILE_FLAG_OPEN_REPARSE_POINT 消除 Check-Then-Open 符号链接竞态）
        ScopedHandle hSrc(CreateFileW(
            cand.wPath.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr));
        if (!hSrc.Valid()) continue;

        BY_HANDLE_FILE_INFORMATION bhfi = {};
        if (!GetFileInformationByHandle(hSrc.h, &bhfi)) continue;
        if ((bhfi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) continue;

        const uint64_t origSize = (static_cast<uint64_t>(bhfi.nFileSizeHigh) << 32) | bhfi.nFileSizeLow;
        if (origSize == 0 || origSize > effectiveMaxBytes) continue;

        const int64_t mtimeNowCheck = GetCurrentUnixSeconds();
        const int64_t mtimeSec = FileTimeToUnixSeconds(bhfi.ftLastWriteTime);
        if (mtimeSec <= 0 || mtimeSec > mtimeNowCheck || (mtimeNowCheck - mtimeSec) < kDumpCooldownSeconds)
        {
            continue;
        }

        // Pass 1：同句柄流式计算 MD5
        std::string md5Hex;
        DWORD md5Err = ERROR_SUCCESS;
        if (!ComputeHandleMd5Streaming(hSrc.h, origSize, state, md5Hex, md5Err))
        {
            continue;
        }

        // 层 1 + 层 2：宿主机本地去重索引命中直接跳过
        if (IsMd5Recorded(state, md5Hex))
        {
            continue;
        }

        // 远端单文件预检（严格校验 HTTP 2xx + code==0 + 显式布尔 enabled）
        bool itemEnabled = false;
        bool itemExists = false;
        uint32_t itemMaxMb = 0;
        if (!CheckExistsRemote(state, apiBase, md5Hex, itemEnabled, itemExists, itemMaxMb))
        {
            continue;
        }
        if (!itemEnabled)
        {
            return true;
        }
        if (itemExists)
        {
            RecordMd5Atomic(state, md5Hex);
            continue;
        }
        const uint32_t itemCapMb = (std::min<uint32_t>)(itemMaxMb > 0 ? itemMaxMb : clampedMaxMb, kHardMaxSizeMb);
        const uint64_t itemCapBytes = static_cast<uint64_t>(itemCapMb) * 1024ULL * 1024ULL;
        if (origSize > itemCapBytes)
        {
            continue;
        }

        // Pass 2：同一已打开句柄流式压缩至临时 ZIP（复验大小 + MD5，RAII 自动删临时 ZIP）
        ScopedTempFile tempZip;
        const uint64_t maxCompBytes = (std::min<uint64_t>)(itemCapBytes + 1024ULL * 1024ULL,
                                                           static_cast<uint64_t>(kHardMaxSizeMb) * 1024ULL * 1024ULL);
        if (!BuildTempZipFromHandle(hSrc.h, bhfi.ftLastWriteTime, origSize, md5Hex,
                                    origFilenameUtf8, maxCompBytes, state, tempZip))
        {
            continue;
        }
        hSrc.Reset();

        // 5. 流式分块上传临时 ZIP，仅 uploaded || exists 后原子落盘去重索引
        if (UploadTempZipStreaming(state, apiBase, md5Hex, origFilenameUtf8, origPathUtf8,
                                   origSize, mtimeSec, cardKey, hwid, appVersion, tempZip.path))
        {
            RecordMd5Atomic(state, md5Hex);
            DBG("[BsodCollector] Uploaded bsod dump: %s (md5=%s, origSize=%llu)",
                origFilenameUtf8.c_str(), md5Hex.c_str(), static_cast<unsigned long long>(origSize));
        }
    }

    return true;
}

DWORD WINAPI BsodWorkerThreadProc(LPVOID param)
{
    std::unique_ptr<std::shared_ptr<WorkerState>> holder(
        reinterpret_cast<std::shared_ptr<WorkerState> *>(param));
    std::shared_ptr<WorkerState> state = *holder;
    holder.reset();

    bool completed = false;
    try
    {
        completed = RunScanAndUpload(state);
    }
    catch (...)
    {
        completed = false;
    }

    if (completed && !state->stop.load(std::memory_order_acquire))
    {
        auto &ctrl = GetController();
        std::lock_guard<std::mutex> lk(ctrl.mu);
        ctrl.completedOnce = true;
    }
    return 0;
}
} // namespace

void BsodCollector::Start(const std::string &apiBase,
                          const std::string &cardKey,
                          const std::string &hwid,
                          const std::string &appVersion)
{
    std::string normApi = NormalizeApiBase(apiBase);
    if (normApi.empty()) return;

    auto &ctrl = GetController();
    std::lock_guard<std::mutex> lk(ctrl.mu);

    if (ctrl.stopping) return;

    // 回收已退出的旧工作线程句柄
    if (ctrl.hThread != nullptr)
    {
        if (WaitForSingleObject(ctrl.hThread, 0) == WAIT_OBJECT_0)
        {
            CloseHandle(ctrl.hThread);
            ctrl.hThread = nullptr;
            ctrl.activeState.reset();
        }
        else
        {
            // 已有工作线程在运行：仅刷新上下文，绝不并发拉起双线程
            if (ctrl.activeState)
            {
                std::lock_guard<std::mutex> ctxLk(ctrl.activeState->ctxMutex);
                ctrl.activeState->apiBase = normApi;
                if (!cardKey.empty()) ctrl.activeState->cardKey = cardKey;
                if (!hwid.empty()) ctrl.activeState->hwid = hwid;
                if (!appVersion.empty()) ctrl.activeState->appVersion = appVersion;
            }
            return;
        }
    }

    if (ctrl.completedOnce) return;

    const ULONGLONG nowTick = GetTickCount64();
    if (ctrl.lastAttemptTickMs != 0 && (nowTick - ctrl.lastAttemptTickMs) < kProbeRetryCooldownMs)
    {
        return;
    }
    ctrl.lastAttemptTickMs = nowTick;

    auto state = std::make_shared<WorkerState>();
    state->apiBase = std::move(normApi);
    state->cardKey = cardKey;
    state->hwid = hwid;
    state->appVersion = !appVersion.empty() ? appVersion : std::string(HOST_LOADER_VERSION);

    auto *arg = new std::shared_ptr<WorkerState>(state);
    HANDLE hThread = CreateThread(nullptr, 0, BsodWorkerThreadProc, arg, 0, nullptr);
    if (!hThread)
    {
        delete arg;
        return;
    }

    ctrl.activeState = std::move(state);
    ctrl.hThread = hThread;
}

void BsodCollector::Shutdown()
{
    auto &ctrl = GetController();
    std::lock_guard<std::mutex> shutdownLk(ctrl.shutdownMu);

    std::shared_ptr<WorkerState> state;
    HANDLE hThread = nullptr;
    {
        std::lock_guard<std::mutex> lk(ctrl.mu);
        ctrl.stopping = true;
        state = ctrl.activeState;
        hThread = ctrl.hThread;
    }

    if (state)
    {
        state->stop.store(true, std::memory_order_release);
        state->CancelActiveRequest();
    }

    if (hThread != nullptr)
    {
        DWORD waitRes = WaitForSingleObject(hThread, 3000);
        if (waitRes == WAIT_OBJECT_0)
        {
            std::lock_guard<std::mutex> lk(ctrl.mu);
            if (ctrl.hThread == hThread)
            {
                CloseHandle(ctrl.hThread);
                ctrl.hThread = nullptr;
                ctrl.activeState.reset();
                ctrl.stopping = false;
            }
        }
        // 若超时未退出：保留 hThread 且维持 stopping=true，绝不放飞后再拉起双工作线程
    }
    else
    {
        std::lock_guard<std::mutex> lk(ctrl.mu);
        ctrl.activeState.reset();
        ctrl.stopping = false;
    }
}
