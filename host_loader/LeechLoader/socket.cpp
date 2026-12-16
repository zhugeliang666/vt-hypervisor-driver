#include "common.h"
#include "protocol.h"
#include "BsodCollector.h"
using namespace std;
#include <chrono>
#include <random>

#include <SetupAPI.h>
#include <winusb.h>

bool CheckUsbDeviceMI05()
{
    HDEVINFO hDevInfo;
    SP_DEVINFO_DATA devInfoData;
    DWORD i;
    bool found = false;

    hDevInfo = SetupDiGetClassDevsW(NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT);
    if (hDevInfo == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    devInfoData.cbSize = sizeof(SP_DEVINFO_DATA);

    for (i = 0; SetupDiEnumDeviceInfo(hDevInfo, i, &devInfoData); i++)
    {
        DWORD dataType;
        WCHAR serviceBuffer[256];
        DWORD bufferSize;
        WCHAR classBuffer[256];
        HKEY hDeviceKey;
        WCHAR guidString[256];
        DWORD guidSize;
        BOOL foundGuid;
        GUID deviceGuid;
        HDEVINFO hGuidDevInfo;
        SP_DEVICE_INTERFACE_DATA interfaceData;
        DWORD k;

        bufferSize = sizeof(serviceBuffer);
        if (!SetupDiGetDeviceRegistryPropertyW(hDevInfo, &devInfoData, SPDRP_SERVICE, &dataType, (PBYTE)serviceBuffer, bufferSize, &bufferSize))
            continue;
        if (_wcsicmp(serviceBuffer, L"WINUSB") != 0 && _wcsicmp(serviceBuffer, L"winusb") != 0)
            continue;

        bufferSize = sizeof(classBuffer);
        if (SetupDiGetDeviceRegistryPropertyW(hDevInfo, &devInfoData, SPDRP_CLASS, &dataType, (PBYTE)classBuffer, bufferSize, &bufferSize))
        {
            if (_wcsicmp(classBuffer, L"Mouse") == 0 || _wcsicmp(classBuffer, L"Keyboard") == 0 || _wcsicmp(classBuffer, L"HIDClass") == 0)
                continue;
        }

        hDeviceKey = SetupDiOpenDevRegKey(hDevInfo, &devInfoData, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_READ);
        if (hDeviceKey == INVALID_HANDLE_VALUE)
            continue;

        foundGuid = FALSE;
        guidSize = sizeof(guidString);
        if (RegQueryValueExW(hDeviceKey, L"DeviceInterfaceGUID", NULL, NULL, (LPBYTE)guidString, &guidSize) == ERROR_SUCCESS)
            foundGuid = TRUE;
        else
        {
            guidSize = sizeof(guidString);
            if (RegQueryValueExW(hDeviceKey, L"DeviceInterfaceGUIDs", NULL, NULL, (LPBYTE)guidString, &guidSize) == ERROR_SUCCESS)
                foundGuid = TRUE;
        }
        RegCloseKey(hDeviceKey);
        if (!foundGuid)
            continue;

        for (k = 0; k < guidSize / sizeof(WCHAR) && k < 256; k++)
        {
            if (guidString[k] == L'\0')
                break;
        }

        if (CLSIDFromString(guidString, &deviceGuid) != S_OK)
            continue;

        hGuidDevInfo = SetupDiGetClassDevsW(&deviceGuid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (hGuidDevInfo == INVALID_HANDLE_VALUE)
            continue;

        interfaceData.cbSize = sizeof(SP_DEVICE_INTERFACE_DATA);
        if (SetupDiEnumDeviceInterfaces(hGuidDevInfo, NULL, &deviceGuid, 0, &interfaceData))
        {
            DWORD requiredLength = 0;
            SetupDiGetDeviceInterfaceDetailW(hGuidDevInfo, &interfaceData, NULL, 0, &requiredLength, NULL);
            if (requiredLength > 0)
            {
                PSP_DEVICE_INTERFACE_DETAIL_DATA_W pDetail = (PSP_DEVICE_INTERFACE_DETAIL_DATA_W)LocalAlloc(LMEM_FIXED, requiredLength);
                if (pDetail)
                {
                    pDetail->cbSize = sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W);
                    if (SetupDiGetDeviceInterfaceDetailW(hGuidDevInfo, &interfaceData, pDetail, requiredLength, NULL, NULL))
                    {
                        HANDLE hDevice = CreateFileW(pDetail->DevicePath, GENERIC_READ | GENERIC_WRITE, NULL, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
                        if (hDevice != INVALID_HANDLE_VALUE)
                        {
                            WINUSB_INTERFACE_HANDLE winUsbHandle;
                            if (WinUsb_Initialize(hDevice, &winUsbHandle))
                            {
                                USB_INTERFACE_DESCRIPTOR ifaceDescriptor;
                                if (WinUsb_QueryInterfaceSettings(winUsbHandle, 0, &ifaceDescriptor))
                                {
                                    BOOL hasBulkIn = FALSE;
                                    BOOL hasBulkOut = FALSE;
                                    for (UCHAR j = 0; j < ifaceDescriptor.bNumEndpoints; j++)
                                    {
                                        WINUSB_PIPE_INFORMATION pipeInfo;
                                        if (WinUsb_QueryPipe(winUsbHandle, 0, j, &pipeInfo))
                                        {
                                            if (pipeInfo.PipeType == UsbdPipeTypeBulk)
                                            {
                                                if (USB_ENDPOINT_DIRECTION_IN(pipeInfo.PipeId))
                                                    hasBulkIn = TRUE;
                                                else
                                                    hasBulkOut = TRUE;
                                            }
                                        }
                                    }
                                    if (hasBulkIn && hasBulkOut)
                                    {
                                        if (wcsstr(pDetail->DevicePath, L"mi_05") != NULL || wcsstr(pDetail->DevicePath, L"MI_05") != NULL)
                                        {
                                            found = true;
                                        }
                                    }
                                }
                                WinUsb_Free(winUsbHandle);
                            }
                            CloseHandle(hDevice);
                        }
                    }
                    LocalFree(pDetail);
                }
            }
        }
        SetupDiDestroyDeviceInfoList(hGuidDevInfo);
        if (found)
            break;
    }
    SetupDiDestroyDeviceInfoList(hDevInfo);
    return found;
}

#define DISCOVER_PORT 10000
#define AUTH_PORT 10004
#define DISCOVER_BUFFER_SIZE 1024

int FindUnusedPort(int startPort)
{
    // 1. 优先尝试真随机探测空闲端口
    uint32_t seed = 0;
    try
    {
        std::random_device rd;
        seed = rd() ^ static_cast<uint32_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count());
    }
    catch (...)
    {
        // 兜底：如果 random_device
        // 抛出异常（部分沙盒/精简系统无熵源），纯时间戳与随机数混淆作为种子
        seed = static_cast<uint32_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count()) ^ 0x5F3759DFu;
    }
    std::mt19937 gen(seed);
    std::uniform_int_distribution<> distrib(startPort, 65535);

    // 最大进行 500 次随机碰撞，保证效率与防重复
    for (int i = 0; i < 500; ++i)
    {
        int port = distrib(gen);
        SOCKET tempSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (tempSock == INVALID_SOCKET)
        {
            continue;
        }
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(port);

        if (::bind(tempSock, (sockaddr *)&addr, sizeof(addr)) != SOCKET_ERROR)
        {
            closesocket(tempSock);
            return port;
        }
        closesocket(tempSock);
    }

    // 2. 兜底方案：如果随机寻找失败，顺序遍历可用端口，保证可用性
    for (int port = startPort; port <= 65535; ++port)
    {
        SOCKET tempSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (tempSock == INVALID_SOCKET)
        {
            continue;
        }
        sockaddr_in addr = {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = INADDR_ANY;
        addr.sin_port = htons(port);

        if (::bind(tempSock, (sockaddr *)&addr, sizeof(addr)) != SOCKET_ERROR)
        {
            closesocket(tempSock);
            return port;
        }
        closesocket(tempSock);
    }
    return 0;
}

std::mutex gVarMutex;
bool blogged_packet, game_shellcode_packet, leech_shellcode_packet, game_inject_packet;

static std::string SafeFixedString(const char *buf, size_t cap)
{
    if (!buf || cap == 0)
        return {};
    return std::string(buf, strnlen(buf, cap));
}

struct SocketGuard
{
    SOCKET sock;
    explicit SocketGuard(SOCKET s) : sock(s) {}
    ~SocketGuard() { close(); }
    void close()
    {
        if (sock != INVALID_SOCKET)
        {
            closesocket(sock);
            sock = INVALID_SOCKET;
        }
    }
    SocketGuard(const SocketGuard &) = delete;
    SocketGuard &operator=(const SocketGuard &) = delete;
};

void handle_client(SOCKET clientSock, sockaddr_in clientAddr);
typedef bool(__stdcall *ConnectLeech)(std::string serverIP);
uint32_t CalcCRC32(const uint8_t *data, size_t len)
{
    static uint32_t table[256];
    static std::once_flag initFlag;

    std::call_once(initFlag, []() {
        for (uint32_t i = 0; i < 256; ++i)
        {
            uint32_t c = i;
            for (int j = 0; j < 8; ++j)
            {
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            table[i] = c;
        }
    });

    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i)
    {
        crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    }
    uint32_t ret = crc ^ 0xFFFFFFFFu;
    return ret;
}

bool RecvAll(SOCKET sock, uint8_t *buf, size_t totalBytes)
{
    DWORD timeout = 1000 * 60; // 10 秒
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
    size_t received = 0;
    while (received < totalBytes)
    {
        int ret = recv(sock, reinterpret_cast<char *>(buf + received), static_cast<int>(totalBytes - received), 0);

        if (ret <= 0)
        { // 连接关闭或错误
            return false;
        }
        received += static_cast<size_t>(ret);
    }
    return true;
}

bool discvoer_service()
{
    // 1. 初始化与 Socket 创建 (合并定义)
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
    {
        DBG("[UDP-Discovery] WSAStartup failed: %d", WSAGetLastError());
        return false;
    }
    char clientIP[INET_ADDRSTRLEN], buffer[DISCOVER_BUFFER_SIZE];

    SOCKET serverSocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (serverSocket == INVALID_SOCKET)
    {
        DBG("[UDP-Discovery] socket() failed: %d", WSAGetLastError());
        return false;
    }

    // 允许重用地址，防止服务重启时 bind 失败
    int opt = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    sockaddr_in serverAddr = {AF_INET, htons(DISCOVER_PORT)};
    serverAddr.sin_addr.s_addr = INADDR_ANY;

    // 2. 配置接收超时
    DWORD timeout = 2000;
    setsockopt(serverSocket, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
    ConsoleLog(L10N("device.waiting_discovery"), Log_Info);
    DBG("[UDP-Discovery] UDP discovery listening on port %d...", DISCOVER_PORT);

    if (::bind(serverSocket, (sockaddr *)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR)
    {
        ConsoleLog("Failed to bind UDP discovery port. Please check firewall permissions.", Log_Error);
        DBG("[UDP-Discovery] Failed to bind port %d, error: %d", DISCOVER_PORT, WSAGetLastError());
        goto _UDP_EXIT;
    }
    // 3. 发现循环
    while (true)
    {
        sockaddr_in clientAddr;
        int clientAddrLen = sizeof(clientAddr);
        int recvLen = recvfrom(serverSocket, buffer, DISCOVER_BUFFER_SIZE - 1, 0, (sockaddr *)&clientAddr, &clientAddrLen);

        if (recvLen > 0)
        {
            buffer[recvLen] = '\0';
            if (strcmp(buffer, "DISCOVER_REQUEST") == 0)
            {
                inet_ntop(AF_INET, &(clientAddr.sin_addr), clientIP, INET_ADDRSTRLEN);
                DBG("[UDP-Discovery] Received DISCOVER_REQUEST from %s:%d", clientIP, ntohs(clientAddr.sin_port));

                // 扫描本地端口，找一个 10000 以后的未使用端口
                int freePort = FindUnusedPort(10010);
                if (freePort == 0)
                {
                    ConsoleLog(L10N("device.scan_port_fail"), Log_Error);
                    DBG("[UDP-Discovery] Failed to find available port for client %s", clientIP);
                }
                std::string hostMacs = GetHostPhysicalMacAddresses();
                std::string dynKey;
                {
                    std::lock_guard<std::mutex> lock(gVarMutex);
                    dynKey = gVar.dynamic_key;
                    gVar.clientIP = std::string(clientIP);
                }
                std::string reply = "DISCOVER_RESPONSE|" + std::to_string(freePort) + "|" + dynKey;
                if (!hostMacs.empty())
                {
                    reply += "|" + hostMacs;
                }
                sendto(serverSocket, reply.c_str(), (int)strlen(reply.c_str()), 0, (sockaddr *)&clientAddr, clientAddrLen);

                std::string logMsg = L10N("device.secondary_prefix") + std::string(clientIP) + L10N("device.discovered_suffix");
                if (!hostMacs.empty())
                {
                    logMsg += " [MAC: " + hostMacs + "]";
                }
                ConsoleLog(logMsg, Log_Success);
                DBG("[UDP-Discovery] Assigned port %d, MAC(s): %s, responded to client %s", freePort, hostMacs.c_str(), clientIP);
                continue;
            }
        }
    }

_UDP_EXIT:
    if (serverSocket != INVALID_SOCKET)
        closesocket(serverSocket);
    return true;
}

bool SendAll(SOCKET sock, const uint8_t *buf, size_t totalBytes)
{
    DWORD timeout = 5000; // 5 秒
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout));
    size_t sent = 0;
    while (sent < totalBytes)
    {
        int ret = send(sock, reinterpret_cast<const char *>(buf + sent), static_cast<int>(totalBytes - sent), 0);

        if (ret <= 0)
        {
            DBG("[Socket] Send failed or socket closed, ret=%d, WSAGetLastError=%d", ret, WSAGetLastError());
            return false;
        }
        sent += static_cast<size_t>(ret);
    }
    return true;
}

SOCKET accept_with_timeout(SOCKET serverSock, struct sockaddr *addr, int *addrLen, int timeout_ms)
{
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(serverSock, &readfds);

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int ret = select(0, &readfds, NULL, NULL, &tv);

    if (ret == SOCKET_ERROR)
    {
        return INVALID_SOCKET;
    }

    if (ret == 0)
    {
        // 正常超时：在指定时间内没有任何连接请求
        return INVALID_SOCKET;
    }

    SOCKET clientSock = accept(serverSock, addr, addrLen);
    return clientSock;
}

bool tcp_server_create()
{
    // 1. 初始化状态与 Winsock (合并赋值减少换行)
    {
        std::lock_guard<std::mutex> lock(gVarMutex);
        blogged_packet = game_shellcode_packet = leech_shellcode_packet = false;
        game_inject_packet = false;

        if (gVar.dynamic_key.empty())
        {
            gVar.dynamic_key = GenerateRandomHexKey(32);
        }
    }

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0)
    {
        DBG("[TCP-Server] WSAStartup failed: %d", WSAGetLastError());
        return false;
    }

    // 2. 配置 TCP Socket
    DBG("[TCP-Server] Creating TCP server socket on port %d...", AUTH_PORT);
    SOCKET serverSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (serverSock == INVALID_SOCKET)
    {
        DBG("[TCP-Server] socket() failed: %d", WSAGetLastError());
        WSACleanup();
        return false;
    }

    // 设置地址重用，允许程序崩溃重启后立即绑定
    int opt = 1;
    setsockopt(serverSock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    sockaddr_in serverAddr = {AF_INET, htons(AUTH_PORT)};
    serverAddr.sin_addr.s_addr = INADDR_ANY;

    if (::bind(serverSock, (SOCKADDR *)&serverAddr, sizeof(serverAddr)) == SOCKET_ERROR)
    {
        ConsoleLog("Failed to bind TCP server port. Please check firewall configuration.", Log_Error);
        DBG("[TCP-Server] bind failed on port %d, error: %d", AUTH_PORT, WSAGetLastError());
        goto _SERVER_CLEANUP;
    }
    if (listen(serverSock, 5) == SOCKET_ERROR)
    {
        ConsoleLog("Failed to listen on TCP server port.", Log_Error);
        DBG("[TCP-Server] listen failed on port %d, error: %d", AUTH_PORT, WSAGetLastError());
        goto _SERVER_CLEANUP;
    }
    ConsoleLog(L10N("deploy.host_success"), Log_Success);
    DBG("[TCP-Server] Server successfully listening on port %d, ready for connections", AUTH_PORT);

    // 3. 启动后台 UDP 发现服务
    DBG("[TCP-Server] Spawning background UDP discovery thread...");
    std::thread(discvoer_service).detach();

    // 4. 主监听循环
    while (true)
    {
        sockaddr_in clientAddr;
        int addrLen = sizeof(clientAddr);

        SOCKET clientSock = accept_with_timeout(serverSock, (SOCKADDR *)&clientAddr, &addrLen, 5000);

        if (clientSock == INVALID_SOCKET)
        {
            Sleep(100);
            continue;
        }

        char clientIpStr[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &(clientAddr.sin_addr), clientIpStr, sizeof(clientIpStr));
        DBG("[TCP-Server] Accepted incoming connection from %s:%d, spawning worker thread", clientIpStr, ntohs(clientAddr.sin_port));

        // 为每个客户端开启独立处理线程
        std::thread(handle_client, clientSock, clientAddr).detach();
    }

_SERVER_CLEANUP:
    if (serverSock != INVALID_SOCKET)
        closesocket(serverSock);
    WSACleanup();
    bool ret = (serverSock != INVALID_SOCKET);
    return ret;
}

// 宿主端无痕自删除：等待进程退出释放句柄后，静默粉碎落盘二进制
static void ScheduleSelfDelete()
{
    wchar_t selfPath[MAX_PATH] = {0};
    if (GetModuleFileNameW(NULL, selfPath, MAX_PATH))
    {
        std::wstring cmd = L"cmd.exe /c ping 127.0.0.1 -n 2 >nul & del /f /q \"" + std::wstring(selfPath) + L"\"";
        STARTUPINFOW si = {sizeof(si)};
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi = {0};
        if (CreateProcessW(NULL, (LPWSTR)cmd.c_str(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }
}

/**
 * @brief 方案2纯二进制包加密发送函数 (统一外层加密封包)
 */
bool SendBinaryPacket(SOCKET clientSock, const void *data, size_t size, const std::string &dynamicKey)
{
    try
    {
        // 直接使用 AES-256-GCM 原始字节流加密，免除多余 Hex 翻倍
        const uint8_t *pBytes = reinterpret_cast<const uint8_t *>(data);
        std::vector<uint8_t> plain(pBytes, pBytes + size);
        std::vector<uint8_t> sendBody = EncryptDataRaw(plain, dynamicKey);
        if (sendBody.empty())
        {
            ConsoleLog(L10N("transfer.content_failed"), Log_Error);
            return false;
        }

        // 2. 构造外层协议头
        PacketHeader header{};
        header.magic = PACKET_MAGIC;
        header.version = PACKET_VERSION;
        header.flags = FLAG_ENCRYPT;
        header.bodySize = static_cast<uint32_t>(sendBody.size());
        header.crc32 = CalcCRC32(sendBody.data(), sendBody.size());

        // 3. 发送协议头与加密正文
        if (!SendAll(clientSock, reinterpret_cast<const uint8_t *>(&header), sizeof(header)))
        {
            ConsoleLog(L10N("transfer.header_failed"), Log_Error);
            return false;
        }
        if (!SendAll(clientSock, sendBody.data(), sendBody.size()))
        {
            ConsoleLog(L10N("transfer.content_failed"), Log_Error);
            return false;
        }
        return true;
    }
    catch (...)
    {
        ConsoleLog(L10N("transfer.unknown_exception"), Log_Error);
        return false;
    }
}

/**
 * @brief 方案2发送标准二进制通用应答帧 (HSTV_COMMON_ACK)
 */
bool SendBinaryAck(SOCKET clientSock, uint16_t cmd, uint32_t status, const char *reason = nullptr, uint32_t extraValue = 0)
{
    HSTV_COMMON_ACK ack{};
    ack.Magic = HSTV_FRAME_MAGIC;
    ack.Cmd = cmd;
    ack.Status = status;
    ack.ExtraValue = extraValue;
    if (reason && reason[0] != '\0')
    {
        strncpy_s(ack.Reason, reason, _TRUNCATE);
    }
    else
    {
        strncpy_s(ack.Reason, status == 0 ? "success" : "error", _TRUNCATE);
    }
    std::string dynKey;
    {
        std::lock_guard<std::mutex> lock(gVarMutex);
        dynKey = gVar.dynamic_key;
    }
    bool ret = SendBinaryPacket(clientSock, &ack, sizeof(ack), dynKey);
    return ret;
}

/**
 * @brief 方案2纯二进制命令帧分发处理中心 (彻底抹除明文伪 XML 标签字符串)
 */
static __declspec(noinline) bool HandleBinaryCommand(SocketGuard &sockGuard, sockaddr_in clientAddr, const uint8_t *data, size_t size)
{
    SOCKET clientSock = sockGuard.sock;
    VMProtectBeginUltra("HandleBinaryCommand");
    if (!data || size < sizeof(HSTV_HEADER))
    {
        DBG("[Protocol] HandleBinaryCommand error: buffer is null or size too small (%zu < %zu)", size, sizeof(HSTV_HEADER));
        VMProtectEnd();
        return false;
    }

    const auto *hdr = reinterpret_cast<const HSTV_HEADER *>(data);
    if (hdr->Magic != HSTV_FRAME_MAGIC)
    {
        DBG("[Protocol] HandleBinaryCommand error: Magic mismatch! Expected: 0x%08X ('HSTV'), Got: 0x%08X, Cmd: 0x%04X, Size: %zu", HSTV_FRAME_MAGIC, hdr->Magic, hdr->Cmd, size);
        VMProtectEnd();
        return false;
    }

    switch (hdr->Cmd)
    {
    case HSTV_CMD_LOGIN_REQ:
    {
        if (size < sizeof(HSTV_LOGIN_REQ))
        {
            ConsoleLog(L10N("auth.data_error"), Log_Error);
            SendBinaryAck(clientSock, HSTV_CMD_LOGIN_ACK, 1, "auth.data_error");
            VMProtectEnd();
            return true;
        }
        const auto *req = reinterpret_cast<const HSTV_LOGIN_REQ *>(data);
        std::string cardKey = SafeFixedString(req->CardKey, sizeof(req->CardKey));
        std::string hwid = SafeFixedString(req->Hwid, sizeof(req->Hwid));
        std::string brandVer = SafeFixedString(req->BrandVersion, sizeof(req->BrandVersion));
        std::string selGame = SafeFixedString(req->SelectedGame, sizeof(req->SelectedGame));
        std::string cliVer = SafeFixedString(req->ClientVersion, sizeof(req->ClientVersion));
        std::string loginUrl = SafeFixedString(req->LoginUrl, sizeof(req->LoginUrl));

        int connMode = 1;
        std::string bsodApiBase, bsodCardKey, bsodHwid, bsodAppVer;
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            gVar.slogin_data.card_key = cardKey;
            gVar.slogin_data.client_signature = hwid;
            gVar.brand_version = brandVer;
            gVar.selected_game = selGame;
            gVar.client_version = cliVer;
            gVar.curAppVersion = cliVer;
            gVar.connection_port = std::to_string(req->ConnectPort);

            if (req->ConnectMode > 0)
            {
                gVar.connection_mode = req->ConnectMode;
            }
            if (req->DriverMode > 0)
            {
                gVar.driver_mode = req->DriverMode;
            }
            if (!loginUrl.empty())
            {
                Environment::Current.login_url = loginUrl;
                gVar.login_url = loginUrl;
            }
            connMode = gVar.connection_mode;

            bsodApiBase = !Environment::Current.login_url.empty() ? Environment::Current.login_url : gVar.login_url;
            bsodCardKey = gVar.slogin_data.card_key;
            bsodHwid = gVar.slogin_data.client_signature;
            bsodAppVer = !gVar.client_version.empty() ? gVar.client_version : std::string(HOST_LOADER_VERSION);
        }

        // 收到有效 API 地址后：异步补发启动早期暂存异常告警 + 启动宿主机 BSOD Minidump 扫描上报
        if (!bsodApiBase.empty())
        {
            Reporter::FlushPending();
            BsodCollector::Start(bsodApiBase, bsodCardKey, bsodHwid, bsodAppVer);
        }

        std::string mode_str = "Unknown";
        if (connMode == 1)
            mode_str = "DMA";
        else if (connMode == 2)
            mode_str = "TCP";
        else if (connMode == 3)
            mode_str = "UDP";
        else if (connMode == 4)
            mode_str = "USB";
        else if (connMode == 5)
            mode_str = "ETH";
        ConsoleLog("Connection Mode: [" + mode_str + "]", Log_Info);

        DBG("[LoginReq] CardKey: %s, Hwid: %s, Brand: %s, Game: %s, ClientVer: %s, Port: %u, ConnMode: %u, DrvMode: %u, LoginUrl: %s",
            cardKey.c_str(), hwid.c_str(), brandVer.c_str(), selGame.c_str(), cliVer.c_str(), req->ConnectPort, req->ConnectMode, req->DriverMode,
            loginUrl.c_str());

        if (req->ConnectPort == 0)
        {
            ConsoleLog(L10N("auth.connect_mode_fail"), Log_Error);
            SendBinaryAck(clientSock, HSTV_CMD_LOGIN_ACK, 1, "auth.connect_mode_fail");
            VMProtectEnd();
            return true;
        }
        if (connMode == 4)
        {
            if (!CheckUsbDeviceMI05())
            {
                ConsoleLog(L10N("auth.usb_discover_fail"), Log_Error);
                SendBinaryAck(clientSock, HSTV_CMD_LOGIN_ACK, 1, "auth.usb_discover_fail");
                Reporter::Report("ProcessLoginReq", 0xC000009D, "USB连接模式未发现指定USB设备 (CheckUsbDeviceMI05 failed)");
                VMProtectEnd();
                return true;
            }
        }
        ConsoleLog(L10N("auth.deployed_success"), Log_Success);
        SendBinaryAck(clientSock, HSTV_CMD_LOGIN_ACK, 0, "success");
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            blogged_packet = true;
        }
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_CLOSE_LOADER_REQ:
    {
        ConsoleLog(L10N("system.preparing_close"), Log_Success);
        SendBinaryAck(clientSock, HSTV_CMD_CLOSE_LOADER_ACK, 0, "success");
        BsodCollector::Shutdown();
        Sleep(2000);
        TerminateProcess(GetCurrentProcess(), 0);
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_MANUAL_CONNECT_REQ:
    {
        char clientIp[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &clientAddr.sin_addr, clientIp, sizeof(clientIp));
        std::string hostMacs = GetHostPhysicalMacAddresses();
        std::string firstMac;
        if (!hostMacs.empty())
        {
            size_t commaPos = hostMacs.find(',');
            firstMac = (commaPos == std::string::npos) ? hostMacs : hostMacs.substr(0, commaPos);
        }
        std::string reply;
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            gVar.clientIP = std::string(clientIp);
            reply = gVar.dynamic_key;
        }
        if (!firstMac.empty())
        {
            reply += "|" + firstMac;
        }
        SendBinaryAck(clientSock, HSTV_CMD_MANUAL_CONNECT_ACK, 0, reply.c_str());
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_SHELLCODE_DATA_REQ:
    {
        if (size < sizeof(HSTV_CMD_SHELLCODE_REQ))
        {
            SendBinaryAck(clientSock, HSTV_CMD_SHELLCODE_DATA_ACK, 1, "data too small");
            VMProtectEnd();
            return true;
        }
        const auto *scReq = reinterpret_cast<const HSTV_CMD_SHELLCODE_REQ *>(data);
        const uint8_t *payload = data + sizeof(HSTV_CMD_SHELLCODE_REQ);
        size_t payloadSize = size - sizeof(HSTV_CMD_SHELLCODE_REQ);
        uint64_t totalScSize = static_cast<uint64_t>(scReq->CodeSize) + static_cast<uint64_t>(scReq->ExtraSize);
        if (static_cast<uint64_t>(payloadSize) < totalScSize)
        {
            SendBinaryAck(clientSock, HSTV_CMD_SHELLCODE_DATA_ACK, 1, "payload truncated");
            VMProtectEnd();
            return true;
        }

        std::string hexData = BytesToHex_char(payload, scReq->CodeSize);
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            if (scReq->ShellcodeType == 1) // Game
            {
                gVar.game_shellcode_hex = hexData;
                if (scReq->ExtraSize > 0)
                {
                    gVar.shellcode_extra_data = std::string(reinterpret_cast<const char *>(payload + scReq->CodeSize), scReq->ExtraSize);
                }
                game_shellcode_packet = true;
            }
            else if (scReq->ShellcodeType == 2) // Leech
            {
                gVar.leech_shellcode_hex = hexData;
            }
            else if (scReq->ShellcodeType == 3) // LeechDriver
            {
                gVar.leech_driver_shellcode_hex = hexData;
                leech_shellcode_packet = true;
            }
        }
        if (scReq->ShellcodeType == 1)
            ConsoleLog(L10N("deploy.program_data"), Log_Success);
        else if (scReq->ShellcodeType == 2)
            ConsoleLog(L10N("deploy.dual_data1"), Log_Success);
        else if (scReq->ShellcodeType == 3)
            ConsoleLog(L10N("deploy.dual_data2"), Log_Success);

        SendBinaryAck(clientSock, HSTV_CMD_SHELLCODE_DATA_ACK, 0, "success");
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_INJECT_GAME_REQ:
    {
        ConsoleLog(L10N("game.injection_success"), Log_Success);
        SendBinaryAck(clientSock, HSTV_CMD_INJECT_GAME_ACK, 0, "success");
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_LEECHAGENT_PING_REQ:
    {
        SendBinaryAck(clientSock, HSTV_CMD_LEECHAGENT_PING_ACK, 0, "success");
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_LEECHAGENT_CLOSE_REQ:
    {
        SendBinaryAck(clientSock, HSTV_CMD_LEECHAGENT_CLOSE_ACK, 0, "success");
        BsodCollector::Shutdown();
        Sleep(1000);
        TerminateProcess(GetCurrentProcess(), 0);
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_HEARTBEAT_REQ:
    {
        SendBinaryAck(clientSock, HSTV_CMD_HEARTBEAT_ACK, 0, "success");
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_DECRYPT_DLL_CHECK_REQ:
    {
        SendBinaryAck(clientSock, HSTV_CMD_DECRYPT_DLL_CHECK_ACK, 0, "success");
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_DRIVER_DATA_REQ:
    {
        char clientIpStr[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &clientAddr.sin_addr, clientIpStr, sizeof(clientIpStr));
        bool logged = false;
        std::string expectedIp;
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            logged = blogged_packet;
            expectedIp = gVar.clientIP;
        }
        if (!logged || (!expectedIp.empty() && expectedIp != clientIpStr))
        {
            ConsoleLog(L10N("auth.data_error"), Log_Error);
            SendBinaryAck(clientSock, HSTV_CMD_DRIVER_DATA_ACK, 1, "auth.unauthorized");
            VMProtectEnd();
            return true;
        }
        if (size < sizeof(HSTV_DRIVER_DATA_REQ))
        {
            SendBinaryAck(clientSock, HSTV_CMD_DRIVER_DATA_ACK, 1, "auth.data_error");
            VMProtectEnd();
            return true;
        }
        const auto *req = reinterpret_cast<const HSTV_DRIVER_DATA_REQ *>(data);
        constexpr uint32_t kMaxDriverBytes = 32u * 1024u * 1024u;
        if (req->LeechCoreSize > kMaxDriverBytes || req->WhiteDriverSize > kMaxDriverBytes)
        {
            SendBinaryAck(clientSock, HSTV_CMD_DRIVER_DATA_ACK, 1, "auth.size_exceeded");
            VMProtectEnd();
            return true;
        }
        uint64_t totalNeeded = static_cast<uint64_t>(sizeof(HSTV_DRIVER_DATA_REQ)) +
                               static_cast<uint64_t>(req->LeechCoreSize) +
                               static_cast<uint64_t>(req->WhiteDriverSize);
        if (static_cast<uint64_t>(size) < totalNeeded)
        {
            SendBinaryAck(clientSock, HSTV_CMD_DRIVER_DATA_ACK, 1, "auth.payload_truncated");
            VMProtectEnd();
            return true;
        }

        const uint8_t *leechPtr = data + sizeof(HSTV_DRIVER_DATA_REQ);
        const uint8_t *whitePtr = leechPtr + req->LeechCoreSize;

        // 强制校验 PayloadCRC32（移除 != 0 跳过漏洞）
        uint32_t calcCrc = 0;
        if (req->LeechCoreSize > 0)
            calcCrc ^= CalcCRC32(leechPtr, req->LeechCoreSize);
        if (req->WhiteDriverSize > 0)
            calcCrc ^= CalcCRC32(whitePtr, req->WhiteDriverSize);
        if (calcCrc != req->PayloadCRC32)
        {
            ConsoleLog(L10N("auth.data_error2"), Log_Error);
            SendBinaryAck(clientSock, HSTV_CMD_DRIVER_DATA_ACK, 1, "auth.data_error2");
            Reporter::Report("ProcessDriverData", 0xC000000D, "双机驱动数据包 CRC32 校验失败 (auth.data_error2)");
            VMProtectEnd();
            return true;
        }

        std::string leechHex = (req->LeechCoreSize > 0) ? BytesToHex_char(leechPtr, req->LeechCoreSize) : std::string();
        std::string whiteHex = (req->WhiteDriverSize > 0) ? BytesToHex_char(whitePtr, req->WhiteDriverSize) : std::string();
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            if (!leechHex.empty())
            {
                gVar.leech_shellcode_hex = std::move(leechHex);
            }
            if (!whiteHex.empty())
            {
                gVar.leech_driver_shellcode_hex = std::move(whiteHex);
            }
            else if (req->DriverMode == 1)
            {
                SecureWipeContainer(gVar.leech_driver_shellcode_hex);
            }
            gVar.driver_mode = req->DriverMode;
            gVar.connection_mode = req->ConnectMode;
        }

        ConsoleLog(L10N("deploy.dual_data1"), Log_Success);
        SendBinaryAck(clientSock, HSTV_CMD_DRIVER_DATA_ACK, 0, "success");
        VMProtectEnd();
        return true;
    }
    case HSTV_CMD_DRIVER_START_REQ:
    {
        char clientIpStr[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &clientAddr.sin_addr, clientIpStr, sizeof(clientIpStr));
        bool logged = false;
        std::string expectedIp;
        std::string dynKey;
        bool hasLeechData = false;
        std::string connPortStr;
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            logged = blogged_packet;
            expectedIp = gVar.clientIP;
            dynKey = gVar.dynamic_key;
            hasLeechData = !gVar.leech_shellcode_hex.empty();
            connPortStr = gVar.connection_port;
        }

        auto sendStartAck = [&](const HSTV_CMD_DRIVER_INIT_ACK &ack) {
            SendBinaryPacket(clientSock, &ack, sizeof(ack), dynKey);
        };

        if (!logged || (!expectedIp.empty() && expectedIp != clientIpStr) || size < sizeof(HSTV_DRIVER_START_REQ) || !hasLeechData)
        {
            ConsoleLog(L10N("auth.data_error"), Log_Error);
            HSTV_CMD_DRIVER_INIT_ACK errAck{};
            errAck.Magic = HSTV_FRAME_MAGIC;
            errAck.Cmd = HSTV_CMD_DRIVER_START_ACK;
            errAck.StatusCode = logged ? 0xC000000D : 0xC0000022;
            sendStartAck(errAck);
            VMProtectEnd();
            return true;
        }

        const auto *req = reinterpret_cast<const HSTV_DRIVER_START_REQ *>(data);
        std::string loginUrl = SafeFixedString(req->LoginUrl, sizeof(req->LoginUrl));
        std::string cardKey = SafeFixedString(req->CardKey, sizeof(req->CardKey));
        DRV_LEASE_TICKET_DATA leaseTicket = req->LeaseTicket;

        std::string bsodApiBase, bsodCardKey, bsodHwid, bsodAppVer;
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            gVar.driver_mode = req->DriverMode;
            gVar.connection_mode = req->ConnectMode;
            if (!loginUrl.empty())
            {
                Environment::Current.login_url = loginUrl;
                gVar.login_url = loginUrl;
            }
            if (!cardKey.empty())
            {
                gVar.slogin_data.card_key = cardKey;
            }
            gVar.lease_ticket = leaseTicket;
            gVar.has_lease_ticket = (leaseTicket.Magic == DRV_LEASE_MAGIC);
            connPortStr = gVar.connection_port;
            bsodApiBase = !Environment::Current.login_url.empty() ? Environment::Current.login_url : gVar.login_url;
            bsodCardKey = gVar.slogin_data.card_key;
            bsodHwid = gVar.slogin_data.client_signature;
            bsodAppVer = !gVar.client_version.empty() ? gVar.client_version : std::string(HOST_LOADER_VERSION);
        }
        DBG("[DriverStart] Starting deployment with DriverMode=%u, ConnectMode=%u, LoginUrl=%s, CardKey=%.16s...",
            req->DriverMode, req->ConnectMode, loginUrl.c_str(), bsodCardKey.c_str());

        if (!bsodApiBase.empty())
        {
            Reporter::FlushPending();
            BsodCollector::Start(bsodApiBase, bsodCardKey, bsodHwid, bsodAppVer);
        }

        uint16_t targetPort = 0;
        try
        {
            targetPort = static_cast<uint16_t>(connPortStr.empty() ? 0 : std::stoi(connPortStr));
        }
        catch (...)
        {
            targetPort = 0;
        }

        std::string failReason;
        bool success = DeployKernelDriver(failReason, req->ConnectMode, req->DriverMode, targetPort, req->SessionToken);

        uint16_t activePort = 0;
        if (success && req->DriverMode == 1)
        {
            DBG("[DriverStart] Activating transport via IOCTL on \\\\.\\MsNetEndpoint with targetPort=%u...", targetPort);
            const DRV_LEASE_TICKET_DATA *pLease = (leaseTicket.Magic == DRV_LEASE_MAGIC) ? &leaseTicket : nullptr;
            success = VerifyAndActivateDriver(failReason, req->ConnectMode, targetPort, req->SessionToken, activePort, pLease);
            if (success && activePort > 0)
            {
                std::lock_guard<std::mutex> lock(gVarMutex);
                gVar.connection_port = std::to_string(activePort);
                connPortStr = gVar.connection_port;
                DBG("[DriverStart] Transport activated, bound to port: %u", activePort);
            }
        }
        else if (success && req->DriverMode == 2)
        {
            activePort = targetPort;
            {
                std::lock_guard<std::mutex> lock(gVarMutex);
                gVar.connection_port = std::to_string(activePort);
                connPortStr = gVar.connection_port;
            }
            DBG("[DriverStart] Mode 2: Core driver active and listening on port: %u", activePort);
        }

        HSTV_CMD_DRIVER_INIT_ACK ack{};
        ack.Magic = HSTV_FRAME_MAGIC;
        ack.Cmd = HSTV_CMD_DRIVER_START_ACK;
        ack.StatusCode = success ? 0 : 0xC0000001;
        ack.ConnectMode = req->ConnectMode;
        try
        {
            ack.BoundDataPort = static_cast<uint16_t>(connPortStr.empty() ? 0 : std::stoi(connPortStr));
        }
        catch (...)
        {
            ack.BoundDataPort = 0;
        }
        ack.WipedInitBytes = 0x1000;

        sendStartAck(ack);

        if (!success)
        {
            ConsoleLog(L10N("deploy.failed"), Log_Error);
            DBG("[-] [DriverStart] Driver deployment failed (StatusCode=0x%08X). Preserving host_loader (no exit, no self-deletion).", ack.StatusCode);

            uint32_t reportStatus = ack.StatusCode;
            std::string reasonChinese = Reporter::FormatFailReason(failReason, reportStatus);
            std::string modeStr = (req->DriverMode == 1) ? "模式1 (标准内核服务加载)" : "模式2 (白驱动PTE原位内存映射)";
            std::string connStr = (req->ConnectMode == 1) ? "DMA" : ((req->ConnectMode == 2) ? "TCP" : ((req->ConnectMode == 3) ? "UDP" : ((req->ConnectMode == 5) ? "ETH" : "USB")));

            std::string detail = "驱动部署激活失败：\r\n"
                                 "【中文根因】" + reasonChinese + "\r\n"
                                 "【原始描述】" + (failReason.empty() ? "无" : failReason) + "\r\n"
                                 "【运行参数】" + modeStr + "，通信协议: " + connStr;

            Reporter::Report("ProcessDriverStart", reportStatus, detail);
            VMProtectEnd();
            return true;
        }

        ConsoleLog(L10N("system.preparing_close"), Log_Success);
        Sleep(500);
        sockGuard.close();

        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            SecureWipeContainer(gVar.leech_shellcode_hex);
            SecureWipeContainer(gVar.leech_driver_shellcode_hex);
            SecureWipeContainer(gVar.game_shellcode_hex);
            SecureWipeContainer(gVar.shellcode_extra_data);
        }

        DBG("[DriverStart] Driver activated. Waiting for client ping handshake to trigger kernel-side delayed purge...");
        VMProtectEnd();
        while (true)
        {
            Sleep(1000);
        }
        return true;
    }
    default:
        break;
    }
    VMProtectEnd();
    return false;
}

void handle_client(SOCKET clientSock, sockaddr_in clientAddr)
{
    SocketGuard sockGuard(clientSock);
    try
    {
        // ====== 1️⃣ 传统协议包头处理 ======
        PacketHeader header{};
        if (!RecvAll(clientSock, reinterpret_cast<uint8_t *>(&header), sizeof(header)))
        {
            DBG("[Protocol] Failed to receive PacketHeader");
            return;
        }

        // ====== 2️⃣ 校验协议头 (bodySize 上限 32MB) ======
        constexpr uint32_t kMaxBodySize = 32u * 1024u * 1024u;
        if (header.magic != PACKET_MAGIC || header.version != PACKET_VERSION || header.bodySize == 0 || header.bodySize > kMaxBodySize)
        {
            ConsoleLog(L10N("auth.data_error"), Log_Error);
            DBG("[Protocol] Header validation failed: magic=0x%08X, version=%u, bodySize=%u", header.magic, header.version, header.bodySize);
            return;
        }

        // ====== 3️⃣ 接收数据体 ======
        std::vector<uint8_t> body(header.bodySize);
        if (!RecvAll(clientSock, body.data(), body.size()))
        {
            DBG("[Protocol] Failed to receive packet body (%u bytes)", header.bodySize);
            return;
        }

        // ====== 4️⃣ CRC 强校验（无条件校验）======
        uint32_t crc = CalcCRC32(body.data(), body.size());
        if (crc != header.crc32)
        {
            ConsoleLog(L10N("auth.data_error2"), Log_Error);
            DBG("[Protocol] Packet CRC mismatch! Expected: 0x%08X, Calculated: 0x%08X", header.crc32, crc);
            return;
        }

        // 直接调用 AES-256-GCM 原始字节流解密（免除多余 Hex 翻倍）
        std::string dynKey;
        {
            std::lock_guard<std::mutex> lock(gVarMutex);
            dynKey = gVar.dynamic_key;
        }
        std::vector<uint8_t> decryptedBytes = DecryptDataRaw(body, dynKey);
        if (decryptedBytes.empty())
        {
            ConsoleLog(L10N("auth.data_error"), Log_Error);
            DBG("[Protocol] DecryptDataRaw failed or returned empty");
            return;
        }

        DBG("[Protocol] Successfully decrypted packet body (%zu bytes), dispatching command...", decryptedBytes.size());
        if (HandleBinaryCommand(sockGuard, clientAddr, decryptedBytes.data(), decryptedBytes.size()))
        {
            return;
        }

        ConsoleLog(L10N("auth.data_error"), Log_Error);
        DBG("[Protocol] Unhandled or invalid command packet received");
    }
    catch (...)
    {
        DBG("[Protocol] Unhandled exception in handle_client");
    }
}
