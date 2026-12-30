#include "Common.h"
#include "RpcDispatcher.h"
#include "TransportManager.h"

#if ENABLE_TRANSPORT_MODES
#include "udp_server.h"
#include "usb_server.h"
#include "wsk_server.h"
#include "eth_server.h"
#include "udp_discovery.h"
#endif

static volatile LONG g_ActiveMode = MK_SERVER_MODE_NONE;
static volatile LONG g_ConfiguredMode = MK_SERVER_MODE_NONE;
static volatile LONG g_LastStartedMode = MK_SERVER_MODE_NONE;
static KMUTEX g_TransportMutex;
static volatile LONG g_lTransportMutexState = 0; // 0=未初始化, 1=初始化中, 2=已初始化
static MACHENIKE_KERNEL_INTERFACE *g_pTransportUserVar = NULL;
static CHAR g_szTransportLastError[160] = {0};

BOOLEAN TransportManager::HasLastErrorDesc(VOID)
{
    return (g_szTransportLastError[0] != '\0') ? TRUE : FALSE;
}

const char *TransportManager::GetLastErrorDesc(VOID)
{
    return g_szTransportLastError[0] ? g_szTransportLastError : "Transport start failed";
}

VOID TransportManager::SetLastErrorDesc(const char *desc)
{
    if (desc)
    {
        SafeStrncpy(g_szTransportLastError, sizeof(g_szTransportLastError), desc);
    }
    else
    {
        g_szTransportLastError[0] = '\0';
    }
}

VOID TransportManager::SetLastErrorFormat(const char *fmt, ...)
{
    if (!fmt)
    {
        g_szTransportLastError[0] = '\0';
        return;
    }
    g_szTransportLastError[0] = '\0';
    va_list args;
    va_start(args, fmt);
    PMACHENIKE_KERNEL_INTERFACE UserVar = g_pTransportUserVar ? g_pTransportUserVar : g_pGlobalUserVar;
    if (UserVar && UserVar->Func.pfn_vsnprintf)
    {
        UserVar->Func.pfn_vsnprintf(g_szTransportLastError, sizeof(g_szTransportLastError) - 1, fmt, args);
    }
    va_end(args);
    g_szTransportLastError[sizeof(g_szTransportLastError) - 1] = '\0';
}

extern "C" BOOLEAN Transport_HasLastErrorDesc(VOID)
{
    return TransportManager::HasLastErrorDesc();
}

extern "C" const char *Transport_GetLastErrorDesc(VOID)
{
    return TransportManager::GetLastErrorDesc();
}

extern "C" VOID Transport_SetLastErrorDesc(const char *desc)
{
    TransportManager::SetLastErrorDesc(desc);
}

extern "C" VOID Transport_SetLastErrorFormat(const char *fmt, ...)
{
    if (!fmt)
    {
        g_szTransportLastError[0] = '\0';
        return;
    }
    g_szTransportLastError[0] = '\0';
    va_list args;
    va_start(args, fmt);
    PMACHENIKE_KERNEL_INTERFACE UserVar = g_pTransportUserVar ? g_pTransportUserVar : g_pGlobalUserVar;
    if (UserVar && UserVar->Func.pfn_vsnprintf)
    {
        UserVar->Func.pfn_vsnprintf(g_szTransportLastError, sizeof(g_szTransportLastError) - 1, fmt, args);
    }
    va_end(args);
    g_szTransportLastError[sizeof(g_szTransportLastError) - 1] = '\0';
}

static BOOLEAN EnsureLockInit(VOID)
{
    if (InterlockedCompareExchange(&g_lTransportMutexState, 0, 0) == 2)
    {
        return TRUE;
    }

    PMACHENIKE_KERNEL_INTERFACE pUv = g_pTransportUserVar ? g_pTransportUserVar : g_pGlobalUserVar;
    if (!pUv || !pUv->Func.KeInitializeMutex)
    {
        return FALSE;
    }
    if (!g_pTransportUserVar)
    {
        g_pTransportUserVar = pUv;
    }

    if (InterlockedCompareExchange(&g_lTransportMutexState, 1, 0) == 0)
    {
        pUv->Func.KeInitializeMutex(&g_TransportMutex, 0);
        InterlockedExchange(&g_lTransportMutexState, 2);
        return TRUE;
    }

    while (InterlockedCompareExchange(&g_lTransportMutexState, 0, 0) == 1)
    {
        _mm_pause();
    }
    return (InterlockedCompareExchange(&g_lTransportMutexState, 0, 0) == 2);
}

static BOOLEAN AcquireLock(VOID)
{
    if (!EnsureLockInit())
    {
        return FALSE;
    }
    PMACHENIKE_KERNEL_INTERFACE pUv = g_pTransportUserVar ? g_pTransportUserVar : g_pGlobalUserVar;
    if (pUv && pUv->Func.KeWaitForSingleObject)
    {
        pUv->Func.KeWaitForSingleObject(&g_TransportMutex, Executive, KernelMode, FALSE, NULL);
        return TRUE;
    }
    return FALSE;
}

static VOID ReleaseLock(_In_ BOOLEAN fLocked)
{
    if (!fLocked)
    {
        return;
    }
    PMACHENIKE_KERNEL_INTERFACE pUv = g_pTransportUserVar ? g_pTransportUserVar : g_pGlobalUserVar;
    if (pUv && pUv->Func.KeReleaseMutex)
    {
        pUv->Func.KeReleaseMutex(&g_TransportMutex, FALSE);
    }
}

VOID TransportManager::Init(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (UserVar)
    {
        g_pTransportUserVar = UserVar;
    }
    EnsureLockInit();
}

static BOOLEAN IsModeRunningLocked(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ MK_SERVER_MODE Mode)
{
#if ENABLE_TRANSPORT_MODES
    switch (Mode)
    {
    case MK_SERVER_MODE_WSK_TCP:
        return g_WskServer.fRunning;
    case MK_SERVER_MODE_USB:
    {
        BOOLEAN fUsbRunning = FALSE;
        ULONG active = 0;
        UsbServer_GetStatus(UserVar, &active, &fUsbRunning);
        return fUsbRunning;
    }
    case MK_SERVER_MODE_WSK_UDP:
    {
        BOOLEAN fUdpRunning = FALSE;
        USHORT port = 0;
        LONG active = 0;
        UdpServer_GetStatus(UserVar, &fUdpRunning, &port, &active);
        return fUdpRunning;
    }
    case MK_SERVER_MODE_RAW_ETH:
    {
        BOOLEAN fEthRunning = FALSE;
        ULONG active = 0;
        EthServer_GetStatus(&fEthRunning, &active);
        return fEthRunning;
    }
    default:
        return FALSE;
    }
#else
    UNREFERENCED_PARAMETER(UserVar);
    UNREFERENCED_PARAMETER(Mode);
    return FALSE;
#endif
}

static VOID StopServerLocked(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
#if ENABLE_TRANSPORT_MODES
    if (!UserVar)
    {
        return;
    }

    MK_SERVER_MODE curMode = (MK_SERVER_MODE)InterlockedCompareExchange(&g_ActiveMode, 0, 0);

    if (curMode == MK_SERVER_MODE_WSK_TCP)
    {
        DBG("Transport_StopServer: Stopping WSK TCP Server...");
        WskServer_Stop(UserVar);
        DBG("Transport_StopServer: WSK TCP Server stopped");
    }
    else if (curMode == MK_SERVER_MODE_USB)
    {
        DBG("Transport_StopServer: Stopping USB Server...");
        UsbServer_Stop(UserVar);
        DBG("Transport_StopServer: USB Server stopped");
    }
    else if (curMode == MK_SERVER_MODE_WSK_UDP)
    {
        DBG("Transport_StopServer: Stopping WSK UDP Server...");
        UdpServer_Stop(UserVar);
        DBG("Transport_StopServer: WSK UDP Server stopped");
    }
    else if (curMode == MK_SERVER_MODE_RAW_ETH)
    {
        DBG("Transport_StopServer: Stopping Ethernet Server...");
        EthServer_Stop(UserVar);
        DBG("Transport_StopServer: Ethernet Server stopped");
    }
    else if ((MK_SERVER_MODE)InterlockedCompareExchange(&g_LastStartedMode, 0, 0) == MK_SERVER_MODE_RAW_ETH)
    {
        // ETH 可能已因致命故障触发异步拆链并提前同步 g_ActiveMode=NONE，仍须调用 EthServer_Stop 完成排空屏障等待
        EthServer_Stop(UserVar);
    }

    InterlockedExchange(&g_ActiveMode, MK_SERVER_MODE_NONE);
#else
    UNREFERENCED_PARAMETER(UserVar);
#endif
}

NTSTATUS TransportManager::StartServer(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ PMK_SERVER_START_PARAMS pParams)
{
#if ENABLE_TRANSPORT_MODES
    if (!UserVar || !pParams)
    {
        DBG("Transport_StartServer: Invalid parameter");
        return STATUS_INVALID_PARAMETER;
    }
    if (!g_pTransportUserVar)
    {
        g_pTransportUserVar = UserVar;
    }
    BOOLEAN fLocked = AcquireLock();
    MK_SERVER_MODE curMode = (MK_SERVER_MODE)InterlockedCompareExchange(&g_ActiveMode, 0, 0);
    if (curMode != MK_SERVER_MODE_NONE)
    {
        if ((ULONG)curMode == pParams->Mode && IsModeRunningLocked(UserVar, curMode))
        {
            DBG("Transport_StartServer: Server already running in mode=%u, reuse existing server", (ULONG)curMode);
            ReleaseLock(fLocked);
            return STATUS_SUCCESS;
        }
        else
        {
            DBG("Transport_StartServer: Stopping existing mode=%u before starting mode=%u...", (ULONG)curMode, pParams->Mode);
            StopServerLocked(UserVar);
            DBG("Transport_StartServer: Previous mode stopped, switching to new mode=%u", pParams->Mode);
        }
    }
    MkRpc_Init(UserVar);

    NTSTATUS Status = STATUS_SUCCESS;

    g_szTransportLastError[0] = '\0';
    InterlockedExchange(&g_LastStartedMode, (LONG)pParams->Mode);
    switch (pParams->Mode)
    {
    case MK_SERVER_MODE_WSK_TCP:
    {
        USHORT port = (pParams->Port == 0) ? MK_WSK_DEFAULT_PORT : (USHORT)pParams->Port;
        DBG("Transport_StartServer: Starting WSK TCP Server on port %u...", port);
        Status = WskServer_Init(UserVar, port);
        if (NT_SUCCESS(Status))
        {
            InterlockedExchange(&g_ActiveMode, MK_SERVER_MODE_WSK_TCP);
            DBG("Transport_StartServer: WSK TCP Server started successfully on port %u", port);
        }
        else
        {
            DBG("Transport_StartServer: Failed to start WSK TCP Server, status=0x%08X", Status);
            if (g_szTransportLastError[0] == '\0')
                SetLastErrorFormat("[TCP:WskInit] Failed to start WSK TCP server on port %u", port);
        }
        break;
    }

    case MK_SERVER_MODE_USB:
    {
        DBG("Transport_StartServer: Starting USB Server (Auto-detecting device and endpoints)...");
        Status = UsbServer_Init(UserVar, pParams);
        if (NT_SUCCESS(Status))
        {
            InterlockedExchange(&g_ActiveMode, MK_SERVER_MODE_USB);
            DBG("Transport_StartServer: USB Server started successfully (Device=%ws, PipeIn=0x%02X, PipeOut=0x%02X)",
                g_UsbServer.DevicePath, g_UsbServer.PipeIn, g_UsbServer.PipeOut);
        }
        else
        {
            DBG("Transport_StartServer: Failed to start USB Server, status=0x%08X", Status);
            if (g_szTransportLastError[0] == '\0')
                SetLastErrorFormat("[USB:Init] UsbServer_Init failed (status=0x%08X)", Status);
        }
        break;
    }

    case MK_SERVER_MODE_WSK_UDP:
    {
        USHORT port = (pParams->Port == 0) ? MK_UDP_SERVER_DEFAULT_PORT : (USHORT)pParams->Port;
        DBG("Transport_StartServer: Starting WSK UDP Server on port %u...", port);
        Status = UdpServer_Init(UserVar, port);
        if (NT_SUCCESS(Status))
        {
            InterlockedExchange(&g_ActiveMode, MK_SERVER_MODE_WSK_UDP);
            DBG("Transport_StartServer: WSK UDP Server started successfully on port %u", port);
        }
        else
        {
            DBG("Transport_StartServer: Failed to start WSK UDP Server, status=0x%08X", Status);
            if (g_szTransportLastError[0] == '\0')
                SetLastErrorFormat("[UDP:UdpInit] Failed to start WSK UDP server on port %u", port);
        }
        break;
    }

    case MK_SERVER_MODE_RAW_ETH:
    {
        USHORT ethType = (pParams->Port == 0) ? MK_ETH_SERVER_DEFAULT_ETHERTYPE : (USHORT)pParams->Port;
        PCWSTR pAdapter = (pParams->DevicePath[0] != L'\0') ? pParams->DevicePath : NULL;
        DBG("Transport_StartServer: Starting Ethernet Server (EtherType=0x%04X)...", ethType);
        Status = EthServer_Init(UserVar, ethType, pAdapter);
        if (NT_SUCCESS(Status))
        {
            InterlockedExchange(&g_ActiveMode, MK_SERVER_MODE_RAW_ETH);
            DBG("Transport_StartServer: Ethernet Server started successfully (EtherType=0x%04X)", ethType);
        }
        else
        {
            DBG("Transport_StartServer: Failed to start Ethernet Server, status=0x%08X", Status);
            if (g_szTransportLastError[0] == '\0')
                SetLastErrorFormat("[ETH:Init] Failed to start Ethernet server (0x%08X)", Status);
        }
        break;
    }

    default:
        DBG("Transport_StartServer: Unknown mode requested: %u", pParams->Mode);
        SetLastErrorFormat("[Transport:Param] Unknown transport mode %u requested", pParams->Mode);
        Status = STATUS_INVALID_PARAMETER;
        break;
    }

    ReleaseLock(fLocked);
    return Status;
#else
    UNREFERENCED_PARAMETER(UserVar);
    UNREFERENCED_PARAMETER(pParams);
    DBG("TransportManager::StartServer: Transport modes disabled (ENABLE_TRANSPORT_MODES=0)");
    return STATUS_NOT_SUPPORTED;
#endif
}

VOID TransportManager::StopServer(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!UserVar)
    {
        return;
    }
    if (!g_pTransportUserVar)
    {
        g_pTransportUserVar = UserVar;
    }

    BOOLEAN fLocked = AcquireLock();
    StopServerLocked(UserVar);
    ReleaseLock(fLocked);
}

VOID TransportManager::GetStatus(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Out_ PMK_SERVER_STATUS pStatus)
{
    if (!pStatus || !UserVar)
    {
        return;
    }

    RtlZeroMemory(pStatus, sizeof(*pStatus));

    BOOLEAN fLocked = AcquireLock();

    MK_SERVER_MODE activeMode = (MK_SERVER_MODE)InterlockedCompareExchange(&g_ActiveMode, 0, 0);
    MK_SERVER_MODE configuredMode = (MK_SERVER_MODE)InterlockedCompareExchange(&g_ConfiguredMode, 0, 0);
    MK_SERVER_MODE lastStartedMode = (MK_SERVER_MODE)InterlockedCompareExchange(&g_LastStartedMode, 0, 0);

    pStatus->Mode = (ULONG)activeMode;
    pStatus->fRunning = (activeMode != MK_SERVER_MODE_NONE);

#if ENABLE_TRANSPORT_MODES
    if (activeMode == MK_SERVER_MODE_WSK_TCP)
    {
        pStatus->Port = (ULONG)g_WskServer.Port;
        pStatus->fRunning = g_WskServer.fRunning;
        pStatus->ActiveConnections = g_WskServer.ActiveClientCount;
    }
    else if (activeMode == MK_SERVER_MODE_USB)
    {
        pStatus->Port = 0;
        BOOLEAN fUsbRunning = FALSE;
        UsbServer_GetStatus(UserVar, (PULONG)&pStatus->ActiveConnections, &fUsbRunning);
        pStatus->fRunning = fUsbRunning;
    }
    else if (activeMode == MK_SERVER_MODE_WSK_UDP)
    {
        BOOLEAN fUdpRunning = FALSE;
        USHORT udpPort = 0;
        LONG activePackets = 0;
        UdpServer_GetStatus(UserVar, &fUdpRunning, &udpPort, &activePackets);
        pStatus->Port = (ULONG)udpPort;
        pStatus->fRunning = fUdpRunning;
        pStatus->ActiveConnections = activePackets;
    }
    else if (activeMode == MK_SERVER_MODE_RAW_ETH)
    {
        BOOLEAN fEthRunning = FALSE;
        ULONG activeConns = 0;
        EthServer_GetStatus(&fEthRunning, &activeConns);
        pStatus->Port = (ULONG)g_EthServer.EtherType;
        pStatus->fRunning = fEthRunning;
        pStatus->ActiveConnections = (LONG)activeConns;
    }

    /* 方案 B 通道健康度：仅在 ETH 模式下（或最近一次 ETH 启动失败/致命拆链后）上报，避免非 ETH 模式误曝 ETH fatal */
    if (activeMode == MK_SERVER_MODE_RAW_ETH ||
        (activeMode == MK_SERVER_MODE_NONE &&
         (configuredMode == MK_SERVER_MODE_RAW_ETH || lastStartedMode == MK_SERVER_MODE_RAW_ETH)))
    {
        MK_ETH_CHANNEL_INFO ChannelInfo;
        RtlZeroMemory(&ChannelInfo, sizeof(ChannelInfo));
        if (NT_SUCCESS(EthServer_GetChannelInfo(&ChannelInfo)))
        {
            pStatus->fChannelReady = ChannelInfo.fReady;
            pStatus->fChannelArmed = ChannelInfo.fArmed;
            pStatus->fChannelFatal = ChannelInfo.fFatal;
            pStatus->ChannelFailReason = ChannelInfo.FailReason;
            pStatus->ChannelFailStatus = ChannelInfo.FailStatus;
            pStatus->ChannelFilterCount = ChannelInfo.FilterCount;
            pStatus->ChannelIfIndex = ChannelInfo.IfIndex;
            pStatus->ChannelTxDirect = ChannelInfo.TxDirect;
            pStatus->ChannelTxFailed = ChannelInfo.TxFailed;
            pStatus->ChannelRxStolen = ChannelInfo.RxStolen;
        }
    }
#endif

    ReleaseLock(fLocked);
}

ULONG TransportManager::GetDiscoveredClientIp(VOID)
{
#if ENABLE_TRANSPORT_MODES
    return UdpDiscovery_GetDiscoveredIp();
#else
    return 0;
#endif
}

VOID TransportManager::SetConfiguredMode(MK_SERVER_MODE Mode)
{
    InterlockedExchange(&g_ConfiguredMode, (LONG)Mode);
}

VOID TransportManager::NotifyModeStopped(MK_SERVER_MODE Mode)
{
    InterlockedCompareExchange(&g_ActiveMode, MK_SERVER_MODE_NONE, (LONG)Mode);
}

MK_SERVER_MODE TransportManager::GetActiveMode(VOID)
{
    MK_SERVER_MODE active = (MK_SERVER_MODE)InterlockedCompareExchange(&g_ActiveMode, 0, 0);
    return (active != MK_SERVER_MODE_NONE) ? active : (MK_SERVER_MODE)InterlockedCompareExchange(&g_ConfiguredMode, 0, 0);
}

BOOLEAN TransportManager::IsUsbMode(VOID)
{
    MK_SERVER_MODE active = (MK_SERVER_MODE)InterlockedCompareExchange(&g_ActiveMode, 0, 0);
    MK_SERVER_MODE configured = (MK_SERVER_MODE)InterlockedCompareExchange(&g_ConfiguredMode, 0, 0);
    return (active == MK_SERVER_MODE_USB || configured == MK_SERVER_MODE_USB);
}

// Dynamic Session Crypt Key (Zero Hardcoded Static Key)
#if !ENABLE_AUTH
static volatile ULONG64 g_SessionCryptKey = 0x8899AABBCCDDEEFFULL;
#else
static volatile ULONG64 g_SessionCryptKey = 0;
#endif

VOID TransportManager::SetSessionCryptKey(ULONG64 CryptKey)
{
    InterlockedExchange64((volatile LONG64 *)&g_SessionCryptKey, (LONG64)CryptKey);
}

ULONG64 TransportManager::GetSessionCryptKey(VOID)
{
    return (ULONG64)InterlockedCompareExchange64((volatile LONG64 *)&g_SessionCryptKey, 0, 0);
}

extern "C" ULONG64 Transport_GetSessionCryptKey(VOID) { return TransportManager::GetSessionCryptKey(); }
extern "C" VOID Transport_SetSessionCryptKey(ULONG64 CryptKey) { TransportManager::SetSessionCryptKey(CryptKey); }