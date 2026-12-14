#pragma once
#include "FrameWork.h"
#include "../vt/common/vt_config.h"

// 消除 __attribute__((optnone))。在 OLLVM 下 optnone 会导致寄存器分配和栈优化被全面禁用，
// 与混淆 pass 叠加后导致局部变量全部动态溢出到栈上 (大量 sub rsp, reg)，单帧膨胀达 24KB 触发 BugCheck 0x7F (#DF)。
#define NO_OBFUS

// ============================================================================
// 【驱动全局调试与功能开关控制台】(集中管理，方便调试一键切换)
// ============================================================================
// 驱动版本号宏 (异常上报时自动附带此版本号，便于区分线上客户端加载的驱动构建版本)
#ifndef MK_DRIVER_VERSION
#define MK_DRIVER_VERSION "1.0.4"
#endif
#ifndef DRV_VERSION_STR
#define DRV_VERSION_STR MK_DRIVER_VERSION
#endif

// 0. 全局构建模式架构分流 (BUILD_MODE):
//    BUILD_MODE_LEECH (或 leech) : Leech 常规独立驱动模式 (0 Shellcode / 0 VT / 开启 WFP替换 / 开启安全监控 / 开启传输层)
//    BUILD_MODE_VT               : VT 硬件虚拟化协同模式
#define BUILD_MODE_LEECH 1
#define BUILD_MODE_VT    2
#ifndef leech
#define leech 1
#endif
#ifndef LEECH
#define LEECH 1
#endif
#ifndef vt
#define vt 2
#endif
#ifndef VT
#define VT 2
#endif

#ifndef BUILD_MODE
#define BUILD_MODE BUILD_MODE_LEECH
#endif

#if (BUILD_MODE == BUILD_MODE_LEECH || BUILD_MODE == leech)
#undef ENABLE_DEBUG_SHELLCODE_IMAGE
#define ENABLE_DEBUG_SHELLCODE_IMAGE 0

#undef VT_DEBUG_NOTEPAD_NPT_TEST
#define VT_DEBUG_NOTEPAD_NPT_TEST 0

#undef VT_DEBUG_NOTEPAD_X2_HOOK
#define VT_DEBUG_NOTEPAD_X2_HOOK 0

#undef VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW
#define VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW 0

#undef VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW
#define VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW 0

#undef MK_ENABLE_MANUAL_MAP
#define MK_ENABLE_MANUAL_MAP 0

#undef WFP_ENABLE_CALLOUT_REPLACE
#define WFP_ENABLE_CALLOUT_REPLACE 0

#undef ENABLE_SECURITY_MONITOR
#define ENABLE_SECURITY_MONITOR 1

#undef ENABLE_TRANSPORT_MODES
#define ENABLE_TRANSPORT_MODES 1

#undef ENABLE_VT_FRAMEWORK
#define ENABLE_VT_FRAMEWORK 0

#elif (BUILD_MODE == BUILD_MODE_VT || BUILD_MODE == vt)

#undef MK_ENABLE_MANUAL_MAP
#define MK_ENABLE_MANUAL_MAP 1

#undef ENABLE_AUTH
#define ENABLE_AUTH 0

#undef ENABLE_SECURITY_MONITOR
#define ENABLE_SECURITY_MONITOR 0
#undef MK_ENABLE_SECURITY_MONITOR
#define MK_ENABLE_SECURITY_MONITOR 0

#undef ENABLE_TRANSPORT_MODES
#define ENABLE_TRANSPORT_MODES 0

#undef ENABLE_VT_FRAMEWORK
#define ENABLE_VT_FRAMEWORK 1
#undef MK_ENABLE_VT_FRAMEWORK
#define MK_ENABLE_VT_FRAMEWORK 1

#endif
// 13. VMProtect 虚拟机加固与突变代码保护开关 (VMProtect Ultra Protection):
//     1 = 开启 VMP 加密（在关键鉴权、Token 解析/验证、状态不变量等函数挂载 VMProtectBeginUltra）
//     0 = 彻底关闭 VMP 加密（宏展开为空操作，零外部符号导入，方便快速调试与反汇编对照）
#ifndef ENABLE_VMP_PROTECTION
#define ENABLE_VMP_PROTECTION 0
#endif
#ifndef ENABLE_VMP_PROTECT
#define ENABLE_VMP_PROTECT ENABLE_VMP_PROTECTION
#endif
#ifndef MK_ENABLE_VMP_PROTECTION
#define MK_ENABLE_VMP_PROTECTION ENABLE_VMP_PROTECTION
#endif

// 10. 异常上报全局开关（1 = 开启 WSK/HTTPS 异常上报，0 = 编译期彻底剥离异常上报逻辑与调用点）
#ifndef ENABLE_EXCEPTION_REPORTER
#if defined(MK_ENABLE_EXCEPTION_REPORTER)
#define ENABLE_EXCEPTION_REPORTER MK_ENABLE_EXCEPTION_REPORTER
#else
#define ENABLE_EXCEPTION_REPORTER 1
#endif
#endif
#ifndef MK_ENABLE_EXCEPTION_REPORTER
#define MK_ENABLE_EXCEPTION_REPORTER ENABLE_EXCEPTION_REPORTER
#endif

// 1. 日志输出总开关 (1: 开启内核 DbgPrint 输出; 0: 完全关闭调试输出，无痕模式)
#ifndef ENABLE_DBG_LOG
#define ENABLE_DBG_LOG 0
#endif

// Machenike 项目专属 Notepad NPT/EPT 调试用例：1=驱动初始化后执行一次，0=不执行。
// 独立于 Debug/Release；测试页使用执行原页、读取零页，驱动卸载时自动移除。
// Notepad 调试内嵌 Shellcode 镜像编译开关 (DebugShellcodeImage.h):
// 1 = 编译 DebugShellcode 工程并内嵌 Stealth/DebugShellcodeImage.h，0 = 不编译/不内嵌 DebugShellcodeImage.h
#ifndef ENABLE_DEBUG_SHELLCODE_IMAGE
#define ENABLE_DEBUG_SHELLCODE_IMAGE 0
#endif

#ifndef VT_DEBUG_NOTEPAD_NPT_TEST
#define VT_DEBUG_NOTEPAD_NPT_TEST 0
#endif

// X2 调试埋点：以动态解析的主 WndProc Hook（当前观测点为 notepad.exe+0xA360）
// 作为触发源，在其恢复链上串接副槽进入 CustomHookDispatch2；0=关闭，1=启用。
#ifndef VT_DEBUG_NOTEPAD_X2_HOOK
#define VT_DEBUG_NOTEPAD_X2_HOOK 0
#endif

// Notepad 调试 Hook 点双视图：1=Hook 页执行影子/读取原始页，0=直接修改原始 Hook 页。
// Shellcode 页由下方 VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW 独立控制。
#ifndef VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW
#define VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW 0
#endif

// Notepad 调试 Shellcode 页双视图：1=执行影子/读取零页，0=执行与读取原始页。
// 与目标 Hook 页双视图独立控制，默认关闭，便于直接检查 Shellcode 原始内容。
#ifndef VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW
#define VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW 0
#endif

#include "DbgLog.h"

// 2. 驱动加载模式开关:
//    0 = 正常驱动加载模式 (标准 SCM 服务加载 / 注册 DriverUnload / 创建 \\Device\\MachenikeIo / 通过 IOCTL
//    控制随时启动或停止) 1 = 手动映射模式 (Manual Map / Shellcode 挂接 / 擦除 DriverObject / 免签名加载)
#ifndef MK_ENABLE_MANUAL_MAP
#define MK_ENABLE_MANUAL_MAP 0
#endif

// 7. ACE 对抗 - 伪造 LDR 表项开关:
//    1 = 启用（伪造/顶替 LDR 链表项对抗模块扫描）
//    0 = 禁用（保留宿主原生状态，不进行 LDR 链表摘除与伪造）
#ifndef MK_ENABLE_FAKE_LDR
#define MK_ENABLE_FAKE_LDR 0
#endif

// 8. 内核鉴权开关宏 (ENABLE_AUTH):
//    1 = 正式安全发布模式 (严格执行 Token 防伪验证、SHM 双向心跳与精准异步粉碎 host_loader)
//    0 = 开启免认证模式 (跳过应用层 Token 验证、放行设备打开与协议交互、不粉碎/不删除 host_loader，便于单机开发调试)
#ifndef ENABLE_AUTH
#define ENABLE_AUTH 0
#endif

// 9. 内核安全监控扫描线程/工作项开关宏 (Security Monitor):
//    1 = 启用常驻系统安全扫描引擎 (2s 轮询 ACE 模块与 WFP 联动、10s 执行网络/USB/高危API Hook
//    检测、代码段完整性与硬件断点自检) 0 = 禁用监控扫描引擎 (单机开发调试、基准性能测速或规避周期性 DPC/工作项调度开销)
#ifndef ENABLE_SECURITY_MONITOR
#define ENABLE_SECURITY_MONITOR 1
#endif

// 3. WFP Callout 替换执行模式:
//    0 = 仅检测是否存在 ACE 的 Callout 回调 (只读探测模式，不修改任何内核内存，安全无风险)
//    1 = 实际执行 Callout 表项原子替换 (正式绕过模式)
#ifndef WFP_ENABLE_CALLOUT_REPLACE
#define WFP_ENABLE_CALLOUT_REPLACE 1
#endif

#ifndef MK_ENABLE_SECURITY_MONITOR
#define MK_ENABLE_SECURITY_MONITOR ENABLE_SECURITY_MONITOR
#endif

// 10. 通信传输模式 (TCP / UDP / USB) 开关宏 (Transport Modes):
//     1 = 编译并启用 WSK TCP、WSK UDP 与 USB 传输协议栈支持
//     0 = 彻底关闭相关传输模块编译 (免网络/免USB无痕精简模式)
#ifndef ENABLE_TRANSPORT_MODES
#define ENABLE_TRANSPORT_MODES 1
#endif

// 11. 全局 VT (VMX-Root Hypervisor) 框架协同开关 (VT Framework):
//     1 = 启用 VT 框架支持 (VMCALL 全协议桥接、驱动自身无模块物理页 EPT 全核隐藏 + System CR3 NX=1 伪装、
//         VMX-Root 物理/虚拟内存直读直写加速、CR3 链表解算、EPT 读写执行分离 Hook、DWM PMO 与调试监测)
//     0 = 完全禁用 VT 框架，100% 退回原生 System PTE Remap / 内核执行路径
#ifndef ENABLE_VT_FRAMEWORK
#define ENABLE_VT_FRAMEWORK 0
#endif
#ifndef MK_ENABLE_VT_FRAMEWORK
#define MK_ENABLE_VT_FRAMEWORK ENABLE_VT_FRAMEWORK
#ifndef VT_PREFER_HYPERCALL_MEM_RW
#define VT_PREFER_HYPERCALL_MEM_RW 0
#endif
#endif

// 12. 传输层 (TCP / USB) 10 分钟活跃吞吐与瓶颈遥测上报开关 (Transport Perf Telemetry):
//     1 = 开启（每 10 分钟统计并上报一次高负载传输速率、首末趋势、空洞率与四阶段 CPU 耗时占比）
//     0 = 关闭（编译期彻底剥离 __rdtsc 阶段计时与遥测统计，零指令开销）
#ifndef ENABLE_TRANSPORT_PERF_TELEMETRY
#define ENABLE_TRANSPORT_PERF_TELEMETRY 0
#endif


#include "VMProtectSDK.h"

// ============================================================================
// 【内核纯游离物理页 GUID 签名防重复加载暗桩】(方案 5: Headless Physical Canary)
// 特性：
// 1. 彻底废除 KUSER_SHARED_DATA 写入（彻底杜绝 PatchGuard 0x109 蓝屏）
// 2. 基于 MmAllocatePagesForMdl 申请纯游离物理页，无 Pool 登记、无内核 VA 映射
// 3. 采用限定窗口 [256MB ~ 512MB] 分配，提供毫秒级高速特征检索
// ============================================================================
#define DRV_CANARY_WINDOW_LOW 0x10000000ULL        // 256MB 起
#define DRV_CANARY_WINDOW_HIGH 0x20000000ULL       // 512MB 止
#define DRV_WSK_CANARY_MAGIC 0x57534B5F4C4F4144ULL // "WSK_LOAD"

// 128 位高熵全局唯一特征签名: {57534B5F-4C4F-4144-B899-A1B2C3D4E5F6}
#define DRV_CANARY_GUID_D1 0x57534B5FUL
#define DRV_CANARY_GUID_D2 0x4C4F
#define DRV_CANARY_GUID_D3 0x4144
#define DRV_CANARY_GUID_D4 {0xB8, 0x99, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6}

#pragma pack(push, 1)
typedef struct _DRV_WSK_CANARY
{
    GUID Signature;         // 16 字节全局唯一 GUID
    ULONG64 Magic;          // DRV_WSK_CANARY_MAGIC (8 字节)
    ULONG64 KernelImageVA;  // 映射的目标核心驱动基址 (8 字节)
    ULONG ImageSize;        // 核心驱动镜像大小 (4 字节)
    ULONG ProtocolVersion;  // 协议版本 (4 字节)
    ULONG64 CanaryPhysAddr; // 该物理页自身的 PA (8 字节)
    ULONG64 Timestamp;      // 加载时间戳 (8 字节)
    ULONG64 Reserved;       // 保留填充 (8 字节)
} DRV_WSK_CANARY, *PDRV_WSK_CANARY;
#pragma pack(pop)

// ============================================================
// Loader 注入启动配置参数（由 Loader 在 DriverEntry rdx 传入）
// 完全取代任何 IOCTL/设备对象/符号链接交互
// ============================================================
#define DRV_BOOT_CONFIG_MAGIC 0x57534B43U // 'WSKC'
#define DRV_BOOT_MAGIC DRV_BOOT_CONFIG_MAGIC
#define DRV_TRANSPORT_TCP 2
#define DRV_TRANSPORT_UDP 3
#define DRV_TRANSPORT_USB 4
#define DRV_TRANSPORT_RAW_ETH 5

// 启动特性开关位掩码 (DRV_BOOT_CONFIG.Flags)
#define DRV_BOOT_FLAG_ENABLE_HOST_LOADER_CLEANUP 0x00000001 // 允许驱动异步粉碎删除宿主 Loader 进程与文件
#define DRV_BOOT_FLAG_DELETE_LOADER DRV_BOOT_FLAG_ENABLE_HOST_LOADER_CLEANUP
#define DRV_BOOT_FLAG_ENABLE_VT 0x00000002
#define DRV_BOOT_FLAG_EXTENDED_CONFIG 0x00000004

#pragma pack(push, 1)
typedef struct _DRV_BOOT_CONFIG
{
    ULONG Magic;         // DRV_BOOT_CONFIG_MAGIC ('WSKC')
    ULONG TransportMode; // 2 = WSK_TCP, 3 = WSK_UDP, 4 = USB
    USHORT Port;         // 通信端口 (如 10001 / 10002)
    USHORT Reserved;
    ULONG AuthToken;        // 握手认证 Token
    ULONG Flags;            // 特性开关
    UCHAR SessionToken[16]; // 云端下发的随机鉴权熵 (扩展防伪校验)
} DRV_BOOT_CONFIG, *PDRV_BOOT_CONFIG;

#define DRV_LEASE_MAGIC 0x4C454153U // 'LEAS'

typedef struct _DRV_LEASE_TICKET_DATA
{
    ULONG Magic;            // DRV_LEASE_MAGIC ('LEAS')
    ULONG Version;          // 2
    UCHAR CardKeyHash[16];
    UCHAR HwidHash[16];
    ULONGLONG IssueTs;
    ULONG DurationSec;
    ULONG Flags;
    UCHAR SessionDrvKey[16];
    UCHAR EcdsaSig[64];     // ECDSA-P256(r||s)
} DRV_LEASE_TICKET_DATA, *PDRV_LEASE_TICKET_DATA;

typedef struct _DRV_BOOT_CONFIG_EX
{
    DRV_BOOT_CONFIG Base;
    WCHAR HostLoaderPath[260]; // 宿主加载器自身绝对路径 (供内核入口挂靠系统线程执行针对性粉碎删除)
    CHAR LoginUrl[128];        // 鉴权/业务/上报统一 URL
    CHAR BrandVersion[32];     // 品牌版本
    CHAR SelectedGame[32];     // 所选游戏标识
    CHAR ClientVersion[32];    // 客户端版本
    CHAR CardKey[64];          // 卡密字符串
    DRV_LEASE_TICKET_DATA LeaseTicket; // 服务端签发的非 DMA 模式短周期租约
} DRV_BOOT_CONFIG_EX, *PDRV_BOOT_CONFIG_EX;

typedef struct _DRV_BOOT_RESPONSE
{
    NTSTATUS Status;        // 执行状态 (STATUS_SUCCESS = 0)
    USHORT BoundPort;       // 实际生效端口
    USHORT TransportMode;   // 实际生效模式
    UINT64 DriverSignature; // 驱动基于 Token 与内核私钥生成的 SipHash24 指纹
} DRV_BOOT_RESPONSE, *PDRV_BOOT_RESPONSE;

typedef struct _DRV_USER_PAYLOAD_ANCHOR
{
    UINT64 Tag0;                                  // 动态哈希 Tag0 (由动态 Token 派生)
    UINT64 Tag1;                                  // 动态哈希 Tag1 (~Tag0 ^ 0xA5A5A5A55A5A5A5AULL)
    ULONG Nonce;                                  // 随机 Nonce 动态盐
    ULONG CipherLen;                              // 密文长度 (sizeof(DRV_BOOT_CONFIG_EX))
    ULONG Checksum;                               // 明文 Adler32 校验和
    ULONG Reserved;                               // 对齐填充
    UCHAR CipherData[sizeof(DRV_BOOT_CONFIG_EX)]; // RC4 密文载荷
} DRV_USER_PAYLOAD_ANCHOR, *PDRV_USER_PAYLOAD_ANCHOR;
#pragma pack(pop)

static const UCHAR g_SipHashKey[16] = {0x21, 0x7A, 0xA9, 0x3C, 0x10, 0x55, 0xD2, 0x6F,
                                       0x9B, 0x4E, 0x01, 0x88, 0xC7, 0x33, 0xFA, 0x90};

// ACE对抗：通用池 Tag 伪装为 MiniFilter 系统 Tag，规避 BigPool 审计
#define MK_POOL_TAG 'lsMF'
#define ARRAY_SIZE(X) (sizeof(X) / sizeof((X)[0]))

typedef NTSTATUS(NTAPI *FuncTypeDef_RtlGetVersion)(_Out_ _At_(lpVersionInformation->dwOSVersionInfoSize, _Pre_ _Valid_)
                                                       _When_(lpVersionInformation->dwOSVersionInfoSize ==
                                                                  sizeof(RTL_OSVERSIONINFOEXW),
                                                              _At_((PRTL_OSVERSIONINFOEXW)lpVersionInformation, _Out_))
                                                           PRTL_OSVERSIONINFOW lpVersionInformation);

typedef VOID(NTAPI *FuncTypeDef_RtlInitUnicodeString)(_Out_ PUNICODE_STRING DestinationString,
                                                      _In_opt_z_ __drv_aliasesMem PCWSTR SourceString);

typedef PMDL(NTAPI *FuncTypeDef_IoAllocateMdl)(_In_opt_ __drv_aliasesMem PVOID VirtualAddress, _In_ ULONG Length,
                                               _In_ BOOLEAN SecondaryBuffer, _In_ BOOLEAN ChargeQuota,
                                               _Inout_opt_ PIRP Irp);

typedef VOID(NTAPI *FuncTypeDef_IoFreeMdl)(PMDL Mdl);

typedef NTSTATUS(NTAPI *FuncTypeDef_IoCreateDevice)(
    _In_ PDRIVER_OBJECT DriverObject, _In_ ULONG DeviceExtensionSize, _In_opt_ PUNICODE_STRING DeviceName,
    _In_ DEVICE_TYPE DeviceType, _In_ ULONG DeviceCharacteristics, _In_ BOOLEAN Exclusive,
    _Outptr_result_nullonfailure_ _At_(*DeviceObject,
                                       __drv_allocatesMem(Mem) _When_((((_In_function_class_(DRIVER_INITIALIZE)) ||
                                                                        (_In_function_class_(DRIVER_DISPATCH)))),
                                                                      __drv_aliasesMem)) PDEVICE_OBJECT *DeviceObject);

typedef NTSTATUS(NTAPI *FuncTypeDef_IoCreateSymbolicLink)(_In_ PUNICODE_STRING SymbolicLinkName,
                                                          _In_ PUNICODE_STRING DeviceName);
typedef VOID(NTAPI *FuncTypeDef_IoDeleteDevice)(_In_ __drv_freesMem(Mem) PDEVICE_OBJECT DeviceObject);
typedef NTSTATUS(FASTCALL *FuncTypeDef_IoDeleteSymbolicLink)(_In_ PUNICODE_STRING SymbolicLinkName);
typedef VOID(FASTCALL *FuncTypeDef_IofCompleteRequest)(_In_ PIRP Irp, _In_ CCHAR PriorityBoost);
typedef ULONG(__cdecl *FuncTypeDef_DbgPrint)(_In_z_ _Printf_format_string_ PCSTR Format, ...);
typedef VOID(NTAPI *FuncTypeDef_ProbeForRead)(__in_data_source(USER_MODE)
                                                  _Inout_updates_bytes_(Length) volatile VOID *Address,
                                              _In_ SIZE_T Length, _In_ ULONG Alignment);

typedef VOID(NTAPI *FuncTypeDef_ProbeForWrite)(__in_data_source(USER_MODE)
                                                   _Inout_updates_bytes_(Length) volatile VOID *Address,
                                               _In_ SIZE_T Length, _In_ ULONG Alignment);

typedef PVOID(NTAPI *FuncTypeDef_ExAllocatePoolWithTag)(_In_ __drv_strictTypeMatch(__drv_typeExpr) POOL_TYPE PoolType,
                                                        _In_ SIZE_T NumberOfBytes, _In_ ULONG Tag);

typedef VOID(NTAPI *FuncTypeDef_ExFreePoolWithTag)(_Pre_notnull_ __drv_freesMem(Mem) PVOID P, _In_ ULONG Tag);

typedef NTSTATUS(NTAPI *FuncTypeDef_ZwOpenSection)(_Out_ PHANDLE SectionHandle, _In_ ACCESS_MASK DesiredAccess,
                                                   _In_ POBJECT_ATTRIBUTES ObjectAttributes);

typedef NTSTATUS(NTAPI *FuncTypeDef_ZwClose)(_In_ HANDLE Handle);

typedef VOID(NTAPI *FuncTypeDef_MmProbeAndLockPages)(_Inout_ PMDL MemoryDescriptorList, _In_ KPROCESSOR_MODE AccessMode,
                                                     _In_ LOCK_OPERATION Operation);

typedef VOID(NTAPI *FuncTypeDef_MmUnlockPages)(_Inout_ PMDL MemoryDescriptorList);

typedef PVOID(NTAPI *FuncTypeDef_MmMapLockedPagesSpecifyCache)(
    _Inout_ PMDL MemoryDescriptorList,
    _In_ __drv_strictType(KPROCESSOR_MODE / enum _MODE, __drv_typeConst) KPROCESSOR_MODE AccessMode,
    _In_ __drv_strictTypeMatch(__drv_typeCond) MEMORY_CACHING_TYPE CacheType, _In_opt_ PVOID RequestedAddress,
    _In_ ULONG BugCheckOnFailure, _In_ ULONG Priority);
typedef PPHYSICAL_MEMORY_RANGE(NTAPI *FuncTypeDef_MmGetPhysicalMemoryRanges)(VOID);
typedef KIRQL(NTAPI *FuncTypeDef_KeGetCurrentIrql)(VOID);
typedef KAFFINITY(NTAPI *FuncTypeDef_KeQueryActiveProcessors)(VOID);
typedef VOID(NTAPI *FuncTypeDef_KeSetSystemAffinityThread)(_In_ KAFFINITY Affinity);
typedef VOID(NTAPI *FuncTypeDef_KeRevertToUserAffinityThread)(VOID);
typedef VOID(NTAPI *FuncTypeDef_KeQuerySystemTimePrecise)(_Out_ PLARGE_INTEGER CurrentTime);
typedef HANDLE(NTAPI *FuncTypeDef_PsGetCurrentProcessId)(VOID);
typedef HANDLE(NTAPI *FuncTypeDef_PsGetProcessId)(_In_ PEPROCESS Process);
typedef NTSTATUS(NTAPI *FuncTypeDef_PsGetProcessExitStatus)(_In_ PEPROCESS Process);
typedef NTSTATUS(NTAPI *FuncTypeDef_PsAcquireProcessExitSynchronization)(_In_ PEPROCESS Process);
typedef VOID(NTAPI *FuncTypeDef_PsReleaseProcessExitSynchronization)(_In_ PEPROCESS Process);
typedef PEPROCESS(NTAPI *FuncTypeDef_PsGetNextProcess)(_In_opt_ PEPROCESS Process);
typedef PCHAR(NTAPI *FuncTypeDef_PsGetProcessImageFileName)(_In_ PEPROCESS Process);
typedef void *(__cdecl *FuncTypeDef_memset)(_Out_writes_bytes_all_(_Size) void *_Dst, _In_ int _Val, _In_ size_t _Size);
typedef void *(__cdecl *FuncTypeDef_memcpy)(_Out_writes_bytes_all_(_MaxCount) void *_Dst,
                                            _In_reads_bytes_(_MaxCount) const void *_Src, _In_ size_t _MaxCount);

typedef void *(__cdecl *FuncTypeDef_memmove)(_Out_writes_bytes_all_opt_(_Size) void *_Dst,
                                             _In_reads_bytes_opt_(_Size) const void *_Src, _In_ size_t _Size);

typedef size_t(__cdecl *FuncTypeDef_strlen)(_In_z_ const char *_Str);

typedef void(NTAPI *FuncTypeDef_RtlCopyMemory)(_Out_writes_bytes_all_(_Length) void *_Destination,
                                               _In_reads_bytes_(_Length) const void *_Source, _In_ size_t _Length);

typedef void(NTAPI *FuncTypeDef_RtlZeroMemory)(_Out_writes_bytes_all_(_Length) void *_Destination, _In_ size_t _Length);

typedef NTSTATUS(NTAPI *FuncTypeDef_KeDelayExecutionThread)(_In_ KPROCESSOR_MODE WaitMode, _In_ BOOLEAN Alertable,
                                                            _In_ PLARGE_INTEGER Interval);
typedef NTSTATUS(NTAPI *FuncTypeDef_PsTerminateSystemThread)(_In_ NTSTATUS ExitStatus);
typedef NTSTATUS(NTAPI *FuncTypeDef_PsCreateSystemThread)(_Out_ PHANDLE ThreadHandle, _In_ ULONG DesiredAccess,
                                                          _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
                                                          _In_opt_ HANDLE ProcessHandle, _Out_opt_ PCLIENT_ID ClientId,
                                                          _In_ PKSTART_ROUTINE StartRoutine,
                                                          _In_opt_ PVOID StartContext);
typedef LARGE_INTEGER(NTAPI *FuncTypeDef_KeQueryPerformanceCounter)(_Out_opt_ PLARGE_INTEGER PerformanceFrequency);
typedef PIRP(NTAPI *FuncTypeDef_IoAllocateIrp)(_In_ CCHAR StackSize, _In_ BOOLEAN ChargeQuota);
typedef VOID(NTAPI *FuncTypeDef_IoFreeIrp)(_In_ PIRP Irp);
typedef VOID(NTAPI *FuncTypeDef_KeInitializeEvent)(_Out_ PRKEVENT Event, _In_ EVENT_TYPE Type, _In_ BOOLEAN State);
typedef NTSTATUS(NTAPI *FuncTypeDef_KeWaitForSingleObject)(
    _In_ _Points_to_data_ PVOID Object, _In_ _Strict_type_match_ KWAIT_REASON WaitReason,
    _In_ __drv_strictType(KPROCESSOR_MODE / enum _MODE, __drv_typeConst) KPROCESSOR_MODE WaitMode,
    _In_ BOOLEAN Alertable, _In_opt_ PLARGE_INTEGER Timeout);
typedef LONG(NTAPI *FuncTypeDef_KeSetEvent)(_Inout_ PRKEVENT Event, _In_ KPRIORITY Increment,
                                            _In_ _Literal_ BOOLEAN Wait);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwCreateFile)(_Out_ PHANDLE FileHandle, _In_ ACCESS_MASK DesiredAccess,
                                                  _In_ POBJECT_ATTRIBUTES ObjectAttributes,
                                                  _Out_ PIO_STATUS_BLOCK IoStatusBlock,
                                                  _In_opt_ PLARGE_INTEGER AllocationSize, _In_ ULONG FileAttributes,
                                                  _In_ ULONG ShareAccess, _In_ ULONG CreateDisposition,
                                                  _In_ ULONG CreateOptions,
                                                  _In_reads_bytes_opt_(EaLength) PVOID EaBuffer, _In_ ULONG EaLength);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwReadFile)(_In_ HANDLE FileHandle, _In_opt_ HANDLE Event,
                                                _In_opt_ PIO_APC_ROUTINE ApcRoutine, _In_opt_ PVOID ApcContext,
                                                _Out_ PIO_STATUS_BLOCK IoStatusBlock,
                                                _Out_writes_bytes_(Length) PVOID Buffer, _In_ ULONG Length,
                                                _In_opt_ PLARGE_INTEGER ByteOffset, _In_opt_ PULONG Key);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwWriteFile)(_In_ HANDLE FileHandle, _In_opt_ HANDLE Event,
                                                 _In_opt_ PIO_APC_ROUTINE ApcRoutine, _In_opt_ PVOID ApcContext,
                                                 _Out_ PIO_STATUS_BLOCK IoStatusBlock,
                                                 _In_reads_bytes_(Length) PVOID Buffer, _In_ ULONG Length,
                                                 _In_opt_ PLARGE_INTEGER ByteOffset, _In_opt_ PULONG Key);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwDeviceIoControlFile)(
    _In_ HANDLE FileHandle, _In_opt_ HANDLE Event, _In_opt_ PIO_APC_ROUTINE ApcRoutine, _In_opt_ PVOID ApcContext,
    _Out_ PIO_STATUS_BLOCK IoStatusBlock, _In_ ULONG IoControlCode,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer, _In_ ULONG InputBufferLength,
    _Out_writes_bytes_opt_(OutputBufferLength) PVOID OutputBuffer, _In_ ULONG OutputBufferLength);
typedef NTSTATUS(NTAPI *FuncTypeDef_IoGetDeviceInterfaces)(_In_ CONST GUID *InterfaceClassGuid,
                                                           _In_opt_ PDEVICE_OBJECT PhysicalDeviceObject,
                                                           _In_ ULONG Flags,
                                                           _Outptr_result_nullonfailure_ PWSTR *SymbolicLinkList);
typedef NTSTATUS(NTAPI *FuncTypeDef_ObReferenceObjectByHandle)(_In_ HANDLE Handle, _In_ ACCESS_MASK DesiredAccess,
                                                               _In_opt_ POBJECT_TYPE ObjectType,
                                                               _In_ KPROCESSOR_MODE AccessMode, _Out_ PVOID *Object,
                                                               _Out_opt_ POBJECT_HANDLE_INFORMATION HandleInformation);
typedef VOID(FASTCALL *FuncTypeDef_ObfDereferenceObject)(_In_ PVOID Object);
typedef PVOID(NTAPI *FuncTypeDef_MmAllocateContiguousMemorySpecifyCache)(
    _In_ SIZE_T NumberOfBytes, _In_ PHYSICAL_ADDRESS LowestAcceptableAddress,
    _In_ PHYSICAL_ADDRESS HighestAcceptableAddress, _In_opt_ PHYSICAL_ADDRESS BoundaryAddressMultiple,
    _In_ MEMORY_CACHING_TYPE CacheType);
typedef VOID(NTAPI *FuncTypeDef_MmFreeContiguousMemory)(_In_ PVOID BaseAddress);

/* ---- ACE Bypass 新增函数类型定义 ---- */
typedef NTSTATUS(NTAPI *FuncTypeDef_IoGetDeviceObjectPointer)(_In_ PUNICODE_STRING ObjectName,
                                                              _In_ ACCESS_MASK DesiredAccess,
                                                              _Out_ PFILE_OBJECT *FileObject,
                                                              _Out_ PDEVICE_OBJECT *DeviceObject);
typedef PDEVICE_OBJECT(NTAPI *FuncTypeDef_IoAttachDeviceToDeviceStack)(_In_ PDEVICE_OBJECT SourceDevice,
                                                                       _In_ PDEVICE_OBJECT TargetDevice);
typedef VOID(NTAPI *FuncTypeDef_IoDetachDevice)(_Inout_ PDEVICE_OBJECT TargetDevice);
typedef NTSTATUS(NTAPI *FuncTypeDef_IoCallDriver)(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp);
typedef VOID(FASTCALL *FuncTypeDef_ExAcquireFastMutex)(_Inout_ PFAST_MUTEX FastMutex);
typedef VOID(FASTCALL *FuncTypeDef_ExReleaseFastMutex)(_Inout_ PFAST_MUTEX FastMutex);

/* ---- 敏感内核与同步操作函数类型定义 ---- */
typedef PVOID(NTAPI *FuncTypeDef_MmGetVirtualForPhysical)(_In_ PHYSICAL_ADDRESS PhysicalAddress);
typedef PVOID(NTAPI *FuncTypeDef_RtlPcToFileHeader)(_In_ PVOID PcValue, _Out_ PVOID *BaseOfImage);
typedef BOOLEAN(NTAPI *FuncTypeDef_MmIsAddressValid)(_In_ PVOID VirtualAddress);
typedef VOID(NTAPI *FuncTypeDef_MmBuildMdlForNonPagedPool)(_Inout_ PMDL MemoryDescriptorList);
typedef PDEVICE_OBJECT(NTAPI *FuncTypeDef_IoGetLowerDeviceObject)(_In_ PDEVICE_OBJECT DeviceObject);
typedef LONG_PTR(FASTCALL *FuncTypeDef_ObfReferenceObject)(_In_ PVOID Object);
typedef BOOLEAN(NTAPI *FuncTypeDef_IoCancelIrp)(_In_ PIRP Irp);
typedef VOID(NTAPI *FuncTypeDef_KeInitializeSpinLock)(_Out_ PKSPIN_LOCK SpinLock);
typedef KIRQL(NTAPI *FuncTypeDef_KeAcquireSpinLockRaiseToDpc)(_Inout_ PKSPIN_LOCK SpinLock);
typedef VOID(NTAPI *FuncTypeDef_KeReleaseSpinLock)(_Inout_ PKSPIN_LOCK SpinLock, _In_ _IRQL_restores_ KIRQL NewIrql);
typedef VOID(NTAPI *FuncTypeDef_KeLowerIrql)(_In_ _IRQL_restores_ KIRQL NewIrql);
typedef KIRQL(FASTCALL *FuncTypeDef_KfRaiseIrql)(_In_ KIRQL NewIrql);
typedef VOID(NTAPI *FuncTypeDef_KeInitializeMutex)(_Out_ PRKMUTEX Mutex, _In_ ULONG Level);
typedef LONG(NTAPI *FuncTypeDef_KeReleaseMutex)(_Inout_ PRKMUTEX Mutex, _In_ BOOLEAN Wait);
typedef VOID(NTAPI *FuncTypeDef_KeClearEvent)(_Inout_ PRKEVENT Event);
typedef ULONG(NTAPI *FuncTypeDef_KeQueryTimeIncrement)(VOID);
typedef BOOLEAN(NTAPI *FuncTypeDef_KeCancelTimer)(_Inout_ PKTIMER Timer);

/* ---- Zero IAT 新增函数类型定义 ---- */
typedef BOOLEAN(NTAPI *FuncTypeDef_KeSetTimerEx)(_Inout_ PKTIMER Timer, _In_ LARGE_INTEGER DueTime, _In_ LONG Period,
                                                 _In_opt_ PKDPC Dpc);
typedef VOID(NTAPI *FuncTypeDef_KeInitializeDpc)(_Out_ PRKDPC Dpc, _In_ PKDEFERRED_ROUTINE DeferredRoutine,
                                                 _In_opt_ PVOID DeferredContext);
typedef VOID(NTAPI *FuncTypeDef_KeInitializeTimerEx)(_Out_ PKTIMER Timer, _In_ TIMER_TYPE Type);
typedef VOID(NTAPI *FuncTypeDef_ExQueueWorkItem)(_Inout_ __drv_aliasesMem PWORK_QUEUE_ITEM WorkItem,
                                                 _In_ WORK_QUEUE_TYPE QueueType);
typedef VOID(NTAPI *FuncTypeDef_MmFreePagesFromMdl)(_In_ PMDL MemoryDescriptorList);
typedef PMDL(NTAPI *FuncTypeDef_MmAllocatePagesForMdl)(_In_ PHYSICAL_ADDRESS LowAddress, _In_ PHYSICAL_ADDRESS HighAddress,
                                                       _In_ PHYSICAL_ADDRESS SkipBytes, _In_ SIZE_T TotalBytes);
typedef VOID(NTAPI *FuncTypeDef_MmUnmapLockedPages)(_In_ PVOID BaseAddress, _In_ PMDL MemoryDescriptorList);
typedef VOID(FASTCALL *FuncTypeDef_IoReuseIrp)(_Inout_ PIRP Irp, _In_ NTSTATUS Iostatus);
typedef NTSTATUS(NTAPI *FuncTypeDef_ObReferenceObjectByName)(_In_ PUNICODE_STRING ObjectName, _In_ ULONG Attributes,
                                                             _In_opt_ PACCESS_STATE AccessState,
                                                             _In_ ACCESS_MASK DesiredAccess,
                                                             _In_ POBJECT_TYPE ObjectType,
                                                             _In_ KPROCESSOR_MODE AccessMode,
                                                             _Inout_opt_ PVOID ParseContext, _Out_ PVOID *Object);
typedef ULONG(NTAPI *FuncTypeDef_KeQueryActiveProcessorCount)(_Out_opt_ PKAFFINITY ActiveProcessors);
typedef PEPROCESS(NTAPI *FuncTypeDef_IoGetCurrentProcess)(VOID);
typedef PVOID(NTAPI *FuncTypeDef_PsGetProcessSectionBaseAddress)(_In_ PEPROCESS Process);
typedef PVOID(NTAPI *FuncTypeDef_ExAllocatePool2)(_In_ POOL_FLAGS Flags, _In_ SIZE_T NumberOfBytes, _In_ ULONG Tag);
typedef EXCEPTION_DISPOSITION (*FuncTypeDef___C_specific_handler)(struct _EXCEPTION_RECORD *ExceptionRecord,
                                                                  void *EstablisherFrame,
                                                                  struct _CONTEXT *ContextRecord,
                                                                  struct _DISPATCHER_CONTEXT *DispatcherContext);
typedef int (*FuncTypeDef__snprintf)(char *buffer, size_t count, const char *format, ...);
typedef int (*FuncTypeDef__vsnprintf)(char *buffer, size_t count, const char *format, va_list argptr);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwMapViewOfSection)(
    _In_ HANDLE SectionHandle, _In_ HANDLE ProcessHandle, _Inout_ PVOID *BaseAddress, _In_ ULONG_PTR ZeroBits,
    _In_ SIZE_T CommitSize, _Inout_opt_ PLARGE_INTEGER SectionOffset, _Inout_ PSIZE_T ViewSize,
    _In_ SECTION_INHERIT InheritDisposition, _In_ ULONG AllocationType, _In_ ULONG Win32Protect);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwUnmapViewOfSection)(_In_ HANDLE ProcessHandle, _In_opt_ PVOID BaseAddress);
typedef PVOID(NTAPI *FuncTypeDef_MmAllocateMappingAddress)(_In_ SIZE_T NumberOfBytes, _In_ ULONG PoolTag);
typedef VOID(NTAPI *FuncTypeDef_MmFreeMappingAddress)(_In_ PVOID BaseAddress, _In_ ULONG PoolTag);
typedef NTSTATUS(NTAPI *FuncTypeDef_PsLookupProcessByProcessId)(_In_ HANDLE ProcessId, _Outptr_ PEPROCESS *Process);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwOpenProcess)(_Out_ PHANDLE ProcessHandle, _In_ ACCESS_MASK DesiredAccess,
                                                   _In_ POBJECT_ATTRIBUTES ObjectAttributes,
                                                   _In_opt_ PCLIENT_ID ClientId);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwTerminateProcess)(_In_opt_ HANDLE ProcessHandle, _In_ NTSTATUS ExitStatus);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwAllocateVirtualMemory)(_In_ HANDLE ProcessHandle, _Inout_ PVOID *BaseAddress,
                                                              _In_ ULONG_PTR ZeroBits, _Inout_ PSIZE_T RegionSize,
                                                              _In_ ULONG AllocationType, _In_ ULONG Protect);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwFreeVirtualMemory)(_In_ HANDLE ProcessHandle, _Inout_ PVOID *BaseAddress,
                                                         _Inout_ PSIZE_T RegionSize, _In_ ULONG FreeType);
typedef VOID(NTAPI *FuncTypeDef_KeStackAttachProcess)(_In_ PEPROCESS Process, _Out_ PRKAPC_STATE ApcState);
typedef VOID(NTAPI *FuncTypeDef_KeUnstackDetachProcess)(_In_ PRKAPC_STATE ApcState);

/* 内核压缩与过滤 API 函数类型定义 */
typedef NTSTATUS(NTAPI *FuncTypeDef_RtlGetCompressionWorkSpaceSize)(_In_ USHORT CompressionFormatAndEngine,
                                                                    _Out_ PULONG CompressBufferWorkSpaceSize,
                                                                    _Out_ PULONG CompressFragmentWorkSpaceSize);
typedef NTSTATUS(NTAPI *FuncTypeDef_RtlCompressBuffer)(
    _In_ USHORT CompressionFormatAndEngine, _In_reads_bytes_(SourceBufferLength) PUCHAR SourceBuffer,
    _In_ ULONG SourceBufferLength,
    _Out_writes_bytes_to_(DestinationBufferLength, *FinalCompressedSize) PUCHAR DestinationBuffer,
    _In_ ULONG DestinationBufferLength, _In_ ULONG ChunkSize, _Out_ PULONG FinalCompressedSize, _In_ PVOID WorkSpace);
typedef NTSTATUS(NTAPI *FuncTypeDef_RtlDecompressBuffer)(
    _In_ USHORT CompressionFormatAndEngine,
    _Out_writes_bytes_to_(UncompressedBufferSize, *FinalUncompressedSize) PUCHAR UncompressedBuffer,
    _In_ ULONG UncompressedBufferSize, _In_reads_bytes_(CompressedBufferSize) PUCHAR CompressedBuffer,
    _In_ ULONG CompressedBufferSize, _Out_ PULONG FinalUncompressedSize);
typedef NTSTATUS(NTAPI *FuncTypeDef_KfdGetRefCallout)(_In_ UINT32 CalloutId, _Outptr_ PVOID *pCalloutEntry);
typedef VOID(NTAPI *FuncTypeDef_KfdDeRefCallout)(_In_ PVOID pCalloutEntry);

/* ---- Zero-IAT 无 IOCTL 控制信箱 / 事件 / 安全描述符函数类型定义 ---- */
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwCreateSection)(
    _Out_ PHANDLE SectionHandle, _In_ ACCESS_MASK DesiredAccess, _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_opt_ PLARGE_INTEGER MaximumSize, _In_ ULONG SectionPageProtection, _In_ ULONG AllocationAttributes,
    _In_opt_ HANDLE FileHandle);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwCreateEvent)(
    _Out_ PHANDLE EventHandle, _In_ ACCESS_MASK DesiredAccess, _In_opt_ POBJECT_ATTRIBUTES ObjectAttributes,
    _In_ EVENT_TYPE EventType, _In_ BOOLEAN InitialState);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwOpenEvent)(
    _Out_ PHANDLE EventHandle, _In_ ACCESS_MASK DesiredAccess, _In_ POBJECT_ATTRIBUTES ObjectAttributes);
typedef NTSTATUS(NTAPI *FuncTypeDef_MmMapViewInSystemSpace)(
    _In_ PVOID Section, _Outptr_result_bytebuffer_(*ViewSize) PVOID *MappedBase, _Inout_ PSIZE_T ViewSize);
typedef NTSTATUS(NTAPI *FuncTypeDef_MmUnmapViewInSystemSpace)(_In_ PVOID MappedBase);
typedef NTSTATUS(NTAPI *FuncTypeDef_RtlCreateSecurityDescriptor)(
    _Out_ PSECURITY_DESCRIPTOR SecurityDescriptor, _In_ ULONG Revision);
typedef NTSTATUS(NTAPI *FuncTypeDef_RtlSetDaclSecurityDescriptor)(
    _Inout_ PSECURITY_DESCRIPTOR SecurityDescriptor, _In_ BOOLEAN DaclPresent, _In_opt_ PACL Dacl,
    _In_ BOOLEAN DaclDefaulted);
typedef NTSTATUS(NTAPI *FuncTypeDef_RtlCreateAcl)(
    _Out_writes_bytes_(AclLength) PACL Acl, _In_ ULONG AclLength, _In_ ULONG AclRevision);
typedef NTSTATUS(NTAPI *FuncTypeDef_RtlAddAccessAllowedAce)(
    _Inout_ PACL Acl, _In_ ULONG AceRevision, _In_ ACCESS_MASK AccessMask, _In_ PSID Sid);

/* ---- cng.sys 动态密码学函数类型定义 ---- */
typedef struct _MACHENIKE_CNG_PFN
{
    NTSTATUS(NTAPI *BCryptOpenAlgorithmProvider)(PVOID *phAlgorithm, LPCWSTR pszAlgId, LPCWSTR pszImplementation,
                                                 ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptCloseAlgorithmProvider)(PVOID hAlgorithm, ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptCreateHash)(PVOID hAlgorithm, PVOID *phHash, PUCHAR pbHashObject, ULONG cbHashObject,
                                      PUCHAR pbSecret, ULONG cbSecret, ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptDestroyHash)(PVOID hHash);
    NTSTATUS(NTAPI *BCryptHashData)(PVOID hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptFinishHash)(PVOID hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptDuplicateHash)(PVOID hHash, PVOID *phNewHash, PUCHAR pbHashObject, ULONG cbHashObject,
                                         ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptGenRandom)(PVOID hAlgorithm, PUCHAR pbBuffer, ULONG cbBuffer, ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptGenerateSymmetricKey)(PVOID hAlgorithm, PVOID *phKey, PUCHAR pbKeyObject, ULONG cbKeyObject,
                                                PUCHAR pbSecret, ULONG cbSecret, ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptDestroyKey)(PVOID hKey);
    NTSTATUS(NTAPI *BCryptEncrypt)(PVOID hKey, PUCHAR pbInput, ULONG cbInput, PVOID pPaddingInfo, PUCHAR pbIV,
                                   ULONG cbIV, PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptImportKeyPair)(PVOID hAlgorithm, PVOID hImportKey, LPCWSTR pszBlobType, PVOID *phKey,
                                         PUCHAR pbInput, ULONG cbInput, ULONG dwFlags);
    NTSTATUS(NTAPI *BCryptSetProperty)(PVOID hObject, LPCWSTR pszProperty, PUCHAR pbInput, ULONG cbInput,
                                       ULONG dwFlags);
} MACHENIKE_CNG_PFN, *PMACHENIKE_CNG_PFN;

struct _WSK_CLIENT_NPI;
struct _WSK_REGISTRATION;
struct _WSK_PROVIDER_NPI;
typedef NTSTATUS(NTAPI *FuncTypeDef_WskRegister)(_In_ const struct _WSK_CLIENT_NPI *WskClientNpi,
                                                 _Out_ struct _WSK_REGISTRATION *WskRegistration);
typedef NTSTATUS(NTAPI *FuncTypeDef_WskCaptureProviderNPI)(_In_ struct _WSK_REGISTRATION *WskRegistration,
                                                           _In_ ULONG WaitTimeout,
                                                           _Out_ struct _WSK_PROVIDER_NPI *WskProviderNpi);
typedef VOID(NTAPI *FuncTypeDef_WskReleaseProviderNPI)(_In_ struct _WSK_REGISTRATION *WskRegistration);
typedef VOID(NTAPI *FuncTypeDef_WskDeregister)(_In_ struct _WSK_REGISTRATION *WskRegistration);

/* ---- Zero-IAT 扩展内核例程函数类型定义 ---- */
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwUnloadDriver)(_In_ PUNICODE_STRING DriverServiceName);
typedef NTSTATUS(NTAPI *FuncTypeDef_KeWaitForMultipleObjects)(
    _In_ ULONG Count,
    _In_reads_(Count) PVOID Object[],
    _In_ WAIT_TYPE WaitType,
    _In_ KWAIT_REASON WaitReason,
    _In_ KPROCESSOR_MODE WaitMode,
    _In_ BOOLEAN Alertable,
    _In_opt_ PLARGE_INTEGER Timeout,
    _Out_opt_ PKWAIT_BLOCK WaitBlockArray);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwCreateKey)(
    _Out_ PHANDLE KeyHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ POBJECT_ATTRIBUTES ObjectAttributes,
    _Reserved_ ULONG TitleIndex,
    _In_opt_ PUNICODE_STRING Class,
    _In_ ULONG CreateOptions,
    _Out_opt_ PULONG Disposition);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwOpenKey)(
    _Out_ PHANDLE KeyHandle,
    _In_ ACCESS_MASK DesiredAccess,
    _In_ POBJECT_ATTRIBUTES ObjectAttributes);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwQueryValueKey)(
    _In_ HANDLE KeyHandle,
    _In_ PUNICODE_STRING ValueName,
    _In_ KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
    _Out_writes_bytes_to_opt_(Length, *ResultLength) PVOID KeyValueInformation,
    _In_ ULONG Length,
    _Out_ PULONG ResultLength);
typedef NTSTATUS(NTAPI *FuncTypeDef_ZwSetValueKey)(
    _In_ HANDLE KeyHandle,
    _In_ PUNICODE_STRING ValueName,
    _In_opt_ ULONG TitleIndex,
    _In_ ULONG Type,
    _In_reads_bytes_opt_(DataSize) PVOID Data,
    _In_ ULONG DataSize);
typedef KPRIORITY(NTAPI *FuncTypeDef_KeSetPriorityThread)(
    _Inout_ PKTHREAD Thread,
    _In_ KPRIORITY Priority);

/* ---- Zero-IAT 驱动置顶与 APC 调度函数类型定义 ---- */
typedef PVOID(NTAPI *FuncTypeDef_PsGetCurrentThreadWin32Thread)(VOID);
typedef PVOID(NTAPI *FuncTypeDef_PsGetThreadWin32Thread)(_In_ PETHREAD Thread);
typedef PVOID(NTAPI *FuncTypeDef_PsGetProcessPeb)(_In_ PEPROCESS Process);
typedef NTSTATUS(NTAPI *FuncTypeDef_PsLookupThreadByThreadId)(_In_ HANDLE ThreadId, _Outptr_ PETHREAD *Thread);
typedef PEPROCESS(NTAPI *FuncTypeDef_IoThreadToProcess)(_In_ PETHREAD Thread);
typedef VOID(NTAPI *FuncTypeDef_KeInitializeApc)(
    _Out_ PRKAPC Apc,
    _In_ PRKTHREAD Thread,
    _In_ ULONG Environment,
    _In_ PVOID KernelRoutine,
    _In_opt_ PVOID RundownRoutine,
    _In_opt_ PVOID NormalRoutine,
    _In_opt_ KPROCESSOR_MODE ApcMode,
    _In_opt_ PVOID NormalContext);
typedef BOOLEAN(NTAPI *FuncTypeDef_KeInsertQueueApc)(
    _Inout_ PRKAPC Apc,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2,
    _In_ KPRIORITY Increment);
typedef HANDLE(NTAPI *FuncTypeDef_PsGetCurrentThreadId)(VOID);

/* ---- ndis.sys 动态网络协议与微端口直连函数类型定义 (Zero-IAT) ---- */
typedef NTSTATUS(NTAPI *FuncTypeDef_NdisRegisterProtocolDriver)(
    _In_opt_ PVOID ProtocolDriverContext,
    _In_ PVOID ProtocolCharacteristics,
    _Out_ PVOID *NdisProtocolHandle);
typedef VOID(NTAPI *FuncTypeDef_NdisDeregisterProtocolDriver)(
    _In_ PVOID NdisProtocolHandle);
typedef NTSTATUS(NTAPI *FuncTypeDef_NdisOpenAdapterEx)(
    _In_ PVOID NdisProtocolHandle,
    _In_ PVOID ProtocolBindingContext,
    _In_ PVOID OpenParameters,
    _In_ PVOID BindContext,
    _Out_ PVOID *NdisBindingHandle);
typedef NTSTATUS(NTAPI *FuncTypeDef_NdisCloseAdapterEx)(
    _In_ PVOID NdisBindingHandle);
typedef PVOID(NTAPI *FuncTypeDef_NdisAllocateNetBufferListPool)(
    _In_opt_ PVOID NdisHandle,
    _In_ PVOID Parameters);
typedef VOID(NTAPI *FuncTypeDef_NdisFreeNetBufferListPool)(
    _In_ PVOID PoolHandle);
typedef PVOID(NTAPI *FuncTypeDef_NdisAllocateNetBufferAndNetBufferList)(
    _In_ PVOID PoolHandle,
    _In_ USHORT ContextSize,
    _In_ USHORT ContextBackFill,
    _In_opt_ PMDL MdlChain,
    _In_ ULONG DataOffset,
    _In_ SIZE_T DataLength);
typedef VOID(NTAPI *FuncTypeDef_NdisFreeNetBufferList)(
    _In_ PVOID NetBufferList);
typedef VOID(NTAPI *FuncTypeDef_NdisSendNetBufferLists)(
    _In_ PVOID NdisBindingHandle,
    _In_ PVOID NetBufferLists,
    _In_ ULONG PortNumber,
    _In_ ULONG SendFlags);
typedef VOID(NTAPI *FuncTypeDef_NdisReturnNetBufferLists)(
    _In_ PVOID NdisBindingHandle,
    _In_ PVOID NetBufferLists,
    _In_ ULONG ReturnFlags);
typedef NTSTATUS(NTAPI *FuncTypeDef_NdisOidRequest)(
    _In_ PVOID NdisBindingHandle,
    _In_ PVOID OidRequest);
typedef VOID(NTAPI *FuncTypeDef_NdisCancelOidRequest)(
    _In_ PVOID NdisBindingHandle,
    _In_ PVOID RequestId);
typedef NTSTATUS(NTAPI *FuncTypeDef_NdisReEnumerateProtocolBindings)(
    _In_ PVOID NdisProtocolHandle);
typedef PVOID(NTAPI *FuncTypeDef_NdisGetDataBuffer)(
    _In_ PVOID NetBuffer,
    _In_ ULONG BytesNeeded,
    _Out_writes_bytes_to_opt_(BytesNeeded, BytesNeeded) PVOID Storage,
    _In_ ULONG AlignMultiple,
    _In_ ULONG AlignOffset);
typedef VOID(NTAPI *FuncTypeDef_NdisMIndicateReceiveNetBufferLists)(
    _In_ PVOID MiniportAdapterHandle,
    _In_ PVOID NetBufferLists,
    _In_ ULONG PortNumber,
    _In_ ULONG NumberOfNetBufferLists,
    _In_ ULONG ReceiveFlags);

typedef struct _MACHENIKE_NDIS_PFN
{
    FuncTypeDef_NdisRegisterProtocolDriver NdisRegisterProtocolDriver;
    FuncTypeDef_NdisDeregisterProtocolDriver NdisDeregisterProtocolDriver;
    FuncTypeDef_NdisOpenAdapterEx NdisOpenAdapterEx;
    FuncTypeDef_NdisCloseAdapterEx NdisCloseAdapterEx;
    FuncTypeDef_NdisAllocateNetBufferListPool NdisAllocateNetBufferListPool;
    FuncTypeDef_NdisFreeNetBufferListPool NdisFreeNetBufferListPool;
    FuncTypeDef_NdisAllocateNetBufferAndNetBufferList NdisAllocateNetBufferAndNetBufferList;
    FuncTypeDef_NdisFreeNetBufferList NdisFreeNetBufferList;
    FuncTypeDef_NdisSendNetBufferLists NdisSendNetBufferLists;
    FuncTypeDef_NdisReturnNetBufferLists NdisReturnNetBufferLists;
    FuncTypeDef_NdisOidRequest NdisOidRequest;
    FuncTypeDef_NdisCancelOidRequest NdisCancelOidRequest;
    FuncTypeDef_NdisReEnumerateProtocolBindings NdisReEnumerateProtocolBindings;
    FuncTypeDef_NdisGetDataBuffer NdisGetDataBuffer;
    FuncTypeDef_NdisMIndicateReceiveNetBufferLists NdisMIndicateReceiveNetBufferLists;
} MACHENIKE_NDIS_PFN, *PMACHENIKE_NDIS_PFN;

/* ntifs.h/ntddk.h 将 IoCallDriver 宏定义为 IofCallDriver（FASTCALL 版本）
 * 我们的函数指针表字段名使用 IoCallDriver（NTAPI 版本），
 * 必须在结构体定义前取消该宏，否则字段名会被预处理器替换 */
#ifdef IoCallDriver
#undef IoCallDriver
#endif


typedef struct _MACHENIKE_PFN
{
    FuncTypeDef_RtlGetVersion RtlGetVersion;
    FuncTypeDef_RtlInitUnicodeString RtlInitUnicodeString;
    FuncTypeDef_IoAllocateMdl IoAllocateMdl;
    FuncTypeDef_IoFreeMdl IoFreeMdl;
    FuncTypeDef_IoCreateDevice IoCreateDevice;
    FuncTypeDef_IoCreateSymbolicLink IoCreateSymbolicLink;
    FuncTypeDef_IoDeleteDevice IoDeleteDevice;
    FuncTypeDef_IoDeleteSymbolicLink IoDeleteSymbolicLink;
    FuncTypeDef_IofCompleteRequest IofCompleteRequest;
    FuncTypeDef_DbgPrint DbgPrint;
    FuncTypeDef_ProbeForRead ProbeForRead;
    FuncTypeDef_ProbeForWrite ProbeForWrite;
    FuncTypeDef_ExAllocatePoolWithTag ExAllocatePoolWithTag;
    FuncTypeDef_ExFreePoolWithTag ExFreePoolWithTag;
    FuncTypeDef_ZwOpenSection ZwOpenSection;
    FuncTypeDef_ZwClose ZwClose;
    FuncTypeDef_MmProbeAndLockPages MmProbeAndLockPages;
    FuncTypeDef_MmUnlockPages MmUnlockPages;
    FuncTypeDef_MmMapLockedPagesSpecifyCache MmMapLockedPagesSpecifyCache;

    FuncTypeDef_MmGetPhysicalMemoryRanges MmGetPhysicalMemoryRanges;
    FuncTypeDef_KeGetCurrentIrql KeGetCurrentIrql;
    FuncTypeDef_KeQueryActiveProcessors KeQueryActiveProcessors;
    FuncTypeDef_KeSetSystemAffinityThread KeSetSystemAffinityThread;
    FuncTypeDef_KeRevertToUserAffinityThread KeRevertToUserAffinityThread;
    FuncTypeDef_KeQuerySystemTimePrecise KeQuerySystemTimePrecise;
    FuncTypeDef_PsGetCurrentProcessId PsGetCurrentProcessId;
    FuncTypeDef_PsGetProcessId PsGetProcessId;
    FuncTypeDef_PsGetProcessExitStatus PsGetProcessExitStatus;
    FuncTypeDef_PsAcquireProcessExitSynchronization PsAcquireProcessExitSynchronization;
    FuncTypeDef_PsReleaseProcessExitSynchronization PsReleaseProcessExitSynchronization;
    FuncTypeDef_PsGetProcessImageFileName PsGetProcessImageFileName;
    FuncTypeDef_memset memset;
    FuncTypeDef_memcpy memcpy;
    FuncTypeDef_memmove memmove;
    FuncTypeDef_strlen strlen;
    FuncTypeDef_RtlCopyMemory RtlCopyMemory;
    FuncTypeDef_RtlZeroMemory RtlZeroMemory;
    FuncTypeDef_KeDelayExecutionThread KeDelayExecutionThread;


    FuncTypeDef_KeQueryPerformanceCounter KeQueryPerformanceCounter;
    FuncTypeDef_IoAllocateIrp IoAllocateIrp;
    FuncTypeDef_IoFreeIrp IoFreeIrp;
    FuncTypeDef_KeInitializeEvent KeInitializeEvent;
    FuncTypeDef_KeWaitForSingleObject KeWaitForSingleObject;
    FuncTypeDef_KeSetEvent KeSetEvent;
    FuncTypeDef_ZwCreateFile ZwCreateFile;
    FuncTypeDef_ZwReadFile ZwReadFile;
    FuncTypeDef_ZwWriteFile ZwWriteFile;
    FuncTypeDef_ZwDeviceIoControlFile ZwDeviceIoControlFile;
    FuncTypeDef_IoGetDeviceInterfaces IoGetDeviceInterfaces;
    FuncTypeDef_ObReferenceObjectByHandle ObReferenceObjectByHandle;
    FuncTypeDef_ObfDereferenceObject ObfDereferenceObject;
    FuncTypeDef_MmAllocateContiguousMemorySpecifyCache MmAllocateContiguousMemorySpecifyCache;
    FuncTypeDef_MmFreeContiguousMemory MmFreeContiguousMemory;
    /* ACE Bypass 函数指针 */
    FuncTypeDef_IoGetDeviceObjectPointer IoGetDeviceObjectPointer;
    FuncTypeDef_IoAttachDeviceToDeviceStack IoAttachDeviceToDeviceStack;
    FuncTypeDef_IoDetachDevice IoDetachDevice;
    FuncTypeDef_IoCallDriver IoCallDriver;
    FuncTypeDef_ExAcquireFastMutex ExAcquireFastMutex;
    FuncTypeDef_ExReleaseFastMutex ExReleaseFastMutex;

    /* 敏感反作弊特征函数动态解析（ntoskrnl.exe） */
    FuncTypeDef_MmGetVirtualForPhysical MmGetVirtualForPhysical;
    FuncTypeDef_RtlPcToFileHeader RtlPcToFileHeader;
    FuncTypeDef_MmIsAddressValid MmIsAddressValid;
    FuncTypeDef_MmBuildMdlForNonPagedPool MmBuildMdlForNonPagedPool;
    FuncTypeDef_IoGetLowerDeviceObject IoGetLowerDeviceObject;
    FuncTypeDef_ObfReferenceObject ObfReferenceObject;
    FuncTypeDef_IoCancelIrp IoCancelIrp;
    FuncTypeDef_KeInitializeSpinLock KeInitializeSpinLock;
    FuncTypeDef_KeAcquireSpinLockRaiseToDpc KeAcquireSpinLockRaiseToDpc;
    FuncTypeDef_KeReleaseSpinLock KeReleaseSpinLock;
    FuncTypeDef_KeLowerIrql KeLowerIrql;
    FuncTypeDef_KfRaiseIrql KfRaiseIrql;
    FuncTypeDef_KeInitializeMutex KeInitializeMutex;
    FuncTypeDef_KeReleaseMutex KeReleaseMutex;
    FuncTypeDef_KeClearEvent KeClearEvent;
    FuncTypeDef_KeQueryTimeIncrement KeQueryTimeIncrement;
    FuncTypeDef_KeCancelTimer KeCancelTimer;
    PEPROCESS *pPsInitialSystemProcess;
    POBJECT_TYPE *pPsThreadType;
    /* Zero IAT: 新增 ntoskrnl 动态函数与变量 */
    FuncTypeDef_KeSetTimerEx KeSetTimerEx;
    FuncTypeDef_KeInitializeDpc KeInitializeDpc;
    FuncTypeDef_KeInitializeTimerEx KeInitializeTimerEx;
    FuncTypeDef_ExQueueWorkItem ExQueueWorkItem;
    FuncTypeDef_MmFreePagesFromMdl MmFreePagesFromMdl;
    FuncTypeDef_IoReuseIrp IoReuseIrp;
    FuncTypeDef_ObReferenceObjectByName ObReferenceObjectByName;
    POBJECT_TYPE *pIoDriverObjectType;
    FuncTypeDef_KeQueryActiveProcessorCount KeQueryActiveProcessorCount;
    FuncTypeDef_IoGetCurrentProcess IoGetCurrentProcess;
    FuncTypeDef_PsGetProcessSectionBaseAddress PsGetProcessSectionBaseAddress;
    FuncTypeDef_ExAllocatePool2 ExAllocatePool2;
    FuncTypeDef___C_specific_handler pfnCSpecificHandler;
    FuncTypeDef__snprintf pfn_snprintf;
    FuncTypeDef__vsnprintf pfn_vsnprintf;
    FuncTypeDef_ZwMapViewOfSection ZwMapViewOfSection;
    FuncTypeDef_ZwUnmapViewOfSection ZwUnmapViewOfSection;
    FuncTypeDef_MmAllocateMappingAddress MmAllocateMappingAddress;
    FuncTypeDef_MmFreeMappingAddress MmFreeMappingAddress;
    FuncTypeDef_PsLookupProcessByProcessId PsLookupProcessByProcessId;
    FuncTypeDef_ZwOpenProcess ZwOpenProcess;
    FuncTypeDef_ZwTerminateProcess ZwTerminateProcess;
    FuncTypeDef_ZwAllocateVirtualMemory ZwAllocateVirtualMemory;
    FuncTypeDef_ZwFreeVirtualMemory ZwFreeVirtualMemory;
    FuncTypeDef_KeStackAttachProcess KeStackAttachProcess;
    FuncTypeDef_KeUnstackDetachProcess KeUnstackDetachProcess;
    /* 内核压缩 API 函数（来自 ntoskrnl.exe） */
    FuncTypeDef_RtlGetCompressionWorkSpaceSize RtlGetCompressionWorkSpaceSize;
    FuncTypeDef_RtlCompressBuffer RtlCompressBuffer;
    FuncTypeDef_RtlDecompressBuffer RtlDecompressBuffer;
    /* 无头 MDL 物理页分配与解映射（来自 ntoskrnl.exe） */
    FuncTypeDef_MmAllocatePagesForMdl MmAllocatePagesForMdl;
    FuncTypeDef_MmUnmapLockedPages MmUnmapLockedPages;
    /* Zero-IAT 协议与线程拓展函数（来自 ntoskrnl.exe） */
    FuncTypeDef_PsCreateSystemThread PsCreateSystemThread;
    FuncTypeDef_ZwUnloadDriver ZwUnloadDriver;
    FuncTypeDef_KeWaitForMultipleObjects KeWaitForMultipleObjects;
    FuncTypeDef_ZwCreateKey ZwCreateKey;
    FuncTypeDef_ZwOpenKey ZwOpenKey;
    FuncTypeDef_ZwQueryValueKey ZwQueryValueKey;
    FuncTypeDef_ZwSetValueKey ZwSetValueKey;
    FuncTypeDef_KeSetPriorityThread KeSetPriorityThread;
    /* Zero-IAT 无 IOCTL 控制信箱与安全描述符扩展 */
    FuncTypeDef_ZwCreateSection ZwCreateSection;
    FuncTypeDef_ZwCreateEvent ZwCreateEvent;
    FuncTypeDef_ZwOpenEvent ZwOpenEvent;
    FuncTypeDef_MmMapViewInSystemSpace MmMapViewInSystemSpace;
    FuncTypeDef_MmUnmapViewInSystemSpace MmUnmapViewInSystemSpace;
    FuncTypeDef_RtlCreateSecurityDescriptor RtlCreateSecurityDescriptor;
    FuncTypeDef_RtlSetDaclSecurityDescriptor RtlSetDaclSecurityDescriptor;
    FuncTypeDef_RtlCreateAcl RtlCreateAcl;
    FuncTypeDef_RtlAddAccessAllowedAce RtlAddAccessAllowedAce;
    PSE_EXPORTS *pSeExports;
    /* Zero-IAT 驱动置顶与 APC 调度扩展 */
    FuncTypeDef_PsGetCurrentThreadWin32Thread PsGetCurrentThreadWin32Thread;
    FuncTypeDef_PsGetThreadWin32Thread PsGetThreadWin32Thread;
    FuncTypeDef_PsGetProcessPeb PsGetProcessPeb;
    FuncTypeDef_PsLookupThreadByThreadId PsLookupThreadByThreadId;
    FuncTypeDef_IoThreadToProcess IoThreadToProcess;
    FuncTypeDef_KeInitializeApc KeInitializeApc;
    FuncTypeDef_KeInsertQueueApc KeInsertQueueApc;
    FuncTypeDef_PsGetCurrentThreadId PsGetCurrentThreadId;
    /* WSK 套接字函数（来自 netio.sys） */
    FuncTypeDef_WskRegister WskRegister;
    FuncTypeDef_WskCaptureProviderNPI WskCaptureProviderNPI;
    FuncTypeDef_WskReleaseProviderNPI WskReleaseProviderNPI;
    FuncTypeDef_WskDeregister WskDeregister;
    /* WFP 过滤回调函数（来自 netio.sys） */
    FuncTypeDef_KfdGetRefCallout KfdGetRefCallout;
    FuncTypeDef_KfdDeRefCallout KfdDeRefCallout;
} MACHENIKE_PFN, *PMACHENIKE_PFN;

typedef struct _MACHENIKE_KERNEL_INTERFACE
{
    MACHENIKE_PFN Func;
    MACHENIKE_CNG_PFN Cng;
    MACHENIKE_NDIS_PFN Ndis;
    ULONG HashStringImulMagicValue;
    PPHYSICAL_MEMORY_RANGE MmPhysicalMemoryRange;
    LARGE_INTEGER NtBuildNumber;
    LARGE_INTEGER NtBuildNumberAddr;
    LARGE_INTEGER KernelBase;
    LARGE_INTEGER Cr3;

    ULONGLONG Step;
    ULONG Salt4;
    UCHAR SipHashKey[16];
    struct _MACHENIKE_KERNEL_INTERFACE *StealthContext;
} MACHENIKE_KERNEL_INTERFACE, *PMACHENIKE_KERNEL_INTERFACE;

/* ---- Zero IAT 安全字符串与内存辅助例程（杜绝 CRT 与 ntoskrnl 静态绑定） ---- */
static __forceinline SIZE_T SafeCompareMemory(const void *Source1, const void *Source2, SIZE_T Length)
{
    if (!Source1 || !Source2 || Length == 0)
        return 0;
    const UCHAR *s1 = (const UCHAR *)Source1;
    const UCHAR *s2 = (const UCHAR *)Source2;
    SIZE_T i = 0;
    while (i + sizeof(ULONG64) <= Length)
    {
        if (*(const ULONG64 *)(s1 + i) != *(const ULONG64 *)(s2 + i))
            break;
        i += sizeof(ULONG64);
    }
    while (i < Length)
    {
        if (s1[i] != s2[i])
            break;
        i++;
    }
    return i;
}

static __forceinline VOID SafeInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString)
{
    if (DestinationString)
    {
        DestinationString->Length = 0;
        DestinationString->MaximumLength = 0;
        DestinationString->Buffer = (PWSTR)SourceString;
        if (SourceString)
        {
            USHORT len = 0;
            while (SourceString[len] != 0)
                len++;
            DestinationString->Length = len * sizeof(WCHAR);
            DestinationString->MaximumLength = (len + 1) * sizeof(WCHAR);
        }
    }
}

static __forceinline VOID SafeStrncpy(char *dst, size_t dstSize, const char *src)
{
    if (!dst || dstSize == 0)
        return;
    if (!src)
    {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < dstSize && src[i] != '\0')
    {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static __forceinline size_t SafeStrlen(const char *str)
{
    if (!str)
        return 0;
    size_t len = 0;
    while (str[len] != '\0')
        len++;
    return len;
}
#ifndef strlen
#define strlen SafeStrlen
#endif

static __forceinline int SafeStrnicmp(const char *s1, const char *s2, size_t n)
{
    if (!s1 || !s2 || n == 0)
        return 0;
    for (size_t i = 0; i < n; i++)
    {
        char c1 = s1[i];
        char c2 = s2[i];
        if (c1 >= 'A' && c1 <= 'Z')
            c1 += 32;
        if (c2 >= 'A' && c2 <= 'Z')
            c2 += 32;
        if (c1 != c2 || c1 == '\0')
            return (unsigned char)c1 - (unsigned char)c2;
    }
    return 0;
}
#ifndef _strnicmp
#define _strnicmp SafeStrnicmp
#endif

static __forceinline int SafeWcsnicmp(const wchar_t *s1, const wchar_t *s2, size_t n)
{
    if (!s1 || !s2 || n == 0)
        return 0;
    for (size_t i = 0; i < n; i++)
    {
        wchar_t c1 = s1[i];
        wchar_t c2 = s2[i];
        if (c1 >= L'A' && c1 <= L'Z')
            c1 += 32;
        if (c2 >= L'A' && c2 <= L'Z')
            c2 += 32;
        if (c1 != c2 || c1 == L'\0')
            return (int)c1 - (int)c2;
    }
    return 0;
}
#ifndef _wcsnicmp
#define _wcsnicmp SafeWcsnicmp
#endif

static __forceinline int SafeStrncmp(const char *s1, const char *s2, size_t n)
{
    if (!s1 || !s2 || n == 0)
        return 0;
    for (size_t i = 0; i < n; i++)
    {
        if (s1[i] != s2[i] || s1[i] == '\0')
            return (unsigned char)s1[i] - (unsigned char)s2[i];
    }
    return 0;
}
#ifndef strncmp
#define strncmp SafeStrncmp
#endif

static __forceinline char *SafeStrstr(const char *haystack, const char *needle)
{
    if (!haystack || !needle)
        return NULL;
    if (!*needle)
        return (char *)haystack;
    for (; *haystack; haystack++)
    {
        const char *h = haystack;
        const char *n = needle;
        while (*h && *n && (*h == *n))
        {
            h++;
            n++;
        }
        if (!*n)
            return (char *)haystack;
    }
    return NULL;
}
#ifndef strstr
#define strstr SafeStrstr
#endif

static __forceinline VOID SafeStallExecution(ULONG MicroSeconds)
{
    ULONG count = MicroSeconds * 100;
    for (ULONG i = 0; i < count; i++)
    {
        _mm_pause();
    }
}
#ifndef KeStallExecutionProcessor
#define KeStallExecutionProcessor SafeStallExecution
#endif


static __forceinline PMACHENIKE_KERNEL_INTERFACE GetActiveUserVar(PDEVICE_OBJECT pDevObj)
{
    if (!pDevObj || !pDevObj->DeviceExtension)
        return NULL;
    return (PMACHENIKE_KERNEL_INTERFACE)pDevObj->DeviceExtension;
}
struct _KLDR_DATA_TABLE_ENTRY;
#define ACE_MAX_TRACKED_MODULES 16
typedef struct _ACE_MODULE_RANGE
{
    ULONG_PTR Base;
    ULONG_PTR End;
    ULONG Hash;
    WCHAR Name[32];
} ACE_MODULE_RANGE;

#ifdef __cplusplus
extern "C"
{
#endif

    extern PMACHENIKE_KERNEL_INTERFACE g_pGlobalUserVar;
    struct _KLDR_DATA_TABLE_ENTRY;
    extern struct _KLDR_DATA_TABLE_ENTRY* g_pPersistentModuleListAnchor;
    extern ACE_MODULE_RANGE g_AceModules[ACE_MAX_TRACKED_MODULES];
    extern ULONG g_AceModuleCount;
    extern BOOLEAN g_bAceDetected;
    extern volatile LONGLONG g_GameProcessStartTime;

    FORCEINLINE BOOLEAN IsAddressInAceModules(ULONG_PTR Address)
    {
        if (!g_bAceDetected || !Address)
            return FALSE;
        for (ULONG i = 0; i < g_AceModuleCount && i < ACE_MAX_TRACKED_MODULES; i++)
        {
            if (Address >= g_AceModules[i].Base && Address < g_AceModules[i].End)
                return TRUE;
        }
        return FALSE;
    }

    FORCEINLINE VOID ResolveAceModuleInfo(ULONG_PTR Address, WCHAR *outModName, ULONG_PTR *outModBase, ULONG_PTR *outRva)
    {
        if (outModName)
            outModName[0] = L'\0';
        if (outModBase)
            *outModBase = 0;
        if (outRva)
            *outRva = 0;

        if (!Address || !g_bAceDetected)
            return;

        for (ULONG i = 0; i < g_AceModuleCount && i < ACE_MAX_TRACKED_MODULES; i++)
        {
            if (Address >= g_AceModules[i].Base && Address < g_AceModules[i].End)
            {
                if (outModBase)
                    *outModBase = g_AceModules[i].Base;
                if (outRva)
                    *outRva = Address - g_AceModules[i].Base;
                if (outModName)
                {
                    for (ULONG c = 0; c < 31 && g_AceModules[i].Name[c]; c++)
                        outModName[c] = g_AceModules[i].Name[c];
                    outModName[31] = L'\0';
                }
                return;
            }
        }
    }

#ifndef STATUS_SECURITY_CHECKS_FAILED
#define STATUS_SECURITY_CHECKS_FAILED ((NTSTATUS)0xC0000424L)
#endif

#ifdef __cplusplus
}
#endif

/* 全局零导入表例程重定向 (Zero-IAT Macros) */
#ifdef KeInitializeSpinLock
#undef KeInitializeSpinLock
#endif
#define KeInitializeSpinLock(SpinLock) \
    do { \
        if (g_pGlobalUserVar && g_pGlobalUserVar->Func.KeInitializeSpinLock) \
            (g_pGlobalUserVar->Func.KeInitializeSpinLock)(SpinLock); \
        else \
            *(SpinLock) = 0; \
    } while (0)

#ifdef KeAcquireSpinLock
#undef KeAcquireSpinLock
#endif
#define KeAcquireSpinLock(SpinLock, OldIrql) \
    do { \
        if (g_pGlobalUserVar && g_pGlobalUserVar->Func.KeAcquireSpinLockRaiseToDpc) \
            *(OldIrql) = (g_pGlobalUserVar->Func.KeAcquireSpinLockRaiseToDpc)(SpinLock); \
        else \
            *(OldIrql) = PASSIVE_LEVEL; \
    } while (0)

#ifdef KeReleaseSpinLock
#undef KeReleaseSpinLock
#endif
#define KeReleaseSpinLock(SpinLock, NewIrql) \
    do { \
        if (g_pGlobalUserVar && g_pGlobalUserVar->Func.KeReleaseSpinLock) \
            (g_pGlobalUserVar->Func.KeReleaseSpinLock)(SpinLock, NewIrql); \
    } while (0)
