#pragma once
#include "../Core/Common.h"
#include "../vt/VtBootstrapDriver/common/payload_abi.h"
#include "../vt/VtBootstrapDriver/common/mapctl_ioctl.h"
#include "../vt/VtBootstrapDriver/common/vt_call_abi.h"

// ============================================================================
// VtEngine: VMX-Root Hypervisor (TestDriver + payloadRuntime) 全协议纯静态桥接引擎
// 遵循准则：
// 1. 零成本静态抽象 (ADR-0030)：0 虚函数、0 vtable、0 胶水透传层、0 静态导入表 (ADR-0034)
// 2. 100% 协议覆盖：完整迁移 hv::hypercall_code (0~95)、payload_status、mapctl_hv_diag、
//    EPT 读写执行分离 Hook、.text EH 双视图、DBG_DISPATCH 调试与 PTE_SEAL
// ============================================================================

#define VT_HYPERCALL_KEY          0x88554466885ULL
#define VT_HYPERVISOR_SIGNATURE   0x73623F64ULL // 'sb?d'

#pragma pack(push, 8)

enum VT_HYPERCALL_CODE : ULONG64
{
    VT_HC_PING = 0,
    VT_HC_TEST = 1,
    VT_HC_UNLOAD = 2,
    VT_HC_READ_PHYS_MEM = 3,
    VT_HC_WRITE_PHYS_MEM = 4,
    VT_HC_READ_VIRT_MEM = 5,
    VT_HC_WRITE_VIRT_MEM = 6,
    VT_HC_QUERY_PROCESS_CR3 = 7,
    VT_HC_INSTALL_EPT_HOOK = 8,
    VT_HC_REMOVE_EPT_HOOK = 9,
    VT_HC_FLUSH_LOGS = 10,
    VT_HC_GET_PHYSICAL_ADDRESS = 11,
    VT_HC_HIDE_PHYSICAL_PAGE = 12,
    VT_HC_UNHIDE_PHYSICAL_PAGE = 13,
    VT_HC_GET_HV_BASE = 14,
    VT_HC_INSTALL_MMR = 15,
    VT_HC_REMOVE_MMR = 16,
    VT_HC_REMOVE_ALL_MMRS = 17,
    VT_HC_INSTALL_BREAKPOINT_HOOK = 18,
    VT_HC_REMOVE_BREAKPOINT_HOOK = 19,
    VT_HC_ADD_PROTECT_PROCESS = 20,
    VT_HC_REMOVE_PROTECT_PROCESS = 21,
    VT_HC_ADD_MMR_POINT = 22,
    VT_HC_DELETE_MMR_POINT = 23,
    VT_HC_ADD_CR3_MONITOR = 24,
    VT_HC_REMOVE_CR3_MONITOR = 25,
    VT_HC_OPEN_CR3_MONITOR_CHECK_THREAD = 26,
    VT_HC_CLOSE_CR3_MONITOR_CHECK_THREAD = 27,
    VT_HC_OPEN_CR3_MONITOR_CHECK_RIP = 28,
    VT_HC_CLOSE_CR3_MONITOR_CHECK_RIP = 29,
    VT_HC_END_CR3_MONITOR_HOOK = 30,
    VT_HC_ADD_CR3_MONITOR_THREAD = 31,
    VT_HC_REMOVE_CR3_MONITOR_THREAD = 32,
    VT_HC_ACTIVE_CR3_MONITOR_DATA_REGION = 33,
    VT_HC_ADD_CR3_MAP = 34,
    VT_HC_ADD_CR3_MAP_BY_USER_MODE = 35,
    VT_HC_REMOVE_CR3_MAP = 36,
    VT_HC_GET_INFO = 37,
    VT_HC_START_GET_GAME_CR3 = 38,
    VT_HC_START_GET_GAME_CR3_BY_PID = 39,
    VT_HC_GET_GAME_PATH = 40,
    VT_HC_GET_GAME_MODULE_BASE = 41,
    VT_HC_HIDE_HV = 42,
    VT_HC_UNHIDE_HV = 43,
    VT_HC_ADD_REAL_CR3 = 44,
    VT_HC_READ_GAME_MEM = 45,
    VT_HC_WRITE_GAME_MEM = 46,
    VT_HC_HIDE_CACHE_INFO = 47,
    VT_HC_UNHIDE_CACHE_INFO = 48,
    VT_HC_GET_GAMEVT_IMAGE_BASE = 49,
    VT_HC_SAVE_GAMEVT_IMAGE_BASE = 50,
    VT_HC_CALL_FUNCTION = 51,
    VT_HC_ADD_VMCALL_HOOK = 52,
    VT_HC_ENABLE_VMCALL_HOOK = 53,
    VT_HC_DISABLE_VMCALL_HOOK = 54,
    VT_HC_REMOVE_VMCALL_HOOK = 55,
    VT_HC_EH_INSTALL = 56,
    VT_HC_EH_REMOVE = 57,
    VT_HC_EH_ENABLE = 58,
    VT_HC_EH_DISABLE = 59,
    VT_HC_EH_WRITE = 60,
    VT_HC_EH_GET_VA = 61,
    VT_HC_EH_REMOVE_ALL_BY_PROCESS = 62,
    VT_HC_VH_INSTALL = 63,
    VT_HC_VH_INSTALL_RET_ABS = 64,
    VT_HC_VH_ENABLE = 65,
    VT_HC_VH_DISABLE = 66,
    VT_HC_VH_REMOVE = 67,
    VT_HC_VH_UNINIT = 68,
    VT_HC_VH_FIND_BLANK = 69,
    VT_HC_VH_FIND_BLANK_PAGE = 70,
    VT_HC_VH_INIT_TRAMP_POOL = 71,
    VT_HC_VH_TRAMP_ADD_PAGE = 72,
    VT_HC_VH_TRAMP_ADD_SLOT = 73,
    VT_HC_VH_TRAMP_SET_READY = 74,
    VT_HC_PREPARE_SELF_HIDE_ADD = 75,
    VT_HC_PREPARE_SELF_HIDE_COMMIT = 76,
    VT_HC_SET_AFFINITY_LOCK = 77,
    VT_HC_GET_POOL_BLOCKS = 78,
    VT_HC_GET_HIDE_DIAG = 79,
    VT_HC_HIDE_PFN_LIST = 80,
    VT_HC_EPT_PROBE_INSTALL = 81,
    VT_HC_EPT_PROBE_REMOVE = 82,
    VT_HC_EPT_PROBE_GET_HITS = 83,
    VT_HC_EPT_PROBE_CLEAR_HITS = 84,
    VT_HC_GET_RESIDENT_HV_DIAG = 85,
    VT_HC_SET_HOST_RSP = 86,
    VT_HC_MAP_HOST_RANGE = 87,
    VT_HC_SET_HOST_RIP = 88,
    VT_HC_SET_KEEP_HV_ON_UNLOAD = 89,
    VT_HC_DBG_DISPATCH = 90,
    VT_HC_GET_PAYLOAD_STATUS = 91,
    VT_HC_SET_PAYLOAD_MODE = 92,
    VT_HC_PAYLOAD_PING = 93,
    VT_HC_VERIFY_HIDE_PFN_LIST = 94,
    VT_HC_UNHIDE_PFN_LIST = 95,
    VT_HC_SET_MACHENIKE_STATUS = 96,
    VT_HC_GET_MACHENIKE_STATUS = 97,
};

enum VT_EH_VIEW_MODE : ULONG
{
    VT_EH_VIEW_EXEC_SHADOW_READ_ORIGINAL = 0,
    VT_EH_VIEW_EXEC_ORIGINAL_READ_SHADOW = 1,
    VT_EH_VIEW_EXEC_SHADOW_READ_ZERO = 2,
};

static_assert(VT_HC_VH_FIND_BLANK_PAGE == 70, "VT hypercall ABI drift");
static_assert(VT_HC_PREPARE_SELF_HIDE_ADD == 75, "VT hypercall ABI drift");
static_assert(VT_HC_GET_HIDE_DIAG == 79, "VT hypercall ABI drift");
static_assert(VT_HC_HIDE_PFN_LIST == 80, "VT hypercall ABI drift");
static_assert(VT_HC_GET_RESIDENT_HV_DIAG == 85, "VT hypercall ABI drift");
static_assert(VT_HC_SET_HOST_RSP == 86, "VT hypercall ABI drift");
static_assert(VT_HC_MAP_HOST_RANGE == 87, "VT hypercall ABI drift");
static_assert(VT_HC_SET_HOST_RIP == 88, "VT hypercall ABI drift");
static_assert(VT_HC_SET_KEEP_HV_ON_UNLOAD == 89, "VT hypercall ABI drift");
static_assert(VT_HC_DBG_DISPATCH == 90, "VT hypercall ABI drift");
static_assert(VT_HC_GET_PAYLOAD_STATUS == 91, "VT hypercall ABI drift");
static_assert(VT_HC_SET_PAYLOAD_MODE == 92, "VT hypercall ABI drift");
static_assert(VT_HC_PAYLOAD_PING == 93, "VT hypercall ABI drift");
static_assert(VT_HC_VERIFY_HIDE_PFN_LIST == 94, "VT hypercall ABI drift");
static_assert(VT_HC_UNHIDE_PFN_LIST == 95, "VT hypercall ABI drift");
static_assert(VT_HC_SET_MACHENIKE_STATUS == 96, "VT hypercall ABI drift");
static_assert(VT_HC_GET_MACHENIKE_STATUS == 97, "VT hypercall ABI drift");

typedef struct _VT_HYPERCALL_INPUT
{
    ULONG64 Flags;   // ((VT_HYPERCALL_KEY << 8) | (Code & 0xFF))
    ULONG64 Args[6]; // rcx, rdx, r8, r9, r10, r11
} VT_HYPERCALL_INPUT, *PVT_HYPERCALL_INPUT;

// Resident Debug Dispatch (VT_HC_DBG_DISPATCH) 协议常量与结构
#define VT_DBG_MAGIC       0x56444247U // 'VDBG'
#define VT_DBG_ABI_VERSION 1

enum VT_DBG_SUBCMD : ULONG
{
    VT_DBG_SESSION_OPEN           = 0x1000,
    VT_DBG_SESSION_CLOSE          = 0x1001,
    VT_DBG_SESSION_HEARTBEAT      = 0x1002,
    VT_DBG_EVENT_STATS            = 0x1003,
    VT_DBG_TRANSLATE_VA           = 0x2000,
    VT_DBG_QUERY_PTE              = 0x2001,
    VT_DBG_READ_VA                = 0x2002,
    VT_DBG_READ_VA_BATCH          = 0x2003,
    VT_DBG_READ_PA                = 0x2004,
    VT_DBG_PTE_SEAL               = 0x2005,
    VT_DBG_DUMP_RANGE             = 0x3000,
    VT_DBG_WATCH_EXEC_ADD         = 0x4100,
    VT_DBG_WATCH_EXEC_REMOVE      = 0x4101,
    VT_DBG_WATCH_EXEC_POLL_COMPAT = 0x4102,
    VT_DBG_EVENT_POLL             = 0x5000,
    VT_DBG_EVENT_RING_STATS       = 0x5001,
    VT_DBG_CLEAR_EVENTS           = 0x5002,
    VT_DBG_EVENT_SELFTEST         = 0x5003,
    VT_DBG_VMCALL_HOOK_EVENTS_SET = 0x5004,
    VT_DBG_VMCALL_HOOK_EVENTS_POLL = 0x5005,
    VT_DBG_WATCH_ADD              = 0x6000,
    VT_DBG_WATCH_REMOVE           = 0x6001,
    VT_DBG_WATCH_CLEAR_SESSION    = 0x6002,
    VT_DBG_WATCH_STATS            = 0x6003,
    VT_DBG_CALL_USER              = VT_CALL_SUBCMD_USER,
    VT_DBG_CALL_KERNEL            = VT_CALL_SUBCMD_KERNEL,
};

enum VT_DBG_PTE_SEAL_FLAGS : ULONG
{
    VT_DBG_PTE_SEAL_FLAG_SYSTEM_CR3 = (1U << 0),
    VT_DBG_PTE_SEAL_FLAG_SET_WRITE  = (1U << 1),
    VT_DBG_PTE_SEAL_FLAG_SET_NX     = (1U << 2),
    VT_DBG_PTE_SEAL_FLAG_DRY_RUN    = (1U << 3),
};

typedef struct _VT_DBG_PACKET_HEADER
{
    ULONG  Magic;
    USHORT Version;
    USHORT Size;
    ULONG  Subcmd;
    ULONG  Flags;
    ULONG64 Session;
    ULONG64 Seq;
} VT_DBG_PACKET_HEADER;

typedef struct _VT_DBG_RESULT_HEADER
{
    ULONG  Magic;
    USHORT Version;
    USHORT Size;
    ULONG  Status;
    ULONG  Flags;
    ULONG64 Session;
    ULONG64 Seq;
    ULONG64 BytesWritten;
} VT_DBG_RESULT_HEADER;

enum VT_DBG_EVENT_TYPE : USHORT
{
    VT_DBG_EVT_NONE = 0,
    VT_DBG_EVT_EXEC = 1,
    VT_DBG_EVT_READ = 2,
    VT_DBG_EVT_WRITE = 3,
    VT_DBG_EVT_TRANSLATE_FAIL = 4,
    VT_DBG_EVT_STORM_DISABLED = 5,
    VT_DBG_EVT_VMCALL_HOOK = 6,
};

typedef struct _VT_DBG_EVENT
{
    ULONG64 Sequence;
    ULONG64 Tsc;
    ULONG   Cpu;
    USHORT  Type;
    USHORT  Size;
    ULONG64 Session;
    ULONG64 WatchId;
    ULONG64 Cr3;
    ULONG64 Rip;
    ULONG64 Rsp;
    ULONG64 Gla;
    ULONG64 Gpa;
    ULONG64 Qualification;
    ULONG64 Rax;
    ULONG64 Rcx;
    ULONG64 Rdx;
    ULONG64 R8;
    ULONG64 R9;
    UCHAR   Sample[32];
} VT_DBG_EVENT;

typedef struct _VT_DBG_EVENT_POLL_REQ
{
    VT_DBG_PACKET_HEADER Header;
    ULONG64 AfterSeq;
    ULONG   MaxCount;
    ULONG   Flags;
} VT_DBG_EVENT_POLL_REQ;

typedef struct _VT_DBG_EVENT_POLL_RSP
{
    VT_DBG_RESULT_HEADER Header;
    ULONG64 NextSeq;
    ULONG64 Dropped;
    ULONG   Count;
    ULONG   Capacity;
} VT_DBG_EVENT_POLL_RSP;

typedef struct _VT_DBG_VMCALL_HOOK_EVENTS_SET_REQ
{
    VT_DBG_PACKET_HEADER Header;
    ULONG   Enabled;
    ULONG   Reserved;
} VT_DBG_VMCALL_HOOK_EVENTS_SET_REQ;

typedef struct _VT_VMCALL_HOOK_EVENT
{
    ULONG64 Sequence;
    ULONG64 Tsc;
    ULONG   Cpu;
    ULONG   CallbackId;
    ULONG64 GuestCr3;
    ULONG64 GuestRip;
    ULONG64 GuestRsp;
    ULONG64 TargetVa;
    ULONG64 TrampolineVa;
    ULONG64 TargetResumeVa;
    ULONG64 Rax;
    ULONG64 Rcx;
    ULONG64 Rdx;
    ULONG64 R8;
    ULONG64 R9;
} VT_VMCALL_HOOK_EVENT;

typedef VOID (*PFN_VT_VMCALL_HOOK_EVENT_CALLBACK)(
    _In_ const VT_VMCALL_HOOK_EVENT *Event,
    _In_opt_ PVOID Context);

typedef struct _VT_DBG_PTE_SEAL_REQ
{
    VT_DBG_PACKET_HEADER Header;
    ULONG64 Cr3;
    ULONG64 Va;
    ULONG64 PageCount;
    ULONG   Kind;
    ULONG   Flags;
} VT_DBG_PTE_SEAL_REQ;

typedef struct _VT_DBG_PTE_SEAL_PAGE
{
    ULONG64 Va;
    ULONG64 Gpa;
    ULONG64 PtePa;
    ULONG64 Before;
    ULONG64 After;
    ULONG   Status;
    ULONG   PageSize;
} VT_DBG_PTE_SEAL_PAGE;

typedef struct _VT_DBG_PTE_SEAL_RSP
{
    VT_DBG_RESULT_HEADER Header;
    ULONG64 Cr3;
    ULONG64 Base;
    ULONG64 Requested;
    ULONG64 Done;
    ULONG64 Changed;
    ULONG64 Failed;
    ULONG64 LastVpid;
    ULONG   Kind;
    ULONG   Flags;
    VT_DBG_PTE_SEAL_PAGE First;
    VT_DBG_PTE_SEAL_PAGE Last;
} VT_DBG_PTE_SEAL_RSP;

#pragma pack(pop)

#ifdef __cplusplus
class VtEngine
{
  public:
    // 1. 生命周期与状态探测
    static BOOLEAN Initialize(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar, _In_ ULONG BootFlags);
    static VOID Cleanup(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar);
    static BOOLEAN IsActive(VOID);
    static BOOLEAN IsPayloadResident(VOID);

    // 2. 底层通用 VMCALL 陷入原语 (支持任意 0~95 号 Hypercall)
    static ULONG64 RawHypercall(_In_ VT_HYPERCALL_CODE Code,
                                _In_ ULONG64 Arg0 = 0,
                                _In_ ULONG64 Arg1 = 0,
                                _In_ ULONG64 Arg2 = 0,
                                _In_ ULONG64 Arg3 = 0,
                                _In_ ULONG64 Arg4 = 0,
                                _In_ ULONG64 Arg5 = 0);

    // 3. 探针与常驻诊断状态查询
    static BOOLEAN ProbeHypervisorActive(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar = NULL,
                                         _Out_opt_ PBOOLEAN OutHvOk = NULL,
                                         _Out_opt_ PBOOLEAN OutPayloadOk = NULL,
                                         _Out_opt_ PULONG64 OutPong = NULL);
    static BOOLEAN PingHv(VOID);
    static BOOLEAN PingPayload(_In_ ULONG64 Nonce, _Out_opt_ PULONG64 OutPong);
    static BOOLEAN GetPayloadStatus(_Out_ payload_status *OutStatus);
    static BOOLEAN GetResidentHvDiag(_Out_ mapctl_hv_diag *OutDiag);
    static BOOLEAN SetPayloadMode(_In_ ULONG64 Kind, _In_ ULONG64 Mode);

    // 4. 物理页/虚拟内存与进程 CR3 原语 (供 LeechCoreEngine 与业务模块直连调用)
    static ULONG64 GetPhysicalAddress(_In_ ULONG64 Cr3, _In_ ULONG64 Va);
    static ULONG64 QueryProcessCr3(_In_ ULONG64 TargetPid);
    static ULONG64 ReadPhysicalMemory(_In_ ULONG64 PhysAddr, _Out_writes_bytes_(Size) PVOID Buffer, _In_ ULONG Size);
    static ULONG64 WritePhysicalMemory(_In_ ULONG64 PhysAddr, _In_reads_bytes_(Size) const VOID *Buffer, _In_ ULONG Size);
    static ULONG64 ReadVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_writes_bytes_(Size) PVOID Buffer, _In_ ULONG Size);
    static ULONG64 WriteVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _In_reads_bytes_(Size) const VOID *Buffer, _In_ ULONG Size);

    // 5. EPT Hook / VMCALL Hook / MMR / 进程保护全套管理接口
    static BOOLEAN EhInstall(_In_ ULONG64 Process, _In_ ULONG64 Va, _In_ BOOLEAN FullZero, _In_ ULONG ViewMode);
    static BOOLEAN EhRemove(_In_ ULONG64 Process, _In_ ULONG64 Va);
    static BOOLEAN EhEnable(_In_ ULONG64 Process, _In_ ULONG64 Va);
    static BOOLEAN EhDisable(_In_ ULONG64 Process, _In_ ULONG64 Va);
    static BOOLEAN EhWrite(_In_ ULONG64 Process, _In_ ULONG64 Va, _In_ const VOID *Buffer, _In_ ULONG64 Size);
    static ULONG64 EhGetFakeVa(_In_ ULONG64 Process, _In_ ULONG64 Va);
    static BOOLEAN EhRemoveAllByProcess(_In_ ULONG64 Process);

    // 分阶段接口：先为 R3 shellcode 页建立双视图，再单独安装跳转到 shellcode 的 Hook。
    static BOOLEAN InstallShellcodeDualView(_In_ ULONG64 Process,
                                             _In_ ULONG64 ShellcodeEntryVa);
    static BOOLEAN RemoveShellcodeDualView(_In_ ULONG64 Process,
                                            _In_ ULONG64 ShellcodeEntryVa);
    static BOOLEAN InstallHookToShellcode(_In_ ULONG64 Process,
                                           _In_ ULONG64 HookVa,
                                           _In_ ULONG64 ShellcodeEntryVa,
                                           _In_reads_bytes_(HookPatchSize) const VOID *HookPatch,
                                           _In_ ULONG HookPatchSize);
    // 生成 x64 `mov rax, ShellcodeEntryVa; jmp rax` 入口补丁后安装 Hook。
    static BOOLEAN InstallHookToShellcodeEntry(_In_ ULONG64 Process,
                                                _In_ ULONG64 HookVa,
                                                _In_ ULONG64 ShellcodeEntryVa,
                                                _In_ ULONG HookPatchSize);
    static BOOLEAN RemoveHookToShellcode(_In_ ULONG64 Process,
                                          _In_ ULONG64 HookVa);

#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
    // 使用嵌入镜像中的 X2/CustomHookDispatch2 安装一个独立副槽挂钩点。
    // SlotVa 必须指向 dataBase + PAGE_SIZE 的独立 4KB 槽位页。
    static BOOLEAN InstallAdditionalShellcodeHook(_In_ ULONG64 Process,
                                                    _In_ ULONG64 HookVa,
                                                    _In_ ULONG64 SlotVa,
                                                    _In_ ULONG HookPatchSize);
    static BOOLEAN RemoveAdditionalShellcodeHook(_In_ ULONG64 Process,
                                                  _In_ ULONG64 HookVa);
#endif

    // 兼容旧调用方：等价于“InstallShellcodeDualView + InstallHookToShellcode”。
    static BOOLEAN InstallShellcodeDualView(_In_ ULONG64 Process,
                                             _In_ ULONG64 HookVa,
                                             _In_ ULONG64 ShellcodeEntryVa,
                                             _In_reads_bytes_(HookPatchSize) const VOID *HookPatch,
                                             _In_ ULONG HookPatchSize);
    // 兼容旧调用方：按 Hook -> shellcode 顺序拆除。
    static BOOLEAN RemoveShellcodeDualView(_In_ ULONG64 Process,
                                            _In_ ULONG64 HookVa,
                                            _In_ ULONG64 ShellcodeEntryVa);

    // 调试用例：定位 notepad.exe 的非执行数据页并安装执行原页/读取零页钩子。
    static BOOLEAN RunNotepadNptTest(_In_ PMACHENIKE_KERNEL_INTERFACE UserVar);
    // 在 PASSIVE_LEVEL 轮询远端 RuntimeSlot；state == 3 时走统一 Hook/视图/页回收路径。
    static VOID PollNotepadShellcodeState(VOID);
    static VOID CleanupNotepadNptTest(VOID);

    static ULONG64 VhInstall(_In_ ULONG64 TargetVa, _In_ ULONG64 HookType, _In_ ULONG64 Process, _In_ BOOLEAN FilterByProcess);
    static BOOLEAN VhEnable(_In_ ULONG64 SlotIdx);
    static BOOLEAN VhDisable(_In_ ULONG64 SlotIdx);
    static BOOLEAN VhRemove(_In_ ULONG64 SlotIdx);

    static ULONG64 InstallMmr(_In_ ULONG64 PhysAddr, _In_ ULONG Size, _In_ UCHAR Mode);
    static BOOLEAN RemoveMmr(_In_ ULONG64 MmrHandle);
    static BOOLEAN RemoveAllMmrs(VOID);

    static ULONG64 DbgDispatch(_In_ ULONG Subcmd,
                               _In_opt_ const VOID *InBuf,
                               _In_ ULONG64 InSize,
                               _Out_opt_ PVOID OutBuf,
                               _In_ ULONG64 OutSize,
                               _In_ ULONG64 FlagsOrSession = 0);

    // VM-Exit 仅入队固定宽度事件；回调始终由 PASSIVE_LEVEL 维护工作项执行。
    //
    // RegisterVmcallHookEventCallback 用法：
    //   VtEngine::RegisterVmcallHookEventCallback(CallbackId, OnHookEvent, Context);
    // CallbackId 必须与 Hook 的 CallbackId 一致（事件中的 WatchId）；首次注册启用事件生产者。
    // 仅允许在 PASSIVE_LEVEL、VtEngine 已激活且 ResidentPayload 已驻留时调用。
    static BOOLEAN RegisterVmcallHookEventCallback(
        _In_ ULONG CallbackId,
        _In_ PFN_VT_VMCALL_HOOK_EVENT_CALLBACK Callback,
        _In_opt_ PVOID Context = NULL);

    // UnregisterVmcallHookEventCallback 用法：
    //   VtEngine::UnregisterVmcallHookEventCallback(CallbackId);
    // 必须在释放 Context 或回调所在模块前调用；最后一个 CallbackId 注销后会停用事件生产者。
    // 仅允许在 PASSIVE_LEVEL 调用，并保证注销期间没有并发 PollVmcallHookEvents。
    static BOOLEAN UnregisterVmcallHookEventCallback(_In_ ULONG CallbackId);

    // PollVmcallHookEvents 用法：
    //   ULONG dispatched = VtEngine::PollVmcallHookEvents();
    // 现有 GenericMaintenanceWorker 会自动调用；手动调用时必须处于 PASSIVE_LEVEL，且不得并发/重入。
    // 函数同步执行本轮已取出的驱动回调，返回本轮实际分发的事件数；它不会在 VM-Exit/Ring -1 中执行回调。
    static ULONG PollVmcallHookEvents(VOID);

    // 保留 Guest 伪造堆栈调用链，并将用户态/内核态返回桩明确分离。
    static BOOLEAN CallUserRaw(_In_ ULONG64 Target,
                               _In_reads_opt_(ArgCount) const ULONG64 *Args,
                               _In_ ULONG ArgCount,
                               _Out_ PULONG64 ReturnValue);
    static BOOLEAN CallKernelRaw(_In_ ULONG64 Target,
                                 _In_reads_opt_(ArgCount) const ULONG64 *Args,
                                 _In_ ULONG ArgCount,
                                 _Out_ PULONG64 ReturnValue);

    template<typename Ret = ULONG64, typename... Args>
    static Ret CallUser(_In_ ULONG64 Target, Args... Values)
    {
        return CallTyped<Ret, VT_CALL_MODE_USER>(Target, Values...);
    }

    template<typename Ret = ULONG64, typename... Args>
    static Ret CallKernel(_In_ ULONG64 Target, Args... Values)
    {
        return CallTyped<Ret, VT_CALL_MODE_KERNEL>(Target, Values...);
    }

  private:
    static BOOLEAN CallGuestRaw(_In_ ULONG Mode,
                                _In_ ULONG64 Target,
                                _In_reads_opt_(ArgCount) const ULONG64 *Args,
                                _In_ ULONG ArgCount,
                                _Out_ PULONG64 ReturnValue);

    template<typename T>
    static ULONG64 PackCallArgument(_In_ T Value)
    {
        static_assert(sizeof(T) <= sizeof(ULONG64), "Call argument exceeds one ABI slot");
        ULONG64 bits = 0;
        RtlCopyMemory(&bits, &Value, sizeof(T));
        return bits;
    }

    template<typename Ret, ULONG Mode, typename... Args>
    static Ret CallTyped(_In_ ULONG64 Target, Args... Values)
    {
        static_assert(sizeof...(Args) <= VT_CALL_MAX_ARGS, "Call argument count exceeds ABI");
        ULONG64 packed[VT_CALL_MAX_ARGS] = {};
        ULONG index = 0;
        ULONG expansion[] = { 0u, ((packed[index++] = PackCallArgument(Values)), 0u)... };
        UNREFERENCED_PARAMETER(expansion);

        ULONG64 result = 0;
        if (!CallGuestRaw(Mode, Target, packed, (ULONG)sizeof...(Args), &result))
            return Ret{};
        return (Ret)result;
    }
};
#endif
