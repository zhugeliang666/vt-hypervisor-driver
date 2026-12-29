#include "VtEngine.h"
#include "../Security/Utils.h"
#include "../Core/MachenikeString.h"
#include "../Core/StackSpoofConfig.h"

extern "C" {
#include "../vt/VtResidentPayload/hooks/hde64.h"
}

#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
#include "../DebugShellcode/DebugShellcodeShared.h"
#include "DebugShellcodeImage.h"

// 门禁 1：Hook 双视图 + Shellcode 双视图（EXEC_SHADOW_READ_ZERO）同时开启时，
// .text 不得含任何 RIP 相对自读；检测由 generate_embed.py 构建期反汇编完成。
#if VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW && VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW
static_assert(g_DebugShellcodeTextSelfReadCount == 0,
              "[Dual-View Gate] DebugShellcode .text contains RIP-relative self-read; "
              "EXEC_SHADOW_READ_ZERO returns 0x00. See g_DebugShellcodeTextSelfReadFirstRva.");
#endif

// 门禁 2：VT_SHELLCODE_ENABLE_LOG=0 时只注入 .text，运行期代码不得读 .xconst。
#if !VT_SHELLCODE_ENABLE_LOG
static_assert(g_DebugShellcodeTextXconstReadCount == 0,
              "[Single-Section Gate] VT_SHELLCODE_ENABLE_LOG=0 injects .text only, "
              "but DebugShellcode runtime code reads .xconst. See g_DebugShellcodeTextXconstReadFirstRva.");
#endif

// 扫描覆盖有效性：任何配置下都必须真的扫到函数，否则门禁形同虚设。
static_assert(g_DebugShellcodeTextScannedFunctions != 0,
              "DebugShellcode .pdata scan covered no .text function; audit gate is ineffective");
#endif

#if ENABLE_VT_FRAMEWORK

static volatile LONG s_bVtActive = 0;
static volatile LONG s_bPayloadResident = 0;
static PEPROCESS s_NotepadNptProcess = NULL;
static ULONG64 s_NotepadNptVa = 0;
static ULONG64 s_ShellcodeDualViewProcess = 0;
static ULONG64 s_ShellcodeDualViewShellcodeEntryVa = 0;
static ULONG64 s_HookToShellcodeProcess = 0;
static ULONG64 s_HookToShellcodeHookVa = 0;
static ULONG64 s_HookToShellcodeShellcodeEntryVa = 0;
struct VT_ADDITIONAL_SHELLCODE_HOOK
{
    ULONG64 Process;
    ULONG64 HookVa;
    ULONG64 SlotVa;
    ULONG64 ShellcodeEntryVa;
    ULONG PatchSize;
    UCHAR Original[64];
};
static VT_ADDITIONAL_SHELLCODE_HOOK s_AdditionalShellcodeHook = {};
static ULONG64 s_NotepadDynamicX2HookVa = 0;
static PEPROCESS s_NotepadShellcodeProcess = NULL;
static ULONG64 s_NotepadShellcodeBase = 0;
static SIZE_T s_NotepadShellcodeSize = 0;
static ULONG64 s_NotepadShellcodeResumeSlotVa = 0;
static ULONG64 s_NotepadShellcodeDataBase = 0;
static SIZE_T s_NotepadShellcodeDataSize = 0;
static ULONG64 s_NotepadShellcodeHookVa = 0;
static ULONG64 s_NotepadGhostRetVa = 0;
static UCHAR s_NotepadShellcodeOriginalHook[64] = {};
static ULONG s_NotepadShellcodeOriginalHookSize = 0;
static ULONG64 s_NotepadShellcodeViewPages[64] = {};
static ULONG s_NotepadShellcodeViewPageCount = 0;
static volatile LONG s_NotepadNptState = 0; // 0=idle, 1=installing, 2=installed, 3=cleaning
static volatile LONG s_NotepadLastLoggedRuntimeState = 0x7FFFFFFF;
static volatile LONG64 s_NotepadX2ReadPosition = 0;
static volatile LONG64 s_NotepadX2LastDroppedCount = 0;

static constexpr ULONG kVtHookEventCallbackCapacity = 32;
static constexpr ULONG kVtHookEventPollCapacity = 32;

struct VT_HOOK_EVENT_CALLBACK_ENTRY
{
    ULONG CallbackId;
    PFN_VT_VMCALL_HOOK_EVENT_CALLBACK Callback;
    PVOID Context;
    BOOLEAN PendingRemove;
};

struct VT_HOOK_EVENT_POLL_BUFFER
{
    VT_DBG_EVENT_POLL_RSP Response;
    VT_DBG_EVENT Events[kVtHookEventPollCapacity];
};

static KSPIN_LOCK s_VtHookEventCallbackLock;
static volatile LONG s_VtHookEventCallbackLockReady = 0;
static volatile LONG s_VtHookEventCallbackCount = 0;
static VT_HOOK_EVENT_CALLBACK_ENTRY s_VtHookEventCallbacks[kVtHookEventCallbackCapacity] = {};
static ULONG64 s_VtHookEventAfterSeq = 0;
__declspec(align(16)) static VT_HOOK_EVENT_POLL_BUFFER s_VtHookEventPollBuffer = {};
static FAST_MUTEX s_VtHookEventPollMutex = {};
static volatile LONG s_VtHookEventPollMutexReady = 0;
static PVOID volatile s_VtHookEventPollThread = NULL;
static volatile LONG s_VtHookEventCallbackInFlight = 0;
static KEVENT s_VtHookEventCallbackDrainedEvent = {};
static volatile LONG s_VtHookEventDrainedEventReady = 0;

static BOOLEAN VtSetVmcallHookEventState(_In_ BOOLEAN Enabled);

#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
/*
 * RuntimeSlot 读取必须持有生命周期租约；否则清理线程可能在读取目标进程
 * 的 state 字段前释放 dataBase，造成 ExpWorkerThread 上的 use-after-free。
 */
static volatile LONG s_NotepadShellcodeReaders = 0;

static BOOLEAN VtAcquireNotepadShellcodeLease(_Out_ PEPROCESS *Process,
                                              _Out_ PULONG64 DataBase)
{
    if (!Process || !DataBase)
        return FALSE;

    if (InterlockedCompareExchange(&s_NotepadNptState, 0, 0) != 2)
        return FALSE;

    InterlockedIncrement(&s_NotepadShellcodeReaders);
    if (InterlockedCompareExchange(&s_NotepadNptState, 0, 0) != 2)
    {
        InterlockedDecrement(&s_NotepadShellcodeReaders);
        return FALSE;
    }

    *Process = s_NotepadShellcodeProcess;
    *DataBase = s_NotepadShellcodeDataBase;
    if (!*Process || !*DataBase)
    {
        InterlockedDecrement(&s_NotepadShellcodeReaders);
        *Process = NULL;
        *DataBase = 0;
        return FALSE;
    }

    return TRUE;
}

static VOID VtReleaseNotepadShellcodeLease(VOID)
{
    InterlockedDecrement(&s_NotepadShellcodeReaders);
}

static VOID VtDrainNotepadShellcodeLeases(VOID)
{
    while (InterlockedCompareExchange(&s_NotepadShellcodeReaders, 0, 0) != 0)
    {
        LARGE_INTEGER interval;
        interval.QuadPart = -10000LL; /* 1ms，等待正在进行的 4 字节读取退出 */
        if (g_pGlobalUserVar && g_pGlobalUserVar->Func.KeDelayExecutionThread)
        {
            g_pGlobalUserVar->Func.KeDelayExecutionThread(KernelMode, FALSE, &interval);
        }
        else
        {
            for (ULONG spin = 0; spin < 10000; ++spin)
                YieldProcessor();
        }
    }
}
#endif

typedef NTSTATUS(NTAPI *VtZwProtectVirtualMemory)(
    _In_ HANDLE ProcessHandle,
    _Inout_ PVOID *BaseAddress,
    _Inout_ PSIZE_T RegionSize,
    _In_ ULONG NewProtect,
    _Out_ PULONG OldProtect);

typedef NTSTATUS(NTAPI *VtMmCopyVirtualMemory)(
    _In_ PEPROCESS FromProcess,
    _In_ PVOID FromAddress,
    _In_ PEPROCESS ToProcess,
    _Out_writes_bytes_(BufferSize) PVOID ToAddress,
    _In_ SIZE_T BufferSize,
    _In_ KPROCESSOR_MODE PreviousMode,
    _Out_ PSIZE_T NumberOfBytesCopied);

static constexpr ULONG kMmCopyVirtualMemoryHash = 0xD63B7937;

static BOOLEAN VtAcquireProcessExitLease(_In_ PEPROCESS Process,
                                         _Out_opt_ PNTSTATUS LeaseStatus = NULL)
{
    if (LeaseStatus)
        *LeaseStatus = STATUS_INVALID_PARAMETER;

    if (!Process || !g_pGlobalUserVar ||
        !g_pGlobalUserVar->Func.PsAcquireProcessExitSynchronization ||
        !g_pGlobalUserVar->Func.PsReleaseProcessExitSynchronization)
    {
        if (LeaseStatus)
            *LeaseStatus = STATUS_NOT_SUPPORTED;
        return FALSE;
    }

    const NTSTATUS status =
        g_pGlobalUserVar->Func.PsAcquireProcessExitSynchronization(Process);
    if (LeaseStatus)
        *LeaseStatus = status;
    return NT_SUCCESS(status);
}

static VOID VtReleaseProcessExitLease(_In_ PEPROCESS Process)
{
    if (Process && g_pGlobalUserVar && g_pGlobalUserVar->Func.PsReleaseProcessExitSynchronization)
        g_pGlobalUserVar->Func.PsReleaseProcessExitSynchronization(Process);
}

static BOOLEAN VtWriteProcessPrivate(_In_ PEPROCESS Process,
                                     _In_ ULONG64 Va,
                                     _In_reads_bytes_(Size) const VOID *Buffer,
                                     _In_ ULONG Size)
{
    if (!Process || !Va || !Buffer || !Size || !g_pGlobalUserVar ||
        !g_pGlobalUserVar->Func.KeStackAttachProcess ||
        !g_pGlobalUserVar->Func.KeUnstackDetachProcess ||
        !g_pGlobalUserVar->KernelBase.QuadPart)
    {
        return FALSE;
    }

    if (!VtAcquireProcessExitLease(Process))
    {
        DBG("[-] Notepad NPT test: process exit synchronization unavailable for write process=%p va=0x%llX",
            Process, Va);
        return FALSE;
    }

    ULONG_PTR protectAddress = 0;
    if (!Utils::GetModuleExport((ULONG_PTR)g_pGlobalUserVar->KernelBase.QuadPart,
                                str_ZwProtectVirtualMemory, &protectAddress) || !protectAddress)
    {
        DBG("[-] Notepad NPT test: ZwProtectVirtualMemory resolve failed");
        VtReleaseProcessExitLease(Process);
        return FALSE;
    }

    KAPC_STATE apc = {};
    g_pGlobalUserVar->Func.KeStackAttachProcess(Process, &apc);
    PVOID base = (PVOID)(ULONG_PTR)(Va & ~(ULONG64)(PAGE_SIZE - 1));
    SIZE_T region = (SIZE_T)((Va & (PAGE_SIZE - 1)) + Size);
    ULONG oldProtect = 0;
    BOOLEAN copied = FALSE;
    const NTSTATUS protectStatus = ((VtZwProtectVirtualMemory)(ULONG_PTR)protectAddress)(
        (HANDLE)(LONG_PTR)-1, &base, &region, PAGE_EXECUTE_READWRITE, &oldProtect);
    if (NT_SUCCESS(protectStatus))
    {
        __try
        {
            RtlCopyMemory((PVOID)(ULONG_PTR)Va, Buffer, Size);
            copied = (RtlCompareMemory((PVOID)(ULONG_PTR)Va, Buffer, Size) == Size);
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            copied = FALSE;
        }

        ULONG ignoredProtect = 0;
        const NTSTATUS restoreStatus = ((VtZwProtectVirtualMemory)(ULONG_PTR)protectAddress)(
            (HANDLE)(LONG_PTR)-1, &base, &region, oldProtect, &ignoredProtect);
        if (!NT_SUCCESS(restoreStatus))
        {
            DBG("[-] Notepad NPT test: process page protection restore failed va=0x%llX status=0x%08X",
                Va, restoreStatus);
            copied = FALSE;
        }
    }
    else
    {
        DBG("[-] Notepad NPT test: process page protection change failed va=0x%llX status=0x%08X",
            Va, protectStatus);
    }
    g_pGlobalUserVar->Func.KeUnstackDetachProcess(&apc);
    VtReleaseProcessExitLease(Process);
    return copied;
}

static BOOLEAN VtReadProcessPrivate(_In_ PEPROCESS Process,
                                    _In_ ULONG64 Va,
                                    _Out_writes_bytes_(Size) VOID *Buffer,
                                    _In_ ULONG Size)
{
    if (!Process || !Va || !Buffer || !Size ||
        !g_pGlobalUserVar ||
        !g_pGlobalUserVar->Func.KeStackAttachProcess ||
        !g_pGlobalUserVar->Func.KeUnstackDetachProcess)
    {
        return FALSE;
    }

    if (!VtAcquireProcessExitLease(Process))
    {
        DBG("[-] Notepad NPT test: process exit synchronization unavailable for read process=%p va=0x%llX",
            Process, Va);
        return FALSE;
    }

    KAPC_STATE apc = {};
    g_pGlobalUserVar->Func.KeStackAttachProcess(Process, &apc);
    BOOLEAN copied = FALSE;
    __try
    {
        RtlCopyMemory(Buffer, (const VOID *)(ULONG_PTR)Va, Size);
        copied = TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        copied = FALSE;
    }
    g_pGlobalUserVar->Func.KeUnstackDetachProcess(&apc);
    VtReleaseProcessExitLease(Process);
    return copied;
}

#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
// DebugShellcode::RuntimeSlot 的固定用户态布局；state 偏移保持 ADR-0142 契约不变。
static constexpr ULONG kRuntimeSlotStateOffset = 0x10;
static constexpr ULONG kRuntimeSlotFlagsOffset = 0x14;
static constexpr ULONG kRuntimeSlotGhostRetOffset = 0x28;
static constexpr ULONG kRuntimeSlotFrameSizeOffset = 0x30;
static constexpr ULONG kRuntimeSlotModeOffset = 0x34;
static constexpr ULONG kRuntimeSlotEntryBusyOffset = 0x38;
static constexpr ULONG kRuntimeSlotX2SharedLogOffset = 2 * PAGE_SIZE;

static BOOLEAN ReadNotepadX2SharedLogEntry(_In_ PEPROCESS Process,
                                           _In_ ULONG64 QueueVa,
                                           _In_ ULONG64 Position,
                                           _Out_ ShellCodeSpoof::X2_SHARED_LOG *Entry,
                                           _Out_ PULONG64 EntryVa)
{
    if (!Process || !QueueVa || !Entry || !EntryVa ||
        QueueVa > MAXULONG64 - ShellCodeSpoof::kX2SharedLogQueueBytes)
    {
        return FALSE;
    }

    const ULONG64 candidateVa = QueueVa + sizeof(ShellCodeSpoof::X2_SHARED_LOG_QUEUE_HEADER) +
        ((Position & ShellCodeSpoof::kX2SharedLogQueueMask) * sizeof(ShellCodeSpoof::X2_SHARED_LOG));
    const ULONG64 expectedSequence = Position + 1;
    ULONG64 sequence = 0;
    if (!VtReadProcessPrivate(Process,
                               candidateVa + offsetof(ShellCodeSpoof::X2_SHARED_LOG, Sequence),
                               &sequence,
                               sizeof(sequence)) ||
        sequence != expectedSequence)
    {
        return FALSE;
    }

    ShellCodeSpoof::X2_SHARED_LOG first = {};
    ShellCodeSpoof::X2_SHARED_LOG second = {};
    if (!VtReadProcessPrivate(Process, candidateVa, &first, sizeof(first)) ||
        first.Sequence != expectedSequence ||
        !VtReadProcessPrivate(Process, candidateVa, &second, sizeof(second)) ||
        second.Sequence != expectedSequence)
    {
        return FALSE;
    }

    RtlCopyMemory(Entry, &second, sizeof(*Entry));
    *EntryVa = candidateVa;
    return TRUE;
}

static VOID PollNotepadX2SharedLog(_In_ PEPROCESS Process,
                                  _In_ ULONG64 DataBase,
                                  _In_ ULONG64 Pid)
{
    if (!Process || !DataBase ||
        DataBase > MAXULONG64 - kRuntimeSlotX2SharedLogOffset - ShellCodeSpoof::kX2SharedLogQueueBytes)
        return;

    const ULONG64 queueVa = DataBase + kRuntimeSlotX2SharedLogOffset;
    ULONG drained = 0;
    for (; drained < ShellCodeSpoof::kX2SharedLogCapacity; ++drained)
    {
        const ULONG64 position = static_cast<ULONG64>(InterlockedCompareExchange64(
            &s_NotepadX2ReadPosition, 0, 0));
        ShellCodeSpoof::X2_SHARED_LOG entry = {};
        ULONG64 entryVa = 0;
        if (!ReadNotepadX2SharedLogEntry(Process, queueVa, position, &entry, &entryVa))
            break;

        const ULONG64 freeSequence = position + ShellCodeSpoof::kX2SharedLogCapacity;
        if (!VtWriteProcessPrivate(Process,
                                    entryVa + offsetof(ShellCodeSpoof::X2_SHARED_LOG, Sequence),
                                    &freeSequence,
                                    sizeof(freeSequence)))
        {
            DBG("[-] Notepad NPT test: X2 shared queue release failed position=%llu va=0x%llX",
                position, entryVa);
            break;
        }
        InterlockedExchange64(&s_NotepadX2ReadPosition, static_cast<LONG64>(position + 1));

        const ULONG returnCount = (entry.ReturnCount > ShellCodeSpoof::kX2SharedLogMaxReturns)
            ? ShellCodeSpoof::kX2SharedLogMaxReturns
            : entry.ReturnCount;
        DBG("[VDBG] X2 shared log seq=%llu pid=%llu slot=0x%llX cpu=0x%llX mode=%lu flags=0x%lX return_slot=0x%llX original_rsp=0x%llX RCX=0x%llX RDX=0x%llX R8=0x%llX R9=0x%llX count=%lu",
            entry.Sequence, Pid, entry.SlotVa, entry.CpuContextVa, entry.SpoofMode, entry.Flags,
            entry.ReturnSlotVa, entry.OriginalRsp, entry.Rcx, entry.Rdx, entry.R8, entry.R9, returnCount);
        for (ULONG i = 0; i < returnCount; ++i)
        {
            DBG("[VDBG] X2 shared return[%lu] seq=%llu rsp=0x%llX va=0x%llX",
                i, entry.Sequence, entry.ReturnSlots[i], entry.ReturnValues[i]);
        }
    }

    ULONG64 droppedCount = 0;
    if (VtReadProcessPrivate(Process,
                              queueVa + offsetof(ShellCodeSpoof::X2_SHARED_LOG_QUEUE_HEADER, DroppedCount),
                              &droppedCount,
                              sizeof(droppedCount)))
    {
        const ULONG64 previousDropped = static_cast<ULONG64>(InterlockedExchange64(
            &s_NotepadX2LastDroppedCount, static_cast<LONG64>(droppedCount)));
        if (droppedCount != previousDropped)
        {
            DBG("[-] Notepad NPT test: X2 shared queue overflow dropped=%llu total=%llu capacity=%lu",
                droppedCount - previousDropped, droppedCount, ShellCodeSpoof::kX2SharedLogCapacity);
        }
    }
}
#endif

#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
static BOOLEAN VtIsNotepadImageName(_In_opt_ PCHAR ImageName)
{
    static const CHAR kNotepadName[] = "notepad.exe";
    if (!ImageName)
        return FALSE;
    for (SIZE_T i = 0; kNotepadName[i] != '\0'; ++i)
    {
        CHAR lhs = ImageName[i];
        CHAR rhs = kNotepadName[i];
        if (lhs >= 'A' && lhs <= 'Z')
            lhs = (CHAR)(lhs - 'A' + 'a');
        if (lhs != rhs)
            return FALSE;
    }
    return ImageName[sizeof(kNotepadName) - 1] == '\0';
}

static BOOLEAN VtScanNotepadWndProcSection(_In_ ULONG64 Cr3,
                                           _In_ ULONG64 ImageBase,
                                           _In_ ULONG SectionRva,
                                           _In_ ULONG SectionSize,
                                           _In_ ULONG ImageSize,
                                           _Out_ PULONG64 TargetVa,
                                           _Out_ PULONG MatchCount)
{
    static const UCHAR kWndProcHead[] = {
        0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41, 0x57,
        0x48, 0x8D, 0xAC, 0x24, 0x10, 0xFE, 0xFF, 0xFF,
        0x48, 0x81, 0xEC, 0xF0, 0x02, 0x00, 0x00
    };
    static const UCHAR kWndProcTail[] = {
        0x89, 0x54, 0x24, 0x50,
        0xB9, 0x11, 0x01, 0x00, 0x00,
        0x4C, 0x89, 0x4C, 0x24, 0x48,
        0x4D, 0x8B, 0xF1, 0x49, 0x8B, 0xD8
    };
    constexpr ULONG tailOffset = 0x2E;
    constexpr ULONG signatureSize = tailOffset + RTL_NUMBER_OF(kWndProcTail);

    if (!Cr3 || !ImageBase || !TargetVa || !MatchCount || !SectionSize ||
        SectionRva >= ImageSize || SectionSize > ImageSize - SectionRva ||
        SectionSize < signatureSize)
    {
        return FALSE;
    }

    *TargetVa = 0;
    *MatchCount = 0;

    UCHAR carry[signatureSize] = {};
    UCHAR chunk[PAGE_SIZE + signatureSize] = {};
    ULONG carrySize = 0;
    ULONG scanOffset = 0;
    while (scanOffset < SectionSize)
    {
        const ULONG request = (SectionSize - scanOffset) > PAGE_SIZE
            ? PAGE_SIZE
            : (SectionSize - scanOffset);
        if (carrySize)
            RtlCopyMemory(chunk, carry, carrySize);

        const SIZE_T copied = VtEngine::ReadVirtualMemory(
            Cr3,
            ImageBase + SectionRva + scanOffset,
            chunk + carrySize,
            request);
        if (copied != request)
        {
            DBG("[-] Notepad NPT test: dynamic WndProc scan read failed rva=0x%lX requested=%lu copied=%llu",
                SectionRva + scanOffset, request, (ULONG64)copied);
            return FALSE;
        }

        const ULONG available = carrySize + request;
        for (ULONG i = 0; i + signatureSize <= available; ++i)
        {
            if (RtlCompareMemory(chunk + i, kWndProcHead, RTL_NUMBER_OF(kWndProcHead)) != RTL_NUMBER_OF(kWndProcHead) ||
                RtlCompareMemory(chunk + i + tailOffset, kWndProcTail, RTL_NUMBER_OF(kWndProcTail)) != RTL_NUMBER_OF(kWndProcTail))
            {
                continue;
            }

            const ULONG candidateOffset = scanOffset - carrySize + i;
            if (candidateOffset + signatureSize < candidateOffset ||
                candidateOffset + signatureSize <= scanOffset)
            {
                // 仅保留跨当前页边界的候选，避免 carry 区域中的旧匹配重复计数。
                continue;
            }

            const ULONG candidateRva = SectionRva + candidateOffset;
            if (candidateRva < SectionRva || candidateRva + signatureSize < candidateRva ||
                candidateRva + signatureSize > SectionRva + SectionSize)
            {
                continue;
            }

            ++(*MatchCount);
            *TargetVa = ImageBase + candidateRva;
        }

        const ULONG keep = (available > signatureSize - 1) ? signatureSize - 1 : available;
        if (keep)
            RtlCopyMemory(carry, chunk + available - keep, keep);
        carrySize = keep;
        scanOffset += request;
    }

    return TRUE;
}

static BOOLEAN VtScanNotepadX2Section(_In_ ULONG64 Cr3,
                                      _In_ ULONG64 ImageBase,
                                      _In_ ULONG SectionRva,
                                      _In_ ULONG SectionSize,
                                      _In_ ULONG ImageSize,
                                      _Out_ PULONG64 TargetVa,
                                      _Out_ PULONG MatchCount)
{
    // 主消息循环 GetMessage 准备入口（高频处理所有窗口事件，与 X1 跨页相距 +3453 字节）
    // 45 33 C9          xor r9d, r9d
    // 48 8D 4D 0F       lea rcx, [rbp+0Fh]
    // 45 33 C0          xor r8d, r8d
    // 33 D2             xor edx, edx
    // 48 FF 15          call [rip+...]
    static const UCHAR kMsgLoopSig[] = {
        0x45, 0x33, 0xC9,
        0x48, 0x8D, 0x4D, 0x0F,
        0x45, 0x33, 0xC0,
        0x33, 0xD2,
        0x48, 0xFF, 0x15
    };
    constexpr ULONG signatureSize = RTL_NUMBER_OF(kMsgLoopSig);

    if (!Cr3 || !ImageBase || !TargetVa || !MatchCount || !SectionSize ||
        SectionRva >= ImageSize || SectionSize > ImageSize - SectionRva ||
        SectionSize < signatureSize)
    {
        return FALSE;
    }

    *TargetVa = 0;
    *MatchCount = 0;

    UCHAR carry[signatureSize] = {};
    UCHAR chunk[PAGE_SIZE + signatureSize] = {};
    ULONG carrySize = 0;
    ULONG scanOffset = 0;
    while (scanOffset < SectionSize)
    {
        const ULONG request = (SectionSize - scanOffset) > PAGE_SIZE
            ? PAGE_SIZE
            : (SectionSize - scanOffset);
        if (carrySize)
            RtlCopyMemory(chunk, carry, carrySize);

        const SIZE_T copied = VtEngine::ReadVirtualMemory(
            Cr3,
            ImageBase + SectionRva + scanOffset,
            chunk + carrySize,
            request);
        if (copied != request)
            return FALSE;

        const ULONG available = carrySize + request;
        for (ULONG i = 0; i + signatureSize <= available; ++i)
        {
            if (RtlCompareMemory(chunk + i, kMsgLoopSig, signatureSize) != signatureSize)
                continue;

            const ULONG candidateOffset = scanOffset - carrySize + i;
            if (candidateOffset + signatureSize < candidateOffset ||
                candidateOffset + signatureSize <= scanOffset)
            {
                continue;
            }

            const ULONG candidateRva = SectionRva + candidateOffset;
            if (candidateRva < SectionRva || candidateRva + signatureSize < candidateRva ||
                candidateRva + signatureSize > SectionRva + SectionSize)
            {
                continue;
            }

            ++(*MatchCount);
            *TargetVa = ImageBase + candidateRva;
        }

        const ULONG keep = (available > signatureSize - 1) ? signatureSize - 1 : available;
        if (keep)
            RtlCopyMemory(carry, chunk + available - keep, keep);
        carrySize = keep;
        scanOffset += request;
    }

    return TRUE;
}

static BOOLEAN VtPrefaultNotepadRange(_In_ PEPROCESS Process,
                                      _In_ ULONG64 Base,
                                      _In_ ULONG Size)
{
    if (!Process || !Base || !Size || !g_pGlobalUserVar ||
        !g_pGlobalUserVar->KernelBase.QuadPart)
    {
        return FALSE;
    }

    ULONG_PTR copyAddress = 0;
    if (!Utils::GetModuleExport((ULONG_PTR)g_pGlobalUserVar->KernelBase.QuadPart,
                                kMmCopyVirtualMemoryHash, &copyAddress) || !copyAddress)
    {
        DBG("[-] Notepad NPT test: MmCopyVirtualMemory resolve failed");
        return FALSE;
    }

    const ULONG64 lastByte = Base + (ULONG64)Size - 1;
    if (lastByte < Base)
        return FALSE;
    const ULONG64 firstPage = Base & ~(ULONG64)(PAGE_SIZE - 1);
    const ULONG64 lastPage = lastByte & ~(ULONG64)(PAGE_SIZE - 1);
    if (lastPage < firstPage)
        return FALSE;

    NTSTATUS leaseStatus = STATUS_UNSUCCESSFUL;
    if (!VtAcquireProcessExitLease(Process, &leaseStatus))
    {
        const NTSTATUS processExitStatus =
            g_pGlobalUserVar->Func.PsGetProcessExitStatus
                ? g_pGlobalUserVar->Func.PsGetProcessExitStatus(Process)
                : STATUS_NOT_SUPPORTED;
        DBG("[-] Notepad NPT test: process exit lease acquire failed for prefault process=%p lease_status=0x%08X process_exit_status=0x%08X",
            Process, leaseStatus, processExitStatus);
        return FALSE;
    }

    const VtMmCopyVirtualMemory copyVirtualMemory =
        reinterpret_cast<VtMmCopyVirtualMemory>(copyAddress);
    PEPROCESS currentProcess = PsGetCurrentProcess();
    BOOLEAN ok = TRUE;
    for (ULONG64 page = firstPage; page <= lastPage; page += PAGE_SIZE)
    {
        UCHAR touched = 0;
        SIZE_T copied = 0;
        const NTSTATUS status = copyVirtualMemory(
            Process,
            reinterpret_cast<PVOID>(page),
            currentProcess,
            &touched,
            sizeof(touched),
            KernelMode,
            &copied);
        if (!NT_SUCCESS(status) || copied != sizeof(touched))
        {
            DBG("[-] Notepad NPT test: page prefault failed va=0x%llX status=0x%08X copied=%llu",
                page, status, (ULONG64)copied);
            ok = FALSE;
            break;
        }

        if (page > MAXULONG64 - PAGE_SIZE)
            break;
    }
    VtReleaseProcessExitLease(Process);
    return ok;
}

static BOOLEAN VtResolveNotepadWndProc(_In_ PEPROCESS Process,
                                       _In_ ULONG64 Cr3,
                                       _In_ ULONG64 ImageBase,
                                       _Out_ PULONG64 TargetVa)
{
    if (!Process || !Cr3 || !ImageBase || !TargetVa)
        return FALSE;
    *TargetVa = 0;
    DBG("[*] Notepad NPT test: resolve WndProc dynamically image=0x%llX", ImageBase);

    // PE 头本身也可能尚未驻留；先在目标进程上下文触发缺页，再使用目标 CR3 读取。
    if (!VtPrefaultNotepadRange(Process, ImageBase, PAGE_SIZE))
    {
        DBG("[-] Notepad NPT test: PE image header prefault failed image=0x%llX", ImageBase);
        return FALSE;
    }

    IMAGE_DOS_HEADER dos = {};
    if (VtEngine::ReadVirtualMemory(Cr3, ImageBase, &dos, sizeof(dos)) != sizeof(dos) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        dos.e_lfanew > 0x100000)
    {
        DBG("[-] Notepad NPT test: invalid DOS header image=0x%llX", ImageBase);
        return FALSE;
    }

    const ULONG64 ntVa = ImageBase + (ULONG64)(ULONG)dos.e_lfanew;
    if (!VtPrefaultNotepadRange(Process, ntVa, sizeof(IMAGE_NT_HEADERS64)))
    {
        DBG("[-] Notepad NPT test: PE NT header prefault failed va=0x%llX", ntVa);
        return FALSE;
    }

    IMAGE_NT_HEADERS64 nt = {};
    if (VtEngine::ReadVirtualMemory(Cr3, ntVa, &nt, sizeof(nt)) != sizeof(nt) ||
        nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.OptionalHeader.SizeOfImage < PAGE_SIZE || nt.FileHeader.NumberOfSections == 0 ||
        nt.FileHeader.NumberOfSections > 96 || nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64))
    {
        DBG("[-] Notepad NPT test: invalid NT header nt=0x%llX", ntVa);
        return FALSE;
    }

    const ULONG64 sectionsVa = ntVa + sizeof(ULONG) + sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
    const ULONG sectionTableSize = (ULONG)nt.FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    const ULONG64 imageEnd = ImageBase + (ULONG64)nt.OptionalHeader.SizeOfImage;
    if (imageEnd < ImageBase || sectionsVa < ntVa ||
        sectionsVa + sectionTableSize < sectionsVa || sectionsVa + sectionTableSize > imageEnd)
    {
        DBG("[-] Notepad NPT test: invalid section table sections=0x%llX image_end=0x%llX",
            sectionsVa, imageEnd);
        return FALSE;
    }
    if (!VtPrefaultNotepadRange(Process, sectionsVa, sectionTableSize))
    {
        DBG("[-] Notepad NPT test: PE section table prefault failed va=0x%llX size=0x%lX",
            sectionsVa, sectionTableSize);
        return FALSE;
    }
    for (ULONG pass = 0; pass < 2; ++pass)
    {
        for (USHORT i = 0; i < nt.FileHeader.NumberOfSections; ++i)
        {
            IMAGE_SECTION_HEADER section = {};
            const ULONG64 sectionVa = sectionsVa + (ULONG64)i * sizeof(IMAGE_SECTION_HEADER);
            if (VtEngine::ReadVirtualMemory(Cr3, sectionVa, &section, sizeof(section)) != sizeof(section))
            {
                DBG("[-] Notepad NPT test: section read failed index=%hu va=0x%llX", i, sectionVa);
                return FALSE;
            }

            CHAR sectionName[IMAGE_SIZEOF_SHORT_NAME + 1] = {};
            RtlCopyMemory(sectionName, section.Name, IMAGE_SIZEOF_SHORT_NAME);
            const BOOLEAN isText = RtlCompareMemory(sectionName, ".text", 5) == 5;
            const BOOLEAN executable = (section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
            if (!executable || (pass == 0 ? !isText : isText))
                continue;

            const ULONG sectionSize = section.Misc.VirtualSize ? section.Misc.VirtualSize : section.SizeOfRawData;
            if (!sectionSize || section.VirtualAddress >= nt.OptionalHeader.SizeOfImage ||
                sectionSize > nt.OptionalHeader.SizeOfImage - section.VirtualAddress ||
                sectionSize > 0x02000000)
            {
                DBG("[-] Notepad NPT test: executable section bounds invalid section=%s rva=0x%lX size=0x%lX image=0x%lX",
                    sectionName, section.VirtualAddress, sectionSize, nt.OptionalHeader.SizeOfImage);
                return FALSE;
            }
            if (!VtPrefaultNotepadRange(Process, ImageBase + section.VirtualAddress, sectionSize))
            {
                DBG("[-] Notepad NPT test: executable section prefault failed section=%s rva=0x%lX size=0x%lX",
                    sectionName, section.VirtualAddress, sectionSize);
                return FALSE;
            }
            ULONG64 candidateVa = 0;
            ULONG matchCount = 0;
            if (!VtScanNotepadWndProcSection(Cr3, ImageBase, section.VirtualAddress, sectionSize,
                                              nt.OptionalHeader.SizeOfImage, &candidateVa, &matchCount))
            {
                return FALSE;
            }
            if (matchCount != 1 || !candidateVa || candidateVa < ImageBase ||
                candidateVa >= 0x0000800000000000ULL)
            {
                DBG("[-] Notepad NPT test: dynamic WndProc signature %s matches=%lu section=%s rva=0x%lX",
                    matchCount == 1 ? "invalid" : "ambiguous", matchCount, sectionName, section.VirtualAddress);
                return FALSE;
            }

            *TargetVa = candidateVa;
            DBG("[*] Notepad NPT test: dynamic WndProc resolved va=0x%llX rva=0x%llX section=%s matches=%lu",
                candidateVa, candidateVa - ImageBase, sectionName, matchCount);

            ULONG64 x2CandidateVa = 0;
            ULONG x2MatchCount = 0;
            if (VtScanNotepadX2Section(Cr3, ImageBase, section.VirtualAddress, sectionSize,
                                      nt.OptionalHeader.SizeOfImage, &x2CandidateVa, &x2MatchCount) &&
                x2MatchCount == 1 && x2CandidateVa >= ImageBase &&
                x2CandidateVa < 0x0000800000000000ULL)
            {
                s_NotepadDynamicX2HookVa = x2CandidateVa;
                DBG("[*] Notepad NPT test: dynamic X2 resolved va=0x%llX rva=0x%llX section=%s matches=%lu distance=%+lld",
                    x2CandidateVa, x2CandidateVa - ImageBase, sectionName, x2MatchCount,
                    (LONGLONG)(x2CandidateVa - candidateVa));
            }
            else
            {
                s_NotepadDynamicX2HookVa = 0;
                DBG("[-] Notepad NPT test: dynamic X2 signature matches=%lu", x2MatchCount);
            }
            return TRUE;
        }
    }
    DBG("[-] Notepad NPT test: dynamic WndProc signature not found in executable sections");
    return FALSE;
}

#if VT_SHELLCODE_SPOOF_MODE == VT_SHELLCODE_SPOOF_MODE_GHOST_CALL
static BOOLEAN VtQueryGhostFrameSize(_In_ PEPROCESS Process,
                                     _In_ ULONG64 Cr3,
                                     _In_ ULONG64 ImageBase,
                                     _In_ ULONG64 GhostRetVa,
                                     _Out_ PULONG FrameSize)
{
    if (!Process || !Cr3 || !ImageBase || !GhostRetVa || !FrameSize || GhostRetVa < ImageBase)
        return FALSE;

    *FrameSize = 0;
    const ULONG64 rva64 = GhostRetVa - ImageBase;
    if (rva64 > MAXULONG)
        return FALSE;

    IMAGE_DOS_HEADER dos = {};
    IMAGE_NT_HEADERS64 nt = {};
    if (VtEngine::ReadVirtualMemory(Cr3, ImageBase, &dos, sizeof(dos)) != sizeof(dos) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        dos.e_lfanew > 0x100000 ||
        VtEngine::ReadVirtualMemory(Cr3, ImageBase + (ULONG64)(ULONG)dos.e_lfanew,
                                    &nt, sizeof(nt)) != sizeof(nt) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    {
        return FALSE;
    }

    const ULONG imageSize = nt.OptionalHeader.SizeOfImage;
    const auto &exceptionDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!imageSize || rva64 >= imageSize || !exceptionDir.VirtualAddress ||
        exceptionDir.Size < sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) ||
        exceptionDir.Size % sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) != 0 ||
        exceptionDir.VirtualAddress >= imageSize ||
        exceptionDir.Size > imageSize - exceptionDir.VirtualAddress)
    {
        return FALSE;
    }

    // NPT 直读对尚未驻留的只读 .pdata 页可能返回短读；先在目标进程上下文预取，
    // 再沿用 CR3 读取，保持异常目录解析与现有 Notepad 扫描路径一致。
    if (!VtPrefaultNotepadRange(Process, ImageBase + exceptionDir.VirtualAddress,
                                exceptionDir.Size))
    {
        DBG("[-] Notepad NPT test: GhostRetVa .pdata prefault failed rva=0x%lX size=0x%lX",
            exceptionDir.VirtualAddress, exceptionDir.Size);
        return FALSE;
    }
    DBG("[*] Notepad NPT test: GhostRetVa .pdata prefaulted rva=0x%lX size=0x%lX",
        exceptionDir.VirtualAddress, exceptionDir.Size);

    const ULONG count = exceptionDir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    ULONG lo = 0;
    ULONG hi = count;
    IMAGE_RUNTIME_FUNCTION_ENTRY hit = {};
    BOOLEAN found = FALSE;
    while (lo < hi)
    {
        const ULONG mid = lo + ((hi - lo) / 2);
        IMAGE_RUNTIME_FUNCTION_ENTRY entry = {};
        const ULONG64 entryVa = ImageBase + exceptionDir.VirtualAddress +
            (ULONG64)mid * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        if (VtEngine::ReadVirtualMemory(Cr3, entryVa, &entry, sizeof(entry)) != sizeof(entry))
            return FALSE;

        if ((ULONG)rva64 < entry.BeginAddress)
        {
            hi = mid;
        }
        else if ((ULONG)rva64 >= entry.EndAddress)
        {
            lo = mid + 1;
        }
        else
        {
            hit = entry;
            found = TRUE;
            break;
        }
    }

    if (!found || !hit.UnwindInfoAddress || (hit.UnwindInfoAddress & 1u))
        return FALSE;

    const ULONG unwindRva = hit.UnwindInfoAddress;
    if (unwindRva >= imageSize || imageSize - unwindRva < 4)
        return FALSE;

    UCHAR header[4] = {};
    if (VtEngine::ReadVirtualMemory(Cr3, ImageBase + unwindRva, header, sizeof(header)) != sizeof(header))
        return FALSE;

    const UCHAR version = header[0] & 0x07;
    const UCHAR flags = header[0] >> 3;
    const UCHAR prologueSize = header[1];
    const UCHAR codeCount = header[2];
    const UCHAR frameRegister = header[3] & 0x0F;
    if (version != 1 || (flags & 0x04) != 0 || frameRegister != 0 ||
        (ULONG)rva64 - hit.BeginAddress < prologueSize)
    {
        return FALSE;
    }

    const ULONG codeBytes = (ULONG)codeCount * 2;
    if (codeBytes > imageSize - unwindRva - 4)
        return FALSE;

    UCHAR codes[512] = {};
    if (codeBytes > sizeof(codes) ||
        VtEngine::ReadVirtualMemory(Cr3, ImageBase + unwindRva + 4, codes, codeBytes) != codeBytes)
    {
        return FALSE;
    }

    ULONG frameSize = 0;
    for (UCHAR i = 0; i < codeCount; ++i)
    {
        const UCHAR op = codes[(ULONG)i * 2 + 1] & 0x0F;
        const UCHAR info = codes[(ULONG)i * 2 + 1] >> 4;
        if (op == 0) // UWOP_PUSH_NONVOL
        {
            if (frameSize > MAXULONG - sizeof(ULONG64))
                return FALSE;
            frameSize += sizeof(ULONG64);
        }
        else if (op == 1) // UWOP_ALLOC_LARGE
        {
            if (info == 0)
            {
                if ((ULONG)i + 1 >= codeCount)
                    return FALSE;
                const USHORT scaled = *(const USHORT *)&codes[((ULONG)i + 1) * 2];
                if ((ULONG)scaled > (MAXULONG - frameSize) / sizeof(ULONG64))
                    return FALSE;
                frameSize += (ULONG)scaled * sizeof(ULONG64);
                ++i;
            }
            else if (info == 1)
            {
                if ((ULONG)i + 2 >= codeCount)
                    return FALSE;
                const ULONG allocated = *(const ULONG *)&codes[((ULONG)i + 1) * 2];
                if (allocated > MAXULONG - frameSize)
                    return FALSE;
                frameSize += allocated;
                i += 2;
            }
            else
            {
                return FALSE;
            }
        }
        else if (op == 2) // UWOP_ALLOC_SMALL
        {
            const ULONG allocated = (ULONG)info * sizeof(ULONG64) + sizeof(ULONG64);
            if (allocated > MAXULONG - frameSize)
                return FALSE;
            frameSize += allocated;
        }
        else if (op == 3 || op == 10) // UWOP_SET_FPREG / UWOP_PUSH_MACHFRAME
        {
            return FALSE;
        }
        else if (op == 4 || op == 8) // UWOP_SAVE_NONVOL / UWOP_SAVE_XMM128
        {
            if ((ULONG)i + 1 >= codeCount)
                return FALSE;
            ++i;
        }
        else if (op == 5 || op == 9) // UWOP_SAVE_NONVOL_FAR / UWOP_SAVE_XMM128_FAR
        {
            if ((ULONG)i + 2 >= codeCount)
                return FALSE;
            i += 2;
        }
        else
        {
            return FALSE;
        }
    }

    if (frameSize < 0x28 || (frameSize & 0x0F) != 8)
        return FALSE;

    *FrameSize = frameSize;
    return TRUE;
}
#endif

#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
struct VT_EMBEDDED_SECTION
{
    ULONG Rva;
    ULONG VirtualSize;
    ULONG RawOffset;
    ULONG RawSize;
};

static BOOLEAN VtEmbeddedGetSection(_In_z_ const CHAR* Name, _Out_ VT_EMBEDDED_SECTION* Section)
{
    if (!Name || !Section || g_DebugShellcodeImageSize < sizeof(IMAGE_DOS_HEADER))
        return FALSE;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_DebugShellcodeImage);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (ULONG)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > g_DebugShellcodeImageSize)
    {
        return FALSE;
    }

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(g_DebugShellcodeImage + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > 32)
    {
        return FALSE;
    }

    const auto* sections = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; ++i)
    {
        CHAR currentName[IMAGE_SIZEOF_SHORT_NAME + 1] = {};
        RtlCopyMemory(currentName, sections[i].Name, IMAGE_SIZEOF_SHORT_NAME);
        BOOLEAN nameMatch = TRUE;
        for (ULONG c = 0; c < IMAGE_SIZEOF_SHORT_NAME + 1; ++c)
        {
            if (currentName[c] != Name[c])
            {
                nameMatch = FALSE;
                break;
            }
            if (currentName[c] == '\0')
                break;
        }
        if (!nameMatch)
            continue;

        const ULONG rawEnd = sections[i].PointerToRawData + sections[i].SizeOfRawData;
        if (rawEnd < sections[i].PointerToRawData || rawEnd > g_DebugShellcodeImageSize)
            return FALSE;

        Section->Rva = sections[i].VirtualAddress;
        Section->VirtualSize = sections[i].Misc.VirtualSize ? sections[i].Misc.VirtualSize : sections[i].SizeOfRawData;
        Section->RawOffset = sections[i].PointerToRawData;
        Section->RawSize = sections[i].SizeOfRawData;
        return Section->Rva != 0 && Section->VirtualSize != 0;
    }
    return FALSE;
}

static BOOLEAN VtEmbeddedAllocate(_In_ PEPROCESS Process, _In_ SIZE_T Size, _In_ ULONG Protect, _Out_ PULONG64 Base)
{
    if (!Process || !Size || !Base || !g_pGlobalUserVar ||
        !g_pGlobalUserVar->Func.KeStackAttachProcess || !g_pGlobalUserVar->Func.KeUnstackDetachProcess ||
        !g_pGlobalUserVar->Func.ZwAllocateVirtualMemory)
    {
        DBG("[-] Notepad NPT test: target allocation prerequisites failed process=%p size=0x%llX protect=0x%lX",
            Process, (ULONG64)Size, Protect);
        return FALSE;
    }

    *Base = 0;
    if (!VtAcquireProcessExitLease(Process))
    {
        DBG("[-] Notepad NPT test: process exit synchronization unavailable for allocation process=%p size=0x%llX",
            Process, (ULONG64)Size);
        return FALSE;
    }

    KAPC_STATE apc = {};
    g_pGlobalUserVar->Func.KeStackAttachProcess(Process, &apc);
    PVOID address = NULL;
    SIZE_T regionSize = Size;
    const NTSTATUS status = g_pGlobalUserVar->Func.ZwAllocateVirtualMemory(
        (HANDLE)(LONG_PTR)-1, &address, 0, &regionSize, MEM_RESERVE | MEM_COMMIT, Protect);
    BOOLEAN pagesResident = FALSE;
    if (NT_SUCCESS(status) && address && regionSize >= Size)
    {
        pagesResident = TRUE;
        __try
        {
            volatile UCHAR* const touch = (volatile UCHAR*)address;
            for (SIZE_T offset = 0; offset < regionSize; offset += PAGE_SIZE)
                touch[offset] = 0;
            touch[regionSize - 1] = 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
            pagesResident = FALSE;
        }
        if (!pagesResident)
        {
            PVOID freeAddress = address;
            SIZE_T freeSize = 0;
            if (g_pGlobalUserVar && g_pGlobalUserVar->Func.ZwFreeVirtualMemory)
            {
                g_pGlobalUserVar->Func.ZwFreeVirtualMemory(
                    (HANDLE)(LONG_PTR)-1, &freeAddress, &freeSize, MEM_RELEASE);
            }
            address = NULL;
            regionSize = 0;
        }
    }
    g_pGlobalUserVar->Func.KeUnstackDetachProcess(&apc);
    VtReleaseProcessExitLease(Process);
    if (!NT_SUCCESS(status) || !address || regionSize < Size || !pagesResident)
    {
        DBG("[-] Notepad NPT test: target allocation/prefault failed status=0x%08X requested=0x%llX returned=0x%llX address=0x%llX resident=%d",
            status, (ULONG64)Size, (ULONG64)regionSize, (ULONG64)(ULONG_PTR)address, pagesResident);
        return FALSE;
    }

    *Base = (ULONG64)(ULONG_PTR)address;
    DBG("[+] Notepad NPT test: target allocation base=0x%llX size=0x%llX protect=0x%lX pages_prefaulted=1",
        *Base, (ULONG64)regionSize, Protect);
    return TRUE;
}

static BOOLEAN VtEmbeddedProtect(_In_ PEPROCESS Process, _In_ ULONG64 Base, _In_ SIZE_T Size, _In_ ULONG Protect)
{
    if (!Process || !Base || !Size || !g_pGlobalUserVar ||
        !g_pGlobalUserVar->Func.KeStackAttachProcess || !g_pGlobalUserVar->Func.KeUnstackDetachProcess ||
        !g_pGlobalUserVar->KernelBase.QuadPart)
    {
        return FALSE;
    }

    if (!VtAcquireProcessExitLease(Process))
        return FALSE;

    ULONG_PTR protectAddress = 0;
    if (!Utils::GetModuleExport((ULONG_PTR)g_pGlobalUserVar->KernelBase.QuadPart,
                                str_ZwProtectVirtualMemory, &protectAddress) || !protectAddress)
    {
        DBG("[-] Notepad NPT test: ZwProtectVirtualMemory resolve failed for code page");
        VtReleaseProcessExitLease(Process);
        return FALSE;
    }

    KAPC_STATE apc = {};
    g_pGlobalUserVar->Func.KeStackAttachProcess(Process, &apc);
    PVOID base = (PVOID)(ULONG_PTR)Base;
    SIZE_T region = Size;
    ULONG oldProtect = 0;
    const NTSTATUS status = ((VtZwProtectVirtualMemory)(ULONG_PTR)protectAddress)(
        (HANDLE)(LONG_PTR)-1, &base, &region, Protect, &oldProtect);
    g_pGlobalUserVar->Func.KeUnstackDetachProcess(&apc);
    VtReleaseProcessExitLease(Process);

    if (!NT_SUCCESS(status) || region < Size)
    {
        DBG("[-] Notepad NPT test: code page protect failed base=0x%llX size=0x%llX protect=0x%lX status=0x%08X returned=0x%llX",
            Base, (ULONG64)Size, Protect, status, (ULONG64)region);
        return FALSE;
    }
    DBG("[+] Notepad NPT test: code page protect applied base=0x%llX size=0x%llX protect=0x%lX old=0x%lX",
        Base, (ULONG64)region, Protect, oldProtect);
    return TRUE;
}

static BOOLEAN VtEmbeddedFree(_In_ PEPROCESS Process, _Inout_ PULONG64 Base, _Inout_ PSIZE_T Size)
{
    if (!Process || !Base || !*Base || !Size || !g_pGlobalUserVar ||
        !g_pGlobalUserVar->Func.KeStackAttachProcess || !g_pGlobalUserVar->Func.KeUnstackDetachProcess ||
        !g_pGlobalUserVar->Func.ZwFreeVirtualMemory)
    {
        return FALSE;
    }

    if (!VtAcquireProcessExitLease(Process))
    {
        const BOOLEAN processExited =
            g_pGlobalUserVar->Func.PsGetProcessExitStatus &&
            g_pGlobalUserVar->Func.PsGetProcessExitStatus(Process) != STATUS_PENDING;
        if (processExited)
        {
            *Base = 0;
            *Size = 0;
        }
        DBG("[-] Notepad NPT test: process exit synchronization unavailable for free process=%p base=0x%llX exited=%d",
            Process, *Base, processExited);
        return FALSE;
    }

    KAPC_STATE apc = {};
    g_pGlobalUserVar->Func.KeStackAttachProcess(Process, &apc);
    PVOID address = (PVOID)(ULONG_PTR)*Base;
    SIZE_T regionSize = 0;
    const NTSTATUS status = g_pGlobalUserVar->Func.ZwFreeVirtualMemory(
        (HANDLE)(LONG_PTR)-1, &address, &regionSize, MEM_RELEASE);
    g_pGlobalUserVar->Func.KeUnstackDetachProcess(&apc);
    VtReleaseProcessExitLease(Process);
    if (!NT_SUCCESS(status))
    {
        DBG("[-] Notepad NPT test: target free failed base=0x%llX status=0x%08X", (ULONG64)(ULONG_PTR)address,
            status);
        return FALSE;
    }

    *Base = 0;
    *Size = 0;
    DBG("[*] Notepad NPT test: target free complete");
    return TRUE;
}

static BOOLEAN VtEmbeddedCopyText(_In_ PEPROCESS Process, _In_ ULONG64 TextBase)
{
    VT_EMBEDDED_SECTION text = {};
    if (!VtEmbeddedGetSection(".text", &text) || !text.RawSize || !text.VirtualSize)
    {
        DBG("[-] Notepad NPT test: embedded .text metadata invalid");
        return FALSE;
    }

    DBG("[*] Notepad NPT test: copy embedded .text in target process view process=%p text_base=0x%llX rva=0x%lX raw=0x%lX virtual=0x%lX",
        Process, TextBase, text.Rva, text.RawSize, text.VirtualSize);
    const BOOLEAN copied = VtWriteProcessPrivate(
        Process, TextBase, g_DebugShellcodeImage + text.RawOffset, text.RawSize);
    if (!copied)
    {
        DBG("[-] Notepad NPT test: copy embedded .text/readback verification failed");
        return FALSE;
    }

    DBG("[+] Notepad NPT test: embedded .text copied; other PE sections were not written");
    return TRUE;
}

static BOOLEAN VtEmbeddedGetTextRelativeImageSpan(_Out_ SIZE_T *Span)
{
    if (!Span || g_DebugShellcodeImageSize < sizeof(IMAGE_DOS_HEADER))
        return FALSE;

    const auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(g_DebugShellcodeImage);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (ULONG)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > g_DebugShellcodeImageSize)
        return FALSE;

    const auto *nt = reinterpret_cast<const IMAGE_NT_HEADERS64 *>(g_DebugShellcodeImage + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        !nt->FileHeader.NumberOfSections || nt->FileHeader.NumberOfSections > 32)
        return FALSE;

    VT_EMBEDDED_SECTION text = {};
    if (!VtEmbeddedGetSection(".text", &text))
        return FALSE;

    ULONG maxEnd = text.Rva + ((text.VirtualSize > text.RawSize) ? text.VirtualSize : text.RawSize);
    if (maxEnd < text.Rva)
        return FALSE;

    const auto *sections = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; ++i)
    {
        const ULONG sectionSize = sections[i].Misc.VirtualSize > sections[i].SizeOfRawData
                                      ? sections[i].Misc.VirtualSize
                                      : sections[i].SizeOfRawData;
        if (!sectionSize || sections[i].VirtualAddress < text.Rva)
            continue;
        const ULONG end = sections[i].VirtualAddress + sectionSize;
        if (end < sections[i].VirtualAddress || end > nt->OptionalHeader.SizeOfImage)
            return FALSE;
        if (end > maxEnd)
            maxEnd = end;
    }

    const ULONG relativeSpan = maxEnd - text.Rva;
    if (!relativeSpan)
        return FALSE;
    *Span = ((SIZE_T)relativeSpan + PAGE_SIZE - 1) & ~(SIZE_T)(PAGE_SIZE - 1);
    return *Span != 0;
}

static BOOLEAN VtEmbeddedCopyImage(_In_ PEPROCESS Process, _In_ ULONG64 TextBase)
{
#if !VT_SHELLCODE_ENABLE_LOG
    return VtEmbeddedCopyText(Process, TextBase);
#else
    if (!Process || !TextBase || g_DebugShellcodeImageSize < sizeof(IMAGE_DOS_HEADER))
        return FALSE;

    const auto *dos = reinterpret_cast<const IMAGE_DOS_HEADER *>(g_DebugShellcodeImage);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (ULONG)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > g_DebugShellcodeImageSize)
        return FALSE;
    const auto *nt = reinterpret_cast<const IMAGE_NT_HEADERS64 *>(g_DebugShellcodeImage + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        !nt->FileHeader.NumberOfSections || nt->FileHeader.NumberOfSections > 32)
        return FALSE;

    VT_EMBEDDED_SECTION text = {};
    if (!VtEmbeddedGetSection(".text", &text))
        return FALSE;

    const auto *sections = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; ++i)
    {
        const ULONG rawSize = sections[i].SizeOfRawData;
        if (!rawSize || sections[i].VirtualAddress < text.Rva)
            continue;
        const ULONG rawEnd = sections[i].PointerToRawData + rawSize;
        const ULONG virtualEnd = sections[i].VirtualAddress + rawSize;
        if (rawEnd < sections[i].PointerToRawData || rawEnd > g_DebugShellcodeImageSize ||
            virtualEnd < sections[i].VirtualAddress || virtualEnd > nt->OptionalHeader.SizeOfImage)
            return FALSE;

        const ULONG64 targetVa = TextBase + (sections[i].VirtualAddress - text.Rva);
        if (targetVa < TextBase || !VtWriteProcessPrivate(
                                     Process, targetVa,
                                     g_DebugShellcodeImage + sections[i].PointerToRawData,
                                     rawSize))
        {
            DBG("[-] Notepad NPT test: embedded section copy failed index=%u rva=0x%lX raw=0x%lX",
                i, sections[i].VirtualAddress, rawSize);
            return FALSE;
        }
    }

    DBG("[+] Notepad NPT test: embedded PE sections copied for shellcode logging");
    return TRUE;
#endif
}

static BOOLEAN VtRelocateRipRelativeStolenBytes(
    _In_reads_bytes_(OriginalSize) const UCHAR* OriginalBytes,
    _In_ ULONG OriginalSize,
    _In_ ULONG64 OriginalAddress,
    _Out_writes_bytes_(64) UCHAR* RelocatedBytes,
    _In_ ULONG64 RelocatedAddress,
    _Out_ PULONG RelocatedSize,
    _Out_ PULONG RipRelativeCount);

static BOOLEAN VtEmbeddedPatchRuntime(_In_ PEPROCESS Process, _In_ ULONG64 TextBase, _In_ ULONG64 SlotVa,
                                      _In_ ULONG64 DispatchVa, _In_ ULONG64 ResumeVa,
                                      _In_reads_bytes_(OriginalSize) const UCHAR *OriginalBytes,
                                      _In_ ULONG OriginalSize)
{
    VT_EMBEDDED_SECTION text = {};
    if (!VtEmbeddedGetSection(".text", &text))
        return FALSE;

    // 第三层：运行期跳板自检。回弹目标若落回被遮蔽的 .text（READ_ZERO 页），
    // 执行会跳进零页；此处显式拒绝，覆盖静态门禁之外的配置错误。
    const ULONG textSpan = (text.RawSize > text.VirtualSize) ? text.RawSize : text.VirtualSize;
    const ULONG textPageSpan = (textSpan + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    if (ResumeVa >= TextBase && ResumeVa < TextBase + textPageSpan)
    {
        DBG("[-] Notepad NPT test: runtime resume target inside cloaked .text va=0x%llX text=0x%llX/0x%lX",
            ResumeVa, TextBase, textPageSpan);
        return FALSE;
    }

    static const UCHAR slotPattern[] = { 0x49, 0xBB, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
    static const UCHAR dispatchPattern[] = { 0x49, 0xBA, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    static const UCHAR resumePattern[] = { 0x48, 0xB8, 0x11, 0x00, 0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA };
    static const UCHAR stolenMarker[] = {
        0xF1, 0xCE, 0xFA, 0xCE, 0xF1, 0xCE, 0xFA, 0xCE,
        0xF1, 0xCE, 0xFA, 0xCE, 0xF1, 0xCE, 0xFA, 0xCE
    };
    ULONG slotOffset = MAXULONG;
    ULONG dispatchOffset = MAXULONG;
    ULONG resumeOffset = MAXULONG;
    ULONG stolenOffset = MAXULONG;
    for (ULONG i = 0; i + sizeof(slotPattern) <= text.RawSize; ++i)
    {
        if (RtlCompareMemory(g_DebugShellcodeImage + text.RawOffset + i, slotPattern, sizeof(slotPattern)) == sizeof(slotPattern))
        {
            slotOffset = i + 2;
            break;
        }
    }
    for (ULONG i = 0; i + sizeof(dispatchPattern) <= text.RawSize; ++i)
    {
        if (RtlCompareMemory(g_DebugShellcodeImage + text.RawOffset + i, dispatchPattern, sizeof(dispatchPattern)) == sizeof(dispatchPattern))
        {
            dispatchOffset = i + 2;
            break;
        }
    }
    for (ULONG i = 0; i + sizeof(resumePattern) <= text.RawSize; ++i)
    {
        if (RtlCompareMemory(g_DebugShellcodeImage + text.RawOffset + i, resumePattern, sizeof(resumePattern)) == sizeof(resumePattern))
        {
            resumeOffset = i + 2;
            break;
        }
    }
    for (ULONG i = 0; i + sizeof(stolenMarker) <= text.RawSize; ++i)
    {
        if (RtlCompareMemory(g_DebugShellcodeImage + text.RawOffset + i, stolenMarker, sizeof(stolenMarker)) == sizeof(stolenMarker))
        {
            stolenOffset = i;
            break;
        }
    }
    DBG("[*] Notepad NPT test: runtime patch scan text_rva=0x%lX raw=0x%lX slot=%s@0x%lX dispatch=%s@0x%lX resume=%s@0x%lX stolen=%s@0x%lX size=%lu",
        text.Rva, text.RawSize, slotOffset == MAXULONG ? "missing" : "found", slotOffset,
        dispatchOffset == MAXULONG ? "missing" : "found", dispatchOffset,
        resumeOffset == MAXULONG ? "missing" : "found", resumeOffset,
        stolenOffset == MAXULONG ? "missing" : "found", stolenOffset, OriginalSize);
    if (slotOffset == MAXULONG || dispatchOffset == MAXULONG || resumeOffset == MAXULONG ||
        stolenOffset == MAXULONG || !OriginalBytes || !OriginalSize || OriginalSize > 64 ||
        stolenOffset > text.RawSize || OriginalSize > text.RawSize - stolenOffset ||
        text.RawSize - stolenOffset - OriginalSize < 12)
        return FALSE;

    UCHAR relocatedOriginal[64] = {};
    ULONG relocatedSize = 0;
    ULONG ripRelativeCount = 0;
    if (ResumeVa < OriginalSize ||
        !VtRelocateRipRelativeStolenBytes(
            OriginalBytes, OriginalSize, ResumeVa - OriginalSize,
            relocatedOriginal, TextBase + stolenOffset,
            &relocatedSize, &ripRelativeCount) ||
        relocatedSize > text.RawSize - stolenOffset ||
        text.RawSize - stolenOffset - relocatedSize < 12)
        return FALSE;

    const SIZE_T slotWritten = VtWriteProcessPrivate(
        Process, TextBase + slotOffset, &SlotVa, sizeof(SlotVa)) ? sizeof(SlotVa) : 0;
    const SIZE_T dispatchWritten = VtWriteProcessPrivate(
        Process, TextBase + dispatchOffset, &DispatchVa, sizeof(DispatchVa)) ? sizeof(DispatchVa) : 0;
    const SIZE_T resumeWritten = VtWriteProcessPrivate(
        Process, TextBase + resumeOffset, &ResumeVa, sizeof(ResumeVa)) ? sizeof(ResumeVa) : 0;
    const SIZE_T stolenWritten = VtWriteProcessPrivate(
        Process, TextBase + stolenOffset, relocatedOriginal, relocatedSize) ? relocatedSize : 0;
    UCHAR stolenResumeJump[12] = {};
    stolenResumeJump[0] = 0x48;
    stolenResumeJump[1] = 0xB8;
    RtlCopyMemory(stolenResumeJump + 2, &ResumeVa, sizeof(ResumeVa));
    stolenResumeJump[10] = 0xFF;
    stolenResumeJump[11] = 0xE0;
    const SIZE_T stolenResumeWritten = VtWriteProcessPrivate(
        Process, TextBase + stolenOffset + relocatedSize,
        stolenResumeJump, sizeof(stolenResumeJump)) ? sizeof(stolenResumeJump) : 0;
    DBG("[*] Notepad NPT test: runtime patch writes slot=%llu/%llu dispatch=%llu/%llu resume=%llu/%llu stolen=%llu/%lu relocated=%lu stolen_resume=%llu/%llu rip_reloc=%lu",
        (ULONG64)slotWritten, (ULONG64)sizeof(SlotVa), (ULONG64)dispatchWritten, (ULONG64)sizeof(DispatchVa),
        (ULONG64)resumeWritten, (ULONG64)sizeof(ResumeVa), (ULONG64)stolenWritten, OriginalSize,
        relocatedSize, (ULONG64)stolenResumeWritten, (ULONG64)sizeof(stolenResumeJump), ripRelativeCount);
    return slotWritten == sizeof(SlotVa) && dispatchWritten == sizeof(DispatchVa) &&
           resumeWritten == sizeof(ResumeVa) && stolenWritten == relocatedSize &&
           stolenResumeWritten == sizeof(stolenResumeJump);
}

static ULONG VtHdeImmediateSize(_In_ const hde64s& Decoded)
{
    if (Decoded.flags & F_IMM64)
        return sizeof(ULONG64);
    if (Decoded.flags & F_IMM32)
        return sizeof(ULONG);
    if (Decoded.flags & F_IMM16)
        return sizeof(USHORT);
    if (Decoded.flags & F_IMM8)
        return sizeof(UCHAR);
    return 0;
}

static BOOLEAN VtRelocateRipRelativeStolenBytes(
    _In_reads_bytes_(OriginalSize) const UCHAR* OriginalBytes,
    _In_ ULONG OriginalSize,
    _In_ ULONG64 OriginalAddress,
    _Out_writes_bytes_(64) UCHAR* RelocatedBytes,
    _In_ ULONG64 RelocatedAddress,
    _Out_ PULONG RelocatedSize,
    _Out_ PULONG RipRelativeCount)
{
    if (!OriginalBytes || !OriginalSize || OriginalSize > 64 || !RelocatedBytes ||
        !RelocatedSize || !RipRelativeCount)
        return FALSE;

    RtlZeroMemory(RelocatedBytes, 64);
    *RelocatedSize = 0;
    *RipRelativeCount = 0;

    ULONG originalOffset = 0;
    ULONG relocatedOffset = 0;
    while (originalOffset < OriginalSize)
    {
        hde64s decoded = {};
        const unsigned int length = hde64_disasm(OriginalBytes + originalOffset, &decoded);
        if (!length || length > 15 || (decoded.flags & F_ERROR) ||
            originalOffset + length > OriginalSize)
            return FALSE;

        // 相对 CALL/JMP/Jcc 不能在固定长度的复制区内安全改写；保守失败关闭。
        if (decoded.flags & F_RELATIVE)
            return FALSE;

        const BOOLEAN ripRelative =
            (decoded.flags & F_MODRM) && (decoded.flags & F_DISP32) &&
            decoded.modrm_mod == 0 && decoded.modrm_rm == 5 &&
            decoded.rex_b == 0 && !(decoded.flags & F_PREFIX_67);
        if (ripRelative)
        {
            const ULONG immediateSize = VtHdeImmediateSize(decoded);
            if (length < sizeof(LONG) + immediateSize)
                return FALSE;

            const ULONG displacementOffset = length - immediateSize - sizeof(LONG);
            LONG originalDisplacement = 0;
            RtlCopyMemory(&originalDisplacement,
                          OriginalBytes + originalOffset + displacementOffset,
                          sizeof(originalDisplacement));

            const LONG64 originalEnd = static_cast<LONG64>(OriginalAddress + originalOffset + length);
            const LONG64 target = originalEnd + static_cast<LONG64>(originalDisplacement);
            const LONG64 relocatedEnd = static_cast<LONG64>(RelocatedAddress + relocatedOffset + length);
            const LONG64 relocatedDisplacement = target - relocatedEnd;

            if (relocatedDisplacement >= -0x80000000LL && relocatedDisplacement <= 0x7FFFFFFFLL)
            {
                if (relocatedOffset > 64 - length)
                    return FALSE;
                RtlCopyMemory(RelocatedBytes + relocatedOffset,
                              OriginalBytes + originalOffset, length);
                const LONG newDisplacement = static_cast<LONG>(relocatedDisplacement);
                RtlCopyMemory(RelocatedBytes + relocatedOffset + displacementOffset,
                              &newDisplacement, sizeof(newDisplacement));
                relocatedOffset += length;
                originalOffset += length;
                ++(*RipRelativeCount);
                continue;
            }

            // 绝对地址距离超过 disp32 时，仅对 mov rax,[rip+disp32] 做语义扩展：
            // mov rax,imm64; mov rax,[rax]。该变换不额外破坏寄存器。
            if (length != 7 || OriginalBytes[originalOffset] != 0x48 ||
                OriginalBytes[originalOffset + 1] != 0x8B ||
                OriginalBytes[originalOffset + 2] != 0x05 || relocatedOffset > 64 - 13)
                return FALSE;

            RelocatedBytes[relocatedOffset + 0] = 0x48;
            RelocatedBytes[relocatedOffset + 1] = 0xB8;
            const ULONG64 absoluteTarget = static_cast<ULONG64>(target);
            RtlCopyMemory(RelocatedBytes + relocatedOffset + 2,
                          &absoluteTarget, sizeof(absoluteTarget));
            RelocatedBytes[relocatedOffset + 10] = 0x48;
            RelocatedBytes[relocatedOffset + 11] = 0x8B;
            RelocatedBytes[relocatedOffset + 12] = 0x00;
            relocatedOffset += 13;
            originalOffset += length;
            ++(*RipRelativeCount);
            continue;
        }

        if (relocatedOffset > 64 - length)
            return FALSE;
        RtlCopyMemory(RelocatedBytes + relocatedOffset,
                      OriginalBytes + originalOffset, length);
        relocatedOffset += length;
        originalOffset += length;
    }

    *RelocatedSize = relocatedOffset;
    return originalOffset == OriginalSize;
}

static BOOLEAN VtEmbeddedEhWriteSplit(
    _In_ PEPROCESS Process,
    _In_ ULONG64 Va,
    _In_reads_bytes_(Size) const UCHAR *Buffer,
    _In_ SIZE_T Size)
{
    while (Size)
    {
        const SIZE_T pageOffset = (SIZE_T)(Va & (PAGE_SIZE - 1));
        const SIZE_T chunk = min(Size, (SIZE_T)PAGE_SIZE - pageOffset);
        if (!VtEngine::EhWrite((ULONG64)(ULONG_PTR)Process, Va, Buffer, chunk))
            return FALSE;
        Va += chunk;
        Buffer += chunk;
        Size -= chunk;
    }
    return TRUE;
}

static BOOLEAN VtEmbeddedPatchAdditionalHook(
    _In_ PEPROCESS Process,
    _In_ ULONG64 TextBase,
    _In_ ULONG64 SlotVa,
    _In_ ULONG64 DispatchVa,
    _In_ ULONG64 ResumeVa,
    _In_ ULONG64 ResumeSlotVa,
    _In_reads_bytes_(OriginalSize) const UCHAR *OriginalBytes,
    _In_ ULONG OriginalSize)
{
    constexpr ULONG kX2StolenSlotCapacity = 22;
    constexpr ULONG kAdditionalResumeJumpSize = 6;
    VT_EMBEDDED_SECTION text = {};
    if (!Process || !TextBase || !SlotVa || !DispatchVa || !ResumeVa || !ResumeSlotVa ||
        !OriginalBytes || !OriginalSize || OriginalSize > 64 ||
        !VtEmbeddedGetSection(".text", &text))
        return FALSE;

    static const UCHAR slotPattern[] = { 0x49, 0xBB, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22 };
    static const UCHAR dispatchPattern[] = { 0x49, 0xBA, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99 };
    static const UCHAR stolenMarker[] = {
        0xA2, 0xB3, 0xC4, 0xD5, 0xA2, 0xB3, 0xC4, 0xD5,
        0xA2, 0xB3, 0xC4, 0xD5, 0xA2, 0xB3, 0xC4, 0xD5
    };
    ULONG slotOffset = MAXULONG;
    ULONG dispatchOffset = MAXULONG;
    ULONG stolenOffset = MAXULONG;
    for (ULONG i = 0; i + sizeof(slotPattern) <= text.RawSize; ++i)
    {
        if (RtlCompareMemory(g_DebugShellcodeImage + text.RawOffset + i,
                             slotPattern, sizeof(slotPattern)) == sizeof(slotPattern))
        {
            slotOffset = i + 2;
            break;
        }
    }
    for (ULONG i = 0; i + sizeof(dispatchPattern) <= text.RawSize; ++i)
    {
        if (RtlCompareMemory(g_DebugShellcodeImage + text.RawOffset + i,
                             dispatchPattern, sizeof(dispatchPattern)) == sizeof(dispatchPattern))
        {
            dispatchOffset = i + 2;
            break;
        }
    }
    for (ULONG i = 0; i + sizeof(stolenMarker) <= text.RawSize; ++i)
    {
        if (RtlCompareMemory(g_DebugShellcodeImage + text.RawOffset + i,
                             stolenMarker, sizeof(stolenMarker)) == sizeof(stolenMarker))
        {
            stolenOffset = i;
            break;
        }
    }
    // 安装视图按页粒度覆盖 .text（span 向上对齐），Resume 槽写入区间必须
    // 与对齐后的整页跨度不相交，且自身不跨页。
    const ULONG textSpan = (text.RawSize > text.VirtualSize) ? text.RawSize : text.VirtualSize;
    const ULONG textPageSpan = (textSpan + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);
    if (slotOffset == MAXULONG || dispatchOffset == MAXULONG || stolenOffset == MAXULONG ||
        stolenOffset > text.RawSize || text.RawSize - stolenOffset < kX2StolenSlotCapacity ||
        (ResumeSlotVa < TextBase + textPageSpan && ResumeSlotVa > TextBase - sizeof(ResumeVa)) ||
        (ResumeSlotVa & (PAGE_SIZE - 1)) > PAGE_SIZE - sizeof(ULONG64))
        return FALSE;

    UCHAR relocatedOriginal[64] = {};
    ULONG relocatedSize = 0;
    ULONG ripRelativeCount = 0;
    if (ResumeVa < OriginalSize ||
        !VtRelocateRipRelativeStolenBytes(
            OriginalBytes, OriginalSize, ResumeVa - OriginalSize,
            relocatedOriginal, TextBase + stolenOffset,
            &relocatedSize, &ripRelativeCount) ||
        relocatedSize > kX2StolenSlotCapacity ||
        relocatedSize + kAdditionalResumeJumpSize > kX2StolenSlotCapacity)
        return FALSE;

    UCHAR oldSlot[sizeof(SlotVa)] = {};
    UCHAR oldDispatch[sizeof(DispatchVa)] = {};
    UCHAR oldStolen[kX2StolenSlotCapacity] = {};
    UCHAR oldResumeSlot[sizeof(ResumeVa)] = {};
    if (!VtReadProcessPrivate(Process, TextBase + slotOffset, oldSlot, sizeof(oldSlot)) ||
        !VtReadProcessPrivate(Process, TextBase + dispatchOffset, oldDispatch, sizeof(oldDispatch)) ||
        !VtReadProcessPrivate(Process, TextBase + stolenOffset, oldStolen, sizeof(oldStolen)) ||
        !VtReadProcessPrivate(Process, ResumeSlotVa, oldResumeSlot, sizeof(oldResumeSlot)))
        return FALSE;

    const ULONG64 resumeStubVa = TextBase + stolenOffset + relocatedSize;
    const LONG64 disp = static_cast<LONG64>(ResumeSlotVa) -
        static_cast<LONG64>(resumeStubVa + kAdditionalResumeJumpSize);
    if (disp < -0x7FFF0000LL || disp > 0x7FFF0000LL)
        return FALSE;

    const BOOLEAN shadowActive =
        s_NotepadShellcodeViewPageCount != 0 &&
        s_ShellcodeDualViewProcess == (ULONG64)(ULONG_PTR)Process;
    UCHAR resumeJump[kAdditionalResumeJumpSize] = { 0xFF, 0x25, 0, 0, 0, 0 };
    const LONG disp32 = static_cast<LONG>(disp);
    RtlCopyMemory(resumeJump + 2, &disp32, sizeof(disp32));

    auto rollback = [&]() {
        BOOLEAN ok = TRUE;
        ok = VtWriteProcessPrivate(Process, ResumeSlotVa, oldResumeSlot, sizeof(oldResumeSlot)) && ok;
        ok = VtWriteProcessPrivate(Process, TextBase + slotOffset, oldSlot, sizeof(oldSlot)) && ok;
        ok = VtWriteProcessPrivate(Process, TextBase + dispatchOffset, oldDispatch, sizeof(oldDispatch)) && ok;
        ok = VtWriteProcessPrivate(Process, TextBase + stolenOffset, oldStolen, sizeof(oldStolen)) && ok;
        if (shadowActive)
        {
            ok = VtEmbeddedEhWriteSplit(Process, TextBase + slotOffset, oldSlot, sizeof(oldSlot)) && ok;
            ok = VtEmbeddedEhWriteSplit(Process, TextBase + dispatchOffset, oldDispatch, sizeof(oldDispatch)) && ok;
            ok = VtEmbeddedEhWriteSplit(Process, TextBase + stolenOffset, oldStolen, sizeof(oldStolen)) && ok;
        }
        return ok;
    };

    const BOOLEAN processPatched =
        VtWriteProcessPrivate(Process, ResumeSlotVa, &ResumeVa, sizeof(ResumeVa)) &&
        VtWriteProcessPrivate(Process, TextBase + slotOffset, &SlotVa, sizeof(SlotVa)) &&
        VtWriteProcessPrivate(Process, TextBase + dispatchOffset, &DispatchVa, sizeof(DispatchVa)) &&
        VtWriteProcessPrivate(Process, TextBase + stolenOffset, relocatedOriginal, relocatedSize) &&
        VtWriteProcessPrivate(Process, resumeStubVa, resumeJump, sizeof(resumeJump));
    if (!processPatched)
    {
        const BOOLEAN rolledBack = rollback();
        DBG("[-] Additional shellcode patch process write failed rollback=%d", rolledBack);
        return FALSE;
    }

    SIZE_T shadowWritten = shadowActive ? 0 : sizeof(resumeJump);
    if (shadowActive)
    {
        const BOOLEAN shadowOk =
            VtEmbeddedEhWriteSplit(Process, TextBase + slotOffset,
                                    reinterpret_cast<const UCHAR *>(&SlotVa), sizeof(SlotVa)) &&
            VtEmbeddedEhWriteSplit(Process, TextBase + dispatchOffset,
                                    reinterpret_cast<const UCHAR *>(&DispatchVa), sizeof(DispatchVa)) &&
            VtEmbeddedEhWriteSplit(Process, TextBase + stolenOffset,
                                    relocatedOriginal, relocatedSize) &&
            VtEmbeddedEhWriteSplit(Process, resumeStubVa, resumeJump, sizeof(resumeJump));
        if (!shadowOk)
        {
            const BOOLEAN rolledBack = rollback();
            DBG("[-] Additional shellcode shadow sync failed rollback=%d", rolledBack);
            return FALSE;
        }
        shadowWritten = sizeof(resumeJump);
    }

    const SIZE_T slotWritten = sizeof(SlotVa);
    const SIZE_T dispatchWritten = sizeof(DispatchVa);
    const SIZE_T stolenWritten = relocatedSize;
    const SIZE_T resumeWritten = sizeof(resumeJump);
    DBG("[*] Additional shellcode patch writes slot=%llu/8 dispatch=%llu/8 stolen=%llu/%lu relocated=%lu resume=%llu/%lu shadow_resume=%llu/%lu rip_reloc=%lu",
        (ULONG64)slotWritten, (ULONG64)dispatchWritten, (ULONG64)stolenWritten, OriginalSize, relocatedSize,
        (ULONG64)resumeWritten, kAdditionalResumeJumpSize,
        (ULONG64)shadowWritten, kAdditionalResumeJumpSize, ripRelativeCount);
    return slotWritten == sizeof(SlotVa) && dispatchWritten == sizeof(DispatchVa) &&
           stolenWritten == relocatedSize && resumeWritten == sizeof(resumeJump) &&
           (s_NotepadShellcodeViewPageCount == 0 || shadowWritten == sizeof(resumeJump));
}

static BOOLEAN VtDecodeHookPatchSize(_In_ ULONG64 Cr3, _In_ ULONG64 HookVa,
                                     _In_ ULONG MinimumSize, _In_ ULONG MaximumSize,
                                     _Out_ PULONG PatchSize)
{
    if (!Cr3 || !HookVa || !PatchSize || MinimumSize < 12 || MaximumSize > 64 || MinimumSize > MaximumSize)
        return FALSE;

    UCHAR code[64] = {};
    if (VtEngine::ReadVirtualMemory(Cr3, HookVa, code, sizeof(code)) != sizeof(code))
    {
        DBG("[-] Notepad NPT test: hook bytes read failed hook=0x%llX", HookVa);
        return FALSE;
    }

    ULONG total = 0;
    while (total < MinimumSize)
    {
        hde64s decoded = {};
        const unsigned int length = hde64_disasm(code + total, &decoded);
        if (!length || length > 15 || (decoded.flags & F_ERROR) || total + length > MaximumSize)
        {
            DBG("[-] Notepad NPT test: hook instruction decode failed hook=0x%llX offset=%lu length=%u flags=0x%X",
                HookVa, total, length, decoded.flags);
            return FALSE;
        }
        if (decoded.flags & F_RELATIVE)
        {
            DBG("[-] Notepad NPT test: RIP/relative instruction is unsupported in stolen-byte span hook=0x%llX offset=%lu length=%u flags=0x%X",
                HookVa, total, length, decoded.flags);
            return FALSE;
        }
        total += length;
    }

    if (total > PAGE_SIZE - (ULONG)(HookVa & (PAGE_SIZE - 1)))
    {
        DBG("[-] Notepad NPT test: hook patch crosses page hook=0x%llX size=%lu", HookVa, total);
        return FALSE;
    }
    *PatchSize = total;
    DBG("[+] Notepad NPT test: hook instruction span decoded hook=0x%llX size=%lu", HookVa, total);
    return TRUE;
}

static BOOLEAN VtEmbeddedInstallViews(_In_ PEPROCESS Process, _In_ ULONG64 TextBase)
{
    if (!Process || !VtEngine::IsActive())
    {
        DBG("[-] Notepad NPT test: shellcode view prerequisites failed process=%p active=%d",
            Process, VtEngine::IsActive());
        return FALSE;
    }

#if !VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW
    UNREFERENCED_PARAMETER(TextBase);
    DBG("[*] Notepad NPT test: shellcode dual-view disabled; using original .text pages");
    return TRUE;
#else
    VT_EMBEDDED_SECTION text = {};
    if (!VtEmbeddedGetSection(".text", &text) || !text.VirtualSize || !text.RawSize)
    {
        DBG("[-] Notepad NPT test: .text view metadata missing");
        return FALSE;
    }

    const ULONG64 first = TextBase & ~(ULONG64)(PAGE_SIZE - 1);
    const ULONG64 textSpan = (text.RawSize > text.VirtualSize) ? text.RawSize : text.VirtualSize;
    const ULONG64 end = TextBase + textSpan;
    DBG("[*] Notepad NPT test: install view .text only first=0x%llX end=0x%llX pages=%llu",
        first, end, (end > first) ? ((end - first + PAGE_SIZE - 1) / PAGE_SIZE) : 0);
    for (ULONG64 page = first; page < end; page += PAGE_SIZE)
    {
        if (s_NotepadShellcodeViewPageCount >= RTL_NUMBER_OF(s_NotepadShellcodeViewPages) ||
            !VtEngine::EhInstall((ULONG64)(ULONG_PTR)Process, page, FALSE, VT_EH_VIEW_EXEC_SHADOW_READ_ZERO))
        {
            DBG("[-] Notepad NPT test: .text view install failed page=0x%llX count=%lu",
                page, s_NotepadShellcodeViewPageCount);
            return FALSE;
        }
        s_NotepadShellcodeViewPages[s_NotepadShellcodeViewPageCount++] = page;
    }
    DBG("[+] Notepad NPT test: shellcode .text-only views installed pages=%lu", s_NotepadShellcodeViewPageCount);
    return s_NotepadShellcodeViewPageCount != 0;
#endif
}

static VOID VtEmbeddedRemoveViews(_In_ PEPROCESS Process)
{
#if !VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW
    UNREFERENCED_PARAMETER(Process);
    DBG("[*] Notepad NPT test: shellcode dual-view already disabled; no views removed");
    s_NotepadShellcodeViewPageCount = 0;
    RtlZeroMemory(s_NotepadShellcodeViewPages, sizeof(s_NotepadShellcodeViewPages));
    return;
#else
    if (!Process)
        return;
    DBG("[*] Notepad NPT test: removing shellcode views process=%p pages=%lu", Process,
        s_NotepadShellcodeViewPageCount);
    while (s_NotepadShellcodeViewPageCount)
    {
        const ULONG64 page = s_NotepadShellcodeViewPages[--s_NotepadShellcodeViewPageCount];
        if (VtEngine::IsActive())
        {
            const BOOLEAN removed = VtEngine::EhRemove((ULONG64)(ULONG_PTR)Process, page);
            DBG("[*] Notepad NPT test: view removed page=0x%llX result=%d", page, removed);
        }
        s_NotepadShellcodeViewPages[s_NotepadShellcodeViewPageCount] = 0;
    }
#endif
}
#endif
#endif

// 放置于 .text 可执行节区的原生 VMCALL (Intel VT-x) 与 VMMCALL (AMD SVM) Stub
// 严格遵循 VT_Drvier 64 位寄存器 ABI：
//   rax = (VT_HYPERCALL_KEY << 8) | (Code & 0xFF)
//   rcx = Args[0], rdx = Args[1], r8 = Args[2], r9 = Args[3], r10 = Args[4], r11 = Args[5]
// 仅使用 Win64 volatile 寄存器，保持 leaf-function 形态；这样即使 VMCALL/VMMCALL
// 触发异常，x64 unwinder 也不需要额外的 .pdata/.xdata 描述。
#pragma code_seg(".text")
__declspec(allocate(".text")) __declspec(align(16)) static const UCHAR s_VmCallStub[] = {
    0x48, 0x8B, 0x01,       // mov rax, [rcx+0x00] (Flags)
    0x48, 0x8B, 0x51, 0x10, // mov rdx, [rcx+0x10] (Args[1])
    0x4C, 0x8B, 0x41, 0x18, // mov r8,  [rcx+0x18] (Args[2])
    0x4C, 0x8B, 0x49, 0x20, // mov r9,  [rcx+0x20] (Args[3])
    0x4C, 0x8B, 0x51, 0x28, // mov r10, [rcx+0x28] (Args[4])
    0x4C, 0x8B, 0x59, 0x30, // mov r11, [rcx+0x30] (Args[5])
    0x48, 0x8B, 0x49, 0x08, // mov rcx, [rcx+0x08] (Args[0])
    0x0F, 0x01, 0xC1,       // vmcall (Intel VT-x)
    0xC3                    // ret
};

__declspec(allocate(".text")) __declspec(align(16)) static const UCHAR s_SvmCallStub[] = {
    0x48, 0x8B, 0x01,       // mov rax, [rcx+0x00] (Flags)
    0x48, 0x8B, 0x51, 0x10, // mov rdx, [rcx+0x10] (Args[1])
    0x4C, 0x8B, 0x41, 0x18, // mov r8,  [rcx+0x18] (Args[2])
    0x4C, 0x8B, 0x49, 0x20, // mov r9,  [rcx+0x20] (Args[3])
    0x4C, 0x8B, 0x51, 0x28, // mov r10, [rcx+0x28] (Args[4])
    0x4C, 0x8B, 0x59, 0x30, // mov r11, [rcx+0x30] (Args[5])
    0x48, 0x8B, 0x49, 0x08, // mov rcx, [rcx+0x08] (Args[0])
    0x0F, 0x01, 0xD9,       // vmmcall (AMD SVM)
    0xC3                    // ret
};
#pragma code_seg()

static volatile LONG s_CpuVendorState = 0; // 0=Unknown, 1=Intel, 2=AMD

static BOOLEAN VtIsAmdCpu(VOID)
{
    LONG state = InterlockedCompareExchange(&s_CpuVendorState, 0, 0);
    if (state != 0)
    {
        return (state == 2) ? TRUE : FALSE;
    }
    int regs[4] = {0};
    __cpuid(regs, 0);
    // AuthenticAMD: EBX='Auth'(0x68747541), EDX='enti'(0x69746E65), ECX='cAMD'(0x444D4163)
    const BOOLEAN bAmd = (regs[1] == 0x68747541 && regs[3] == 0x69746E65 && regs[2] == 0x444D4163) ? TRUE : FALSE;
    InterlockedExchange(&s_CpuVendorState, bAmd ? 2 : 1);
    return bAmd;
}

typedef ULONG64(__fastcall *FN_VMCALL_STUB)(const VT_HYPERCALL_INPUT *pInput);

struct VT_EXPANDED_HYPERCALL_CTX
{
    const VT_HYPERCALL_INPUT *Input;
    ULONG64 Result;
    BOOLEAN Completed;
};

static NO_OBFUS ULONG64 VtExecHypercallStub(_In_ const VT_HYPERCALL_INPUT *pInput)
{
    ULONG64 result = 0;
    __try
    {
        const BOOLEAN bAmd = VtIsAmdCpu();
        const FN_VMCALL_STUB fnVmCall = (FN_VMCALL_STUB)(const void *)(bAmd ? s_SvmCallStub : s_VmCallStub);
        result = fnVmCall(pInput);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        result = 0;
    }
    return result;
}

static __declspec(noinline) VOID NTAPI VtExpandedHypercallCallout(_In_opt_ PVOID Parameter)
{
    VT_EXPANDED_HYPERCALL_CTX *pCtx = (VT_EXPANDED_HYPERCALL_CTX *)Parameter;
    if (!pCtx || !pCtx->Input)
        return;

    pCtx->Result = VtExecHypercallStub(pCtx->Input);
    pCtx->Completed = TRUE;
}

static ULONG64 VtInvokeProbeOnExpandedStack(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar,
                                            _In_ const VT_HYPERCALL_INPUT *pInput)
{
    if (!pInput || (KIRQL)__readcr8() > APC_LEVEL)
        return 0;

    PMACHENIKE_KERNEL_INTERFACE pApi = UserVar ? UserVar : g_pGlobalUserVar;
    if (!pApi || !pApi->Func.KeExpandKernelStackAndCalloutEx)
        return 0;

    VT_EXPANDED_HYPERCALL_CTX ctx = {};
    ctx.Input = pInput;
    ctx.Result = 0;
    ctx.Completed = FALSE;

    const NTSTATUS st = pApi->Func.KeExpandKernelStackAndCalloutEx(
        VtExpandedHypercallCallout, &ctx, 24 * 1024, FALSE, NULL);
    if (!NT_SUCCESS(st) || !ctx.Completed)
        return 0;

    return ctx.Result;
}

NO_OBFUS ULONG64 VtEngine::RawHypercall(_In_ VT_HYPERCALL_CODE Code, _In_ ULONG64 Arg0, _In_ ULONG64 Arg1,
                                        _In_ ULONG64 Arg2, _In_ ULONG64 Arg3, _In_ ULONG64 Arg4, _In_ ULONG64 Arg5)
{
    VT_HYPERCALL_INPUT input;
    input.Flags = (VT_HYPERCALL_KEY << 8) | ((ULONG64)Code & 0xFFULL);
    input.Args[0] = Arg0;
    input.Args[1] = Arg1;
    input.Args[2] = Arg2;
    input.Args[3] = Arg3;
    input.Args[4] = Arg4;
    input.Args[5] = Arg5;

    // 已确认虚拟化激活时直接走热路径；未激活时非 PING 立即门控返 0，
    // PING 类调用通过 24 KiB 扩展栈安全探测，避免低剩余栈 #UD 引发 0x7F。
    if (InterlockedCompareExchange(&s_bVtActive, 0, 0) != 0)
        return VtExecHypercallStub(&input);

    if (Code != VT_HC_PING && Code != VT_HC_PAYLOAD_PING)
        return 0;

    return VtInvokeProbeOnExpandedStack(g_pGlobalUserVar, &input);
}

BOOLEAN VtEngine::ProbeHypervisorActive(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar,
                                        _Out_opt_ PBOOLEAN OutHvOk,
                                        _Out_opt_ PBOOLEAN OutPayloadOk,
                                        _Out_opt_ PULONG64 OutPong)
{
    if (OutHvOk)
        *OutHvOk = FALSE;
    if (OutPayloadOk)
        *OutPayloadOk = FALSE;
    if (OutPong)
        *OutPong = 0;

    VT_HYPERCALL_INPUT hvInput = {};
    hvInput.Flags = (VT_HYPERCALL_KEY << 8) | ((ULONG64)VT_HC_PING & 0xFFULL);
    const BOOLEAN bHvOk =
        (VtInvokeProbeOnExpandedStack(UserVar, &hvInput) == VT_HYPERVISOR_SIGNATURE) ? TRUE : FALSE;

    const ULONG64 kProbeNonce = 0x1337C0DE55AA1234ULL;
    VT_HYPERCALL_INPUT plInput = {};
    plInput.Flags = (VT_HYPERCALL_KEY << 8) | ((ULONG64)VT_HC_PAYLOAD_PING & 0xFFULL);
    plInput.Args[0] = kProbeNonce;
    const ULONG64 pong = VtInvokeProbeOnExpandedStack(UserVar, &plInput);
    const BOOLEAN bPayloadOk = (pong == (PAYLOAD_PONG_MAGIC ^ kProbeNonce)) ? TRUE : FALSE;

    if (OutHvOk)
        *OutHvOk = bHvOk;
    if (OutPayloadOk)
        *OutPayloadOk = bPayloadOk;
    if (OutPong)
        *OutPong = pong;

    if (!bHvOk && !bPayloadOk)
        return FALSE;

    InterlockedExchange(&s_bVtActive, 1);
    if (bPayloadOk)
        InterlockedExchange(&s_bPayloadResident, 1);

    return TRUE;
}

BOOLEAN VtEngine::IsActive(VOID)
{
    return (InterlockedCompareExchange(&s_bVtActive, 0, 0) != 0) ? TRUE : FALSE;
}

BOOLEAN VtEngine::IsPayloadResident(VOID)
{
    return (InterlockedCompareExchange(&s_bPayloadResident, 0, 0) != 0) ? TRUE : FALSE;
}

BOOLEAN VtEngine::PingHv(VOID)
{
    return (RawHypercall(VT_HC_PING) == VT_HYPERVISOR_SIGNATURE) ? TRUE : FALSE;
}

BOOLEAN VtEngine::PingPayload(_In_ ULONG64 Nonce, _Out_opt_ PULONG64 OutPong)
{
    const ULONG64 pong = RawHypercall(VT_HC_PAYLOAD_PING, Nonce);
    if (OutPong)
    {
        *OutPong = pong;
    }
    return (pong == (PAYLOAD_PONG_MAGIC ^ Nonce)) ? TRUE : FALSE;
}

BOOLEAN VtEngine::GetPayloadStatus(_Out_ payload_status *OutStatus)
{
    if (!OutStatus)
    {
        return FALSE;
    }
    RtlZeroMemory(OutStatus, sizeof(*OutStatus));
    const ULONG64 rc = RawHypercall(VT_HC_GET_PAYLOAD_STATUS, (ULONG64)OutStatus, sizeof(*OutStatus));
    return (rc == PAYLOAD_RESULT_OK && OutStatus->magic == PAYLOAD_STATUS_MAGIC) ? TRUE : FALSE;
}

BOOLEAN VtEngine::GetResidentHvDiag(_Out_ mapctl_hv_diag *OutDiag)
{
    if (!OutDiag)
    {
        return FALSE;
    }
    RtlZeroMemory(OutDiag, sizeof(*OutDiag));
    const ULONG64 copied = RawHypercall(VT_HC_GET_RESIDENT_HV_DIAG, (ULONG64)OutDiag, sizeof(*OutDiag));
    return (copied >= (MAPCTL_HV_DIAG_BASE_U64_COUNT * sizeof(ULONG64)) && OutDiag->magic == MAPCTL_HV_DIAG_MAGIC)
               ? TRUE
               : FALSE;
}

BOOLEAN VtEngine::SetPayloadMode(_In_ ULONG64 Kind, _In_ ULONG64 Mode)
{
    const ULONG64 rc = RawHypercall(VT_HC_SET_PAYLOAD_MODE, Kind, Mode);
    return (rc == PAYLOAD_RESULT_OK) ? TRUE : FALSE;
}

BOOLEAN VtEngine::Initialize(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar, _In_ ULONG BootFlags)
{
    InterlockedExchange(&s_bVtActive, 0);
    InterlockedExchange(&s_bPayloadResident, 0);
    KeInitializeSpinLock(&s_VtHookEventCallbackLock);
    RtlZeroMemory(s_VtHookEventCallbacks, sizeof(s_VtHookEventCallbacks));
    InterlockedExchange(&s_VtHookEventCallbackCount, 0);
    s_VtHookEventAfterSeq = 0;
    InterlockedExchangePointer(&s_VtHookEventPollThread, NULL);
    InterlockedExchange(&s_VtHookEventCallbackInFlight, 0);
    // 手工初始化 FAST_MUTEX 与 KEVENT（全部走动态函数表，严守 Zero IAT，禁止调静态导入 KeInitializeEvent 的宏）
    PMACHENIKE_KERNEL_INTERFACE iface = UserVar ? UserVar : g_pGlobalUserVar;
    if (iface && iface->Func.KeInitializeEvent)
    {
        RtlZeroMemory(&s_VtHookEventPollMutex, sizeof(s_VtHookEventPollMutex));
        s_VtHookEventPollMutex.Count = 1;
        s_VtHookEventPollMutex.Owner = NULL;
        s_VtHookEventPollMutex.Contention = 0;
        iface->Func.KeInitializeEvent(&s_VtHookEventPollMutex.Event, SynchronizationEvent, FALSE);
        InterlockedExchange(&s_VtHookEventPollMutexReady, 1);

        iface->Func.KeInitializeEvent(&s_VtHookEventCallbackDrainedEvent, NotificationEvent, TRUE);
        InterlockedExchange(&s_VtHookEventDrainedEventReady, 1);
    }
    else
    {
        InterlockedExchange(&s_VtHookEventPollMutexReady, 0);
        InterlockedExchange(&s_VtHookEventDrainedEventReady, 0);
    }
    InterlockedExchange(&s_VtHookEventCallbackLockReady, 1);

    if ((BootFlags & DRV_BOOT_FLAG_ENABLE_VT) == 0)
    {
        DBG("[*] VtEngine::Initialize: disabled by boot flags");
        return FALSE;
    }

    BOOLEAN bHvOk = FALSE;
    BOOLEAN bPayloadOk = FALSE;
    ULONG64 pong = 0;
    if (!ProbeHypervisorActive(UserVar, &bHvOk, &bPayloadOk, &pong))
    {
        DBG("[*] VtEngine::Initialize: VT hypervisor not detected on current CPU, falling back to native System PTE engine.");
        return FALSE;
    }

    DBG("[+] VtEngine::Initialize: VT Hypervisor active (Arch=%s, HvPing=%d, ResidentPayload=%d, Pong=0x%016llX)",
        VtIsAmdCpu() ? "AMD-SVM" : "Intel-VMX", bHvOk, bPayloadOk, pong);
    return TRUE;
}

VOID VtEngine::Cleanup(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar)
{
    UNREFERENCED_PARAMETER(UserVar);
    if (InterlockedCompareExchange(&s_VtHookEventCallbackCount, 0, 0) != 0 &&
        IsActive() && IsPayloadResident())
    {
        (void)VtSetVmcallHookEventState(FALSE);
    }
    if (InterlockedCompareExchange(&s_VtHookEventCallbackLockReady, 0, 0) != 0)
    {
        KIRQL oldIrql;
        KeAcquireSpinLock(&s_VtHookEventCallbackLock, &oldIrql);
        RtlZeroMemory(s_VtHookEventCallbacks, sizeof(s_VtHookEventCallbacks));
        InterlockedExchange(&s_VtHookEventCallbackCount, 0);
        KeReleaseSpinLock(&s_VtHookEventCallbackLock, oldIrql);
        PMACHENIKE_KERNEL_INTERFACE iface = UserVar ? UserVar : g_pGlobalUserVar;
        if (InterlockedCompareExchange(&s_VtHookEventDrainedEventReady, 0, 0) != 0 &&
            iface && iface->Func.KeWaitForSingleObject &&
            __readcr8() <= APC_LEVEL &&
            KeGetCurrentThread() != InterlockedCompareExchangePointer(&s_VtHookEventPollThread, NULL, NULL))
        {
            iface->Func.KeWaitForSingleObject(&s_VtHookEventCallbackDrainedEvent, Executive, KernelMode, FALSE, NULL);
        }
        InterlockedExchange(&s_VtHookEventCallbackLockReady, 0);
        InterlockedExchange(&s_VtHookEventPollMutexReady, 0);
        InterlockedExchange(&s_VtHookEventDrainedEventReady, 0);
    }
    CleanupNotepadNptTest();
    if (s_HookToShellcodeProcess)
        RemoveHookToShellcode(s_HookToShellcodeProcess, s_HookToShellcodeHookVa);
    if (s_ShellcodeDualViewProcess)
        RemoveShellcodeDualView(s_ShellcodeDualViewProcess, s_ShellcodeDualViewShellcodeEntryVa);
    if (!IsActive())
    {
        return;
    }

    InterlockedExchange(&s_bPayloadResident, 0);
    InterlockedExchange(&s_bVtActive, 0);
    DBG("[+] VtEngine::Cleanup: detached VT state.");
}

ULONG64 VtEngine::GetPhysicalAddress(_In_ ULONG64 Cr3, _In_ ULONG64 Va)
{
    if (!IsActive() || !Va)
    {
        return 0;
    }
    return RawHypercall(VT_HC_GET_PHYSICAL_ADDRESS, Cr3, Va);
}

ULONG64 VtEngine::QueryProcessCr3(_In_ ULONG64 TargetPid)
{
    if (!IsActive() || !TargetPid)
    {
        return 0;
    }
    return RawHypercall(VT_HC_QUERY_PROCESS_CR3, TargetPid);
}

ULONG64 VtEngine::ReadPhysicalMemory(_In_ ULONG64 PhysAddr, _Out_writes_bytes_(Size) PVOID Buffer, _In_ ULONG Size)
{
    if (!IsActive() || !PhysAddr || !Buffer || !Size)
    {
        return 0;
    }
    return RawHypercall(VT_HC_READ_PHYS_MEM, (ULONG64)Buffer, PhysAddr, (ULONG64)Size);
}

ULONG64 VtEngine::WritePhysicalMemory(_In_ ULONG64 PhysAddr, _In_reads_bytes_(Size) const VOID *Buffer, _In_ ULONG Size)
{
    if (!IsActive() || !PhysAddr || !Buffer || !Size)
    {
        return 0;
    }
    return RawHypercall(VT_HC_WRITE_PHYS_MEM, PhysAddr, (ULONG64)Buffer, (ULONG64)Size);
}

ULONG64 VtEngine::ReadVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_writes_bytes_(Size) PVOID Buffer,
                                    _In_ ULONG Size)
{
    if (!IsActive() || !Cr3 || !Va || !Buffer || !Size)
    {
        return 0;
    }
    return RawHypercall(VT_HC_READ_VIRT_MEM, Cr3, (ULONG64)Buffer, Va, (ULONG64)Size);
}

ULONG64 VtEngine::WriteVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _In_reads_bytes_(Size) const VOID *Buffer,
                                     _In_ ULONG Size)
{
    if (!IsActive() || !Cr3 || !Va || !Buffer || !Size)
    {
        return 0;
    }
    return RawHypercall(VT_HC_WRITE_VIRT_MEM, Cr3, Va, (ULONG64)Buffer, (ULONG64)Size);
}

typedef struct _VT_IPI_HYPERCALL_CTX
{
    VT_HYPERCALL_CODE Code;
    ULONG64 Arg0;
    ULONG64 Arg1;
    ULONG64 Arg2;
    ULONG64 Arg3;
    volatile LONG AnySuccess;
    volatile LONG AllSuccess;
} VT_IPI_HYPERCALL_CTX, *PVT_IPI_HYPERCALL_CTX;

static ULONG_PTR NTAPI VtIpiHypercallWorker(_In_ ULONG_PTR Context)
{
    PVT_IPI_HYPERCALL_CTX ctx = (PVT_IPI_HYPERCALL_CTX)Context;
    if (!ctx)
        return 0;
    const ULONG64 r = VtEngine::RawHypercall(ctx->Code, ctx->Arg0, ctx->Arg1, ctx->Arg2, ctx->Arg3);
    if (r != 0)
        InterlockedExchange(&ctx->AnySuccess, 1);
    else
        InterlockedExchange(&ctx->AllSuccess, 0);
    return 0;
}

static BOOLEAN VtBroadcastHypercallAllCpus(_In_ VT_HYPERCALL_CODE Code,
                                           _In_ ULONG64 Arg0,
                                           _In_ ULONG64 Arg1,
                                           _In_ ULONG64 Arg2,
                                           _In_ ULONG64 Arg3,
                                           _In_ BOOLEAN RequireAll)
{
    if (g_pGlobalUserVar &&
        g_pGlobalUserVar->Func.KeIpiGenericCall &&
        __readcr8() <= DISPATCH_LEVEL)
    {
        VT_IPI_HYPERCALL_CTX ctx = {};
        ctx.Code = Code;
        ctx.Arg0 = Arg0;
        ctx.Arg1 = Arg1;
        ctx.Arg2 = Arg2;
        ctx.Arg3 = Arg3;
        ctx.AnySuccess = 0;
        ctx.AllSuccess = 1;
        g_pGlobalUserVar->Func.KeIpiGenericCall(VtIpiHypercallWorker, (ULONG_PTR)&ctx);
        return RequireAll ? (ctx.AllSuccess != 0 ? TRUE : FALSE)
                          : (ctx.AnySuccess != 0 ? TRUE : FALSE);
    }
    return (VtEngine::RawHypercall(Code, Arg0, Arg1, Arg2, Arg3) != 0) ? TRUE : FALSE;
}

BOOLEAN VtEngine::EhInstall(_In_ ULONG64 Process, _In_ ULONG64 Va, _In_ BOOLEAN FullZero, _In_ ULONG ViewMode)
{
    if (!IsActive() || !Va)
    {
        return FALSE;
    }
    if (ViewMode > VT_EH_VIEW_EXEC_SHADOW_READ_ZERO)
    {
        return FALSE;
    }
    const ULONG64 flags = (FullZero ? 1ULL : 0ULL) |
                          (ViewMode == VT_EH_VIEW_EXEC_ORIGINAL_READ_SHADOW ? 2ULL : 0ULL) |
                          (ViewMode == VT_EH_VIEW_EXEC_SHADOW_READ_ZERO ? 4ULL : 0ULL);
    if (!VtBroadcastHypercallAllCpus(VT_HC_EH_INSTALL, Process, Va, flags, 0, TRUE))
    {
        (VOID)VtBroadcastHypercallAllCpus(VT_HC_EH_REMOVE, Process, Va, 0, 0, FALSE);
        return FALSE;
    }
    return TRUE;
}

BOOLEAN VtEngine::EhRemove(_In_ ULONG64 Process, _In_ ULONG64 Va)
{
    if (!IsActive() || !Va)
    {
        return FALSE;
    }
    return VtBroadcastHypercallAllCpus(VT_HC_EH_REMOVE, Process, Va, 0, 0, FALSE);
}

BOOLEAN VtEngine::EhEnable(_In_ ULONG64 Process, _In_ ULONG64 Va)
{
    if (!IsActive() || !Va)
    {
        return FALSE;
    }
    return VtBroadcastHypercallAllCpus(VT_HC_EH_ENABLE, Process, Va, 0, 0, TRUE);
}

BOOLEAN VtEngine::EhDisable(_In_ ULONG64 Process, _In_ ULONG64 Va)
{
    if (!IsActive() || !Va)
    {
        return FALSE;
    }
    return VtBroadcastHypercallAllCpus(VT_HC_EH_DISABLE, Process, Va, 0, 0, FALSE);
}

BOOLEAN VtEngine::EhWrite(_In_ ULONG64 Process, _In_ ULONG64 Va, _In_ const VOID *Buffer, _In_ ULONG64 Size)
{
    if (!IsActive() || !Va || !Buffer || !Size)
    {
        return FALSE;
    }
    return (RawHypercall(VT_HC_EH_WRITE, Process, Va, (ULONG64)Buffer, Size) != 0) ? TRUE : FALSE;
}

ULONG64 VtEngine::EhGetFakeVa(_In_ ULONG64 Process, _In_ ULONG64 Va)
{
    if (!IsActive() || !Va)
    {
        return 0;
    }
    return RawHypercall(VT_HC_EH_GET_VA, Process, Va);
}

BOOLEAN VtEngine::EhRemoveAllByProcess(_In_ ULONG64 Process)
{
    if (!IsActive() || !Process)
    {
        return FALSE;
    }
    return VtBroadcastHypercallAllCpus(VT_HC_EH_REMOVE_ALL_BY_PROCESS, Process, 0, 0, 0, FALSE);
}

BOOLEAN VtEngine::InstallShellcodeDualView(_In_ ULONG64 Process,
                                           _In_ ULONG64 ShellcodeEntryVa)
{
    if (!IsActive() || !Process || !ShellcodeEntryVa)
    {
        return FALSE;
    }

    if (s_ShellcodeDualViewProcess)
    {
        return s_ShellcodeDualViewProcess == Process &&
               s_ShellcodeDualViewShellcodeEntryVa == ShellcodeEntryVa;
    }

    if (!EhInstall(Process, ShellcodeEntryVa, FALSE, VT_EH_VIEW_EXEC_SHADOW_READ_ZERO))
    {
        return FALSE;
    }
    s_ShellcodeDualViewProcess = Process;
    s_ShellcodeDualViewShellcodeEntryVa = ShellcodeEntryVa;
    DBG("[+] Shellcode dual view installed: process=0x%llX shellcode=0x%llX mode=exec-shadow/read-zero",
        Process, ShellcodeEntryVa);
    return TRUE;
}

BOOLEAN VtEngine::InstallHookToShellcode(_In_ ULONG64 Process,
                                         _In_ ULONG64 HookVa,
                                         _In_ ULONG64 ShellcodeEntryVa,
                                         _In_reads_bytes_(HookPatchSize) const VOID *HookPatch,
                                         _In_ ULONG HookPatchSize)
{
    if (!IsActive() || !Process || !HookVa || !ShellcodeEntryVa ||
        !HookPatch || !HookPatchSize || HookPatchSize > 64 ||
        HookPatchSize > PAGE_SIZE - (ULONG)(HookVa & (PAGE_SIZE - 1)) ||
        s_ShellcodeDualViewProcess != Process ||
        s_ShellcodeDualViewShellcodeEntryVa != ShellcodeEntryVa)
    {
        return FALSE;
    }

    UCHAR patch[64] = {};
    __try
    {
        RtlCopyMemory(patch, HookPatch, HookPatchSize);
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        return FALSE;
    }

    if (s_HookToShellcodeProcess)
    {
        return s_HookToShellcodeProcess == Process &&
               s_HookToShellcodeHookVa == HookVa &&
               s_HookToShellcodeShellcodeEntryVa == ShellcodeEntryVa;
    }

#if VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW
    const BOOLEAN same_page =
        (HookVa & ~(ULONG64)(PAGE_SIZE - 1)) == (ShellcodeEntryVa & ~(ULONG64)(PAGE_SIZE - 1));
    if (!same_page && !EhInstall(Process, HookVa, FALSE, VT_EH_VIEW_EXEC_SHADOW_READ_ORIGINAL))
    {
        DBG("[-] Hook-to-shellcode: hook dual-view install failed process=0x%llX hook=0x%llX",
            Process, HookVa);
        return FALSE;
    }

    if (!EhWrite(Process, HookVa, patch, HookPatchSize))
    {
        if (!same_page)
            EhRemove(Process, HookVa);
        DBG("[-] Hook-to-shellcode: shadow patch write failed hook=0x%llX size=%lu", HookVa, HookPatchSize);
        return FALSE;
    }
    DBG("[+] Hook-to-shellcode: hook dual-view active mode=exec-shadow/read-original hook=0x%llX",
        HookVa);
#else
    const BOOLEAN privateWrite = VtWriteProcessPrivate((PEPROCESS)Process, HookVa, patch, HookPatchSize);
    if (!privateWrite)
    {
        DBG("[-] Hook-to-shellcode: process-private patch failed process=0x%llX hook=0x%llX size=%lu",
            Process, HookVa, HookPatchSize);
        return FALSE;
    }
    UCHAR readback[64] = {};
    const BOOLEAN privateRead = VtReadProcessPrivate(
        (PEPROCESS)Process, HookVa, readback, HookPatchSize);
    const SIZE_T matched = privateRead
        ? RtlCompareMemory(readback, patch, HookPatchSize)
        : 0;
    DBG("[*] Hook-to-shellcode: process-view hook readback process=0x%llX hook=0x%llX read=%d matched=%llu/%lu",
        Process, HookVa, privateRead, (ULONG64)matched, HookPatchSize);
    if (!privateRead || matched != HookPatchSize)
    {
        DBG("[-] Hook-to-shellcode: process-view hook readback mismatch");
        return FALSE;
    }
    DBG("[+] Hook-to-shellcode: hook dual-view disabled; process-private COW patch installed hook=0x%llX",
        HookVa);
#endif

    s_HookToShellcodeProcess = Process;
    s_HookToShellcodeHookVa = HookVa;
    s_HookToShellcodeShellcodeEntryVa = ShellcodeEntryVa;
    DBG("[+] Hook-to-shellcode installed: process=0x%llX hook=0x%llX shellcode=0x%llX",
        Process, HookVa, ShellcodeEntryVa);
    return TRUE;
}

BOOLEAN VtEngine::InstallHookToShellcodeEntry(_In_ ULONG64 Process,
                                               _In_ ULONG64 HookVa,
                                               _In_ ULONG64 ShellcodeEntryVa,
                                               _In_ ULONG HookPatchSize)
{
    if (HookPatchSize < 12 || HookPatchSize > 64)
        return FALSE;

    UCHAR patch[64] = {};
    RtlFillMemory(patch, HookPatchSize, 0x90);
    patch[0] = 0x48;
    patch[1] = 0xB8;
    RtlCopyMemory(patch + 2, &ShellcodeEntryVa, sizeof(ShellcodeEntryVa));
    patch[10] = 0xFF;
    patch[11] = 0xE0;
    return InstallHookToShellcode(Process, HookVa, ShellcodeEntryVa, patch, HookPatchSize);
}

BOOLEAN VtEngine::RemoveHookToShellcode(_In_ ULONG64 Process,
                                        _In_ ULONG64 HookVa)
{
    if (!Process || !HookVa || s_HookToShellcodeProcess != Process ||
        s_HookToShellcodeHookVa != HookVa)
        return FALSE;

    BOOLEAN ok = TRUE;
#if VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW
    const ULONG64 shellcodeVa = s_HookToShellcodeShellcodeEntryVa;
    const BOOLEAN same_page =
        (HookVa & ~(ULONG64)(PAGE_SIZE - 1)) == (shellcodeVa & ~(ULONG64)(PAGE_SIZE - 1));
    if (IsActive() && !same_page)
    {
        ok = EhRemove(Process, HookVa) && ok;
    }
#endif
    s_HookToShellcodeProcess = 0;
    s_HookToShellcodeHookVa = 0;
    s_HookToShellcodeShellcodeEntryVa = 0;
    DBG("[*] Hook-to-shellcode removed: process=0x%llX hook=0x%llX ok=%d",
        Process, HookVa, ok);
    return ok;
}

BOOLEAN VtEngine::RemoveShellcodeDualView(_In_ ULONG64 Process,
                                          _In_ ULONG64 ShellcodeEntryVa)
{
    if (!Process || !ShellcodeEntryVa || s_ShellcodeDualViewProcess != Process ||
        s_ShellcodeDualViewShellcodeEntryVa != ShellcodeEntryVa)
        return FALSE;

    if (s_HookToShellcodeProcess == Process &&
        s_HookToShellcodeShellcodeEntryVa == ShellcodeEntryVa)
    {
        return FALSE;
    }

    BOOLEAN ok = !IsActive() || EhRemove(Process, ShellcodeEntryVa);
    s_ShellcodeDualViewProcess = 0;
    s_ShellcodeDualViewShellcodeEntryVa = 0;
    DBG("[*] Shellcode dual view removed: process=0x%llX shellcode=0x%llX ok=%d",
        Process, ShellcodeEntryVa, ok);
    return ok;
}

BOOLEAN VtEngine::InstallShellcodeDualView(_In_ ULONG64 Process,
                                           _In_ ULONG64 HookVa,
                                           _In_ ULONG64 ShellcodeEntryVa,
                                           _In_reads_bytes_(HookPatchSize) const VOID *HookPatch,
                                           _In_ ULONG HookPatchSize)
{
    const BOOLEAN already_installed =
        s_ShellcodeDualViewProcess == Process && s_ShellcodeDualViewShellcodeEntryVa == ShellcodeEntryVa;
    if (!already_installed && !InstallShellcodeDualView(Process, ShellcodeEntryVa))
        return FALSE;
    if (InstallHookToShellcode(Process, HookVa, ShellcodeEntryVa, HookPatch, HookPatchSize))
        return TRUE;
    if (!already_installed)
        RemoveShellcodeDualView(Process, ShellcodeEntryVa);
    return FALSE;
}

BOOLEAN VtEngine::RemoveShellcodeDualView(_In_ ULONG64 Process,
                                          _In_ ULONG64 HookVa,
                                          _In_ ULONG64 ShellcodeEntryVa)
{
    BOOLEAN ok = RemoveHookToShellcode(Process, HookVa);
    if (s_ShellcodeDualViewProcess == Process && s_ShellcodeDualViewShellcodeEntryVa == ShellcodeEntryVa)
        ok = RemoveShellcodeDualView(Process, ShellcodeEntryVa) && ok;
    return ok;
}

BOOLEAN VtEngine::RunNotepadNptTest(_In_ PMACHENIKE_KERNEL_INTERFACE UserVar)
{
#if !(ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST)
    UNREFERENCED_PARAMETER(UserVar);
    return FALSE;
#else
    DBG("[*] Notepad NPT test: begin");
    if (InterlockedCompareExchange(&s_NotepadNptState, 1, 0) != 0)
    {
        const LONG state = InterlockedCompareExchange(&s_NotepadNptState, 0, 0);
        DBG("[*] Notepad NPT test: setup already active (state=%ld)", state);
        return state == 2;
    }

    if (!UserVar || !UserVar->Func.PsGetProcessImageFileName ||
        !UserVar->Func.PsGetProcessId || !UserVar->Func.PsLookupProcessByProcessId ||
        !UserVar->Func.PsGetProcessSectionBaseAddress ||
        !UserVar->Func.PsGetProcessExitStatus ||
        !UserVar->Func.ObfDereferenceObject || !IsActive())
    {
        DBG("[-] Notepad NPT test: required process or VT primitives are unavailable");
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    PEPROCESS process = NULL;
    for (ULONG_PTR pid = 4; pid < 0x20000; pid += 4)
    {
        PEPROCESS pTemp = NULL;
        if (NT_SUCCESS(UserVar->Func.PsLookupProcessByProcessId((HANDLE)pid, &pTemp)) && pTemp)
        {
            if (VtIsNotepadImageName(UserVar->Func.PsGetProcessImageFileName(pTemp)))
            {
                const NTSTATUS processExitStatus = UserVar->Func.PsGetProcessExitStatus(pTemp);
                if (processExitStatus != STATUS_PENDING)
                {
                    DBG("[*] Notepad NPT test: skip terminating candidate pid=%llu status=0x%08X process=%p",
                        (ULONG64)(ULONG_PTR)UserVar->Func.PsGetProcessId(pTemp),
                        processExitStatus, pTemp);
                    UserVar->Func.ObfDereferenceObject(pTemp);
                    continue;
                }
                process = pTemp;
                break;
            }
            UserVar->Func.ObfDereferenceObject(pTemp);
        }
    }
    if (!process)
    {
        DBG("[-] Notepad NPT test: notepad.exe is not running");
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    const ULONG64 pid = (ULONG64)(ULONG_PTR)UserVar->Func.PsGetProcessId(process);
    const ULONG64 imageBase = (ULONG64)(ULONG_PTR)UserVar->Func.PsGetProcessSectionBaseAddress(process);
    const ULONG64 cr3 = QueryProcessCr3(pid);
    ULONG64 hookVa = 0;
    ULONG64 codeBase = 0;
    ULONG64 dataBase = 0;
    VT_EMBEDDED_SECTION textSection = {};
    SIZE_T codeSize = 0;
    const SIZE_T x2QueuePages = ShellCodeSpoof::kX2SharedLogQueuePages;
    SIZE_T dataSize = (2 + x2QueuePages) * PAGE_SIZE;
    if (!VtEmbeddedGetSection(".text", &textSection) || !textSection.VirtualSize || !textSection.RawSize)
    {
        DBG("[-] Notepad NPT test: embedded .text metadata invalid");
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    const SIZE_T textSpan = (textSection.RawSize > textSection.VirtualSize) ? textSection.RawSize : textSection.VirtualSize;
#if VT_SHELLCODE_ENABLE_LOG
    if (!VtEmbeddedGetTextRelativeImageSpan(&codeSize))
    {
        DBG("[-] Notepad NPT test: embedded PE image span invalid for shellcode logging");
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
#else
    codeSize = ((SIZE_T)textSpan + PAGE_SIZE - 1) & ~(SIZE_T)(PAGE_SIZE - 1);
#endif
    if (!codeSize || codeSize > (SIZE_T)-1 - PAGE_SIZE)
    {
        DBG("[-] Notepad NPT test: shellcode allocation size overflow text_size=0x%llX",
            (ULONG64)codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    // 额外页不属于任何 PE section，不安装 Shellcode 双视图；仅用于保存 X2 的 ResumeVa。
    // 隐蔽态只复制 .text，不依赖 .pdata/.xconst；日志态才复制完整 PE section span。
    codeSize += PAGE_SIZE;
    ULONG hookPatchSize = 0;
    UCHAR originalHook[64] = {};
    BOOLEAN viewsInstalled = FALSE;
    BOOLEAN ghostInstalled = FALSE;
    ULONG64 ghostRetVa = 0;
#if VT_SHELLCODE_SPOOF_MODE == VT_SHELLCODE_SPOOF_MODE_GHOST_CALL
    ULONG ghostFrameSize = 0;
#endif

    DBG("[*] Notepad NPT test: target pid=%llu image=0x%llX cr3=0x%llX", pid, imageBase, cr3);

#if VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW
    // 双视图：guest 侧代码页先以 RW 申请（不授予执行），注入与全部补丁完成后再
    // 收紧为 RX；取指由 NPT 执行视图切到影子页，但 guest PTE 仍必须允许执行，
    // 否则会先触发 guest #PF 而不是 #NPF。
    const ULONG codeProtect = PAGE_READWRITE;
#else
    const ULONG codeProtect = PAGE_EXECUTE_READWRITE;
#endif
    if (!pid || !imageBase || !cr3 || !VtResolveNotepadWndProc(process, cr3, imageBase, &hookVa) ||
        !VtDecodeHookPatchSize(cr3, hookVa, 12, sizeof(originalHook), &hookPatchSize) ||
        VtEngine::ReadVirtualMemory(cr3, hookVa, originalHook, hookPatchSize) != hookPatchSize ||
        !VtEmbeddedAllocate(process, codeSize, codeProtect, &codeBase) ||
        !VtEmbeddedAllocate(process, dataSize, PAGE_READWRITE, &dataBase))
    {
        DBG("[-] Notepad NPT test: unable to prepare target (pid=%llu base=0x%llX cr3=0x%llX hook=0x%llX patch=%lu code=0x%llX data=0x%llX)",
            pid, imageBase, cr3, hookVa, hookPatchSize, codeBase, dataBase);
        if (dataBase)
            VtEmbeddedFree(process, &dataBase, &dataSize);
        if (codeBase)
            VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    s_NotepadShellcodeResumeSlotVa = codeBase + codeSize - PAGE_SIZE;
    DBG("[*] Notepad NPT test: X2 resume slot page allocated va=0x%llX size=0x%llX",
        s_NotepadShellcodeResumeSlotVa, (ULONG64)PAGE_SIZE);

    UCHAR secondarySlotZero[64] = {};
    BOOLEAN secondarySlotReady = TRUE;
    for (ULONG pageIndex = 1; pageIndex < 2 + x2QueuePages; ++pageIndex)
    {
        for (ULONG offset = 0; offset < PAGE_SIZE; offset += sizeof(secondarySlotZero))
        {
            if (!VtWriteProcessPrivate(process,
                                       dataBase + static_cast<ULONG64>(pageIndex) * PAGE_SIZE + offset,
                                       secondarySlotZero, sizeof(secondarySlotZero)))
            {
                secondarySlotReady = FALSE;
                break;
            }
        }
        if (!secondarySlotReady)
            break;
    }
    if (!secondarySlotReady)
    {
        DBG("[-] Notepad NPT test: RuntimeSlot/shared queue page initialization failed va=0x%llX size=0x%llX",
            dataBase + PAGE_SIZE, (ULONG64)dataSize);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    const ULONG64 x2QueueVa = dataBase + kRuntimeSlotX2SharedLogOffset;
    const ULONG64 initialQueuePosition = 0;
    const ULONG queueCapacity = ShellCodeSpoof::kX2SharedLogCapacity;
    const ULONG queueVersion = 1;
    if (!VtWriteProcessPrivate(
            process,
            x2QueueVa + offsetof(ShellCodeSpoof::X2_SHARED_LOG_QUEUE_HEADER, EnqueuePosition),
            &initialQueuePosition,
            sizeof(initialQueuePosition)) ||
        !VtWriteProcessPrivate(
            process,
            x2QueueVa + offsetof(ShellCodeSpoof::X2_SHARED_LOG_QUEUE_HEADER, DroppedCount),
            &initialQueuePosition,
            sizeof(initialQueuePosition)) ||
        !VtWriteProcessPrivate(
            process,
            x2QueueVa + offsetof(ShellCodeSpoof::X2_SHARED_LOG_QUEUE_HEADER, Capacity),
            &queueCapacity,
            sizeof(queueCapacity)) ||
        !VtWriteProcessPrivate(
            process,
            x2QueueVa + offsetof(ShellCodeSpoof::X2_SHARED_LOG_QUEUE_HEADER, Version),
            &queueVersion,
            sizeof(queueVersion)))
    {
        DBG("[-] Notepad NPT test: X2 shared queue header initialization failed va=0x%llX",
            x2QueueVa);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    for (ULONG i = 0; i < ShellCodeSpoof::kX2SharedLogCapacity; ++i)
    {
        const ULONG64 initialSequence = i;
        const ULONG64 entryVa = x2QueueVa + sizeof(ShellCodeSpoof::X2_SHARED_LOG_QUEUE_HEADER) +
            static_cast<ULONG64>(i) * sizeof(ShellCodeSpoof::X2_SHARED_LOG);
        if (!VtWriteProcessPrivate(
                process,
                entryVa + offsetof(ShellCodeSpoof::X2_SHARED_LOG, Sequence),
                &initialSequence,
                sizeof(initialSequence)))
        {
            DBG("[-] Notepad NPT test: X2 shared queue entry initialization failed index=%lu va=0x%llX",
                i, entryVa);
            VtEmbeddedFree(process, &dataBase, &dataSize);
            VtEmbeddedFree(process, &codeBase, &codeSize);
            UserVar->Func.ObfDereferenceObject(process);
            InterlockedExchange(&s_NotepadNptState, 0);
            return FALSE;
        }
    }

    const ULONG64 secondaryInput = dataBase;
    if (!VtWriteProcessPrivate(process, dataBase + PAGE_SIZE + sizeof(ULONG64),
                               &secondaryInput, sizeof(secondaryInput)))
    {
        DBG("[-] Notepad NPT test: secondary RuntimeSlot input binding failed va=0x%llX",
            dataBase + PAGE_SIZE + sizeof(ULONG64));
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    DBG("[+] Notepad NPT test: target prepared hook=0x%llX patch=%lu text_base=0x%llX text_size=0x%llX data=0x%llX/0x%llX",
        hookVa, hookPatchSize, codeBase, (ULONG64)codeSize, dataBase, (ULONG64)dataSize);

    // X1 在第一次触发前就会读取 EntryBusy；显式清零避免复用未初始化数据页时误判为重入。
    const ULONG entryBusyZero = 0;
    if (!VtWriteProcessPrivate(process, dataBase + kRuntimeSlotEntryBusyOffset,
                                &entryBusyZero, sizeof(entryBusyZero)))
    {
        DBG("[-] Notepad NPT test: RuntimeSlot EntryBusy initialization failed va=0x%llX",
            dataBase + kRuntimeSlotEntryBusyOffset);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    if (g_DebugShellcodeImageEntryRva < textSection.Rva ||
        g_DebugShellcodeRuntimeDispatchRva < textSection.Rva ||
        g_DebugShellcodeX2Rva < textSection.Rva ||
        g_DebugShellcodeCustomHookDispatch2Rva < textSection.Rva ||
        g_DebugShellcodeImageEntryRva - textSection.Rva >= textSpan ||
        g_DebugShellcodeRuntimeDispatchRva - textSection.Rva >= textSpan ||
        g_DebugShellcodeX2Rva - textSection.Rva >= textSpan ||
        g_DebugShellcodeCustomHookDispatch2Rva - textSection.Rva >= textSpan)
    {
        DBG("[-] Notepad NPT test: shellcode entry/dispatch is outside .text entry_rva=0x%lX dispatch_rva=0x%lX x2_rva=0x%lX x2_dispatch_rva=0x%lX text_rva=0x%lX text_size=0x%lX",
            g_DebugShellcodeImageEntryRva, g_DebugShellcodeRuntimeDispatchRva,
            g_DebugShellcodeX2Rva, g_DebugShellcodeCustomHookDispatch2Rva,
            textSection.Rva, textSpan);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    const ULONG64 shellcodeEntryVa = codeBase + (g_DebugShellcodeImageEntryRva - textSection.Rva);
    const ULONG64 runtimeDispatchVa = codeBase + (g_DebugShellcodeRuntimeDispatchRva - textSection.Rva);
    const ULONG64 resumeVa = hookVa + hookPatchSize;
    if (resumeVa < hookVa ||
        !VtEmbeddedCopyImage(process, codeBase) ||
        !VtEmbeddedPatchRuntime(process, codeBase, dataBase,
                                runtimeDispatchVa, resumeVa,
                                originalHook, hookPatchSize))
    {
        DBG("[-] Notepad NPT test: embedded shellcode copy/patch failed (pid=%llu)", pid);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    DBG("[+] Notepad NPT test: shellcode image copied and runtime patched text_base=0x%llX entry=0x%llX dispatch=0x%llX resume=0x%llX",
        codeBase, shellcodeEntryVa, runtimeDispatchVa, resumeVa);

    const ULONG spoofMode = VT_SHELLCODE_SPOOF_MODE;
    if (!VtWriteProcessPrivate(
            process,
            dataBase + kRuntimeSlotModeOffset,
            &spoofMode,
            sizeof(spoofMode)))
    {
        DBG("[-] Notepad NPT test: RuntimeSlot mode write failed mode=%lu va=0x%llX",
            spoofMode, dataBase + kRuntimeSlotModeOffset);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    const ULONG runtimeFlags = VT_SHELLCODE_DEEP_UNWIND ? VT_SHELLCODE_RUNTIME_FLAG_DEEP_UNWIND : 0;
    if (!VtWriteProcessPrivate(
            process,
            dataBase + kRuntimeSlotFlagsOffset,
            &runtimeFlags,
            sizeof(runtimeFlags)))
    {
        DBG("[-] Notepad NPT test: RuntimeSlot flags write failed flags=0x%lX va=0x%llX",
            runtimeFlags, dataBase + kRuntimeSlotFlagsOffset);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    DBG("[+] Notepad NPT test: RuntimeSlot mode=%lu flags=0x%lX written va=0x%llX",
        spoofMode, runtimeFlags, dataBase + kRuntimeSlotModeOffset);

#if VT_SHELLCODE_SPOOF_MODE == VT_SHELLCODE_SPOOF_MODE_GHOST_CALL
    if (VT_SHELLCODE_GHOST_RET_RVA == 0 ||
        imageBase > MAXULONG64 - static_cast<ULONG64>(VT_SHELLCODE_GHOST_RET_RVA))
    {
        DBG("[-] Notepad NPT test: plan2 GhostRetRva is not configured");
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    ghostRetVa = imageBase + static_cast<ULONG64>(VT_SHELLCODE_GHOST_RET_RVA);
    if ((ghostRetVa & (PAGE_SIZE - 1)) > PAGE_SIZE - 2 || ghostRetVa < imageBase)
    {
        DBG("[-] Notepad NPT test: plan2 GhostRetVa is not a same-page 2-byte return site va=0x%llX",
            ghostRetVa);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    UCHAR callPrefix[6] = {};
    const BOOLEAN callRead = ghostRetVa >= imageBase + 6 &&
        VtReadProcessPrivate(process, ghostRetVa - 6, callPrefix, sizeof(callPrefix));
    const BOOLEAN directCall = callRead && callPrefix[1] == 0xE8;
    const BOOLEAN indirectCall = callRead && callPrefix[0] == 0xFF && callPrefix[1] == 0x15;
    if (!directCall && !indirectCall)
    {
        DBG("[-] Notepad NPT test: plan2 GhostRetVa is not immediately after E8/FF15 call va=0x%llX",
            ghostRetVa);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    if (!VtQueryGhostFrameSize(process, cr3, imageBase, ghostRetVa, &ghostFrameSize))
    {
        DBG("[-] Notepad NPT test: plan2 GhostRetVa .pdata frame query failed va=0x%llX",
            ghostRetVa);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    if (!EhInstall((ULONG64)(ULONG_PTR)process, ghostRetVa, FALSE,
                   VT_EH_VIEW_EXEC_SHADOW_READ_ORIGINAL))
    {
        DBG("[-] Notepad NPT test: plan2 GhostRetVa EhInstall failed va=0x%llX", ghostRetVa);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    const UCHAR ghostPatch[] = { 0xFF, 0x23 };
    if (!EhWrite((ULONG64)(ULONG_PTR)process, ghostRetVa, ghostPatch, sizeof(ghostPatch)) ||
        !VtWriteProcessPrivate(process, dataBase + kRuntimeSlotGhostRetOffset,
                               &ghostRetVa, sizeof(ghostRetVa)) ||
        !VtWriteProcessPrivate(process, dataBase + kRuntimeSlotFrameSizeOffset,
                               &ghostFrameSize, sizeof(ghostFrameSize)))
    {
        EhRemove((ULONG64)(ULONG_PTR)process, ghostRetVa);
        DBG("[-] Notepad NPT test: plan2 GhostRetVa shadow patch or slot write failed va=0x%llX",
            ghostRetVa);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    ghostInstalled = TRUE;
    DBG("[+] Notepad NPT test: plan2 GhostRetVa installed va=0x%llX source=%s frame=0x%lX",
        ghostRetVa, directCall ? "E8" : "FF15", ghostFrameSize);
#endif

    s_NotepadShellcodeViewPageCount = 0;
    if (!VtEmbeddedInstallViews(process, codeBase))
    {
        DBG("[-] Notepad NPT test: shellcode dual-view install failed (pid=%llu)", pid);
        if (ghostInstalled)
            EhRemove((ULONG64)(ULONG_PTR)process, ghostRetVa);
        VtEmbeddedRemoveViews(process);
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
    viewsInstalled = TRUE;
    s_ShellcodeDualViewProcess = (ULONG64)(ULONG_PTR)process;
    s_ShellcodeDualViewShellcodeEntryVa = shellcodeEntryVa;

#if VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW
    // 全部 codeBase 补丁（X1 + X2 影子）已完成，hook 尚未安装：此时收紧为 RX，
    // 消除“可写 + 可执行”窗口；后续补丁写入由 VtWriteProcessPrivate 临时提权。
    if (!VtEmbeddedProtect(process, codeBase, codeSize, PAGE_EXECUTE_READ))
    {
        DBG("[-] Notepad NPT test: shellcode code page tighten failed (pid=%llu)", pid);
        if (ghostInstalled)
            EhRemove((ULONG64)(ULONG_PTR)process, ghostRetVa);
        VtEmbeddedRemoveViews(process);
        s_ShellcodeDualViewProcess = 0;
        s_ShellcodeDualViewShellcodeEntryVa = 0;
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }
#endif

    UCHAR hookPatch[64] = {};
    RtlFillMemory(hookPatch, hookPatchSize, 0x90);
    hookPatch[0] = 0x48;
    hookPatch[1] = 0xB8;
    RtlCopyMemory(hookPatch + 2, &shellcodeEntryVa, sizeof(shellcodeEntryVa));
    hookPatch[10] = 0xFF;
    hookPatch[11] = 0xE0;
    if (!InstallHookToShellcode((ULONG64)(ULONG_PTR)process, hookVa, shellcodeEntryVa,
                                 hookPatch, hookPatchSize))
    {
        const BOOLEAN restored = VtWriteProcessPrivate(process, hookVa, originalHook, hookPatchSize);
        DBG("[*] Notepad NPT test: failed hook install original bytes restore result=%d size=%lu",
            restored, hookPatchSize);
        DBG("[-] Notepad NPT test: WndProc hook install failed (pid=%llu rva=0x%llX va=0x%llX)",
            pid, hookVa - imageBase, hookVa);
        if (ghostInstalled)
            EhRemove((ULONG64)(ULONG_PTR)process, ghostRetVa);
        if (viewsInstalled)
            VtEmbeddedRemoveViews(process);
        s_ShellcodeDualViewProcess = 0;
        s_ShellcodeDualViewShellcodeEntryVa = 0;
        VtEmbeddedFree(process, &dataBase, &dataSize);
        VtEmbeddedFree(process, &codeBase, &codeSize);
        UserVar->Func.ObfDereferenceObject(process);
        InterlockedExchange(&s_NotepadNptState, 0);
        return FALSE;
    }

    DBG("[+] Notepad NPT test: WndProc hook bytes installed hook=0x%llX entry=0x%llX size=%lu",
        hookVa, shellcodeEntryVa, hookPatchSize);

    RtlCopyMemory(s_NotepadShellcodeOriginalHook, originalHook, hookPatchSize);
    s_NotepadShellcodeOriginalHookSize = hookPatchSize;
    s_NotepadShellcodeProcess = process;
    s_NotepadShellcodeBase = codeBase;
    s_NotepadShellcodeSize = codeSize;
    s_NotepadShellcodeDataBase = dataBase;
    s_NotepadShellcodeDataSize = dataSize;
    s_NotepadShellcodeHookVa = hookVa;
    s_NotepadGhostRetVa = ghostRetVa;
    InterlockedExchange64(&s_NotepadX2ReadPosition, 0);
    InterlockedExchange64(&s_NotepadX2LastDroppedCount, 0);
    InterlockedExchange(&s_NotepadNptState, 2);

#if VT_DEBUG_NOTEPAD_X2_HOOK
    // X2 使用完全独立的高频主消息循环准备入口（GetMessageW 前），彻底脱离主 WndProc Hook (X1) 恢复流
    const ULONG64 x2TargetHookVa = s_NotepadDynamicX2HookVa ? s_NotepadDynamicX2HookVa : (hookVa + 0x1000);
    ULONG x2HookPatchSize = 0;
    if (!VtDecodeHookPatchSize(cr3, x2TargetHookVa, 12, sizeof(s_NotepadShellcodeOriginalHook),
                               &x2HookPatchSize) ||
        !InstallAdditionalShellcodeHook((ULONG64)(ULONG_PTR)process, x2TargetHookVa,
                                         dataBase + PAGE_SIZE, x2HookPatchSize))
    {
        DBG("[-] Notepad NPT test: X2 independent hook install failed hook=0x%llX", x2TargetHookVa);
        CleanupNotepadNptTest();
        return FALSE;
    }
    DBG("[+] Notepad NPT test: X2 independent hook installed hook=0x%llX entry=0x%llX dispatch=0x%llX size=%lu slot=0x%llX distance=%+lld views=%lu hook_dual_view=%d shellcode_dual_view=%d",
        x2TargetHookVa, s_AdditionalShellcodeHook.ShellcodeEntryVa,
        s_NotepadShellcodeBase + (g_DebugShellcodeCustomHookDispatch2Rva - g_DebugShellcodeTextRva),
        x2HookPatchSize, dataBase + PAGE_SIZE,
        (LONGLONG)(x2TargetHookVa - hookVa), s_NotepadShellcodeViewPageCount,
        (int)VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW, (int)VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW);
#endif

    DBG("[+] Notepad NPT test: embedded shellcode image mapped and transparent WndProc hook installed (pid=%llu wndproc_rva=0x%llX hook=0x%llX resume=0x%llX shellcode=0x%llX data=0x%llX patch=%lu views=%lu hook_dual_view=%d shellcode_dual_view=%d log=%d)",
        pid, hookVa - imageBase, hookVa, resumeVa, shellcodeEntryVa, dataBase,
        hookPatchSize, s_NotepadShellcodeViewPageCount,
        (int)VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW, (int)VT_DEBUG_NOTEPAD_SHELLCODE_DUAL_VIEW,
        (int)VT_SHELLCODE_ENABLE_LOG);
    return TRUE;
#endif
}

VOID VtEngine::PollNotepadShellcodeState(VOID)
{
#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
    const LONG localState = InterlockedCompareExchange(&s_NotepadNptState, 0, 0);
    if (localState == 0)
    {
        if (!g_pGlobalUserVar)
            return;

        DBG("[*] Notepad NPT test: setup idle; retrying target selection");
        const BOOLEAN ready = VtEngine::RunNotepadNptTest(g_pGlobalUserVar);
        DBG("[*] Notepad NPT test: setup retry result=%d", ready);
        return;
    }
    if (localState != 2 || !s_NotepadShellcodeProcess || !s_NotepadShellcodeDataBase)
    {
        DBG("[*] Notepad NPT test: RuntimeSlot poll skipped local_state=%ld process=%p data=0x%llX",
            localState, s_NotepadShellcodeProcess, s_NotepadShellcodeDataBase);
        return;
    }

    PEPROCESS process = NULL;
    ULONG64 dataBase = 0;
    if (!VtAcquireNotepadShellcodeLease(&process, &dataBase))
        return;

    if (dataBase > MAXULONG64 - kRuntimeSlotStateOffset)
    {
        DBG("[-] Notepad NPT test: RuntimeSlot state address overflow; forcing cleanup");
        VtReleaseNotepadShellcodeLease();
        CleanupNotepadNptTest();
        return;
    }

    if (!g_pGlobalUserVar || !g_pGlobalUserVar->Func.PsGetProcessId)
    {
        DBG("[-] Notepad NPT test: RuntimeSlot poll unavailable global_user=%p PsGetProcessId=%p",
            g_pGlobalUserVar, g_pGlobalUserVar ? g_pGlobalUserVar->Func.PsGetProcessId : NULL);
        VtReleaseNotepadShellcodeLease();
        return;
    }

    const NTSTATUS processExitStatus =
        g_pGlobalUserVar->Func.PsGetProcessExitStatus
            ? g_pGlobalUserVar->Func.PsGetProcessExitStatus(process)
            : STATUS_UNSUCCESSFUL;
    if (processExitStatus != STATUS_PENDING)
    {
        DBG("[-] Notepad NPT test: target process is terminating; skip RuntimeSlot read pid=%llu status=0x%08X",
            (ULONG64)(ULONG_PTR)g_pGlobalUserVar->Func.PsGetProcessId(process), processExitStatus);
        VtReleaseNotepadShellcodeLease();
        CleanupNotepadNptTest();
        return;
    }

    const ULONG64 pid = (ULONG64)(ULONG_PTR)g_pGlobalUserVar->Func.PsGetProcessId(process);
    LONG runtimeState = 0;
    const ULONG64 stateVa = dataBase + kRuntimeSlotStateOffset;
    if (!VtReadProcessPrivate(process, stateVa,
                              &runtimeState, sizeof(runtimeState)))
    {
        DBG("[-] Notepad NPT test: RuntimeSlot process-view state read failed pid=%llu state_va=0x%llX",
            pid, stateVa);
        VtReleaseNotepadShellcodeLease();
        return;
    }

    const LONG previousLoggedState =
        InterlockedExchange(&s_NotepadLastLoggedRuntimeState, runtimeState);
    if (previousLoggedState != runtimeState)
    {
        DBG("[*] Notepad NPT test: RuntimeSlot state=%ld pid=%llu state_va=0x%llX view=target-process",
            runtimeState, pid, stateVa);
    }
    if (runtimeState == 2)
        PollNotepadX2SharedLog(process, dataBase, pid);
    VtReleaseNotepadShellcodeLease();
    if (runtimeState == 3)
    {
        DBG("[-] Notepad NPT test: RuntimeInitWithInput failed; restoring all hooks and views");
        CleanupNotepadNptTest();
    }
#endif
}

VOID VtEngine::CleanupNotepadNptTest(VOID)
{
#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
    const LONG previousState = InterlockedCompareExchange(&s_NotepadNptState, 3, 2);
    DBG("[*] Notepad NPT test: cleanup requested previous_state=%ld process=%p hook=0x%llX views=%lu hook_dual_view=%d",
        previousState, s_NotepadShellcodeProcess, s_NotepadShellcodeHookVa,
        s_NotepadShellcodeViewPageCount, (int)VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW);
    if (previousState == 1 || previousState == 3)
        return;

    /* 状态先切到 cleaning，阻止新租约；再等已有读取退出后才释放 dataBase。 */
    VtDrainNotepadShellcodeLeases();
    if (s_NotepadShellcodeProcess)
    {
        const ULONG64 process = (ULONG64)(ULONG_PTR)s_NotepadShellcodeProcess;
        const BOOLEAN processTerminating =
            !g_pGlobalUserVar || !g_pGlobalUserVar->Func.PsGetProcessExitStatus ||
            g_pGlobalUserVar->Func.PsGetProcessExitStatus(s_NotepadShellcodeProcess) != STATUS_PENDING;
        if (processTerminating)
        {
            DBG("[*] Notepad NPT test: target process already terminating; skip user VA restore/free process=%p",
                s_NotepadShellcodeProcess);
        }
        if (s_AdditionalShellcodeHook.Process == process)
        {
            if (processTerminating)
                RtlZeroMemory(&s_AdditionalShellcodeHook, sizeof(s_AdditionalShellcodeHook));
            else
                RemoveAdditionalShellcodeHook(process, s_AdditionalShellcodeHook.HookVa);
        }
        if (!processTerminating && IsActive() && s_NotepadShellcodeOriginalHookSize)
        {
#if VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW
            const BOOLEAN restored = EhWrite(process, s_NotepadShellcodeHookVa,
                                             s_NotepadShellcodeOriginalHook,
                                             s_NotepadShellcodeOriginalHookSize);
            DBG("[*] Notepad NPT test: shadow hook bytes restore result=%d size=%lu",
                restored, s_NotepadShellcodeOriginalHookSize);
#else
            ULONG64 restoreCr3 = 0;
            if (g_pGlobalUserVar && g_pGlobalUserVar->Func.PsGetProcessId)
            {
                const ULONG64 restorePid =
                    (ULONG64)(ULONG_PTR)g_pGlobalUserVar->Func.PsGetProcessId(s_NotepadShellcodeProcess);
                restoreCr3 = QueryProcessCr3(restorePid);
            }
            const BOOLEAN restored = VtWriteProcessPrivate(
                s_NotepadShellcodeProcess, s_NotepadShellcodeHookVa,
                s_NotepadShellcodeOriginalHook, s_NotepadShellcodeOriginalHookSize);
            DBG("[*] Notepad NPT test: process-private original hook bytes restored size=%lu result=%d old_cr3=0x%llX",
                s_NotepadShellcodeOriginalHookSize, restored, restoreCr3);
#endif
        }
    if (s_HookToShellcodeProcess == process)
        {
            if (processTerminating)
            {
                s_HookToShellcodeProcess = 0;
                s_HookToShellcodeHookVa = 0;
                s_HookToShellcodeShellcodeEntryVa = 0;
                DBG("[*] Notepad NPT test: target exited; hook metadata cleared without user VA access");
            }
            else
            {
#if VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW
            const BOOLEAN removed = RemoveHookToShellcode(process, s_NotepadShellcodeHookVa);
            DBG("[*] Notepad NPT test: hook metadata removed result=%d", removed);
#else
            RemoveHookToShellcode(process, s_NotepadShellcodeHookVa);
            DBG("[*] Notepad NPT test: direct original-page hook metadata cleared");
#endif
            }
        }
        if (s_NotepadGhostRetVa)
        {
            const BOOLEAN ghostRemoved = !processTerminating && IsActive() && EhRemove(process, s_NotepadGhostRetVa);
            DBG("[*] Notepad NPT test: plan2 GhostRetVa removed va=0x%llX result=%d",
                s_NotepadGhostRetVa, ghostRemoved);
            s_NotepadGhostRetVa = 0;
        }
        if (!processTerminating)
        {
            VtEmbeddedRemoveViews(s_NotepadShellcodeProcess);
            VtEmbeddedFree(s_NotepadShellcodeProcess, &s_NotepadShellcodeDataBase, &s_NotepadShellcodeDataSize);
            VtEmbeddedFree(s_NotepadShellcodeProcess, &s_NotepadShellcodeBase, &s_NotepadShellcodeSize);
        }
        else
        {
            // 进程退出前必须拆除 Hypervisor 侧全部物理 PFN 双视图映射（不访问用户态 VA），
            // 防止 Windows 回收物理页并重新分配给其他进程后引发跨进程视图污染。
            if (IsActive())
            {
                (VOID)EhRemoveAllByProcess(process);
            }
            s_NotepadShellcodeDataBase = 0;
            s_NotepadShellcodeDataSize = 0;
            s_NotepadShellcodeBase = 0;
            s_NotepadShellcodeSize = 0;
            s_NotepadShellcodeResumeSlotVa = 0;
            s_NotepadShellcodeViewPageCount = 0;
            RtlZeroMemory(s_NotepadShellcodeViewPages, sizeof(s_NotepadShellcodeViewPages));
        }
        if (g_pGlobalUserVar && g_pGlobalUserVar->Func.ObfDereferenceObject)
            g_pGlobalUserVar->Func.ObfDereferenceObject(s_NotepadShellcodeProcess);
        s_NotepadShellcodeProcess = NULL;
        s_NotepadShellcodeResumeSlotVa = 0;
        s_NotepadShellcodeHookVa = 0;
        s_NotepadShellcodeOriginalHookSize = 0;
        RtlZeroMemory(s_NotepadShellcodeOriginalHook, sizeof(s_NotepadShellcodeOriginalHook));
        s_NotepadDynamicX2HookVa = 0;
        s_ShellcodeDualViewProcess = 0;
        s_ShellcodeDualViewShellcodeEntryVa = 0;
        DBG("[*] Notepad NPT test: embedded shellcode cleanup complete (process=%p)", (PVOID)process);
    }
    InterlockedExchange64(&s_NotepadX2ReadPosition, 0);
    InterlockedExchange64(&s_NotepadX2LastDroppedCount, 0);
    InterlockedExchange(&s_NotepadNptState, 0);
#endif
    if (!s_NotepadNptProcess)
        return;

    const ULONG64 process = (ULONG64)(ULONG_PTR)s_NotepadNptProcess;
    const ULONG64 va = s_NotepadNptVa;
    const BOOLEAN removed = IsActive() ? EhRemove(process, va) : FALSE;
    if (g_pGlobalUserVar && g_pGlobalUserVar->Func.ObfDereferenceObject)
        g_pGlobalUserVar->Func.ObfDereferenceObject(s_NotepadNptProcess);
    s_NotepadNptProcess = NULL;
    s_NotepadNptVa = 0;
    DBG("[*] Notepad NPT test: cleanup process=%p va=0x%llX removed=%d", (PVOID)process, va, removed);
}

ULONG64 VtEngine::VhInstall(_In_ ULONG64 TargetVa, _In_ ULONG64 HookType, _In_ ULONG64 Process,
                            _In_ BOOLEAN FilterByProcess)
{
    if (!IsActive() || !TargetVa)
    {
        return 0;
    }
    const ULONG64 packed = 1ULL | (FilterByProcess ? 2ULL : 0ULL) | ((HookType & 0xFFULL) << 8);
    return RawHypercall(VT_HC_VH_INSTALL, Process, TargetVa, 0, packed);
}

BOOLEAN VtEngine::VhEnable(_In_ ULONG64 SlotIdx)
{
    if (!IsActive())
    {
        return FALSE;
    }
    return (RawHypercall(VT_HC_VH_ENABLE, 0, SlotIdx) != 0) ? TRUE : FALSE;
}

BOOLEAN VtEngine::VhDisable(_In_ ULONG64 SlotIdx)
{
    if (!IsActive())
    {
        return FALSE;
    }
    return (RawHypercall(VT_HC_VH_DISABLE, 0, SlotIdx) != 0) ? TRUE : FALSE;
}

BOOLEAN VtEngine::VhRemove(_In_ ULONG64 SlotIdx)
{
    if (!IsActive())
    {
        return FALSE;
    }
    return (RawHypercall(VT_HC_VH_REMOVE, 0, SlotIdx) != 0) ? TRUE : FALSE;
}

ULONG64 VtEngine::InstallMmr(_In_ ULONG64 PhysAddr, _In_ ULONG Size, _In_ UCHAR Mode)
{
    if (!IsActive() || !PhysAddr || !Size)
    {
        return 0;
    }
    return RawHypercall(VT_HC_INSTALL_MMR, PhysAddr, (ULONG64)Size, (ULONG64)Mode);
}

BOOLEAN VtEngine::RemoveMmr(_In_ ULONG64 MmrHandle)
{
    if (!IsActive() || !MmrHandle)
    {
        return FALSE;
    }
    RawHypercall(VT_HC_REMOVE_MMR, MmrHandle);
    return TRUE;
}

#if ENABLE_DEBUG_SHELLCODE_IMAGE && VT_DEBUG_NOTEPAD_NPT_TEST
BOOLEAN VtEngine::InstallAdditionalShellcodeHook(_In_ ULONG64 Process,
                                                  _In_ ULONG64 HookVa,
                                                  _In_ ULONG64 SlotVa,
                                                  _In_ ULONG HookPatchSize)
{
    if (!IsActive() || !Process || !HookVa || !SlotVa || HookPatchSize < 12 || HookPatchSize > 64 ||
        !s_NotepadShellcodeProcess || (ULONG64)(ULONG_PTR)s_NotepadShellcodeProcess != Process ||
        !s_NotepadShellcodeBase ||
        !s_NotepadShellcodeResumeSlotVa ||
        s_NotepadShellcodeDataSize <
            (2 + ShellCodeSpoof::kX2SharedLogQueuePages) * PAGE_SIZE ||
        SlotVa < s_NotepadShellcodeDataBase + PAGE_SIZE ||
        SlotVa >= s_NotepadShellcodeDataBase + s_NotepadShellcodeDataSize ||
        HookPatchSize > PAGE_SIZE - (ULONG)(HookVa & (PAGE_SIZE - 1)) ||
        s_AdditionalShellcodeHook.Process)
        return FALSE;

    UCHAR original[64] = {};
    if (!VtReadProcessPrivate((PEPROCESS)Process, HookVa, original, HookPatchSize))
        return FALSE;

    const ULONG64 shellcodeEntryVa = s_NotepadShellcodeBase +
        (g_DebugShellcodeX2Rva - g_DebugShellcodeTextRva);
    const ULONG64 dispatchVa = s_NotepadShellcodeBase +
        (g_DebugShellcodeCustomHookDispatch2Rva - g_DebugShellcodeTextRva);
    const ULONG64 resumeVa = HookVa + HookPatchSize;
    if (!VtEmbeddedPatchAdditionalHook((PEPROCESS)Process, s_NotepadShellcodeBase,
                                       SlotVa, dispatchVa, resumeVa,
                                       s_NotepadShellcodeResumeSlotVa,
                                       original, HookPatchSize))
        return FALSE;

    UCHAR hookPatch[64] = {};
    RtlFillMemory(hookPatch, HookPatchSize, 0x90);
    hookPatch[0] = 0x48;
    hookPatch[1] = 0xB8;
    RtlCopyMemory(hookPatch + 2, &shellcodeEntryVa, sizeof(shellcodeEntryVa));
    hookPatch[10] = 0xFF;
    hookPatch[11] = 0xE0;
#if VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW
    if (!EhInstall(Process, HookVa, FALSE, VT_EH_VIEW_EXEC_SHADOW_READ_ORIGINAL) ||
        !EhWrite(Process, HookVa, hookPatch, HookPatchSize))
    {
        EhRemove(Process, HookVa);
        return FALSE;
    }
    // X2 多视图安装成功日志：hook 页走 EXEC_SHADOW_READ_ORIGINAL，
    // X2 入口页应已在 shellcode .text 视图集合内（否则执行时会读到零页）。
    const ULONG64 entryPage = shellcodeEntryVa & ~(ULONG64)(PAGE_SIZE - 1);
    BOOLEAN entryPageViewed = FALSE;
    for (ULONG i = 0; i < s_NotepadShellcodeViewPageCount; ++i)
    {
        if (s_NotepadShellcodeViewPages[i] == entryPage)
        {
            entryPageViewed = TRUE;
            break;
        }
    }
    DBG("[+] Notepad NPT test: X2 dual view installed hook=0x%llX patch=%lu view=exec-shadow/read-original entry=0x%llX entry_page=0x%llX entry_page_viewed=%d views=%lu shadow_sync=%d",
        HookVa, HookPatchSize, shellcodeEntryVa, entryPage, entryPageViewed,
        s_NotepadShellcodeViewPageCount, s_NotepadShellcodeViewPageCount != 0);
#else
    if (!VtWriteProcessPrivate((PEPROCESS)Process, HookVa, hookPatch, HookPatchSize))
        return FALSE;
#endif

    s_AdditionalShellcodeHook.Process = Process;
    s_AdditionalShellcodeHook.HookVa = HookVa;
    s_AdditionalShellcodeHook.SlotVa = SlotVa;
    s_AdditionalShellcodeHook.ShellcodeEntryVa = shellcodeEntryVa;
    s_AdditionalShellcodeHook.PatchSize = HookPatchSize;
    RtlCopyMemory(s_AdditionalShellcodeHook.Original, original, HookPatchSize);
    DBG("[+] Additional shellcode hook installed process=0x%llX hook=0x%llX slot=0x%llX entry=0x%llX size=%lu",
        Process, HookVa, SlotVa, shellcodeEntryVa, HookPatchSize);
    return TRUE;
}

BOOLEAN VtEngine::RemoveAdditionalShellcodeHook(_In_ ULONG64 Process,
                                                 _In_ ULONG64 HookVa)
{
    if (!Process || !HookVa || s_AdditionalShellcodeHook.Process != Process ||
        s_AdditionalShellcodeHook.HookVa != HookVa)
        return FALSE;

    BOOLEAN restored = TRUE;
    if (IsActive())
    {
#if VT_DEBUG_NOTEPAD_HOOK_DUAL_VIEW
        restored = EhWrite(Process, HookVa, s_AdditionalShellcodeHook.Original,
                           s_AdditionalShellcodeHook.PatchSize);
        EhRemove(Process, HookVa);
#else
        restored = VtWriteProcessPrivate((PEPROCESS)Process, HookVa,
                                         s_AdditionalShellcodeHook.Original,
                                         s_AdditionalShellcodeHook.PatchSize);
#endif
    }
    RtlZeroMemory(&s_AdditionalShellcodeHook, sizeof(s_AdditionalShellcodeHook));
    DBG("[*] Additional shellcode hook removed process=0x%llX hook=0x%llX restored=%d",
        Process, HookVa, restored);
    return restored;
}
#endif

BOOLEAN VtEngine::RemoveAllMmrs(VOID)
{
    if (!IsActive())
    {
        return FALSE;
    }
    RawHypercall(VT_HC_REMOVE_ALL_MMRS);
    return TRUE;
}

ULONG64 VtEngine::DbgDispatch(_In_ ULONG Subcmd, _In_opt_ const VOID *InBuf, _In_ ULONG64 InSize,
                              _Out_opt_ PVOID OutBuf, _In_ ULONG64 OutSize, _In_ ULONG64 FlagsOrSession)
{
    if (!IsActive())
    {
        return 0xFFFFFFFFULL;
    }
    return RawHypercall(VT_HC_DBG_DISPATCH, (ULONG64)Subcmd, (ULONG64)InBuf, InSize, (ULONG64)OutBuf, OutSize,
                        FlagsOrSession);
}

static BOOLEAN VtSetVmcallHookEventState(_In_ BOOLEAN Enabled)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !VtEngine::IsActive())
        return FALSE;

    VT_DBG_VMCALL_HOOK_EVENTS_SET_REQ request = {};
    request.Header.Magic = VT_DBG_MAGIC;
    request.Header.Version = VT_DBG_ABI_VERSION;
    request.Header.Size = sizeof(request);
    request.Header.Subcmd = VT_DBG_VMCALL_HOOK_EVENTS_SET;
    request.Enabled = Enabled ? 1u : 0u;

    VT_DBG_RESULT_HEADER response = {};
    const ULONG64 status = VtEngine::DbgDispatch(
        VT_DBG_VMCALL_HOOK_EVENTS_SET,
        &request,
        sizeof(request),
        &response,
        sizeof(response));
    return status == 0 && response.Magic == VT_DBG_MAGIC &&
           response.Version == VT_DBG_ABI_VERSION &&
           response.Status == 0;
}

BOOLEAN VtEngine::RegisterVmcallHookEventCallback(
    _In_ ULONG CallbackId,
    _In_ PFN_VT_VMCALL_HOOK_EVENT_CALLBACK Callback,
    _In_opt_ PVOID Context)
{
    if (!CallbackId || !Callback || __readcr8() != PASSIVE_LEVEL ||
        !IsActive() || !IsPayloadResident() ||
        InterlockedCompareExchange(&s_VtHookEventCallbackLockReady, 0, 0) == 0)
    {
        return FALSE;
    }

    KIRQL oldIrql;
    KeAcquireSpinLock(&s_VtHookEventCallbackLock, &oldIrql);
    LONG previousCount = s_VtHookEventCallbackCount;
    for (ULONG i = 0; i < kVtHookEventCallbackCapacity; ++i)
    {
        auto& entry = s_VtHookEventCallbacks[i];
        if (entry.CallbackId == CallbackId && entry.Callback)
        {
            entry.Callback = Callback;
            entry.Context = Context;
            entry.PendingRemove = FALSE;
            KeReleaseSpinLock(&s_VtHookEventCallbackLock, oldIrql);
            return TRUE;
        }
    }

    ULONG freeIndex = kVtHookEventCallbackCapacity;
    for (ULONG i = 0; i < kVtHookEventCallbackCapacity; ++i)
    {
        if (!s_VtHookEventCallbacks[i].Callback)
        {
            freeIndex = i;
            break;
        }
    }
    if (freeIndex == kVtHookEventCallbackCapacity)
    {
        KeReleaseSpinLock(&s_VtHookEventCallbackLock, oldIrql);
        return FALSE;
    }

    s_VtHookEventCallbacks[freeIndex].CallbackId = CallbackId;
    s_VtHookEventCallbacks[freeIndex].Callback = Callback;
    s_VtHookEventCallbacks[freeIndex].Context = Context;
    s_VtHookEventCallbacks[freeIndex].PendingRemove = FALSE;
    InterlockedIncrement(&s_VtHookEventCallbackCount);
    KeReleaseSpinLock(&s_VtHookEventCallbackLock, oldIrql);

    if (previousCount == 0 && !VtSetVmcallHookEventState(TRUE))
    {
        // 仅在原槽位仍归属本次注册时精确回滚，防止并发篡改他人槽位或使计数下溢为 -1。
        KeAcquireSpinLock(&s_VtHookEventCallbackLock, &oldIrql);
        if (s_VtHookEventCallbacks[freeIndex].CallbackId == CallbackId &&
            s_VtHookEventCallbacks[freeIndex].Callback == Callback &&
            s_VtHookEventCallbacks[freeIndex].Context == Context)
        {
            RtlZeroMemory(&s_VtHookEventCallbacks[freeIndex], sizeof(s_VtHookEventCallbacks[freeIndex]));
            if (InterlockedCompareExchange(&s_VtHookEventCallbackCount, 0, 0) > 0)
                InterlockedDecrement(&s_VtHookEventCallbackCount);
        }
        KeReleaseSpinLock(&s_VtHookEventCallbackLock, oldIrql);
        return FALSE;
    }
    return TRUE;
}

BOOLEAN VtEngine::UnregisterVmcallHookEventCallback(_In_ ULONG CallbackId)
{
    if (!CallbackId || __readcr8() != PASSIVE_LEVEL ||
        InterlockedCompareExchange(&s_VtHookEventCallbackLockReady, 0, 0) == 0)
    {
        return FALSE;
    }

    const BOOLEAN inPollThread =
        (KeGetCurrentThread() == InterlockedCompareExchangePointer(&s_VtHookEventPollThread, NULL, NULL));

    BOOLEAN removed = FALSE;
    BOOLEAN disable = FALSE;
    KIRQL oldIrql;
    KeAcquireSpinLock(&s_VtHookEventCallbackLock, &oldIrql);
    for (ULONG i = 0; i < kVtHookEventCallbackCapacity; ++i)
    {
        auto& entry = s_VtHookEventCallbacks[i];
        if (entry.CallbackId == CallbackId && entry.Callback && !entry.PendingRemove)
        {
            if (inPollThread)
            {
                // 回调内自注销：仅标 PendingRemove，待本轮 PollVmcallHookEvents 结束安全摘除，杜绝死锁。
                entry.PendingRemove = TRUE;
                removed = TRUE;
            }
            else
            {
                RtlZeroMemory(&entry, sizeof(entry));
                if (InterlockedCompareExchange(&s_VtHookEventCallbackCount, 0, 0) > 0)
                    InterlockedDecrement(&s_VtHookEventCallbackCount);
                removed = TRUE;
            }
            break;
        }
    }
    if (!inPollThread)
        disable = (InterlockedCompareExchange(&s_VtHookEventCallbackCount, 0, 0) == 0);
    KeReleaseSpinLock(&s_VtHookEventCallbackLock, oldIrql);

    if (!inPollThread)
    {
        // 等待当前在飞回调彻底返回后再返回注销调用方，根除并发注销 UAF。
        if (InterlockedCompareExchange(&s_VtHookEventDrainedEventReady, 0, 0) != 0 &&
            g_pGlobalUserVar && g_pGlobalUserVar->Func.KeWaitForSingleObject)
        {
            g_pGlobalUserVar->Func.KeWaitForSingleObject(
                &s_VtHookEventCallbackDrainedEvent, Executive, KernelMode, FALSE, NULL);
        }
        if (disable && IsActive() && IsPayloadResident())
            return removed && VtSetVmcallHookEventState(FALSE);
    }
    return removed;
}

ULONG VtEngine::PollVmcallHookEvents(VOID)
{
    if (__readcr8() != PASSIVE_LEVEL || !IsActive() || !IsPayloadResident() ||
        InterlockedCompareExchange(&s_VtHookEventCallbackLockReady, 0, 0) == 0 ||
        InterlockedCompareExchange(&s_VtHookEventCallbackCount, 0, 0) == 0)
    {
        return 0;
    }

    const BOOLEAN hasPollMutex =
        (InterlockedCompareExchange(&s_VtHookEventPollMutexReady, 0, 0) != 0 &&
         g_pGlobalUserVar && g_pGlobalUserVar->Func.ExAcquireFastMutex &&
         g_pGlobalUserVar->Func.ExReleaseFastMutex);
    if (hasPollMutex)
        g_pGlobalUserVar->Func.ExAcquireFastMutex(&s_VtHookEventPollMutex);

    InterlockedExchangePointer(&s_VtHookEventPollThread, KeGetCurrentThread());

    VT_DBG_EVENT_POLL_REQ request = {};
    request.Header.Magic = VT_DBG_MAGIC;
    request.Header.Version = VT_DBG_ABI_VERSION;
    request.Header.Size = sizeof(request);
    request.Header.Subcmd = VT_DBG_VMCALL_HOOK_EVENTS_POLL;
    request.AfterSeq = s_VtHookEventAfterSeq;
    request.MaxCount = kVtHookEventPollCapacity;
    request.Flags = 1u; // 返回后只消费 HOOK 事件，不消费其它调试事件。

    RtlZeroMemory(&s_VtHookEventPollBuffer, sizeof(s_VtHookEventPollBuffer));
    const ULONG64 status = DbgDispatch(
        VT_DBG_VMCALL_HOOK_EVENTS_POLL,
        &request,
        sizeof(request),
        &s_VtHookEventPollBuffer,
        sizeof(s_VtHookEventPollBuffer));
    if (status != 0 || s_VtHookEventPollBuffer.Response.Header.Magic != VT_DBG_MAGIC ||
        s_VtHookEventPollBuffer.Response.Header.Version != VT_DBG_ABI_VERSION ||
        s_VtHookEventPollBuffer.Response.Header.Status != 0 ||
        s_VtHookEventPollBuffer.Response.Count > kVtHookEventPollCapacity)
    {
        InterlockedExchangePointer(&s_VtHookEventPollThread, NULL);
        if (hasPollMutex)
            g_pGlobalUserVar->Func.ExReleaseFastMutex(&s_VtHookEventPollMutex);
        return 0;
    }

    const ULONG count = s_VtHookEventPollBuffer.Response.Count;
    if (count > 0)
    {
        const ULONG64 lastSeq = s_VtHookEventPollBuffer.Events[count - 1].Sequence;
        if (lastSeq > s_VtHookEventAfterSeq)
            s_VtHookEventAfterSeq = lastSeq;
    }
    else if (s_VtHookEventPollBuffer.Response.NextSeq > s_VtHookEventAfterSeq + 1)
    {
        s_VtHookEventAfterSeq = s_VtHookEventPollBuffer.Response.NextSeq - 1;
    }

    VT_HOOK_EVENT_CALLBACK_ENTRY callbacks[kVtHookEventCallbackCapacity] = {};
    ULONG callbackCount = 0;
    KIRQL oldIrql;
    KeAcquireSpinLock(&s_VtHookEventCallbackLock, &oldIrql);
    for (ULONG i = 0; i < kVtHookEventCallbackCapacity; ++i)
    {
        if (s_VtHookEventCallbacks[i].Callback &&
            !s_VtHookEventCallbacks[i].PendingRemove &&
            callbackCount < kVtHookEventCallbackCapacity)
        {
            callbacks[callbackCount++] = s_VtHookEventCallbacks[i];
        }
    }
    if (callbackCount > 0)
    {
        if (InterlockedIncrement(&s_VtHookEventCallbackInFlight) == 1 &&
            InterlockedCompareExchange(&s_VtHookEventDrainedEventReady, 0, 0) != 0 &&
            g_pGlobalUserVar && g_pGlobalUserVar->Func.KeClearEvent)
        {
            g_pGlobalUserVar->Func.KeClearEvent(&s_VtHookEventCallbackDrainedEvent);
        }
    }
    KeReleaseSpinLock(&s_VtHookEventCallbackLock, oldIrql);

    ULONG dispatched = 0;
    if (callbackCount > 0)
    {
        for (ULONG i = 0; i < count; ++i)
        {
            const VT_DBG_EVENT& source = s_VtHookEventPollBuffer.Events[i];
            if (source.Type != VT_DBG_EVT_VMCALL_HOOK || !source.WatchId)
                continue;

            VT_VMCALL_HOOK_EVENT event = {};
            event.Sequence = source.Sequence;
            event.Tsc = source.Tsc;
            event.Cpu = source.Cpu;
            event.CallbackId = (ULONG)source.WatchId;
            event.GuestCr3 = source.Cr3;
            event.GuestRip = source.Rip;
            event.GuestRsp = source.Rsp;
            event.TargetVa = source.Gla;
            event.TrampolineVa = source.Gpa;
            event.TargetResumeVa = source.Qualification;
            event.Rax = source.Rax;
            event.Rcx = source.Rcx;
            event.Rdx = source.Rdx;
            event.R8 = source.R8;
            event.R9 = source.R9;

            for (ULONG j = 0; j < callbackCount; ++j)
            {
                if (callbacks[j].CallbackId == event.CallbackId && callbacks[j].Callback)
                {
                    callbacks[j].Callback(&event, callbacks[j].Context);
                    ++dispatched;
                    break;
                }
            }
        }

        if (InterlockedDecrement(&s_VtHookEventCallbackInFlight) == 0 &&
            InterlockedCompareExchange(&s_VtHookEventDrainedEventReady, 0, 0) != 0 &&
            g_pGlobalUserVar && g_pGlobalUserVar->Func.KeSetEvent)
        {
            g_pGlobalUserVar->Func.KeSetEvent(&s_VtHookEventCallbackDrainedEvent, IO_NO_INCREMENT, FALSE);
        }
    }

    // 清理本轮回调期间标记为 PendingRemove 的延迟注销槽位
    BOOLEAN disableAfterPoll = FALSE;
    BOOLEAN removedPending = FALSE;
    KeAcquireSpinLock(&s_VtHookEventCallbackLock, &oldIrql);
    for (ULONG i = 0; i < kVtHookEventCallbackCapacity; ++i)
    {
        if (s_VtHookEventCallbacks[i].Callback && s_VtHookEventCallbacks[i].PendingRemove)
        {
            RtlZeroMemory(&s_VtHookEventCallbacks[i], sizeof(s_VtHookEventCallbacks[i]));
            if (InterlockedCompareExchange(&s_VtHookEventCallbackCount, 0, 0) > 0)
                InterlockedDecrement(&s_VtHookEventCallbackCount);
            removedPending = TRUE;
        }
    }
    if (removedPending)
        disableAfterPoll = (InterlockedCompareExchange(&s_VtHookEventCallbackCount, 0, 0) == 0);
    KeReleaseSpinLock(&s_VtHookEventCallbackLock, oldIrql);

    InterlockedExchangePointer(&s_VtHookEventPollThread, NULL);
    if (hasPollMutex)
        g_pGlobalUserVar->Func.ExReleaseFastMutex(&s_VtHookEventPollMutex);

    if (disableAfterPoll && IsActive() && IsPayloadResident())
        (VOID)VtSetVmcallHookEventState(FALSE);

    return dispatched;
}

struct VT_CALL_PACKET
{
    VT_DBG_PACKET_HEADER Header;
    vt_call_request Request;
};

static_assert(sizeof(VT_CALL_PACKET) == sizeof(VT_DBG_PACKET_HEADER) + sizeof(vt_call_request),
              "Call packet ABI drift");

static BOOLEAN VtCallTargetMatchesMode(_In_ ULONG Mode, _In_ ULONG64 Target)
{
    const ULONG64 top = Target >> 47;
    if (Mode == VT_CALL_MODE_USER)
        return top == 0;
    if (Mode == VT_CALL_MODE_KERNEL)
        return top == 0x1FFFFull;
    return FALSE;
}

BOOLEAN VtEngine::CallGuestRaw(_In_ ULONG Mode,
                               _In_ ULONG64 Target,
                               _In_reads_opt_(ArgCount) const ULONG64 *Args,
                               _In_ ULONG ArgCount,
                               _Out_ PULONG64 ReturnValue)
{
    if (!ReturnValue || !Target || ArgCount > VT_CALL_MAX_ARGS ||
        (ArgCount && !Args) || !VtCallTargetMatchesMode(Mode, Target) ||
        !IsActive() || !IsPayloadResident())
    {
        return FALSE;
    }

    VT_CALL_PACKET packet = {};
    packet.Header.Magic = VT_DBG_MAGIC;
    packet.Header.Version = VT_DBG_ABI_VERSION;
    packet.Header.Size = sizeof(packet);
    packet.Header.Subcmd = (Mode == VT_CALL_MODE_USER) ? VT_DBG_CALL_USER : VT_DBG_CALL_KERNEL;
    packet.Request.magic = VT_CALL_API_MAGIC;
    packet.Request.version = VT_CALL_API_VERSION;
    packet.Request.size = sizeof(packet.Request);
    packet.Request.mode = Mode;
    packet.Request.arg_count = ArgCount;
    packet.Request.target = Target;
    if (ArgCount)
        RtlCopyMemory(packet.Request.args, Args, ArgCount * sizeof(ULONG64));

    vt_call_response response = {};
    const ULONG64 dispatch_status = DbgDispatch(
        packet.Header.Subcmd,
        &packet,
        sizeof(packet),
        &response,
        sizeof(response));
    if (dispatch_status != 0 || response.magic != VT_CALL_API_MAGIC ||
        response.version != VT_CALL_API_VERSION || response.size != sizeof(response) ||
        response.status != VT_CALL_STATUS_OK || response.mode != Mode ||
        response.target != Target)
    {
        *ReturnValue = 0;
        return FALSE;
    }

    *ReturnValue = response.return_value;
    return TRUE;
}

BOOLEAN VtEngine::CallUserRaw(_In_ ULONG64 Target,
                              _In_reads_opt_(ArgCount) const ULONG64 *Args,
                              _In_ ULONG ArgCount,
                              _Out_ PULONG64 ReturnValue)
{
    return CallGuestRaw(VT_CALL_MODE_USER, Target, Args, ArgCount, ReturnValue);
}

BOOLEAN VtEngine::CallKernelRaw(_In_ ULONG64 Target,
                                _In_reads_opt_(ArgCount) const ULONG64 *Args,
                                _In_ ULONG ArgCount,
                                _Out_ PULONG64 ReturnValue)
{
    return CallGuestRaw(VT_CALL_MODE_KERNEL, Target, Args, ArgCount, ReturnValue);
}

#else // !ENABLE_VT_FRAMEWORK

BOOLEAN VtEngine::Initialize(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar, _In_ ULONG BootFlags)
{
    UNREFERENCED_PARAMETER(UserVar);
    UNREFERENCED_PARAMETER(BootFlags);
    return FALSE;
}

VOID VtEngine::Cleanup(_In_opt_ PMACHENIKE_KERNEL_INTERFACE UserVar)
{
    UNREFERENCED_PARAMETER(UserVar);
}

BOOLEAN VtEngine::RunNotepadNptTest(_In_ PMACHENIKE_KERNEL_INTERFACE UserVar)
{
    UNREFERENCED_PARAMETER(UserVar);
    return FALSE;
}

VOID VtEngine::PollNotepadShellcodeState(VOID)
{
}

VOID VtEngine::CleanupNotepadNptTest(VOID)
{
}

BOOLEAN VtEngine::IsActive(VOID)
{
    return FALSE;
}

BOOLEAN VtEngine::IsPayloadResident(VOID)
{
    return FALSE;
}

ULONG64 VtEngine::RawHypercall(_In_ VT_HYPERCALL_CODE Code, _In_ ULONG64 Arg0, _In_ ULONG64 Arg1, _In_ ULONG64 Arg2,
                               _In_ ULONG64 Arg3, _In_ ULONG64 Arg4, _In_ ULONG64 Arg5)
{
    UNREFERENCED_PARAMETER(Code);
    UNREFERENCED_PARAMETER(Arg0);
    UNREFERENCED_PARAMETER(Arg1);
    UNREFERENCED_PARAMETER(Arg2);
    UNREFERENCED_PARAMETER(Arg3);
    UNREFERENCED_PARAMETER(Arg4);
    UNREFERENCED_PARAMETER(Arg5);
    return 0;
}

BOOLEAN VtEngine::PingHv(VOID)
{
    return FALSE;
}
BOOLEAN VtEngine::PingPayload(_In_ ULONG64 Nonce, _Out_opt_ PULONG64 OutPong)
{
    UNREFERENCED_PARAMETER(Nonce);
    if (OutPong)
        *OutPong = 0;
    return FALSE;
}
BOOLEAN VtEngine::GetPayloadStatus(_Out_ payload_status *OutStatus)
{
    UNREFERENCED_PARAMETER(OutStatus);
    return FALSE;
}
BOOLEAN VtEngine::GetResidentHvDiag(_Out_ mapctl_hv_diag *OutDiag)
{
    UNREFERENCED_PARAMETER(OutDiag);
    return FALSE;
}
BOOLEAN VtEngine::SetPayloadMode(_In_ ULONG64 Kind, _In_ ULONG64 Mode)
{
    UNREFERENCED_PARAMETER(Kind);
    UNREFERENCED_PARAMETER(Mode);
    return FALSE;
}
ULONG64 VtEngine::GetPhysicalAddress(_In_ ULONG64 Cr3, _In_ ULONG64 Va)
{
    UNREFERENCED_PARAMETER(Cr3);
    UNREFERENCED_PARAMETER(Va);
    return 0;
}
ULONG64 VtEngine::QueryProcessCr3(_In_ ULONG64 TargetPid)
{
    UNREFERENCED_PARAMETER(TargetPid);
    return 0;
}
ULONG64 VtEngine::ReadPhysicalMemory(_In_ ULONG64 PhysAddr, _Out_writes_bytes_(Size) PVOID Buffer, _In_ ULONG Size)
{
    UNREFERENCED_PARAMETER(PhysAddr);
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Size);
    return 0;
}
ULONG64 VtEngine::WritePhysicalMemory(_In_ ULONG64 PhysAddr, _In_reads_bytes_(Size) const VOID *Buffer, _In_ ULONG Size)
{
    UNREFERENCED_PARAMETER(PhysAddr);
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Size);
    return 0;
}
ULONG64 VtEngine::ReadVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_writes_bytes_(Size) PVOID Buffer,
                                    _In_ ULONG Size)
{
    UNREFERENCED_PARAMETER(Cr3);
    UNREFERENCED_PARAMETER(Va);
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Size);
    return 0;
}
ULONG64 VtEngine::WriteVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _In_reads_bytes_(Size) const VOID *Buffer,
                                     _In_ ULONG Size)
{
    UNREFERENCED_PARAMETER(Cr3);
    UNREFERENCED_PARAMETER(Va);
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Size);
    return 0;
}
BOOLEAN VtEngine::EhInstall(_In_ ULONG64 Process, _In_ ULONG64 Va, _In_ BOOLEAN FullZero, _In_ ULONG ViewMode)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(Va);
    UNREFERENCED_PARAMETER(FullZero);
    UNREFERENCED_PARAMETER(ViewMode);
    return FALSE;
}
BOOLEAN VtEngine::EhRemove(_In_ ULONG64 Process, _In_ ULONG64 Va)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(Va);
    return FALSE;
}
BOOLEAN VtEngine::EhEnable(_In_ ULONG64 Process, _In_ ULONG64 Va)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(Va);
    return FALSE;
}
BOOLEAN VtEngine::EhDisable(_In_ ULONG64 Process, _In_ ULONG64 Va)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(Va);
    return FALSE;
}
BOOLEAN VtEngine::EhWrite(_In_ ULONG64 Process, _In_ ULONG64 Va, _In_ const VOID *Buffer, _In_ ULONG64 Size)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(Va);
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(Size);
    return FALSE;
}
ULONG64 VtEngine::EhGetFakeVa(_In_ ULONG64 Process, _In_ ULONG64 Va)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(Va);
    return 0;
}
BOOLEAN VtEngine::EhRemoveAllByProcess(_In_ ULONG64 Process)
{
    UNREFERENCED_PARAMETER(Process);
    return FALSE;
}
BOOLEAN VtEngine::InstallShellcodeDualView(_In_ ULONG64 Process,
                                           _In_ ULONG64 ShellcodeEntryVa)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(ShellcodeEntryVa);
    return FALSE;
}
BOOLEAN VtEngine::RemoveShellcodeDualView(_In_ ULONG64 Process,
                                          _In_ ULONG64 ShellcodeEntryVa)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(ShellcodeEntryVa);
    return FALSE;
}
BOOLEAN VtEngine::InstallHookToShellcode(_In_ ULONG64 Process,
                                         _In_ ULONG64 HookVa,
                                         _In_ ULONG64 ShellcodeEntryVa,
                                         _In_reads_bytes_(HookPatchSize) const VOID *HookPatch,
                                         _In_ ULONG HookPatchSize)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(HookVa);
    UNREFERENCED_PARAMETER(ShellcodeEntryVa);
    UNREFERENCED_PARAMETER(HookPatch);
    UNREFERENCED_PARAMETER(HookPatchSize);
    return FALSE;
}
BOOLEAN VtEngine::InstallHookToShellcodeEntry(_In_ ULONG64 Process,
                                               _In_ ULONG64 HookVa,
                                               _In_ ULONG64 ShellcodeEntryVa,
                                               _In_ ULONG HookPatchSize)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(HookVa);
    UNREFERENCED_PARAMETER(ShellcodeEntryVa);
    UNREFERENCED_PARAMETER(HookPatchSize);
    return FALSE;
}
BOOLEAN VtEngine::RemoveHookToShellcode(_In_ ULONG64 Process,
                                        _In_ ULONG64 HookVa)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(HookVa);
    return FALSE;
}
BOOLEAN VtEngine::InstallShellcodeDualView(_In_ ULONG64 Process,
                                           _In_ ULONG64 HookVa,
                                           _In_ ULONG64 ShellcodeEntryVa,
                                           _In_reads_bytes_(HookPatchSize) const VOID *HookPatch,
                                           _In_ ULONG HookPatchSize)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(HookVa);
    UNREFERENCED_PARAMETER(ShellcodeEntryVa);
    UNREFERENCED_PARAMETER(HookPatch);
    UNREFERENCED_PARAMETER(HookPatchSize);
    return FALSE;
}
BOOLEAN VtEngine::RemoveShellcodeDualView(_In_ ULONG64 Process,
                                          _In_ ULONG64 HookVa,
                                          _In_ ULONG64 ShellcodeEntryVa)
{
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(HookVa);
    UNREFERENCED_PARAMETER(ShellcodeEntryVa);
    return FALSE;
}
ULONG64 VtEngine::VhInstall(_In_ ULONG64 TargetVa, _In_ ULONG64 HookType, _In_ ULONG64 Process,
                            _In_ BOOLEAN FilterByProcess)
{
    UNREFERENCED_PARAMETER(TargetVa);
    UNREFERENCED_PARAMETER(HookType);
    UNREFERENCED_PARAMETER(Process);
    UNREFERENCED_PARAMETER(FilterByProcess);
    return 0;
}
BOOLEAN VtEngine::VhEnable(_In_ ULONG64 SlotIdx)
{
    UNREFERENCED_PARAMETER(SlotIdx);
    return FALSE;
}
BOOLEAN VtEngine::VhDisable(_In_ ULONG64 SlotIdx)
{
    UNREFERENCED_PARAMETER(SlotIdx);
    return FALSE;
}
BOOLEAN VtEngine::VhRemove(_In_ ULONG64 SlotIdx)
{
    UNREFERENCED_PARAMETER(SlotIdx);
    return FALSE;
}
ULONG64 VtEngine::InstallMmr(_In_ ULONG64 PhysAddr, _In_ ULONG Size, _In_ UCHAR Mode)
{
    UNREFERENCED_PARAMETER(PhysAddr);
    UNREFERENCED_PARAMETER(Size);
    UNREFERENCED_PARAMETER(Mode);
    return 0;
}
BOOLEAN VtEngine::RemoveMmr(_In_ ULONG64 MmrHandle)
{
    UNREFERENCED_PARAMETER(MmrHandle);
    return FALSE;
}
BOOLEAN VtEngine::RemoveAllMmrs(VOID)
{
    return FALSE;
}
ULONG64 VtEngine::DbgDispatch(_In_ ULONG Subcmd, _In_opt_ const VOID *InBuf, _In_ ULONG64 InSize,
                              _Out_opt_ PVOID OutBuf, _In_ ULONG64 OutSize, _In_ ULONG64 FlagsOrSession)
{
    UNREFERENCED_PARAMETER(Subcmd);
    UNREFERENCED_PARAMETER(InBuf);
    UNREFERENCED_PARAMETER(InSize);
    UNREFERENCED_PARAMETER(OutBuf);
    UNREFERENCED_PARAMETER(OutSize);
    UNREFERENCED_PARAMETER(FlagsOrSession);
    return 0xFFFFFFFFULL;
}

BOOLEAN VtEngine::RegisterVmcallHookEventCallback(
    _In_ ULONG CallbackId,
    _In_ PFN_VT_VMCALL_HOOK_EVENT_CALLBACK Callback,
    _In_opt_ PVOID Context)
{
    UNREFERENCED_PARAMETER(CallbackId);
    UNREFERENCED_PARAMETER(Callback);
    UNREFERENCED_PARAMETER(Context);
    return FALSE;
}

BOOLEAN VtEngine::UnregisterVmcallHookEventCallback(_In_ ULONG CallbackId)
{
    UNREFERENCED_PARAMETER(CallbackId);
    return FALSE;
}

ULONG VtEngine::PollVmcallHookEvents(VOID)
{
    return 0;
}

BOOLEAN VtEngine::CallGuestRaw(_In_ ULONG Mode,
                               _In_ ULONG64 Target,
                               _In_reads_opt_(ArgCount) const ULONG64 *Args,
                               _In_ ULONG ArgCount,
                               _Out_ PULONG64 ReturnValue)
{
    UNREFERENCED_PARAMETER(Mode);
    UNREFERENCED_PARAMETER(Target);
    UNREFERENCED_PARAMETER(Args);
    UNREFERENCED_PARAMETER(ArgCount);
    if (ReturnValue)
        *ReturnValue = 0;
    return FALSE;
}

BOOLEAN VtEngine::CallUserRaw(_In_ ULONG64 Target,
                              _In_reads_opt_(ArgCount) const ULONG64 *Args,
                              _In_ ULONG ArgCount,
                              _Out_ PULONG64 ReturnValue)
{
    return CallGuestRaw(VT_CALL_MODE_USER, Target, Args, ArgCount, ReturnValue);
}

BOOLEAN VtEngine::CallKernelRaw(_In_ ULONG64 Target,
                                _In_reads_opt_(ArgCount) const ULONG64 *Args,
                                _In_ ULONG ArgCount,
                                _Out_ PULONG64 ReturnValue)
{
    return CallGuestRaw(VT_CALL_MODE_KERNEL, Target, Args, ArgCount, ReturnValue);
}

#endif // ENABLE_VT_FRAMEWORK
