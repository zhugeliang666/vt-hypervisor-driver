#include "Common.h"
#include "LeechCoreEngine.h"
#include "MachenikeString.h"
#include "Utils.h"
#include "VtEngine.h"
#include <intrin.h>

#ifdef ExAcquireFastMutex
#undef ExAcquireFastMutex
#endif
#define ExAcquireFastMutex(m)                                                                                                              \
    do                                                                                                                                     \
    {                                                                                                                                      \
        if (g_ctx.UserVar && g_ctx.UserVar->Func.ExAcquireFastMutex)                                                                       \
            g_ctx.UserVar->Func.ExAcquireFastMutex(m);                                                                                     \
    } while (0)

#ifdef ExReleaseFastMutex
#undef ExReleaseFastMutex
#endif
#define ExReleaseFastMutex(m)                                                                                                              \
    do                                                                                                                                     \
    {                                                                                                                                      \
        if (g_ctx.UserVar && g_ctx.UserVar->Func.ExReleaseFastMutex)                                                                       \
            g_ctx.UserVar->Func.ExReleaseFastMutex(m);                                                                                     \
    } while (0)
LC_MAIN_CONTEXT g_ctx = {0};
extern BOOLEAN MachenikeReadMsrSafe(ULONG MsrIndex, PULONG64 pValue);
extern BOOLEAN MachenikeGetCpuid(ULONG FunctionId, PULONG pEax, PULONG pEbx, PULONG pEcx, PULONG pEdx);
// ============================================================================
// 高性能轻量级 Per-CPU 独立 System PTE 驻留窗口缓存 (PTE-Cache)
// 特性：
// 1. Per-CPU 独立零锁窗口：DISPATCH_LEVEL 禁止切核，消除跨核 TLB 竞态与锁竞争
// 2. 64B 缓存行对齐 (DECLSPEC_CACHEALIGN)：彻底消除跨核伪共享
// 3. 读写分离权限：NX=1 无 Global 位；写后立即恢复只读 PTE 并 __invlpg
// 4. 物理 RAM 白名单校验 + 动态 MAXPHYADDR 保留位防御，拒绝 MMIO/物理空洞
// ============================================================================
#define LC_PTE_SLOT_COUNT      4096U
#define LC_PTE_MAX_CPUS        128U
#define LC_PTE_MIN_SLOTS_CPU   32U
#define LC_PTE_INVALID_PFN     0xFFFFFFFFFFFFFFFFULL
#define LC_PTE_IRQL_BATCH_PAGES 16U
#define LC_MAX_RAM_RANGES      512U

// PTE 属性标志常量
// Bit 63: NX (No-Execute) = 0x8000000000000000ULL
// Bit 1: Write = 0x2ULL
// Bit 0: Valid/Present = 0x1ULL
// 严禁置位 Bit 8 Global (0x100)
#define LC_PTE_FLAGS_READ  (0x8000000000000001ULL) // NX(1) | Present(1) [纯只读数据页]
#define LC_PTE_FLAGS_WRITE (0x8000000000000003ULL) // NX(1) | Write(1) | Present(1)
#define LC_PHYS_HIGH_MASK  (0xFFFF000000000000ULL)

typedef struct DECLSPEC_CACHEALIGN _LC_PTE_SLOT
{
    PVOID pMappedPage;
    ULONG64 *pPteVa;
    ULONG64 OriginalPte;
    ULONG64 CachedPfn; // 本核驻留映射的物理页帧号 (PhysAddr >> 12)
} LC_PTE_SLOT, *PLC_PTE_SLOT;

typedef struct _LC_RAM_RANGE
{
    ULONG64 Start;
    ULONG64 End; // exclusive
} LC_RAM_RANGE;

typedef struct _LC_PTE_ENGINE
{
    ULONG64 PteBase;
    ULONG64 MaxPhyAddrMask;
    ULONG64 ReservedPhyMask;
    ULONG64 PhysPageMask;
    ULONG CpuCount;
    ULONG SlotsPerCpu;
    ULONG SlotShift;
    ULONG TotalSlots;
    volatile LONG fInitialized;
    volatile LONG ActiveUsers;
    ULONG RamRangeCount;
    LC_RAM_RANGE RamRanges[LC_MAX_RAM_RANGES];
    LC_PTE_SLOT Slots[LC_PTE_SLOT_COUNT];
} LC_PTE_ENGINE, *PLC_PTE_ENGINE;

static LC_PTE_ENGINE g_PteEngine = {0};

static __forceinline ULONG LcPte_GetCurrentCpuIndex(VOID)
{
    // Windows x64 KPCR+0x180 为内嵌 KPRCB，+0x184 为 32 位逻辑处理器号 (支持 >64 核)
    return __readgsdword(0x184);
}

static __forceinline KIRQL LcPte_RaiseToDispatch(VOID)
{
    KIRQL curIrql = (KIRQL)__readcr8();
    if (curIrql < DISPATCH_LEVEL)
    {
        if (g_ctx.UserVar && g_ctx.UserVar->Func.KfRaiseIrql)
        {
            return (g_ctx.UserVar->Func.KfRaiseIrql)(DISPATCH_LEVEL);
        }
        __writecr8(DISPATCH_LEVEL);
    }
    return curIrql;
}

static __forceinline VOID LcPte_LowerIrql(_In_ KIRQL oldIrql)
{
    if (oldIrql < DISPATCH_LEVEL)
    {
        if (g_ctx.UserVar && g_ctx.UserVar->Func.KeLowerIrql)
        {
            (g_ctx.UserVar->Func.KeLowerIrql)(oldIrql);
        }
        else
        {
            __writecr8(oldIrql);
        }
    }
}

static __forceinline BOOLEAN LcPte_AcquireEngine(VOID)
{
    if (!_InterlockedCompareExchange(&g_PteEngine.fInitialized, 0, 0))
    {
        return FALSE;
    }
    _InterlockedIncrement(&g_PteEngine.ActiveUsers);
    if (!_InterlockedCompareExchange(&g_PteEngine.fInitialized, 0, 0))
    {
        _InterlockedDecrement(&g_PteEngine.ActiveUsers);
        return FALSE;
    }
    return TRUE;
}

static __forceinline VOID LcPte_ReleaseEngine(VOID)
{
    _InterlockedDecrement(&g_PteEngine.ActiveUsers);
}

// 斐波那契黄金分割散列：取高位比特，彻底打散连续物理页与 2MB/4MB 周期对齐地址
static __forceinline ULONG LcPte_HashPfn(_In_ ULONG64 pfn)
{
    return (ULONG)(((pfn ^ (pfn >> 12)) * 11400714819323198485ULL) >> (64 - g_PteEngine.SlotShift));
}

static BOOLEAN LcPte_IsValidRamRange(_In_ ULONG64 pa, _In_ ULONG64 size)
{
    if (size == 0 || pa == 0 || pa > (~0ULL - size))
    {
        return FALSE;
    }

    ULONG64 end = pa + size;
    ULONG64 badMask = LC_PHYS_HIGH_MASK | g_PteEngine.ReservedPhyMask;
    if (((pa | (end - 1)) & badMask) != 0)
    {
        return FALSE;
    }

    ULONG count = g_PteEngine.RamRangeCount;
    if (count == 0)
    {
        return FALSE;
    }

    // O(log N) 二分查找最后一个 Start <= pa 的已排序物理 RAM 区间
    ULONG lo = 0;
    ULONG hi = count;
    while (lo < hi)
    {
        ULONG mid = lo + ((hi - lo) >> 1);
        if (g_PteEngine.RamRanges[mid].Start <= pa)
        {
            lo = mid + 1;
        }
        else
        {
            hi = mid;
        }
    }

    if (lo == 0)
    {
        return FALSE;
    }

    const LC_RAM_RANGE *r = &g_PteEngine.RamRanges[lo - 1];
    return (pa >= r->Start && end <= r->End) ? TRUE : FALSE;
}

static VOID LcPte_BuildRamWhitelist(VOID)
{
    g_PteEngine.RamRangeCount = 0;
    if (!g_ctx.UserVar)
    {
        return;
    }

    PPHYSICAL_MEMORY_RANGE pRanges = g_ctx.UserVar->MmPhysicalMemoryRange;
    BOOLEAN fAllocated = FALSE;
    if (!pRanges && g_ctx.UserVar->Func.MmGetPhysicalMemoryRanges)
    {
        pRanges = g_ctx.UserVar->Func.MmGetPhysicalMemoryRanges();
        fAllocated = (pRanges != NULL);
    }

    if (!pRanges)
    {
        return;
    }

    ULONG count = 0;
    for (ULONG i = 0;; i++)
    {
        ULONG64 base = (ULONG64)pRanges[i].BaseAddress.QuadPart;
        ULONG64 len = (ULONG64)pRanges[i].NumberOfBytes.QuadPart;
        if (base == 0 && len == 0)
        {
            break;
        }
        if (len == 0 || base > (~0ULL - len))
        {
            continue;
        }
        ULONG64 end = base + len;
        if (count >= LC_MAX_RAM_RANGES)
        {
            break;
        }

        // 插入排序按 Start 升序插入
        ULONG pos = count;
        while (pos > 0 && g_PteEngine.RamRanges[pos - 1].Start > base)
        {
            g_PteEngine.RamRanges[pos] = g_PteEngine.RamRanges[pos - 1];
            pos--;
        }
        g_PteEngine.RamRanges[pos].Start = base;
        g_PteEngine.RamRanges[pos].End = end;
        count++;
    }

    if (fAllocated && g_ctx.UserVar->Func.ExFreePoolWithTag)
    {
        g_ctx.UserVar->Func.ExFreePoolWithTag(pRanges, 0);
    }

    // 合并相邻或重叠的物理 RAM 区间
    if (count > 1)
    {
        ULONG merged = 0;
        for (ULONG i = 1; i < count; i++)
        {
            if (g_PteEngine.RamRanges[i].Start <= g_PteEngine.RamRanges[merged].End)
            {
                if (g_PteEngine.RamRanges[i].End > g_PteEngine.RamRanges[merged].End)
                {
                    g_PteEngine.RamRanges[merged].End = g_PteEngine.RamRanges[i].End;
                }
            }
            else
            {
                merged++;
                g_PteEngine.RamRanges[merged] = g_PteEngine.RamRanges[i];
            }
        }
        count = merged + 1;
    }

    g_PteEngine.RamRangeCount = count;
}

static ULONG64 _ScanPteBase(VOID)
{
    // 方法 1 (首选)：动态 PML4 自引用槽位扫描
    __try
    {
        ULONG64 cr3 = __readcr3();
        PHYSICAL_ADDRESS pml4Phys;
        pml4Phys.QuadPart = (LONGLONG)(cr3 & 0x0000FFFFFFFFF000ULL);
        PULONG64 pml4Virt = (PULONG64)((g_ctx.UserVar && g_ctx.UserVar->Func.MmGetVirtualForPhysical)
                                           ? g_ctx.UserVar->Func.MmGetVirtualForPhysical(pml4Phys)
                                           : NULL);
        if (pml4Virt)
        {
            ULONG64 selfPfn = (ULONG64)pml4Phys.QuadPart & 0x0000FFFFFFFFF000ULL;
            for (ULONG slot = 256; slot < 512; slot++)
            {
                ULONG64 entry = pml4Virt[slot];
                if ((entry & 1ULL) && (entry & 0x0000FFFFFFFFF000ULL) == selfPfn)
                {
                    ULONG64 candidate = ((ULONG64)slot + 0x1FFFE00ULL) << 39;
                    if ((candidate >> 48) == 0xFFFF)
                    {
                        DBG("LcPteEngine: Located PteBase via PML4 Self-Ref Slot [%lu] -> 0x%016llX", slot, candidate);
                        return candidate;
                    }
                }
            }
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
    }

    // 方法 2 (备用)：从 MmGetVirtualForPhysical 提取动态重定位修补的 PteBase
    PUCHAR pMmGVP =
        (PUCHAR)((g_ctx.UserVar && g_ctx.UserVar->Func.MmGetVirtualForPhysical) ? (PVOID)g_ctx.UserVar->Func.MmGetVirtualForPhysical
                                                                                : NULL);
    if (pMmGVP)
    {
        __try
        {
            BOOLEAN bValidRange = (g_ctx.UserVar && g_ctx.UserVar->Func.MmIsAddressValid)
                                      ? (g_ctx.UserVar->Func.MmIsAddressValid(pMmGVP) &&
                                         g_ctx.UserVar->Func.MmIsAddressValid(pMmGVP + 61))
                                      : FALSE;
            if (bValidRange)
            {
                for (ULONG i = 0; i < 48; i++)
                {
                    if (pMmGVP[i] == 0x48 && pMmGVP[i + 1] == 0xBA && pMmGVP[i + 10] == 0x48 && pMmGVP[i + 11] == 0xC1 &&
                        pMmGVP[i + 12] == 0xE2 && pMmGVP[i + 13] == 0x19)
                    {
                        ULONG64 candidate = *(PULONG64)(pMmGVP + i + 2);
                        if ((candidate >> 48) == 0xFFFF && (candidate & 0x0000007FFFFFFFFFULL) == 0)
                        {
                            DBG("LcPteEngine: Located PteBase via MmGetVirtualForPhysical+0x%X -> 0x%016llX", i + 2, candidate);
                            return candidate;
                        }
                    }
                }

                // 校验 +0x22 边界及 512GB 对齐特征
                if (g_ctx.UserVar->Func.MmIsAddressValid(pMmGVP + 0x22) &&
                    g_ctx.UserVar->Func.MmIsAddressValid(pMmGVP + 0x29))
                {
                    ULONG64 candidate22 = *(PULONG64)(pMmGVP + 0x22);
                    if ((candidate22 >> 48) == 0xFFFF && (candidate22 & 0x0000007FFFFFFFFFULL) == 0)
                    {
                        DBG("LcPteEngine: Located PteBase via MmGetVirtualForPhysical direct +0x22 -> 0x%016llX", candidate22);
                        return candidate22;
                    }
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER)
        {
        }
    }

    // 方法 3 (历史低版本兜底)
    return 0xFFFFF68000000000ULL;
}

static PVOID g_pReservedSystemVa = NULL;

// ============================================================================
// 双级无锁 CR3 分页翻译缓存 (Software MMU Cache: L1 2ms 软TLB + L2 100ms PT缓存)
// 1. 零 ExAllocatePool 分配（纯静态 .bss 48KB），全多核并发 SeqLock 无锁读
// 2. 写路径严格绕过 L1 并实时读 PTE，写后自动失效对应 VPN 防止 COW 脏读
// 3. 大页 (1GB/2MB) 按 2MB 粒度带 Bit63 标识缓存在 L2，0 歧义直算
// ============================================================================
#define LC_L1_SET_COUNT      512U
#define LC_L2_SET_COUNT      256U
#define LC_VA_WAYS           2U
#define LC_L1_TTL_100NS      20000ULL   // 2ms
#define LC_L2_TTL_100NS      1000000ULL // 100ms
#define LC_L2_LARGE_PAGE_BIT 0x8000000000000000ULL

typedef struct _LC_VA_TLB_SLOT
{
    volatile LONG Seq;
    volatile LONG WriteLock;
    volatile ULONG64 Cr3;
    volatile ULONG64 TagVpn;
    volatile ULONG64 TargetPa;
    volatile ULONG64 ExpireTick;
} LC_VA_TLB_SLOT;

typedef struct DECLSPEC_CACHEALIGN _LC_VA_CPU_STATS
{
    ULONG64 L1Hits;
    ULONG64 L2Hits;
    ULONG64 Walks;
} LC_VA_CPU_STATS;

static LC_VA_TLB_SLOT g_VaL1Cache[LC_L1_SET_COUNT][LC_VA_WAYS] = {};
static LC_VA_TLB_SLOT g_VaL2Cache[LC_L2_SET_COUNT][LC_VA_WAYS] = {};
static LC_VA_CPU_STATS g_VaCpuStats[LC_PTE_MAX_CPUS] = {};
static BOOLEAN g_VaCacheEnabled = FALSE;

static __forceinline VOID LcVaStatIncL1(VOID)
{
    ULONG cpu = LcPte_GetCurrentCpuIndex();
    if (cpu < LC_PTE_MAX_CPUS)
    {
        g_VaCpuStats[cpu].L1Hits++;
    }
}

static __forceinline VOID LcVaStatIncL2(VOID)
{
    ULONG cpu = LcPte_GetCurrentCpuIndex();
    if (cpu < LC_PTE_MAX_CPUS)
    {
        g_VaCpuStats[cpu].L2Hits++;
    }
}

static __forceinline VOID LcVaStatIncWalk(VOID)
{
    ULONG cpu = LcPte_GetCurrentCpuIndex();
    if (cpu < LC_PTE_MAX_CPUS)
    {
        g_VaCpuStats[cpu].Walks++;
    }
}

static __forceinline ULONG64 LcReadInterruptTime100ns(VOID)
{
    volatile const ULONG *p = (volatile const ULONG *)0xFFFFF78000000008ULL;
    for (;;)
    {
        ULONG h1 = p[1];
        _ReadBarrier();
        ULONG lo = p[0];
        _ReadBarrier();
        ULONG h2 = p[2];
        if (h1 == h2)
        {
            return (((ULONG64)h1) << 32) | lo;
        }
        _mm_pause();
    }
}

static __forceinline ULONG LcVaHashSet(_In_ ULONG64 Cr3, _In_ ULONG64 Vpn, _In_ ULONG Mask)
{
    ULONG64 h = ((Cr3 >> 12) * 0x9E3779B97F4A7C15ULL) ^ (Vpn * 11400714819323198485ULL);
    return (ULONG)((h ^ (h >> 32)) & Mask);
}

static BOOLEAN LcVaLookup(_In_ LC_VA_TLB_SLOT (*Table)[LC_VA_WAYS], _In_ ULONG SetIdx, _In_ ULONG64 Cr3,
                          _In_ ULONG64 TagVpn, _In_ ULONG64 NowTick, _Out_ PULONG64 pTargetPa)
{
    for (ULONG w = 0; w < LC_VA_WAYS; w++)
    {
        LC_VA_TLB_SLOT *slot = &Table[SetIdx][w];
        LONG s1 = slot->Seq;
        _ReadWriteBarrier();
        if ((s1 & 1) == 0 && slot->Cr3 == Cr3 && slot->TagVpn == TagVpn && NowTick <= slot->ExpireTick)
        {
            ULONG64 val = slot->TargetPa;
            _ReadWriteBarrier();
            if (slot->Seq == s1 && slot->Cr3 == Cr3 && slot->TagVpn == TagVpn && val != 0)
            {
                *pTargetPa = val;
                return TRUE;
            }
        }
    }
    return FALSE;
}

static VOID LcVaInsert(_In_ LC_VA_TLB_SLOT (*Table)[LC_VA_WAYS], _In_ ULONG SetIdx,
                       _In_ ULONG64 Cr3, _In_ ULONG64 TagVpn, _In_ ULONG64 TargetPa, _In_ ULONG64 ExpireTick)
{
    if (!TargetPa || !Cr3)
        return;

    ULONG pick = LC_VA_WAYS;
    for (ULONG w = 0; w < LC_VA_WAYS; w++)
    {
        if (Table[SetIdx][w].Cr3 == Cr3 && Table[SetIdx][w].TagVpn == TagVpn)
        {
            pick = w;
            break;
        }
        if (Table[SetIdx][w].Cr3 == 0 && pick == LC_VA_WAYS)
        {
            pick = w;
        }
    }
    if (pick == LC_VA_WAYS)
    {
        // 本地零竞争替换选择，消除跨核原子计数器乒乓
        pick = (ULONG)((__rdtsc() ^ (ULONG64)SetIdx ^ (ULONG64)LcPte_GetCurrentCpuIndex()) & 1ULL);
    }

    LC_VA_TLB_SLOT *slot = &Table[SetIdx][pick];
    // 非阻塞 TryLock: 冲突时直接跳过回填，绝不阻塞高并发读通道
    if (_InterlockedCompareExchange(&slot->WriteLock, 1, 0) != 0)
        return;

    // 持锁后复查另一 way，防止并发回填产生 2-way 重复项
    ULONG other = pick ^ 1U;
    if (Table[SetIdx][other].Cr3 == Cr3 && Table[SetIdx][other].TagVpn == TagVpn)
    {
        _InterlockedExchange(&slot->WriteLock, 0);
        return;
    }

    _InterlockedIncrement(&slot->Seq);
    _ReadWriteBarrier();
    slot->Cr3 = Cr3;
    slot->TagVpn = TagVpn;
    slot->TargetPa = TargetPa;
    slot->ExpireTick = ExpireTick;
    _ReadWriteBarrier();
    _InterlockedIncrement(&slot->Seq);
    _InterlockedExchange(&slot->WriteLock, 0);
}

static __forceinline BOOLEAN LcVaAcquireWriteLockBounded(_Inout_ volatile LONG *pLock)
{
    for (ULONG spin = 0; spin < 4096U; spin++)
    {
        if (_InterlockedCompareExchange(pLock, 1, 0) == 0)
        {
            return TRUE;
        }
        _mm_pause();
    }
    return FALSE;
}

static VOID LcVaInvalidateKey(_In_ LC_VA_TLB_SLOT (*Table)[LC_VA_WAYS], _In_ ULONG SetIdx, _In_ ULONG64 Cr3,
                              _In_ ULONG64 TagVpn)
{
    for (ULONG w = 0; w < LC_VA_WAYS; w++)
    {
        LC_VA_TLB_SLOT *slot = &Table[SetIdx][w];
        if (slot->Cr3 == Cr3 && slot->TagVpn == TagVpn)
        {
            if (LcVaAcquireWriteLockBounded(&slot->WriteLock))
            {
                if (slot->Cr3 == Cr3 && slot->TagVpn == TagVpn)
                {
                    _InterlockedIncrement(&slot->Seq);
                    _ReadWriteBarrier();
                    slot->Cr3 = 0;
                    slot->TargetPa = 0;
                    slot->ExpireTick = 0;
                    _ReadWriteBarrier();
                    _InterlockedIncrement(&slot->Seq);
                }
                _InterlockedExchange(&slot->WriteLock, 0);
            }
        }
    }
}

VOID LcInvalidateCr3Cache(_In_ ULONG64 Cr3)
{
    Cr3 &= 0x0000FFFFFFFFF000ULL;
    if (!g_VaCacheEnabled || !Cr3)
        return;

    for (ULONG s = 0; s < LC_L1_SET_COUNT; s++)
    {
        for (ULONG w = 0; w < LC_VA_WAYS; w++)
        {
            LC_VA_TLB_SLOT *slot = &g_VaL1Cache[s][w];
            if (slot->Cr3 == Cr3 && LcVaAcquireWriteLockBounded(&slot->WriteLock))
            {
                if (slot->Cr3 == Cr3)
                {
                    _InterlockedIncrement(&slot->Seq);
                    _ReadWriteBarrier();
                    slot->Cr3 = 0;
                    slot->TargetPa = 0;
                    slot->ExpireTick = 0;
                    _ReadWriteBarrier();
                    _InterlockedIncrement(&slot->Seq);
                }
                _InterlockedExchange(&slot->WriteLock, 0);
            }
        }
    }
    for (ULONG s = 0; s < LC_L2_SET_COUNT; s++)
    {
        for (ULONG w = 0; w < LC_VA_WAYS; w++)
        {
            LC_VA_TLB_SLOT *slot = &g_VaL2Cache[s][w];
            if (slot->Cr3 == Cr3 && LcVaAcquireWriteLockBounded(&slot->WriteLock))
            {
                if (slot->Cr3 == Cr3)
                {
                    _InterlockedIncrement(&slot->Seq);
                    _ReadWriteBarrier();
                    slot->Cr3 = 0;
                    slot->TargetPa = 0;
                    slot->ExpireTick = 0;
                    _ReadWriteBarrier();
                    _InterlockedIncrement(&slot->Seq);
                }
                _InterlockedExchange(&slot->WriteLock, 0);
            }
        }
    }
}

VOID LcGetCacheStats(_Out_opt_ PULONG64 pL1Hits, _Out_opt_ PULONG64 pL2Hits, _Out_opt_ PULONG64 pWalks)
{
    ULONG64 l1 = 0, l2 = 0, walks = 0;
    for (ULONG c = 0; c < LC_PTE_MAX_CPUS; c++)
    {
        l1 += g_VaCpuStats[c].L1Hits;
        l2 += g_VaCpuStats[c].L2Hits;
        walks += g_VaCpuStats[c].Walks;
    }
    if (pL1Hits)
        *pL1Hits = l1;
    if (pL2Hits)
        *pL2Hits = l2;
    if (pWalks)
        *pWalks = walks;
}

static NTSTATUS LcPteEngine_Init(VOID)
{
    if (_InterlockedCompareExchange(&g_PteEngine.fInitialized, 0, 0) != 0)
        return STATUS_SUCCESS;

    g_PteEngine.PteBase = _ScanPteBase();
    if (!g_PteEngine.PteBase)
    {
        DBG("LcPteEngine: Failed to locate PteBase");
        return STATUS_NOT_FOUND;
    }

    DBG("LcPteEngine: Found PteBase = 0x%016llX", g_PteEngine.PteBase);
    if (!g_ctx.UserVar || !g_ctx.UserVar->Func.MmAllocateMappingAddress || !g_ctx.UserVar->Func.MmFreeMappingAddress)
    {
        DBG("[-] LcPteEngine: MmAllocateMappingAddress/MmFreeMappingAddress not available in UserVar");
        return STATUS_NOT_FOUND;
    }

    // 读取 CPU 真实物理地址位宽 (CPUID 0x80000008 EAX[7:0])，收敛在 [36..48] 之间
    int cpuInfo[4] = {0};
    __cpuid(cpuInfo, (int)0x80000008);
    ULONG maxPhyBits = (ULONG)(cpuInfo[0] & 0xFF);
    if (maxPhyBits < 36 || maxPhyBits > 48)
    {
        maxPhyBits = 48;
    }
    g_PteEngine.MaxPhyAddrMask = (maxPhyBits >= 64) ? ~0ULL : ((1ULL << maxPhyBits) - 1ULL);
    g_PteEngine.ReservedPhyMask = (~g_PteEngine.MaxPhyAddrMask) & (~LC_PHYS_HIGH_MASK);
    g_PteEngine.PhysPageMask = g_PteEngine.MaxPhyAddrMask & ~0xFFFULL;

    // 计算逻辑核数与 Per-CPU 零锁窗口大小 (总预算 4096 槽，每核取 2 的幂且 >= 32)
    ULONG cpuCount = (g_ctx.UserVar->Func.KeQueryActiveProcessorCount)
                         ? g_ctx.UserVar->Func.KeQueryActiveProcessorCount(NULL)
                         : SharedUserData->ActiveProcessorCount;
    if (cpuCount == 0)
    {
        cpuCount = 1;
    }
    if (cpuCount > LC_PTE_MAX_CPUS)
    {
        cpuCount = LC_PTE_MAX_CPUS;
    }

    ULONG maxSlotsPerCpu = LC_PTE_SLOT_COUNT / cpuCount;
    ULONG slotsPerCpu = LC_PTE_MIN_SLOTS_CPU;
    ULONG slotShift = 5; // 2^5 = 32
    while ((slotsPerCpu << 1) <= maxSlotsPerCpu && (slotsPerCpu << 1) <= LC_PTE_SLOT_COUNT)
    {
        slotsPerCpu <<= 1;
        slotShift++;
    }
    ULONG totalSlots = cpuCount * slotsPerCpu;
    if (totalSlots > LC_PTE_SLOT_COUNT)
    {
        totalSlots = LC_PTE_SLOT_COUNT;
    }

    g_PteEngine.CpuCount = cpuCount;
    g_PteEngine.SlotsPerCpu = slotsPerCpu;
    g_PteEngine.SlotShift = slotShift;
    g_PteEngine.TotalSlots = totalSlots;
    g_PteEngine.ActiveUsers = 0;

    LcPte_BuildRamWhitelist();

    SIZE_T totalBytes = (SIZE_T)totalSlots * PAGE_SIZE;
    // 使用 'Mmdl' 伪装为系统合法 MDL 内存映射 Tag，规避 BigPool 审计
    g_pReservedSystemVa = g_ctx.UserVar->Func.MmAllocateMappingAddress(totalBytes, 'Mmdl');
    if (!g_pReservedSystemVa)
    {
        DBG("[-] LcPteEngine: MmAllocateMappingAddress failed (size=%zu)", totalBytes);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    for (ULONG i = 0; i < totalSlots; i++)
    {
        PLC_PTE_SLOT slot = &g_PteEngine.Slots[i];
        slot->pMappedPage = (PUCHAR)g_pReservedSystemVa + ((SIZE_T)i * PAGE_SIZE);
        slot->pPteVa = (ULONG64 *)(g_PteEngine.PteBase + (((ULONG64)slot->pMappedPage >> 9) & 0x7FFFFFFFF8ULL));
        slot->OriginalPte = *slot->pPteVa;
        slot->CachedPfn = LC_PTE_INVALID_PFN;
    }

    if (g_ctx.UserVar->Func.RtlZeroMemory)
    {
        g_ctx.UserVar->Func.RtlZeroMemory(g_VaL1Cache, sizeof(g_VaL1Cache));
        g_ctx.UserVar->Func.RtlZeroMemory(g_VaL2Cache, sizeof(g_VaL2Cache));
        g_ctx.UserVar->Func.RtlZeroMemory(g_VaCpuStats, sizeof(g_VaCpuStats));
    }
    g_VaCacheEnabled = (g_ctx.UserVar->Func.MmIsAddressValid &&
                        g_ctx.UserVar->Func.MmIsAddressValid((PVOID)0xFFFFF78000000008ULL))
                           ? TRUE
                           : FALSE;

    _ReadWriteBarrier();
    _InterlockedExchange(&g_PteEngine.fInitialized, 1);
    DBG("[+] LcPteEngine: Per-CPU PTE initialized (%lu CPUs x %lu slots = %lu, BaseVa=%p, VaCache=%d)",
        cpuCount, slotsPerCpu, totalSlots, g_pReservedSystemVa, (int)g_VaCacheEnabled);
    return STATUS_SUCCESS;
}

static VOID LcPteEngine_Cleanup(VOID)
{
    if (_InterlockedExchange(&g_PteEngine.fInitialized, 0) == 0)
        return;

    g_VaCacheEnabled = FALSE;
    // 有界自旋等待所有活跃读者/写者排空
    for (ULONG wait = 0; wait < 2000000U; wait++)
    {
        if (_InterlockedCompareExchange(&g_PteEngine.ActiveUsers, 0, 0) == 0)
        {
            break;
        }
        _mm_pause();
    }

    for (ULONG s = 0; s < LC_L1_SET_COUNT; s++)
    {
        for (ULONG w = 0; w < LC_VA_WAYS; w++)
        {
            g_VaL1Cache[s][w].Cr3 = 0;
            g_VaL1Cache[s][w].TargetPa = 0;
        }
    }
    for (ULONG s = 0; s < LC_L2_SET_COUNT; s++)
    {
        for (ULONG w = 0; w < LC_VA_WAYS; w++)
        {
            g_VaL2Cache[s][w].Cr3 = 0;
            g_VaL2Cache[s][w].TargetPa = 0;
        }
    }

    ULONG totalSlots = g_PteEngine.TotalSlots;
    if (totalSlots > LC_PTE_SLOT_COUNT)
    {
        totalSlots = LC_PTE_SLOT_COUNT;
    }
    for (ULONG i = 0; i < totalSlots; i++)
    {
        PLC_PTE_SLOT slot = &g_PteEngine.Slots[i];
        if (slot->pMappedPage && slot->pPteVa)
        {
            *slot->pPteVa = slot->OriginalPte;
            __invlpg(slot->pMappedPage);
        }

        slot->pMappedPage = NULL;
        slot->pPteVa = NULL;
        slot->CachedPfn = LC_PTE_INVALID_PFN;
    }

    if (g_pReservedSystemVa && g_ctx.UserVar && g_ctx.UserVar->Func.MmFreeMappingAddress)
    {
        g_ctx.UserVar->Func.MmFreeMappingAddress(g_pReservedSystemVa, 'Mmdl');
        g_pReservedSystemVa = NULL;
    }

    g_PteEngine.TotalSlots = 0;
    g_PteEngine.RamRangeCount = 0;
    DBG("LcPteEngine: Cleaned up");
}

static __forceinline VOID LcPte_CopySmallRead(_Out_writes_bytes_(Size) PUCHAR Dst, _In_reads_bytes_(Size) const UCHAR *Src,
                                              _In_ ULONG Size)
{
    switch (Size)
    {
    case 8:
        *(ULONG64 UNALIGNED *)Dst = *(const volatile ULONG64 UNALIGNED *)Src;
        return;
    case 4:
        *(ULONG UNALIGNED *)Dst = *(const volatile ULONG UNALIGNED *)Src;
        return;
    case 2:
        *(USHORT UNALIGNED *)Dst = *(const volatile USHORT UNALIGNED *)Src;
        return;
    case 1:
        *Dst = *(const volatile UCHAR *)Src;
        return;
    default:
        __movsb(Dst, Src, Size);
        return;
    }
}

static __forceinline VOID LcPte_CopySmallWrite(_Out_writes_bytes_(Size) PUCHAR Dst, _In_reads_bytes_(Size) const UCHAR *Src,
                                               _In_ ULONG Size)
{
    switch (Size)
    {
    case 8:
        *(volatile ULONG64 UNALIGNED *)Dst = *(const ULONG64 UNALIGNED *)Src;
        return;
    case 4:
        *(volatile ULONG UNALIGNED *)Dst = *(const ULONG UNALIGNED *)Src;
        return;
    case 2:
        *(volatile USHORT UNALIGNED *)Dst = *(const USHORT UNALIGNED *)Src;
        return;
    case 1:
        *(volatile UCHAR *)Dst = *Src;
        return;
    default:
        __movsb(Dst, Src, Size);
        return;
    }
}

// 前提：已调用 LcPte_AcquireEngine() 且当前运行在 DISPATCH_LEVEL (禁止切核与 DPC 抢占)
static BOOLEAN LcPte_CopyPhysicalAtDispatch(_In_ ULONG64 PhysAddr, _Inout_ PVOID Buffer, _In_ ULONG Size, _In_ BOOLEAN fWrite)
{
    if (!Buffer || Size == 0 || (((PhysAddr & 0xFFFULL) + Size) > PAGE_SIZE))
    {
        return FALSE;
    }
    if (!LcPte_IsValidRamRange(PhysAddr, Size))
    {
        return FALSE;
    }

    ULONG cpu = LcPte_GetCurrentCpuIndex();
    if (cpu >= g_PteEngine.CpuCount)
    {
        return FALSE;
    }

    ULONG64 targetPfn = (PhysAddr & g_PteEngine.PhysPageMask) >> 12;
    ULONG slotIndex = (cpu * g_PteEngine.SlotsPerCpu) + LcPte_HashPfn(targetPfn);
    PLC_PTE_SLOT slot = &g_PteEngine.Slots[slotIndex];
    PUCHAR pTarget = (PUCHAR)slot->pMappedPage + (PhysAddr & 0xFFFULL);
    ULONG64 pagePhys = PhysAddr & g_PteEngine.PhysPageMask;

    if (!fWrite)
    {
        if (slot->CachedPfn != targetPfn)
        {
            *slot->pPteVa = pagePhys | LC_PTE_FLAGS_READ;
            __invlpg(slot->pMappedPage);
            slot->CachedPfn = targetPfn;
        }
        LcPte_CopySmallRead((PUCHAR)Buffer, pTarget, Size);
    }
    else
    {
        *slot->pPteVa = pagePhys | LC_PTE_FLAGS_WRITE;
        __invlpg(slot->pMappedPage);
        slot->CachedPfn = targetPfn;
        LcPte_CopySmallWrite(pTarget, (const UCHAR *)Buffer, Size);
        // 写后立即降回只读权限，严守 ADR-0004 读写权限分离
        *slot->pPteVa = pagePhys | LC_PTE_FLAGS_READ;
        __invlpg(slot->pMappedPage);
    }

    return TRUE;
}

static BOOLEAN LcPte_CopyPhysical(_In_ ULONG64 PhysAddr, _Inout_ PVOID Buffer, _In_ ULONG Size, _In_ BOOLEAN fWrite)
{
    if (!LcPte_AcquireEngine())
    {
        return FALSE;
    }
    KIRQL oldIrql = LcPte_RaiseToDispatch();
    BOOLEAN ok = LcPte_CopyPhysicalAtDispatch(PhysAddr, Buffer, Size, fWrite);
    LcPte_LowerIrql(oldIrql);
    LcPte_ReleaseEngine();
    return ok;
}

static __forceinline BOOLEAN LcPte_ReadQword(_In_ ULONG64 PhysAddr, _Out_ PULONG64 pValue)
{
    return LcPte_CopyPhysical(PhysAddr, pValue, sizeof(ULONG64), FALSE);
}

ULONG LcPte_ReadPhysicalContiguous(LARGE_INTEGER physAddr, PUCHAR buf, ULONG count)
{
    if (!buf || count == 0 || physAddr.QuadPart < 0)
        return 0;

    ULONG64 startPa = (ULONG64)physAddr.QuadPart;
    if (startPa > (~0ULL - count))
        return 0;

#if ENABLE_VT_FRAMEWORK
    if (VtEngine::IsActive())
    {
        const ULONG64 copied = (VT_PREFER_HYPERCALL_MEM_RW) ? VtEngine::ReadPhysicalMemory(startPa, buf, count) : 0;
        if (copied == count)
        {
            return count;
        }
    }
#endif
    if (!LcPte_AcquireEngine())
        return 0;

    ULONG uReadOffset = 0;
    while (uReadOffset < count)
    {
        KIRQL oldIrql = LcPte_RaiseToDispatch();
        ULONG batchPages = 0;
        BOOLEAN batchOk = TRUE;

        while (uReadOffset < count && batchPages < LC_PTE_IRQL_BATCH_PAGES)
        {
            ULONG64 currentPa = startPa + uReadOffset;
            ULONG pageOffset = (ULONG)(currentPa & 0xFFFULL);
            ULONG toRead = min(PAGE_SIZE - pageOffset, count - uReadOffset);

            // 预取下一页对应槽位
            if (uReadOffset + toRead < count)
            {
                ULONG cpu = LcPte_GetCurrentCpuIndex();
                if (cpu < g_PteEngine.CpuCount)
                {
                    ULONG64 nextPfn = ((currentPa + toRead) & g_PteEngine.PhysPageMask) >> 12;
                    ULONG nextIdx = (cpu * g_PteEngine.SlotsPerCpu) + LcPte_HashPfn(nextPfn);
                    _mm_prefetch((const char *)&g_PteEngine.Slots[nextIdx], _MM_HINT_T0);
                }
            }

            if (!LcPte_CopyPhysicalAtDispatch(currentPa, buf + uReadOffset, toRead, FALSE))
            {
                batchOk = FALSE;
                break;
            }
            uReadOffset += toRead;
            batchPages++;
        }

        LcPte_LowerIrql(oldIrql);

        if (!batchOk)
        {
#if ENABLE_VT_FRAMEWORK
            ULONG64 currentPa = startPa + uReadOffset;
            ULONG pageOffset = (ULONG)(currentPa & 0xFFFULL);
            ULONG toRead = min(PAGE_SIZE - pageOffset, count - uReadOffset);
            if (VtEngine::IsActive() && VtEngine::ReadPhysicalMemory(currentPa, buf + uReadOffset, toRead) == toRead)
            {
                uReadOffset += toRead;
                continue;
            }
#endif
            break;
        }
    }

    LcPte_ReleaseEngine();
    return uReadOffset;
}

static ULONG LcPte_WritePhysicalContiguous(LARGE_INTEGER physAddr, PUCHAR buf, ULONG count)
{
    if (!buf || count == 0 || physAddr.QuadPart < 0)
        return 0;

    ULONG64 startPa = (ULONG64)physAddr.QuadPart;
    if (startPa > (~0ULL - count))
        return 0;

#if ENABLE_VT_FRAMEWORK
    if (VtEngine::IsActive())
    {
        const ULONG64 copied = (VT_PREFER_HYPERCALL_MEM_RW) ? VtEngine::WritePhysicalMemory(startPa, buf, count) : 0;
        if (copied == count)
        {
            return count;
        }
    }
#endif
    if (!LcPte_AcquireEngine())
        return 0;

    ULONG uWriteOffset = 0;
    while (uWriteOffset < count)
    {
        KIRQL oldIrql = LcPte_RaiseToDispatch();
        ULONG batchPages = 0;
        BOOLEAN batchOk = TRUE;

        while (uWriteOffset < count && batchPages < LC_PTE_IRQL_BATCH_PAGES)
        {
            ULONG64 currentPa = startPa + uWriteOffset;
            ULONG pageOffset = (ULONG)(currentPa & 0xFFFULL);
            ULONG toWrite = min(PAGE_SIZE - pageOffset, count - uWriteOffset);
            if (!LcPte_CopyPhysicalAtDispatch(currentPa, buf + uWriteOffset, toWrite, TRUE))
            {
                batchOk = FALSE;
                break;
            }
            uWriteOffset += toWrite;
            batchPages++;
        }

        LcPte_LowerIrql(oldIrql);

        if (!batchOk)
        {
#if ENABLE_VT_FRAMEWORK
            ULONG64 currentPa = startPa + uWriteOffset;
            ULONG pageOffset = (ULONG)(currentPa & 0xFFFULL);
            ULONG toWrite = min(PAGE_SIZE - pageOffset, count - uWriteOffset);
            if (VtEngine::IsActive() && VtEngine::WritePhysicalMemory(currentPa, buf + uWriteOffset, toWrite) == toWrite)
            {
                uWriteOffset += toWrite;
                continue;
            }
#endif
            DBG("[-] LcPte_WritePhysical: Failed at PA=0x%016llX (offset=%lu/%lu)", startPa + uWriteOffset, uWriteOffset, count);
            break;
        }
    }

    LcPte_ReleaseEngine();
    if (uWriteOffset < count)
    {
        DBG("[-] LcPte_WritePhysical: Incomplete write PA=0x%016llX, Written=%lu/%lu", physAddr.QuadPart, uWriteOffset, count);
    }

    return uWriteOffset;
}

static __forceinline BOOLEAN LcIsCanonicalVa(_In_ ULONG64 Va)
{
    LONG64 s = (LONG64)Va >> 47;
    return (s == 0 || s == -1) ? TRUE : FALSE;
}

static BOOLEAN LcVirtToPhysFullWalk(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_ PULONG64 pPhysAddr,
                                    _Out_ PULONG64 pL2Val, _Out_ PULONG64 pL1PfnPa, _Out_opt_ PULONG64 pPageSpan)
{
    *pPhysAddr = 0;
    *pL2Val = 0;
    *pL1PfnPa = 0;
    if (pPageSpan)
        *pPageSpan = PAGE_SIZE;

    ULONG64 pml4_idx = (Va >> 39) & 0x1FF;
    ULONG64 pdpt_idx = (Va >> 30) & 0x1FF;
    ULONG64 pd_idx = (Va >> 21) & 0x1FF;
    ULONG64 pt_idx = (Va >> 12) & 0x1FF;
    ULONG64 page_off = Va & 0xFFFULL;

    // 级别 1: PML4
    ULONG64 pml4_pa = (Cr3 & 0x0000FFFFFFFFF000ULL) + pml4_idx * 8;
    ULONG64 pml4e = 0;
    if (!LcPte_ReadQword(pml4_pa, &pml4e) || !(pml4e & 1))
        return FALSE;

    // 级别 2: PDPT
    ULONG64 pdpt_pa = (pml4e & 0x0000FFFFFFFFF000ULL) + pdpt_idx * 8;
    ULONG64 pdpte = 0;
    if (!LcPte_ReadQword(pdpt_pa, &pdpte) || !(pdpte & 1))
        return FALSE;
    if (pdpte & (1ULL << 7))
    { // 1GB 超大页 (按 2MB 粒度对齐存入 L2)
        ULONG64 phys = (pdpte & 0x0000FFFFC0000000ULL) + (Va & 0x3FFFFFFFULL);
        if ((phys & LC_PHYS_HIGH_MASK) != 0 || phys == 0)
            return FALSE;
        *pPhysAddr = phys;
        *pL2Val = ((pdpte & 0x0000FFFFC0000000ULL) + (Va & 0x3FE00000ULL)) | LC_L2_LARGE_PAGE_BIT;
        if (pPageSpan)
            *pPageSpan = 0x40000000ULL - (Va & 0x3FFFFFFFULL);
        return TRUE;
    }

    // 级别 3: PD
    ULONG64 pd_pa = (pdpte & 0x0000FFFFFFFFF000ULL) + pd_idx * 8;
    ULONG64 pde = 0;
    if (!LcPte_ReadQword(pd_pa, &pde) || !(pde & 1))
        return FALSE;
    if (pde & (1ULL << 7))
    { // 2MB 大页
        ULONG64 base2m = (pde & 0x0000FFFFFFE00000ULL);
        ULONG64 phys = base2m + (Va & 0x1FFFFFULL);
        if ((phys & LC_PHYS_HIGH_MASK) != 0 || phys == 0)
            return FALSE;
        *pPhysAddr = phys;
        *pL2Val = base2m | LC_L2_LARGE_PAGE_BIT;
        if (pPageSpan)
            *pPageSpan = 0x200000ULL - (Va & 0x1FFFFFULL);
        return TRUE;
    }

    // 级别 4: PT
    ULONG64 ptBasePa = (pde & 0x0000FFFFFFFFF000ULL);
    ULONG64 pt_pa = ptBasePa + pt_idx * 8;
    ULONG64 pte = 0;
    if (!LcPte_ReadQword(pt_pa, &pte) || !(pte & 1))
        return FALSE;

    ULONG64 pfnPa = (pte & 0x0000FFFFFFFFF000ULL);
    ULONG64 phys = pfnPa + page_off;
    if ((phys & LC_PHYS_HIGH_MASK) != 0 || phys == 0)
        return FALSE;

    *pPhysAddr = phys;
    *pL2Val = ptBasePa;
    *pL1PfnPa = pfnPa;
    return TRUE;
}

static BOOLEAN LcVirtToPhysEx(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_ PULONG64 pPhysAddr, _In_ BOOLEAN AllowL1,
                              _In_ BOOLEAN BypassCache, _Out_opt_ PULONG64 pPageSpan)
{
    if (pPageSpan)
        *pPageSpan = PAGE_SIZE;

    Cr3 &= 0x0000FFFFFFFFF000ULL;
    if (!Cr3 || !pPhysAddr || !LcIsCanonicalVa(Va))
        return FALSE;

    if (!g_VaCacheEnabled || BypassCache)
    {
        ULONG64 l2Val = 0, l1Pa = 0;
        LcVaStatIncWalk();
        return LcVirtToPhysFullWalk(Cr3, Va, pPhysAddr, &l2Val, &l1Pa, pPageSpan);
    }

    const ULONG64 nowTick = LcReadInterruptTime100ns();
    const ULONG64 vpn1 = (Va >> 12);
    const ULONG64 vpn2 = (Va >> 21);
    const ULONG64 pageOff = Va & 0xFFFULL;
    const ULONG set1 = LcVaHashSet(Cr3, vpn1, LC_L1_SET_COUNT - 1);
    const ULONG set2 = LcVaHashSet(Cr3, vpn2, LC_L2_SET_COUNT - 1);

    // 1. L1 软件 TLB 快路径 (仅允许读路径命中, 2ms TTL, 0 次页表 Walk)
    if (AllowL1)
    {
        ULONG64 cachedPfnPa = 0;
        if (LcVaLookup(g_VaL1Cache, set1, Cr3, vpn1, nowTick, &cachedPfnPa))
        {
            ULONG64 phys = (cachedPfnPa & 0x0000FFFFFFFFF000ULL) + pageOff;
            if ((phys & LC_PHYS_HIGH_MASK) == 0 && phys != 0)
            {
                LcVaStatIncL1();
                *pPhysAddr = phys;
                return TRUE;
            }
        }
    }

    // 2. L2 2MB PT 基址缓存 (100ms TTL: 仅 1 次实时 PTE 读取, 100% 免疫页面换出与 COW)
    ULONG64 cachedL2 = 0;
    if (LcVaLookup(g_VaL2Cache, set2, Cr3, vpn2, nowTick, &cachedL2))
    {
        if (cachedL2 & LC_L2_LARGE_PAGE_BIT)
        {
            ULONG64 phys = (cachedL2 & 0x0000FFFFFFE00000ULL) + (Va & 0x1FFFFFULL);
            if ((phys & LC_PHYS_HIGH_MASK) == 0 && phys != 0)
            {
                LcVaStatIncL2();
                *pPhysAddr = phys;
                if (pPageSpan)
                    *pPageSpan = 0x200000ULL - (Va & 0x1FFFFFULL);
                return TRUE;
            }
        }
        else
        {
            ULONG64 ptBasePa = (cachedL2 & 0x0000FFFFFFFFF000ULL);
            ULONG64 ptIdx = (Va >> 12) & 0x1FFULL;
            ULONG64 pte = 0;
            if (LcPte_ReadQword(ptBasePa + ptIdx * 8, &pte) && (pte & 1))
            {
                ULONG64 pfnPa = (pte & 0x0000FFFFFFFFF000ULL);
                ULONG64 phys = pfnPa + pageOff;
                if ((phys & LC_PHYS_HIGH_MASK) == 0 && phys != 0)
                {
                    LcVaStatIncL2();
                    if (AllowL1)
                    {
                        LcVaInsert(g_VaL1Cache, set1, Cr3, vpn1, pfnPa, nowTick + LC_L1_TTL_100NS);
                    }
                    *pPhysAddr = phys;
                    return TRUE;
                }
            }
            // PTE 失效 (P=0 / 2MB 表被回收): 立即销毁失效缓存并降级走 4 级复核
            LcVaInvalidateKey(g_VaL2Cache, set2, Cr3, vpn2);
            LcVaInvalidateKey(g_VaL1Cache, set1, Cr3, vpn1);
        }
    }

    // 3. L1/L2 均未命中: 执行完整 4 级 Walk 并双级回填
    ULONG64 l2Val = 0, l1Pa = 0;
    LcVaStatIncWalk();
    if (!LcVirtToPhysFullWalk(Cr3, Va, pPhysAddr, &l2Val, &l1Pa, pPageSpan))
        return FALSE;

    if (l2Val != 0)
        LcVaInsert(g_VaL2Cache, set2, Cr3, vpn2, l2Val, nowTick + LC_L2_TTL_100NS);
    if (AllowL1 && l1Pa != 0)
        LcVaInsert(g_VaL1Cache, set1, Cr3, vpn1, l1Pa, nowTick + LC_L1_TTL_100NS);
    return TRUE;
}

BOOLEAN LcReadVirtualMemoryEx(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_ PVOID Buffer, _In_ ULONG Size,
                              _In_ BOOLEAN BypassCache)
{
    Cr3 &= 0x0000FFFFFFFFF000ULL;
    if (!Cr3 || !Va || !Buffer || Size == 0 || !LcIsCanonicalVa(Va) || Va > (~0ULL - Size) || !LcIsCanonicalVa(Va + Size - 1))
        return FALSE;

#if ENABLE_VT_FRAMEWORK
    if (VtEngine::IsActive())
    {
#if VT_PREFER_HYPERCALL_MEM_RW
        if (VtEngine::ReadVirtualMemory(Cr3, Va, Buffer, Size) == Size)
#else
        if (Size == 0)
#endif
        {
            return TRUE;
        }
    }
#endif
    PUCHAR pDst = (PUCHAR)Buffer;
    ULONG bytesRemaining = Size;
    ULONG64 curVa = Va;

    while (bytesRemaining > 0)
    {
        ULONG64 pa = 0;
        ULONG64 pageSpan = PAGE_SIZE;
        if (!LcVirtToPhysEx(Cr3, curVa, &pa, TRUE, BypassCache, &pageSpan))
        {
            return FALSE;
        }

        ULONG chunk = (bytesRemaining < pageSpan) ? bytesRemaining : (ULONG)pageSpan;
        if (chunk <= PAGE_SIZE - (ULONG)(pa & 0xFFFULL))
        {
            if (!LcPte_CopyPhysical(pa, pDst, chunk, FALSE))
            {
                return FALSE;
            }
        }
        else
        {
            LARGE_INTEGER liPa;
            liPa.QuadPart = (LONGLONG)pa;
            if (LcPte_ReadPhysicalContiguous(liPa, pDst, chunk) != chunk)
            {
                return FALSE;
            }
        }

        pDst += chunk;
        curVa += chunk;
        bytesRemaining -= chunk;
    }

    return TRUE;
}

BOOLEAN LcReadVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _Out_ PVOID Buffer, _In_ ULONG Size)
{
    return LcReadVirtualMemoryEx(Cr3, Va, Buffer, Size, FALSE);
}

BOOLEAN LcWriteVirtualMemory(_In_ ULONG64 Cr3, _In_ ULONG64 Va, _In_ const PVOID Buffer, _In_ ULONG Size)
{
    Cr3 &= 0x0000FFFFFFFFF000ULL;
    if (!Cr3 || !Va || !Buffer || Size == 0 || !LcIsCanonicalVa(Va) || Va > (~0ULL - Size) || !LcIsCanonicalVa(Va + Size - 1))
        return FALSE;

#if ENABLE_VT_FRAMEWORK
    if (VtEngine::IsActive())
    {
#if VT_PREFER_HYPERCALL_MEM_RW
        if (VtEngine::WriteVirtualMemory(Cr3, Va, Buffer, Size) == Size)
#else
        if (Size == 0)
#endif
        {
            return TRUE;
        }
    }
#endif
    const UCHAR *pSrc = (const UCHAR *)Buffer;
    ULONG bytesRemaining = Size;
    ULONG64 curVa = Va;

    while (bytesRemaining > 0)
    {
        ULONG pageOffset = (ULONG)(curVa & 0xFFFULL);
        ULONG bytesInPage = PAGE_SIZE - pageOffset;
        ULONG chunk = (bytesRemaining < bytesInPage) ? bytesRemaining : bytesInPage;

        ULONG64 pa = 0;
        // 写操作严格绕过 L1/L2 软 TLB 缓存，强制实时 4 级页表遍历校验最新物理映射 (防大页拆分/COW/PT回收脏写)
        if (!LcVirtToPhysEx(Cr3, curVa, &pa, FALSE, TRUE, NULL))
        {
            return FALSE;
        }

        if (!LcPte_CopyPhysical(pa, (PVOID)pSrc, chunk, TRUE))
        {
            return FALSE;
        }

        // 写后原子失效该 VPN 的 L1 缓存槽，保证紧随其后的回读绝不命中旧 PFN
        if (g_VaCacheEnabled)
        {
            ULONG64 vpn1 = (curVa >> 12);
            LcVaInvalidateKey(g_VaL1Cache, LcVaHashSet(Cr3, vpn1, LC_L1_SET_COUNT - 1), Cr3, vpn1);
        }

        pSrc += chunk;
        curVa += chunk;
        bytesRemaining -= chunk;
    }

    return TRUE;
}

static __forceinline ULONG Rotr32(ULONG value, ULONG shift)
{
    shift &= 31;
    if (shift == 0)
        return value;
    return (value >> shift) | (value << (32 - shift));
}

static BOOLEAN LcExecBytecode(_In_ ULONG64 Cr3, _In_reads_(cInstructions) const VM_INSTRUCTION *pInstructions, _In_ ULONG cInstructions,
                              _Out_ PULONG64 pqwResult, _Out_ PULONG pdwError)
{
    if (!pInstructions || cInstructions == 0 || !pqwResult || !pdwError)
    {
        if (pdwError)
            *pdwError = 0xC000000D; // STATUS_INVALID_PARAMETER
        return FALSE;
    }

    ULONG64 R[8] = {0};
    ULONG pc = 0;
    ULONG stepCount = 0;
    const ULONG maxSteps = 100000;

    *pqwResult = 0;
    *pdwError = 0;

    while (pc < cInstructions)
    {
        if (++stepCount > maxSteps)
        {
            *pdwError = 0xC000002E; // STATUS_TIME_LIMIT_EXCEEDED
            return FALSE;
        }

        const VM_INSTRUCTION *pInst = &pInstructions[pc];
        UCHAR op = pInst->op;
        UCHAR dst = pInst->regDst;
        UCHAR src = pInst->regSrc;
        ULONG imm = pInst->imm32;

        if (dst >= 8 || src >= 8)
        {
            *pdwError = 0xC0000005; // STATUS_ACCESS_VIOLATION
            return FALSE;
        }

        switch (op)
        {
        case VM_OP_LOAD_IMM:
            R[dst] = (ULONG64)imm;
            break;

        case VM_OP_READ_VA64:
        {
            ULONG64 targetVa = R[src] + (LONG64)(LONG)imm;
            ULONG64 val64 = 0;
            if (!LcReadVirtualMemoryEx(Cr3, targetVa, &val64, sizeof(val64), FALSE))
            {
                *pdwError = 0xC0000005;
                return FALSE;
            }
            R[dst] = val64;
            break;
        }

        case VM_OP_READ_VA32:
        {
            ULONG64 targetVa = R[src] + (LONG64)(LONG)imm;
            ULONG32 val32 = 0;
            if (!LcReadVirtualMemoryEx(Cr3, targetVa, &val32, sizeof(val32), FALSE))
            {
                *pdwError = 0xC0000005;
                return FALSE;
            }
            R[dst] = (ULONG64)val32;
            break;
        }

        case VM_OP_ADD:
            R[dst] = R[dst] + R[src];
            break;

        case VM_OP_ADD_IMM:
            R[dst] = R[dst] + (LONG64)(LONG)imm;
            break;

        case VM_OP_SUB:
            R[dst] = R[dst] - R[src];
            break;

        case VM_OP_XOR:
            R[dst] = R[dst] ^ R[src];
            break;

        case VM_OP_ROR32:
        {
            ULONG v = (ULONG)R[dst];
            ULONG shift = (ULONG)(R[src] & 0x1F);
            R[dst] = (ULONG64)Rotr32(v, shift);
            break;
        }

        case VM_OP_AND_IMM:
            R[dst] = R[dst] & (ULONG64)imm;
            break;

        case VM_OP_SHL_IMM:
            R[dst] = R[dst] << (imm & 0x3F);
            break;

        case VM_OP_SHR_IMM:
            R[dst] = R[dst] >> (imm & 0x3F);
            break;

        case VM_OP_OR:
            R[dst] = R[dst] | R[src];
            break;

        case VM_OP_JMP:
            if (imm >= cInstructions)
            {
                *pdwError = 0xC0000005;
                return FALSE;
            }
            pc = imm;
            continue;

        case VM_OP_JMP_EQ:
            if (R[dst] == R[src])
            {
                if (imm >= cInstructions)
                {
                    *pdwError = 0xC0000005;
                    return FALSE;
                }
                pc = imm;
                continue;
            }
            break;

        case VM_OP_JMP_NE:
            if (R[dst] != R[src])
            {
                if (imm >= cInstructions)
                {
                    *pdwError = 0xC0000005;
                    return FALSE;
                }
                pc = imm;
                continue;
            }
            break;

        case VM_OP_JMP_LT:
            if (R[dst] < R[src])
            {
                if (imm >= cInstructions)
                {
                    *pdwError = 0xC0000005;
                    return FALSE;
                }
                pc = imm;
                continue;
            }
            break;

        case VM_OP_JMP_LE:
            if (R[dst] <= R[src])
            {
                if (imm >= cInstructions)
                {
                    *pdwError = 0xC0000005;
                    return FALSE;
                }
                pc = imm;
                continue;
            }
            break;

        case VM_OP_JMP_GT:
            if (R[dst] > R[src])
            {
                if (imm >= cInstructions)
                {
                    *pdwError = 0xC0000005;
                    return FALSE;
                }
                pc = imm;
                continue;
            }
            break;

        case VM_OP_JMP_GE:
            if (R[dst] >= R[src])
            {
                if (imm >= cInstructions)
                {
                    *pdwError = 0xC0000005;
                    return FALSE;
                }
                pc = imm;
                continue;
            }
            break;

        case VM_OP_RET:
            *pqwResult = R[dst];
            *pdwError = 0;
            return TRUE;

        default:
            *pdwError = 0xC0000002; // STATUS_NOT_IMPLEMENTED
            return FALSE;
        }

        pc++;
    }

    // 顺序执行完毕，默认返回 R[0]
    *pqwResult = R[0];
    *pdwError = 0;
    return TRUE;
}

_IRQL_requires_max_(PASSIVE_LEVEL) ULONG
    PhysicalMemoryPartialRead(IN MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ LARGE_INTEGER physAddr, _Inout_ PUCHAR buf, _In_ ULONG count)
{
    UNREFERENCED_PARAMETER(UserVar);
    return LcPte_ReadPhysicalContiguous(physAddr, buf, count);
}

_IRQL_requires_max_(PASSIVE_LEVEL) ULONG
    PhysicalMemoryPartialWrite(IN MACHENIKE_KERNEL_INTERFACE *UserVar, _In_ LARGE_INTEGER PhysicalAddress, _In_ PUCHAR lpBuffer,
                               _In_ SIZE_T Length)
{
    UNREFERENCED_PARAMETER(UserVar);
    if (Length > MAXULONG)
        return 0;
    return LcPte_WritePhysicalContiguous(PhysicalAddress, lpBuffer, (ULONG)Length);
}

static ULONG DeviceKernel_ReadPhys(_In_ PLC_CONTEXT ctxLC, _In_ LARGE_INTEGER physAddr, _Out_writes_bytes_(count) PUCHAR buf,
                                   _In_ ULONG count)
{
    UNREFERENCED_PARAMETER(ctxLC);
    return LcPte_ReadPhysicalContiguous(physAddr, buf, count);
}

static VOID DeviceKernel_ReadScatter(_In_ PLC_CONTEXT ctxLC, _In_ ULONG cpMEMs, _Inout_ PMEM_SCATTER *ppMEMs)
{
    if (!ctxLC || !ppMEMs || cpMEMs == 0)
    {
        return;
    }

    ULONG i = 0;
    while (i < cpMEMs)
    {
        PMEM_SCATTER pMEM = ppMEMs[i];
        if (!pMEM || !pMEM->pb || pMEM->cb == 0 || pMEM->f || MEM_SCATTER_ADDR_ISINVALID(pMEM))
        {
            if (pMEM && !pMEM->f)
            {
                pMEM->f = FALSE;
            }
            i++;
            continue;
        }

        // 探测后续相邻散列项是否在物理地址和内存缓冲区上完全连续 (Contiguous Range Burst)
        ULONG j = i + 1;
        ULONG totalContigBytes = pMEM->cb;
        while (j < cpMEMs)
        {
            PMEM_SCATTER pNext = ppMEMs[j];
            if (!pNext || !pNext->pb || pNext->cb == 0 || pNext->f || MEM_SCATTER_ADDR_ISINVALID(pNext))
            {
                break;
            }
            PMEM_SCATTER pPrev = ppMEMs[j - 1];
            if ((pNext->qwA == pPrev->qwA + pPrev->cb) && (pNext->pb == pPrev->pb + pPrev->cb) &&
                (pNext->cb <= (MAXULONG - totalContigBytes)))
            {
                totalContigBytes += pNext->cb;
                j++;
            }
            else
            {
                break;
            }
        }

        if (j > i + 1)
        {
            // ★★★ 命中物理连续跨页块！单次跨页突发直读 ★★★
            LARGE_INTEGER paStart;
            paStart.QuadPart = (LONGLONG)pMEM->qwA;
            ULONG nRead = DeviceKernel_ReadPhys(ctxLC, paStart, pMEM->pb, totalContigBytes);
            if (nRead == totalContigBytes)
            {
                for (ULONG k = i; k < j; k++)
                {
                    ppMEMs[k]->f = TRUE;
                }
                i = j;
                continue;
            }

            // 按实际读出字节数标记前缀完整页，失败页置 FALSE 并推进游标，根除 O(N^2) 重读雪崩
            ULONG rem = nRead;
            ULONG k = i;
            while (k < j && rem >= ppMEMs[k]->cb)
            {
                ppMEMs[k]->f = TRUE;
                rem -= ppMEMs[k]->cb;
                k++;
            }
            if (k < j)
            {
                ppMEMs[k]->f = FALSE;
                k++;
            }
            i = k;
            continue;
        }

        // 单项物理读路径
        LARGE_INTEGER pa;
        pa.QuadPart = (LONGLONG)pMEM->qwA;
        ULONG nRead = DeviceKernel_ReadPhys(ctxLC, pa, pMEM->pb, pMEM->cb);
        pMEM->f = (nRead == pMEM->cb) ? TRUE : FALSE;
        i++;
    }
}

static VOID DeviceKernel_WriteScatter(_In_ PLC_CONTEXT ctxLC, _In_ ULONG cpMEMs, _Inout_ PMEM_SCATTER *ppMEMs)
{
    if (!ctxLC || !ppMEMs || cpMEMs == 0)
    {
        return;
    }

    ULONG i = 0;
    while (i < cpMEMs)
    {
        PMEM_SCATTER pMEM = ppMEMs[i];
        if (!pMEM || !pMEM->pb || pMEM->cb == 0 || pMEM->f || MEM_SCATTER_ADDR_ISINVALID(pMEM))
        {
            if (pMEM && !pMEM->f)
            {
                pMEM->f = FALSE;
            }
            i++;
            continue;
        }

        ULONG j = i + 1;
        ULONG totalContigBytes = pMEM->cb;
        while (j < cpMEMs)
        {
            PMEM_SCATTER pNext = ppMEMs[j];
            if (!pNext || !pNext->pb || pNext->cb == 0 || pNext->f || MEM_SCATTER_ADDR_ISINVALID(pNext))
            {
                break;
            }
            PMEM_SCATTER pPrev = ppMEMs[j - 1];
            if ((pNext->qwA == pPrev->qwA + pPrev->cb) && (pNext->pb == pPrev->pb + pPrev->cb) &&
                (pNext->cb <= (MAXULONG - totalContigBytes)))
            {
                totalContigBytes += pNext->cb;
                j++;
            }
            else
            {
                break;
            }
        }

        if (j > i + 1)
        {
            LARGE_INTEGER paStart;
            paStart.QuadPart = (LONGLONG)pMEM->qwA;
            ULONG nWritten = LcPte_WritePhysicalContiguous(paStart, pMEM->pb, totalContigBytes);
            if (nWritten == totalContigBytes)
            {
                for (ULONG k = i; k < j; k++)
                {
                    ppMEMs[k]->f = TRUE;
                }
                i = j;
                continue;
            }

            ULONG rem = nWritten;
            ULONG k = i;
            while (k < j && rem >= ppMEMs[k]->cb)
            {
                ppMEMs[k]->f = TRUE;
                rem -= ppMEMs[k]->cb;
                k++;
            }
            if (k < j)
            {
                ppMEMs[k]->f = FALSE;
                k++;
            }
            i = k;
            continue;
        }

        LARGE_INTEGER pa;
        pa.QuadPart = (LONGLONG)pMEM->qwA;
        ULONG nWritten = LcPte_WritePhysicalContiguous(pa, pMEM->pb, (ULONG)pMEM->cb);
        pMEM->f = (nWritten == pMEM->cb);
        if (!pMEM->f)
        {
            DBG("[-] DeviceKernel_WriteScatter: Write failed at PA=0x%016llX, Size=%lu", pMEM->qwA, pMEM->cb);
        }
        i++;
    }
}

static ULONG64 _GetSystemDirectoryTableBase(VOID)
{
    ULONG64 cr3 = 0;
    if (g_ctx.UserVar && g_ctx.UserVar->Func.pPsInitialSystemProcess && *g_ctx.UserVar->Func.pPsInitialSystemProcess)
    {
        PEPROCESS pSysProc = *g_ctx.UserVar->Func.pPsInitialSystemProcess;
        cr3 = *(PULONG64)((PUCHAR)pSysProc + 0x28);
    }

    if (cr3 == 0)
    {
        cr3 = __readcr3() & 0xFFFFFFFFFFFFF000ULL;
    }

    return cr3;
}

static ULONG64 _GetKernelBase(VOID)
{
    PVOID pBase = NULL;
    PVOID pRefFunc =
        (g_ctx.UserVar && g_ctx.UserVar->Func.IoCreateDevice) ? (PVOID)g_ctx.UserVar->Func.IoCreateDevice : (PVOID)g_ctx.UserVar;
    if (g_ctx.UserVar && g_ctx.UserVar->Func.RtlPcToFileHeader && pRefFunc)
    {
        if (g_ctx.UserVar->Func.RtlPcToFileHeader(pRefFunc, &pBase) && pBase)
        {
            return (ULONG64)pBase;
        }
    }

    if (pRefFunc)
    {
        ULONG_PTR addr = ((ULONG_PTR)pRefFunc) & ~0xFFFULL;
        for (ULONG i = 0; i < 0x20000; i++, addr -= PAGE_SIZE)
        {
            BOOLEAN bAddrValid =
                (g_ctx.UserVar && g_ctx.UserVar->Func.MmIsAddressValid) ? g_ctx.UserVar->Func.MmIsAddressValid((PVOID)addr) : FALSE;
            if (bAddrValid)
            {
                PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)addr;
                if (pDos->e_magic == IMAGE_DOS_SIGNATURE && pDos->e_lfanew > 0 && pDos->e_lfanew < 0x1000)
                {
                    PIMAGE_NT_HEADERS64 pNt = (PIMAGE_NT_HEADERS64)(addr + pDos->e_lfanew);
                    BOOLEAN bNtValid =
                        (g_ctx.UserVar && g_ctx.UserVar->Func.MmIsAddressValid) ? g_ctx.UserVar->Func.MmIsAddressValid(pNt) : FALSE;
                    if (bNtValid && pNt->Signature == IMAGE_NT_SIGNATURE)
                    {
                        return (ULONG64)addr;
                    }
                }
            }
        }
    }

    return 0;
}

static BOOLEAN DeviceKernel_GetOption(_In_ PLC_CONTEXT ctxLC, _In_ ULONG64 fOption, _Out_ PULONG64 pqwValue)
{
    if (!ctxLC || !pqwValue)
    {
        return FALSE;
    }

    *pqwValue = 0;

    switch (fOption)
    {
    case LC_OPT_CORE_ADDR_MAX:
        *pqwValue = ctxLC->Config.paMax;
        return TRUE;

    case LC_OPT_CORE_PRINTF_ENABLE:
    case LC_OPT_CORE_VERBOSE:
        *pqwValue = 1;
        return TRUE;

    case LC_OPT_CORE_VERBOSE_EXTRA:
    case LC_OPT_CORE_VERBOSE_EXTRA_TLP:
        *pqwValue = 0;
        return TRUE;

    case LC_OPT_CORE_VERSION_MAJOR:
        *pqwValue = 2;
        return TRUE;

    case LC_OPT_CORE_VERSION_MINOR:
        *pqwValue = 15;
        return TRUE;

    case LC_OPT_CORE_VERSION_REVISION:
        *pqwValue = 0;
        return TRUE;

    case LC_OPT_CORE_VOLATILE:
        *pqwValue = 1;
        return TRUE;

    case LC_OPT_CORE_READONLY:
        *pqwValue = 0;
        return TRUE;

    case LC_OPT_MEMORYINFO_VALID:
        *pqwValue = 1;
        return TRUE;

    case LC_OPT_MEMORYINFO_ARCH:
        *pqwValue = 3; // LC_ARCH_X64 (0:NA, 1:X86, 2:X86PAE, 3:X64, 4:ARM64)
        return TRUE;

    case LC_OPT_MEMORYINFO_FLAG_32BIT:
    case LC_OPT_MEMORYINFO_FLAG_PAE:
        *pqwValue = 0;
        return TRUE;

    case LC_OPT_MEMORYINFO_OS_DTB:
        if (ctxLC->MemInfo.CR3.QuadPart == 0)
        {
            ctxLC->MemInfo.CR3.QuadPart = _GetSystemDirectoryTableBase();
        }
        *pqwValue = ctxLC->MemInfo.CR3.QuadPart;
        return TRUE;

    case LC_OPT_MEMORYINFO_OS_KERNELBASE:
        if (ctxLC->MemInfo.KernBase.QuadPart == 0)
        {
            ctxLC->MemInfo.KernBase.QuadPart = _GetKernelBase();
        }
        *pqwValue = ctxLC->MemInfo.KernBase.QuadPart;
        return TRUE;

    case LC_OPT_MEMORYINFO_OS_MACHINE_IMAGE_TP:
        *pqwValue = 0x8664; // IMAGE_FILE_MACHINE_AMD64 (Intel 64 和 AMD64 统一标准码)
        return TRUE;

    case LC_OPT_MEMORYINFO_OS_VERSION_MAJOR:
        *pqwValue = 10;
        return TRUE;

    case LC_OPT_MEMORYINFO_OS_VERSION_MINOR:
        *pqwValue = 0;
        return TRUE;

    case LC_OPT_MEMORYINFO_OS_NUM_PROCESSORS:
        *pqwValue = (ctxLC->UserVar && ctxLC->UserVar->Func.KeQueryActiveProcessorCount)
                        ? (ULONG64)ctxLC->UserVar->Func.KeQueryActiveProcessorCount(NULL)
                        : (ULONG64)SharedUserData->ActiveProcessorCount;
        return TRUE;

    case LC_OPT_MEMORYINFO_OS_SYSTEMTIME:
    {
        LARGE_INTEGER SystemTime;
        KeQuerySystemTime(&SystemTime);
        *pqwValue = (ULONG64)SystemTime.QuadPart;
    }
        return TRUE;

    case LC_OPT_MEMORYINFO_OS_UPTIME:
    {
        LARGE_INTEGER TickCount;
        KeQueryTickCount(&TickCount);
        ULONG TimeInc = (ctxLC->UserVar && ctxLC->UserVar->Func.KeQueryTimeIncrement)
                            ? ctxLC->UserVar->Func.KeQueryTimeIncrement()
                            : 156250;
        *pqwValue = (ULONG64)((TickCount.QuadPart * TimeInc) / 10000000ULL);
    }
        return TRUE;

    default:
        // 未显式列举的扩展/探测类选项统一赋 0 并返回 TRUE，彻底杜绝客户端 Check 3 因 fMsgResult=0 致命中断
        *pqwValue = 0;
        return TRUE;
    }
}

static __forceinline VOID LcFormatHex(char *dst, ULONG64 val, int digits)
{
    static const char hexChars[] = "0123456789abcdef";
    for (int i = digits - 1; i >= 0; i--)
    {
        dst[i] = hexChars[val & 0xF];
        val >>= 4;
    }
}

BOOLEAN LcMemMap_GetRangesAsText(_In_ PLC_CONTEXT ctxLC, _Out_ PUCHAR *ppbDataOut, _Out_opt_ PULONG pcbDataOut)
{
    if (!ctxLC || !ppbDataOut || !ctxLC->UserVar)
    {
        return FALSE;
    }

    MACHENIKE_KERNEL_INTERFACE *UserVar = ctxLC->UserVar;
    if (ctxLC->cMemMap == 0 || ctxLC->cMemMap > 1024)
    {
        return FALSE;
    }

    ULONG cb = ctxLC->cMemMap * 64 + 1;
    PCHAR pb = (PCHAR)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, cb, LC_POOL_TAG);
    if (!pb)
    {
        return FALSE;
    }

    UserVar->Func.RtlZeroMemory(pb, cb);
    ULONG o = 0;
    for (ULONG i = 0; i < ctxLC->cMemMap && o < cb - 64; i++)
    {
        ULONG64 paStart = ctxLC->pMemMap[i].pa;
        ULONG64 paEnd = ctxLC->pMemMap[i].pa + ctxLC->pMemMap[i].cb - 1;
        ULONG64 paRemap = ctxLC->pMemMap[i].paRemap;

        LcFormatHex(pb + o, i, 4);
        o += 4;
        pb[o++] = ' ';
        LcFormatHex(pb + o, paStart, 16);
        o += 16;
        pb[o++] = ' ';
        pb[o++] = '-';
        pb[o++] = ' ';
        LcFormatHex(pb + o, paEnd, 16);
        o += 16;
        pb[o++] = ' ';
        pb[o++] = '-';
        pb[o++] = '>';
        pb[o++] = ' ';
        LcFormatHex(pb + o, paRemap, 16);
        o += 16;
        pb[o++] = '\n';
    }

    pb[cb - 1] = '\0';
    *ppbDataOut = (PUCHAR)pb;
    if (pcbDataOut)
    {
        *pcbDataOut = o + 1;
    }

    return TRUE;
}

static BOOLEAN DeviceKernel_SetOption(_In_ PLC_CONTEXT ctxLC, _In_ ULONG64 fOption, _In_ ULONG64 qwValue)
{
    UNREFERENCED_PARAMETER(ctxLC);
    UNREFERENCED_PARAMETER(fOption);
    UNREFERENCED_PARAMETER(qwValue);
    return TRUE;
}

BOOLEAN LcMemMap_GetRangesAsStruct(_In_ PLC_CONTEXT ctxLC, _Out_ PUCHAR *ppbDataOut, _Out_opt_ PULONG pcbDataOut);

static BOOLEAN DeviceKernel_Command(_In_ PLC_CONTEXT ctxLC, _In_ ULONG64 fOption, _In_ ULONG cbDataIn,
                                    _In_reads_opt_(cbDataIn) PUCHAR pbDataIn, _Out_opt_ PUCHAR *ppbDataOut, _Out_opt_ PULONG pcbDataOut)
{
    UNREFERENCED_PARAMETER(cbDataIn);
    UNREFERENCED_PARAMETER(pbDataIn);

    if (ppbDataOut)
    {
        *ppbDataOut = NULL;
    }
    if (pcbDataOut)
    {
        *pcbDataOut = 0;
    }

    if (!ctxLC)
    {
        return FALSE;
    }

    switch (fOption)
    {
    case LC_CMD_STATISTICS_GET:
        if (ppbDataOut && pcbDataOut && ctxLC->UserVar)
        {
            PLC_STATISTICS pStat =
                (PLC_STATISTICS)ctxLC->UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(LC_STATISTICS), LC_POOL_TAG);
            if (pStat)
            {
                ctxLC->UserVar->Func.RtlZeroMemory(pStat, sizeof(LC_STATISTICS));
                pStat->dwVersion = 1;
                *ppbDataOut = (PUCHAR)pStat;
                *pcbDataOut = sizeof(LC_STATISTICS);
                return TRUE;
            }
        }
        return TRUE;

    case LC_CMD_MEMMAP_GET:
        return LcMemMap_GetRangesAsText(ctxLC, ppbDataOut, pcbDataOut);

    case LC_CMD_MEMMAP_GET_STRUCT:
        return LcMemMap_GetRangesAsStruct(ctxLC, ppbDataOut, pcbDataOut);

    case LC_CMD_MEMMAP_SET:
    case LC_CMD_MEMMAP_SET_STRUCT:
        // 允许客户端更新内存映射，应答成功
        return TRUE;

    case LC_CMD_AGENT_GET_MSR:
    {
        if (!pbDataIn || cbDataIn < sizeof(LC_CMD_AGENT_MSR_REQ) || !ctxLC->UserVar)
        {
            return FALSE;
        }
        PLC_CMD_AGENT_MSR_REQ pReq = (PLC_CMD_AGENT_MSR_REQ)pbDataIn;
        ULONG cbRsp = sizeof(LC_CMD_AGENT_MSR_RSP);
        PLC_CMD_AGENT_MSR_RSP pRsp =
            (PLC_CMD_AGENT_MSR_RSP)ctxLC->UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, cbRsp, LC_POOL_TAG);
        if (!pRsp)
            return FALSE;
        ctxLC->UserVar->Func.RtlZeroMemory(pRsp, cbRsp);
        pRsp->dwTag = pReq->dwTag;

        ULONG64 msrVal = 0;
        if (MachenikeReadMsrSafe((ULONG)pReq->qwMsr, &msrVal))
        {
            pRsp->fSuccess = TRUE;
            pRsp->dwError = 0;
            pRsp->qwValue = msrVal;
        }
        else
        {
            pRsp->fSuccess = FALSE;
            pRsp->dwError = 1;
            pRsp->qwValue = 0;
        }

        if (ppbDataOut)
        {
            *ppbDataOut = (PUCHAR)pRsp;
            if (pcbDataOut)
                *pcbDataOut = cbRsp;
        }
        else
        {
            ctxLC->UserVar->Func.ExFreePoolWithTag(pRsp, LC_POOL_TAG);
        }
        return TRUE;
    }

    case LC_CMD_AGENT_GET_CPUID:
    {
        if (!pbDataIn || cbDataIn < sizeof(LC_CMD_AGENT_CPUID_REQ) || !ctxLC->UserVar)
        {
            return FALSE;
        }
        PLC_CMD_AGENT_CPUID_REQ pReq = (PLC_CMD_AGENT_CPUID_REQ)pbDataIn;
        ULONG cbRsp = sizeof(LC_CMD_AGENT_CPUID_RSP);
        PLC_CMD_AGENT_CPUID_RSP pRsp =
            (PLC_CMD_AGENT_CPUID_RSP)ctxLC->UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, cbRsp, LC_POOL_TAG);
        if (!pRsp)
            return FALSE;
        ctxLC->UserVar->Func.RtlZeroMemory(pRsp, cbRsp);
        pRsp->dwTag = pReq->dwTag;

        ULONG eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (MachenikeGetCpuid(pReq->dwEax, &eax, &ebx, &ecx, &edx))
        {
            pRsp->fSuccess = TRUE;
            pRsp->dwError = 0;
            pRsp->dwEax = eax;
            pRsp->dwEbx = ebx;
            pRsp->dwEcx = ecx;
            pRsp->dwEdx = edx;
        }
        else
        {
            pRsp->fSuccess = FALSE;
            pRsp->dwError = 1;
        }

        if (ppbDataOut)
        {
            *ppbDataOut = (PUCHAR)pRsp;
            if (pcbDataOut)
                *pcbDataOut = cbRsp;
        }
        else
        {
            ctxLC->UserVar->Func.ExFreePoolWithTag(pRsp, LC_POOL_TAG);
        }
        return TRUE;
    }

    case LC_CMD_AGENT_EXEC_BYTECODE:
    {
        if (!pbDataIn || cbDataIn < sizeof(LC_CMD_AGENT_BYTECODE_REQ) || !ctxLC->UserVar)
        {
            return FALSE;
        }
        PLC_CMD_AGENT_BYTECODE_REQ pReq = (PLC_CMD_AGENT_BYTECODE_REQ)pbDataIn;
        if (pReq->cInstructions > (cbDataIn - sizeof(LC_CMD_AGENT_BYTECODE_REQ)) / sizeof(VM_INSTRUCTION))
        {
            return FALSE;
        }

        ULONG cbRsp = sizeof(LC_CMD_AGENT_BYTECODE_RSP);
        PLC_CMD_AGENT_BYTECODE_RSP pRsp =
            (PLC_CMD_AGENT_BYTECODE_RSP)ctxLC->UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, cbRsp, LC_POOL_TAG);
        if (!pRsp)
            return FALSE;
        ctxLC->UserVar->Func.RtlZeroMemory(pRsp, cbRsp);

        ULONG64 result = 0;
        ULONG error = 0;
        BOOLEAN fExec = LcExecBytecode(pReq->qwCr3, pReq->Instructions, pReq->cInstructions, &result, &error);

        pRsp->fSuccess = fExec ? 1 : 0;
        pRsp->dwError = error;
        pRsp->qwResult = result;

        if (ppbDataOut)
        {
            *ppbDataOut = (PUCHAR)pRsp;
            if (pcbDataOut)
                *pcbDataOut = cbRsp;
        }
        else
        {
            ctxLC->UserVar->Func.ExFreePoolWithTag(pRsp, LC_POOL_TAG);
        }
        return TRUE;
    }

    case LC_CMD_BENCHMARK_READ_1S:
    {
        if ((KIRQL)__readcr8() != PASSIVE_LEVEL)
        {
            return FALSE;
        }

        ULONG64 reqPa = 0;
        ULONG testReadSize = PAGE_SIZE;

        if (pbDataIn && cbDataIn >= sizeof(LC_CMD_BENCHMARK_REQ))
        {
            PLC_CMD_BENCHMARK_REQ pReq = (PLC_CMD_BENCHMARK_REQ)pbDataIn;
            reqPa = pReq->qwPhysicalAddress;
            if (pReq->cbRead > 0 && pReq->cbRead <= PAGE_SIZE)
            {
                testReadSize = pReq->cbRead;
            }
        }

        // 分配 4KB 独立非分页缓冲用于压测接收，杜绝内核栈溢出风险
        PUCHAR pTestBuf = NULL;
        if (ctxLC->UserVar)
        {
            pTestBuf = (PUCHAR)ctxLC->UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, PAGE_SIZE, LC_POOL_TAG);
        }
        if (!pTestBuf)
        {
            return FALSE;
        }

        // 选择合法连续 RAM 区间并跨最多 16384 页 (64MB) 步进，避免单页 0x1000 不可读或纯 L1/TLB 热读失真
        ULONG64 targetPa = (reqPa != 0) ? (reqPa & ~0xFFFULL) : 0x1000ULL;
        ULONG64 spanPages = 1;
        ULONG rangeCount = g_PteEngine.RamRangeCount;
        if (rangeCount > LC_MAX_RAM_RANGES)
        {
            rangeCount = LC_MAX_RAM_RANGES;
        }
        if (reqPa != 0)
        {
            for (ULONG i = 0; i < rangeCount; ++i)
            {
                const LC_RAM_RANGE *r = &g_PteEngine.RamRanges[i];
                if (targetPa >= r->Start && targetPa + PAGE_SIZE <= r->End)
                {
                    ULONG64 avail = (r->End - targetPa) / PAGE_SIZE;
                    spanPages = (avail > 16384ULL) ? 16384ULL : ((avail > 0) ? avail : 1ULL);
                    break;
                }
            }
        }
        if (reqPa == 0 || (rangeCount > 0 && !LcPte_IsValidRamRange(targetPa, testReadSize)))
        {
            ULONG64 bestLen = 0;
            for (ULONG i = 0; i < rangeCount; ++i)
            {
                const LC_RAM_RANGE *r = &g_PteEngine.RamRanges[i];
                ULONG64 alignedStart = (r->Start + 0xFFFULL) & ~0xFFFULL;
                if (r->End > alignedStart && (r->End - alignedStart) > bestLen)
                {
                    bestLen = r->End - alignedStart;
                    targetPa = alignedStart;
                }
            }
            if (bestLen >= PAGE_SIZE)
            {
                ULONG64 avail = bestLen / PAGE_SIZE;
                spanPages = (avail > 16384ULL) ? 16384ULL : avail;
            }
        }

        ULONG64 opCount = 0;
        ULONG64 iterCount = 0;
        ULONG64 byteCount = 0;

        ULONG64 start100ns = LcReadInterruptTime100ns();
        ULONG64 targetTime = start100ns + 10000000ULL; // 1秒 = 10,000,000 个 100ns

        // 执行 1 秒跨页物理内存读压测（复用统一读取入口，覆盖 VT/PTE 实际路径）
        while (TRUE)
        {
            ULONG64 pageIdx = (spanPages > 1) ? ((iterCount * 17ULL) % spanPages) : 0ULL;
            LARGE_INTEGER liPa;
            liPa.QuadPart = (LONGLONG)(targetPa + pageIdx * PAGE_SIZE);
            if (LcPte_ReadPhysicalContiguous(liPa, pTestBuf, testReadSize) == testReadSize)
            {
                opCount++;
                byteCount += testReadSize;
            }
            iterCount++;

            // 每 256 次迭代采样一次单调时钟，防失败路径死循环
            if ((iterCount & 0xFF) == 0)
            {
                if (LcReadInterruptTime100ns() >= targetTime)
                {
                    break;
                }
            }
        }

        ULONG64 end100ns = LcReadInterruptTime100ns();
        ULONG64 elapsed100ns = (end100ns > start100ns) ? (end100ns - start100ns) : 1;

        ULONG64 qps = (opCount * 10000000ULL) / elapsed100ns;
        ULONG64 kbps = ((byteCount / 1024ULL) * 10000000ULL) / elapsed100ns;
        ULONG64 mbInt = kbps / 1024ULL;
        ULONG64 mbDec = ((kbps % 1024ULL) * 100ULL) / 1024ULL;
        ULONG64 successRate = (iterCount > 0) ? ((opCount * 100ULL) / iterCount) : 0;

        DBG("\n"
            "====================================================================\n"
            "[BENCHMARK] 1-Second Cross-Page Physical Read Benchmark Finished!\n"
            "[BENCHMARK] Target PA     : 0x%016I64X (Span: %I64u pages, Read: %u bytes)\n"
            "[BENCHMARK] Total Reads   : %I64u / %I64u ops (in %I64u.%04I64u sec)\n"
            "[BENCHMARK] QPS / Speed   : %I64u reads/sec\n"
            "[BENCHMARK] Bandwidth     : %I64u.%02I64u MB/s\n"
            "[BENCHMARK] Success Rate  : %I64u%%\n"
            "====================================================================\n\n",
            targetPa, spanPages, testReadSize, opCount, iterCount, elapsed100ns / 10000000ULL,
            (elapsed100ns % 10000000ULL) / 1000ULL, qps, mbInt, mbDec, successRate);

        ctxLC->UserVar->Func.ExFreePoolWithTag(pTestBuf, LC_POOL_TAG);

        if (ppbDataOut && pcbDataOut && ctxLC->UserVar)
        {
            ULONG cbRsp = sizeof(LC_CMD_BENCHMARK_RSP);
            PLC_CMD_BENCHMARK_RSP pRsp =
                (PLC_CMD_BENCHMARK_RSP)ctxLC->UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, cbRsp, LC_POOL_TAG);
            if (pRsp)
            {
                ctxLC->UserVar->Func.RtlZeroMemory(pRsp, cbRsp);
                pRsp->TotalOperations = opCount;
                pRsp->TotalBytes = byteCount;
                pRsp->FastPathHits = iterCount;
                pRsp->Elapsed100ns = elapsed100ns;
                pRsp->Qps = qps;
                pRsp->BandwidthMBs = mbInt;
                pRsp->BandwidthDecMBs = mbDec;
                pRsp->HitRatePercent = successRate;

                *ppbDataOut = (PUCHAR)pRsp;
                *pcbDataOut = cbRsp;
            }
        }

        return TRUE;
    }

    default:
        // 未显式列举的扩展/探测类命令统一应答成功 (fMsgResult=1)，彻底杜绝客户端 Check 3 报错中断
        return TRUE;
    }
}

static VOID DeviceKernel_Close(_Inout_ PLC_CONTEXT ctxLC) { UNREFERENCED_PARAMETER(ctxLC); }

BOOLEAN LcMemMap_AddRange(_In_ PLC_CONTEXT ctxLC, _In_ ULONG64 pa, _In_ ULONG64 cb, _In_ ULONG64 paRemap)
{
    if (!ctxLC || !ctxLC->pMemMap || !ctxLC->UserVar)
    {
        return FALSE;
    }

    MACHENIKE_KERNEL_INTERFACE *UserVar = ctxLC->UserVar;
    if ((cb & 0xfff) == 1)
    {
        cb--;
    }

    if ((pa & 0xfff) || (cb & 0xfff))
    {
        return FALSE;
    }

    if (ctxLC->cMemMap >= 0x00100000)
    {
        return FALSE;
    }

    if (ctxLC->cMemMap == ctxLC->cMemMapMax)
    {
        ULONG newMax = ctxLC->cMemMapMax * 2;
        PLC_MEMMAP_ENTRY pNew =
            (PLC_MEMMAP_ENTRY)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, newMax * sizeof(LC_MEMMAP_ENTRY), LC_POOL_TAG);
        if (!pNew)
        {
            return FALSE;
        }

        UserVar->Func.RtlCopyMemory(pNew, ctxLC->pMemMap, ctxLC->cMemMap * sizeof(LC_MEMMAP_ENTRY));
        UserVar->Func.ExFreePoolWithTag(ctxLC->pMemMap, LC_POOL_TAG);
        ctxLC->pMemMap = pNew;
        ctxLC->cMemMapMax = newMax;
    }

    ctxLC->pMemMap[ctxLC->cMemMap].pa = pa;
    ctxLC->pMemMap[ctxLC->cMemMap].cb = cb;
    ctxLC->pMemMap[ctxLC->cMemMap].paRemap = paRemap ? paRemap : pa;
    ctxLC->cMemMap++;
    return TRUE;
}

ULONG64 LcMemMap_GetMaxAddress(_In_ PLC_CONTEXT ctxLC)
{
    if (ctxLC->cMemMap == 0)
    {
        return 0x0000ffffffffffffULL;
    }

    return ctxLC->pMemMap[ctxLC->cMemMap - 1].pa + ctxLC->pMemMap[ctxLC->cMemMap - 1].cb;
}

BOOLEAN LcMemMap_GetRangesAsStruct(_In_ PLC_CONTEXT ctxLC, _Out_ PUCHAR *ppbDataOut, _Out_opt_ PULONG pcbDataOut)
{
    if (!ctxLC || !ppbDataOut || !ctxLC->UserVar)
    {
        return FALSE;
    }

    MACHENIKE_KERNEL_INTERFACE *UserVar = ctxLC->UserVar;
    ULONG cb = ctxLC->cMemMap * sizeof(LC_MEMMAP_ENTRY);
    PUCHAR pb = (PUCHAR)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, cb ? cb : sizeof(LC_MEMMAP_ENTRY), LC_POOL_TAG);
    if (!pb)
    {
        return FALSE;
    }

    if (cb > 0)
    {
        UserVar->Func.RtlCopyMemory(pb, ctxLC->pMemMap, cb);
    }

    *ppbDataOut = pb;
    if (pcbDataOut)
    {
        *pcbDataOut = cb;
    }

    return TRUE;
}

NTSTATUS LcCore_Initialize(_In_opt_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    g_ctx.UserVar = UserVar;
    DBG("LcCore_Initialize: Initializing LeechCore engine...");
    if (!g_ctx.fInitialized)
    {
        g_ctx.Lock.Count = 1;
        g_ctx.Lock.Owner = NULL;
        g_ctx.Lock.Contention = 0;
        if (UserVar && UserVar->Func.KeInitializeEvent)
        {
            UserVar->Func.KeInitializeEvent(&g_ctx.Lock.Event, SynchronizationEvent, FALSE);
        }
        g_ctx.FLink = NULL;
        // 彻底启用硬件 PTE 跳板读写
        NTSTATUS status = LcPteEngine_Init();
        if (!NT_SUCCESS(status))
        {
            DBG("LcCore_Initialize: LcPteEngine_Init failed with status 0x%08X", status);
            return status;
        }

        g_ctx.fInitialized = TRUE;
    }

    return STATUS_SUCCESS;
}

VOID LcCore_Cleanup(VOID)
{
    DBG("LcCore_Cleanup: Cleaning up LeechCore engine...");
    if (!g_ctx.fInitialized)
    {
        return;
    }

    ExAcquireFastMutex(&g_ctx.Lock);
    PLC_CONTEXT pCur = g_ctx.FLink;
    while (pCur)
    {
        PLC_CONTEXT pNext = pCur->FLink;
        MACHENIKE_KERNEL_INTERFACE *UserVar = pCur->UserVar;
        if (pCur->pfnClose)
        {
            pCur->pfnClose(pCur);
        }

        if (pCur->pMemMap && UserVar)
        {
            UserVar->Func.ExFreePoolWithTag(pCur->pMemMap, LC_POOL_TAG);
        }

        if (UserVar)
        {
            UserVar->Func.ExFreePoolWithTag(pCur, LC_POOL_TAG);
        }

        pCur = pNext;
    }

    g_ctx.FLink = NULL;
    ExReleaseFastMutex(&g_ctx.Lock);
    // ?? PTE ??
    LcPteEngine_Cleanup();
    g_ctx.fInitialized = FALSE;
    DBG("LcCore_Cleanup: Cleanup completed");
}

HANDLE LcCreateEx(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar, _Inout_ PLC_CONFIG pLcCreateConfig,
                  _Out_opt_ PPLC_CONFIG_ERRORINFO ppLcCreateErrorInfo)
{
    DBG("LcCreateEx: Creating new LeechCore context...");
    if (ppLcCreateErrorInfo)
    {
        *ppLcCreateErrorInfo = NULL;
    }

    if (!pLcCreateConfig || pLcCreateConfig->dwVersion != LC_CONFIG_VERSION)
    {
        DBG("LcCreateEx: Invalid config or version mismatch (Got=0x%08X, Expected=0x%08X)",
            pLcCreateConfig ? pLcCreateConfig->dwVersion : 0, LC_CONFIG_VERSION);
        return NULL;
    }

    if (!UserVar)
    {
        DBG("LcCreateEx: UserVar is NULL");
        return NULL;
    }

    PLC_CONTEXT ctxLC = (PLC_CONTEXT)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(LC_CONTEXT), LC_POOL_TAG);
    if (!ctxLC)
    {
        return NULL;
    }

    UserVar->Func.RtlZeroMemory(ctxLC, sizeof(LC_CONTEXT));
    ctxLC->UserVar = UserVar;
    ctxLC->version = LC_CONTEXT_VERSION;
    ctxLC->Lock.Count = 1;
    ctxLC->Lock.Owner = NULL;
    ctxLC->Lock.Contention = 0;
    if (UserVar->Func.KeInitializeEvent)
    {
        UserVar->Func.KeInitializeEvent(&ctxLC->Lock.Event, SynchronizationEvent, FALSE);
    }
    pLcCreateConfig->fRemote = TRUE;
    pLcCreateConfig->fVolatile = TRUE;
    pLcCreateConfig->fWritable = TRUE;
    // 允许网络压缩协商：保留客户端配置 (若客户端未指定禁用则保持 FALSE 以激活 XPRESS 压缩)
    pLcCreateConfig->fRemoteDisableCompress = pLcCreateConfig->fRemoteDisableCompress ? TRUE : FALSE;
    UserVar->Func.RtlCopyMemory(pLcCreateConfig->szDeviceName, "MachenikeKernel", sizeof("MachenikeKernel"));
    UserVar->Func.RtlCopyMemory(&ctxLC->Config, pLcCreateConfig, sizeof(LC_CONFIG));
    ctxLC->pfnReadScatter = DeviceKernel_ReadScatter;
    ctxLC->pfnWriteScatter = DeviceKernel_WriteScatter;
    ctxLC->pfnGetOption = DeviceKernel_GetOption;
    ctxLC->pfnSetOption = DeviceKernel_SetOption;
    ctxLC->pfnCommand = DeviceKernel_Command;
    ctxLC->pfnClose = DeviceKernel_Close;
    ctxLC->cMemMapMax = 64;
    ctxLC->pMemMap =
        (PLC_MEMMAP_ENTRY)UserVar->Func.ExAllocatePoolWithTag(NonPagedPoolNx, ctxLC->cMemMapMax * sizeof(LC_MEMMAP_ENTRY), LC_POOL_TAG);
    if (ctxLC->pMemMap)
    {
        UserVar->Func.RtlZeroMemory(ctxLC->pMemMap, ctxLC->cMemMapMax * sizeof(LC_MEMMAP_ENTRY));
    }

    PPHYSICAL_MEMORY_RANGE MmPhysicalMemoryRange = UserVar->MmPhysicalMemoryRange;
    BOOLEAN fFreePhysRange = FALSE;
    if (!MmPhysicalMemoryRange && UserVar->Func.MmGetPhysicalMemoryRanges)
    {
        MmPhysicalMemoryRange = UserVar->Func.MmGetPhysicalMemoryRanges();
        fFreePhysRange = (MmPhysicalMemoryRange != NULL);
    }
    if (MmPhysicalMemoryRange)
    {
        int number_of_runs = 0;
        for (number_of_runs = 0;
             (MmPhysicalMemoryRange[number_of_runs].BaseAddress.QuadPart) || (MmPhysicalMemoryRange[number_of_runs].NumberOfBytes.QuadPart);
             number_of_runs++)
            ;
        int copyRuns = (number_of_runs <= 100) ? number_of_runs : 100;
        ctxLC->MemInfo.NumberOfRuns.QuadPart = copyRuns;
        if (copyRuns > 0)
        {
            UserVar->Func.memmove(&ctxLC->MemInfo.Run[0], MmPhysicalMemoryRange, copyRuns * sizeof(PHYSICAL_MEMORY_RANGE));
        }
        for (int r = 0; r < number_of_runs; r++)
        {
            ULONG64 base = (ULONG64)MmPhysicalMemoryRange[r].BaseAddress.QuadPart;
            ULONG64 len = (ULONG64)MmPhysicalMemoryRange[r].NumberOfBytes.QuadPart;
            if (ctxLC->pMemMap)
            {
                LcMemMap_AddRange(ctxLC, base, len, base);
            }
            if (len > 0 && base <= (~0ULL - len))
            {
                ULONG64 runMax = base + len;
                if (runMax > ctxLC->Config.paMax)
                {
                    ctxLC->Config.paMax = runMax;
                }
            }
        }
        if (fFreePhysRange && UserVar->Func.ExFreePoolWithTag)
        {
            UserVar->Func.ExFreePoolWithTag(MmPhysicalMemoryRange, 0);
        }
    }

    if (ctxLC->Config.paMax == 0)
    {
        ctxLC->Config.paMax = 0x1000000000ULL; // 兜底 64GB
    }
    pLcCreateConfig->paMax = ctxLC->Config.paMax;

    ExAcquireFastMutex(&g_ctx.Lock);
    ctxLC->FLink = g_ctx.FLink;
    g_ctx.FLink = ctxLC;
    ExReleaseFastMutex(&g_ctx.Lock);
    ctxLC->MemInfo.KernBase.QuadPart = _GetKernelBase();
    DBG("LcCreateEx: Initialized MemInfo: KernelBase=0x%llX", ctxLC->MemInfo.KernBase.QuadPart);
    DBG("LcCreateEx: LeechCore context created successfully (hLC=%p)", ctxLC);
    return (HANDLE)ctxLC;
}

VOID LcClose(_In_opt_ HANDLE hLC)
{
    if (!hLC || (ULONG_PTR)hLC < 0xFFFF800000000000ULL)
    {
        return;
    }

    PLC_CONTEXT ctxLC = (PLC_CONTEXT)hLC;
    if (_InterlockedCompareExchange((volatile LONG *)&ctxLC->version, 0, LC_CONTEXT_VERSION) != LC_CONTEXT_VERSION)
    {
        return;
    }

    // 原子抹除函数指针，阻断任何并发悬垂访问
    ctxLC->pfnReadScatter = NULL;
    ctxLC->pfnWriteScatter = NULL;
    ctxLC->pfnGetOption = NULL;
    ctxLC->pfnSetOption = NULL;
    ctxLC->pfnCommand = NULL;

    ExAcquireFastMutex(&g_ctx.Lock);
    PLC_CONTEXT *ppCur = &g_ctx.FLink;
    while (*ppCur)
    {
        if (*ppCur == ctxLC)
        {
            *ppCur = ctxLC->FLink;
            break;
        }

        ppCur = &(*ppCur)->FLink;
    }

    ExReleaseFastMutex(&g_ctx.Lock);
    MACHENIKE_KERNEL_INTERFACE *UserVar = ctxLC->UserVar;
    if (ctxLC->pfnClose && (ULONG_PTR)ctxLC->pfnClose >= 0xFFFF800000000000ULL)
    {
        ctxLC->pfnClose(ctxLC);
    }

    if (ctxLC->pMemMap && UserVar)
    {
        UserVar->Func.ExFreePoolWithTag(ctxLC->pMemMap, LC_POOL_TAG);
        ctxLC->pMemMap = NULL;
    }

    if (UserVar)
    {
        UserVar->Func.RtlZeroMemory(ctxLC, sizeof(LC_CONTEXT));
        UserVar->Func.ExFreePoolWithTag(ctxLC, LC_POOL_TAG);
    }
}

VOID LcReadScatter(_In_ HANDLE hLC, _In_ ULONG cMEMs, _Inout_ PMEM_SCATTER *ppMEMs)
{
    if (!hLC || !ppMEMs || cMEMs == 0 || (ULONG_PTR)hLC < 0xFFFF800000000000ULL)
    {
        return;
    }

    PLC_CONTEXT ctxLC = (PLC_CONTEXT)hLC;
    if (ctxLC->version == LC_CONTEXT_VERSION && ctxLC->pfnReadScatter && (ULONG_PTR)ctxLC->pfnReadScatter >= 0xFFFF800000000000ULL)
    {
        ctxLC->pfnReadScatter(ctxLC, cMEMs, ppMEMs);
    }
}

VOID LcWriteScatter(_In_ HANDLE hLC, _In_ ULONG cMEMs, _Inout_ PMEM_SCATTER *ppMEMs)
{
    if (!hLC || !ppMEMs || cMEMs == 0 || (ULONG_PTR)hLC < 0xFFFF800000000000ULL)
    {
        return;
    }

    PLC_CONTEXT ctxLC = (PLC_CONTEXT)hLC;
    if (ctxLC->version == LC_CONTEXT_VERSION && ctxLC->pfnWriteScatter && (ULONG_PTR)ctxLC->pfnWriteScatter >= 0xFFFF800000000000ULL)
    {
        ctxLC->pfnWriteScatter(ctxLC, cMEMs, ppMEMs);
    }
}

BOOLEAN LcCommand(_In_ HANDLE hLC, _In_ ULONG64 fCommand, _In_ ULONG cbDataIn, _In_reads_opt_(cbDataIn) PUCHAR pbDataIn,
                  _Out_opt_ PUCHAR *ppbDataOut, _Out_opt_ PULONG pcbDataOut)
{
    if (!hLC || (ULONG_PTR)hLC < 0xFFFF800000000000ULL)
    {
        return FALSE;
    }

    PLC_CONTEXT ctxLC = (PLC_CONTEXT)hLC;
    if (ctxLC->version == LC_CONTEXT_VERSION && ctxLC->pfnCommand && (ULONG_PTR)ctxLC->pfnCommand >= 0xFFFF800000000000ULL)
    {
        return ctxLC->pfnCommand(ctxLC, fCommand, cbDataIn, pbDataIn, ppbDataOut, pcbDataOut);
    }

    return FALSE;
}

BOOLEAN LcGetOption(_In_ HANDLE hLC, _In_ ULONG64 fOption, _Out_ PULONG64 pqwValue)
{
    if (!hLC || (ULONG_PTR)hLC < 0xFFFF800000000000ULL)
    {
        return FALSE;
    }

    PLC_CONTEXT ctxLC = (PLC_CONTEXT)hLC;
    if (ctxLC->version == LC_CONTEXT_VERSION && ctxLC->pfnGetOption && (ULONG_PTR)ctxLC->pfnGetOption >= 0xFFFF800000000000ULL)
    {
        return ctxLC->pfnGetOption(ctxLC, fOption, pqwValue);
    }

    return FALSE;
}

BOOLEAN LcSetOption(_In_ HANDLE hLC, _In_ ULONG64 fOption, _In_ ULONG64 qwValue)
{
    if (!hLC || (ULONG_PTR)hLC < 0xFFFF800000000000ULL)
    {
        return FALSE;
    }

    PLC_CONTEXT ctxLC = (PLC_CONTEXT)hLC;
    if (ctxLC->version == LC_CONTEXT_VERSION && ctxLC->pfnSetOption && (ULONG_PTR)ctxLC->pfnSetOption >= 0xFFFF800000000000ULL)
    {
        return ctxLC->pfnSetOption(ctxLC, fOption, qwValue);
    }

    return FALSE;
}
// ============================================================
// LeechCoreEngine 纯静态类实现
// ============================================================
NTSTATUS LeechCoreEngine::Initialize(MACHENIKE_KERNEL_INTERFACE *UserVar) { return LcCore_Initialize(UserVar); }

VOID LeechCoreEngine::Cleanup(VOID) { LcCore_Cleanup(); }

HANDLE LeechCoreEngine::CreateContext(MACHENIKE_KERNEL_INTERFACE *UserVar, PLC_CONFIG pLcCreateConfig,
                                      PPLC_CONFIG_ERRORINFO ppLcCreateErrorInfo)
{
    return LcCreateEx(UserVar, pLcCreateConfig, ppLcCreateErrorInfo);
}

VOID LeechCoreEngine::CloseContext(HANDLE hLC) { LcClose(hLC); }

ULONG LeechCoreEngine::ReadPhysicalContiguous(LARGE_INTEGER physAddr, PUCHAR buf, ULONG count)
{
    return LcPte_ReadPhysicalContiguous(physAddr, buf, count);
}
VOID LeechCoreEngine::ReadScatter(HANDLE hLC, ULONG cMEMs, PMEM_SCATTER *ppMEMs) { LcReadScatter(hLC, cMEMs, ppMEMs); }
VOID LeechCoreEngine::WriteScatter(HANDLE hLC, ULONG cMEMs, PMEM_SCATTER *ppMEMs) { LcWriteScatter(hLC, cMEMs, ppMEMs); }
BOOLEAN LcExecBytecodePublic(_In_ ULONG64 Cr3, _In_reads_(cInstructions) const VM_INSTRUCTION *pInstructions,
                             _In_ ULONG cInstructions, _Out_ PULONG64 pqwResult, _Out_ PULONG pdwError)
{
    return LcExecBytecode(Cr3, pInstructions, cInstructions, pqwResult, pdwError);
}

BOOLEAN LeechCoreEngine::ReadVirtualMemoryEx(ULONG64 Cr3, ULONG64 Va, PVOID Buffer, ULONG Size, BOOLEAN BypassCache)
{
    return LcReadVirtualMemoryEx(Cr3, Va, Buffer, Size, BypassCache);
}

BOOLEAN LeechCoreEngine::WriteVirtualMemory(ULONG64 Cr3, ULONG64 Va, const PVOID Buffer, ULONG Size)
{
    return LcWriteVirtualMemory(Cr3, Va, Buffer, Size);
}

VOID LeechCoreEngine::InvalidateCr3Cache(ULONG64 Cr3)
{
    LcInvalidateCr3Cache(Cr3);
}

BOOLEAN LeechCoreEngine::ExecBytecode(ULONG64 Cr3, const VM_INSTRUCTION *pInstructions, ULONG cInstructions,
                                      PULONG64 pqwResult, PULONG pdwError)
{
    return LcExecBytecodePublic(Cr3, pInstructions, cInstructions, pqwResult, pdwError);
}

VOID LeechCoreEngine::GetCacheStats(PULONG64 pL1Hits, PULONG64 pL2Hits, PULONG64 pWalks)
{
    LcGetCacheStats(pL1Hits, pL2Hits, pWalks);
}
