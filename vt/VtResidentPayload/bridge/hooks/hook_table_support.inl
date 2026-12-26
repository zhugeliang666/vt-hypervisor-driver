#pragma once

// Generic EPT Hook and VT Hook 表 management support routines.
// Decoupled from PMO rendering business logic.

#include "hooks/hde64.h"

#ifndef VT_MM4_INSTALL_EPT_POLICY
#define VT_MM4_INSTALL_EPT_POLICY PAYLOAD_NATIVE_EPT_POLICY_IMMEDIATE_ALL
#endif

static constexpr payload_u64 PAYLOAD_VT_HOOK_DATA_OFF_NEXT_ADDRESS = 0x08ull;
static constexpr payload_u64 PAYLOAD_VT_HOOK_DATA_OFF_OLD_BYTE = 0x10ull;
static constexpr payload_u64 PAYLOAD_VT_HOOK_DATA_OFF_NEXT_OLD_BYTE = 0x24ull;
static constexpr payload_u64 PAYLOAD_VT_HOOK_DATA_OFF_SIZE = 0x48ull;
static constexpr payload_u64 PAYLOAD_VT_HOOK_DATA_OFF_FAKE_MEMORY = 0x60ull;
static constexpr payload_u64 PAYLOAD_VT_HOOK_OFF_FAKE_MEM_HVA = 0xA0ull;

enum payload_native_hook_install_stage : payload_u64
{
    PAYLOAD_GB_STAGE_NONE = 0,
    PAYLOAD_GB_STAGE_ALREADY = 1,
    PAYLOAD_GB_STAGE_NO_CONTEXT = 2,
    PAYLOAD_GB_STAGE_NO_DIAG = 3,
    PAYLOAD_GB_STAGE_NO_SWAPCHAIN = 4,
    PAYLOAD_GB_STAGE_NO_CR3 = 5,
    PAYLOAD_GB_STAGE_VFUNC = 6,
    PAYLOAD_GB_STAGE_NO_BLANK = 7,
    PAYLOAD_GB_STAGE_NO_PROCESS = 8,
    PAYLOAD_GB_STAGE_DISASM = 9,
    PAYLOAD_GB_STAGE_FAKE_ALLOC = 10,
    PAYLOAD_GB_STAGE_COPY_PAGE = 11,
    PAYLOAD_GB_STAGE_FAKE_PA = 12,
    PAYLOAD_GB_STAGE_TRAMP = 13,
    PAYLOAD_GB_STAGE_SLOT = 14,
    PAYLOAD_GB_STAGE_EPT = 15,
    PAYLOAD_GB_STAGE_DONE = 16,
    PAYLOAD_GB_STAGE_LOCK_BUSY = 17,
    PAYLOAD_GB_STAGE_NOT_READY = 18,
};

struct payload_native_hook_install_result
{
    payload_u64 stage;
    payload_u64 target;
    payload_u64 blank;
    payload_u64 fake;
    payload_u64 tramp;
    payload_u64 slot;
    payload_u64 orig_pfn;
    payload_u64 exec_pfn;
    payload_u64 pending;
    payload_u64 entry;
};

static volatile LONG s_payload_native_hook_install_lock = 0;

static bool PayloadPmoReadGuestBufferCr3(payload_u64 cr3,
                                         payload_u64 gva,
                                         void* out,
                                         payload_u64 size)
{
    if (!cr3 || !gva || !out || !size)
        return false;

    payload_u64 done = 0;
    while (done < size)
    {
        payload_u64 left = 0;
        auto src = PayloadGvaToHvaCr3(cr3, gva + done, &left);
        if (!src || !left)
            return false;
        payload_u64 chunk = PayloadMinU64(size - done, left);
        PayloadCopyMemory((unsigned char*)out + done, src, chunk);
        done += chunk;
    }
    return true;
}

static payload_u64 PayloadPmoReadProcessCr3(payload_u64 process)
{
    if (!process ||
        (g_cached_hv_diag.system_eprocess && process == g_cached_hv_diag.system_eprocess))
    {
        return g_system_cr3 & ~0xFFFull;
    }

    if (!g_system_cr3 ||
        !PayloadIsKernelPointer(process) ||
        !g_cached_hv_diag.kprocess_directory_table_base_offset)
    {
        return 0;
    }

    payload_u64 cr3 = 0;
    if (!PayloadPmoReadGuestBufferCr3(
            g_system_cr3,
            process + g_cached_hv_diag.kprocess_directory_table_base_offset,
            &cr3,
            sizeof(cr3)))
    {
        return 0;
    }
    return cr3 & ~0xFFFull;
}

static payload_u64 PayloadPmoEffectiveCr3(payload_u64 process,
                                          payload_u64 target_va,
                                          payload_u64 fallback_cr3)
{
    if (target_va >= 0xFFFF800000000000ull && g_system_cr3)
        return g_system_cr3 & ~0xFFFull;

    payload_u64 cr3 = PayloadPmoReadProcessCr3(process);
    if (!cr3 && fallback_cr3)
        cr3 = fallback_cr3 & ~0xFFFull;
    return cr3;
}

static bool PayloadEhDiagReady()
{
    if (!g_hv_diag_cache_ready ||
        g_cached_hv_diag.magic != MAPCTL_HV_DIAG_MAGIC ||
        !PayloadIsKernelPointer(g_cached_hv_diag.ghv) ||
        !g_cached_hv_diag.ghv_off_ept_hook_table ||
        !g_cached_hv_diag.ept_hook_table_capacity ||
        g_cached_hv_diag.ept_hook_table_capacity > 256 ||
        !g_cached_hv_diag.ept_hook_entry_size ||
        g_cached_hv_diag.ept_hook_entry_size > 0x200 ||
        !g_cached_hv_diag.ept_hook_table_off_active_list_head ||
        !g_cached_hv_diag.ept_hook_table_off_free_list_head ||
        !g_cached_hv_diag.ept_hook_table_off_buffer ||
        !g_cached_hv_diag.ept_hook_table_off_fake_pages ||
        !g_cached_hv_diag.ept_hook_table_off_fake_page_pfns ||
        !g_cached_hv_diag.ept_hook_entry_off_process_cr3 ||
        !g_cached_hv_diag.ept_hook_entry_off_va ||
        !g_cached_hv_diag.ept_hook_entry_off_orig_pfn ||
        !g_cached_hv_diag.ept_hook_entry_off_fake_pfn ||
        !g_cached_hv_diag.ept_hook_entry_off_fake_page_idx ||
        !g_cached_hv_diag.ept_hook_entry_off_in_use ||
        !g_cached_hv_diag.ept_hook_entry_off_is_fake_page ||
        !g_cached_hv_diag.ept_hook_entry_off_per_vcpu_active_bitmap)
    {
        return false;
    }
    return true;
}

static payload_u64 PayloadEhTableBase()
{
    if (!PayloadEhDiagReady())
        return 0;
    payload_u64 base = g_cached_hv_diag.ghv + g_cached_hv_diag.ghv_off_ept_hook_table;
    return PayloadIsKernelPointer(base) ? base : 0;
}

static bool PayloadEhTableLock(payload_u64 table)
{
    payload_u64 lock = table + g_cached_hv_diag.ept_hook_table_off_lock;
    for (payload_u64 spin = 0; spin < 0x100000ull; ++spin)
    {
        if (_InterlockedCompareExchange((volatile LONG*)lock, 1, 0) == 0)
            return true;
        _mm_pause();
    }
    return false;
}

static void PayloadEhTableUnlock(payload_u64 table)
{
    payload_u64 lock = table + g_cached_hv_diag.ept_hook_table_off_lock;
    *(volatile LONG*)lock = 0;
}

static bool PayloadEhEntryInTable(payload_u64 table, payload_u64 entry)
{
    if (!PayloadIsKernelPointer(table) || !PayloadIsKernelPointer(entry))
        return false;

    payload_u64 buffer = table + g_cached_hv_diag.ept_hook_table_off_buffer;
    payload_u64 size = g_cached_hv_diag.ept_hook_entry_size;
    payload_u64 cap = g_cached_hv_diag.ept_hook_table_capacity;
    payload_u64 bytes = size * cap;
    if (!buffer || !size || !cap || bytes / size != cap)
        return false;

    if (entry < buffer || entry >= buffer + bytes)
        return false;
    return ((entry - buffer) % size) == 0;
}

static payload_u64 PayloadEhFindEntryLocked(payload_u64 table,
                                            payload_u64 process_cr3,
                                            payload_u64 va_page)
{
    payload_u64 node = PayloadReadHostU64(
        table + g_cached_hv_diag.ept_hook_table_off_active_list_head);
    for (payload_u64 i = 0;
         i < g_cached_hv_diag.ept_hook_table_capacity && PayloadEhEntryInTable(table, node);
         ++i)
    {
        payload_u64 cr3 = PayloadReadHostU64(node + g_cached_hv_diag.ept_hook_entry_off_process_cr3);
        payload_u64 va = PayloadReadHostU64(node + g_cached_hv_diag.ept_hook_entry_off_va);
        if (cr3 == process_cr3 && va == va_page)
            return node;

        payload_u64 next = PayloadReadHostU64(node + g_cached_hv_diag.ept_hook_entry_off_next);
        if (!next || next == node)
            break;
        node = next;
    }
    return 0;
}

static payload_u64 PayloadEhAllocEntryLocked(payload_u64 table)
{
    payload_u64 free_field = table + g_cached_hv_diag.ept_hook_table_off_free_list_head;
    payload_u64 active_field = table + g_cached_hv_diag.ept_hook_table_off_active_list_head;
    payload_u64 entry = PayloadReadHostU64(free_field);
    if (!PayloadEhEntryInTable(table, entry))
        return 0;

    payload_u64 next_free = PayloadReadHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_next);
    payload_u64 active = PayloadReadHostU64(active_field);
    PayloadWriteHostU64(free_field, next_free);
    PayloadWriteHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_next, active);
    PayloadWriteHostU64(active_field, entry);
    PayloadWriteHostU8(entry + g_cached_hv_diag.ept_hook_entry_off_in_use, 1);

    if (g_cached_hv_diag.ept_hook_table_off_in_use_count)
    {
        payload_u64 count_field = table + g_cached_hv_diag.ept_hook_table_off_in_use_count;
        *(volatile unsigned int*)count_field = PayloadReadHostU32(count_field) + 1;
    }
    return entry;
}

static void PayloadEhFreeEntryLocked(payload_u64 table, payload_u64 entry)
{
    if (!PayloadEhEntryInTable(table, entry))
        return;

    payload_u64 active_field = table + g_cached_hv_diag.ept_hook_table_off_active_list_head;
    payload_u64 active = PayloadReadHostU64(active_field);
    if (active == entry)
    {
        PayloadWriteHostU64(
            active_field,
            PayloadReadHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_next));
    }
    else
    {
        payload_u64 prev = active;
        for (payload_u64 i = 0;
             i < g_cached_hv_diag.ept_hook_table_capacity && PayloadEhEntryInTable(table, prev);
             ++i)
        {
            payload_u64 next = PayloadReadHostU64(prev + g_cached_hv_diag.ept_hook_entry_off_next);
            if (next == entry)
            {
                PayloadWriteHostU64(
                    prev + g_cached_hv_diag.ept_hook_entry_off_next,
                    PayloadReadHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_next));
                break;
            }
            if (!next || next == prev)
                break;
            prev = next;
        }
    }

    payload_u64 idx = PayloadReadHostU32(entry + g_cached_hv_diag.ept_hook_entry_off_fake_page_idx);
    PayloadZeroMemory((void*)entry, g_cached_hv_diag.ept_hook_entry_size);
        *(volatile unsigned int*)(entry + g_cached_hv_diag.ept_hook_entry_off_fake_page_idx) =
        (unsigned int)idx;
    PayloadWriteHostU8(entry + g_cached_hv_diag.ept_hook_entry_off_in_use, 0);

    payload_u64 free_field = table + g_cached_hv_diag.ept_hook_table_off_free_list_head;
    payload_u64 old_free = PayloadReadHostU64(free_field);
    PayloadWriteHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_next, old_free);
    PayloadWriteHostU64(free_field, entry);

    if (g_cached_hv_diag.ept_hook_table_off_in_use_count)
    {
        payload_u64 count_field = table + g_cached_hv_diag.ept_hook_table_off_in_use_count;
        unsigned int count = PayloadReadHostU32(count_field);
        if (count)
                        *(volatile unsigned int*)count_field = count - 1;
    }
}

static payload_u64 PayloadEhFakePageBase(payload_u64 table, payload_u64 entry)
{
    if (!PayloadEhEntryInTable(table, entry))
        return 0;
    payload_u64 idx = PayloadReadHostU32(entry + g_cached_hv_diag.ept_hook_entry_off_fake_page_idx);
    if (idx >= g_cached_hv_diag.ept_hook_table_capacity)
        return 0;
    payload_u64 fake = table + g_cached_hv_diag.ept_hook_table_off_fake_pages + idx * PAGE_SIZE;
    return PayloadIsKernelPointer(fake) ? fake : 0;
}

static payload_u64 PayloadEhPrepareEntry(payload_u64 process,
                                         payload_u64 process_cr3,
                                         payload_u64 target_va,
                                         bool full_zero,
                                         unsigned char view_mode,
                                         bool* freshly)
{
    if (freshly) *freshly = false;
    if (!process_cr3 || !target_va)
        return 0;

    payload_u64 table = PayloadEhTableBase();
    if (!table)
        return 0;

    payload_u64 va_page = target_va & ~0xFFFull;
    if (!PayloadEhTableLock(table))
        return 0;
    payload_u64 entry = PayloadEhFindEntryLocked(table, process_cr3, va_page);
    if (entry)
    {
        if (PayloadReadHostU8(entry + g_cached_hv_diag.ept_hook_entry_off_is_fake_page) != view_mode)
        {
            PayloadEhTableUnlock(table);
            return 0;
        }
        PayloadEhTableUnlock(table);
        return entry;
    }

    entry = PayloadEhAllocEntryLocked(table);
    if (!entry)
    {
        PayloadEhTableUnlock(table);
        return 0;
    }

    payload_u64 orig_gpa = 0;
    payload_u64 left = 0;
    if (!PayloadGvaToGpa(process_cr3, va_page, &orig_gpa, &left) || !orig_gpa)
    {
        PayloadEhFreeEntryLocked(table, entry);
        PayloadEhTableUnlock(table);
        return 0;
    }

    payload_u64 fake = PayloadEhFakePageBase(table, entry);
    if (!fake)
    {
        PayloadEhFreeEntryLocked(table, entry);
        PayloadEhTableUnlock(table);
        return 0;
    }

    payload_u64 fake_pfn = PayloadReadHostU64(
        table + g_cached_hv_diag.ept_hook_table_off_fake_page_pfns +
        (payload_u64)PayloadReadHostU32(entry + g_cached_hv_diag.ept_hook_entry_off_fake_page_idx) *
            sizeof(payload_u64));
    if (!fake_pfn)
    {
        payload_u64 fake_pa = 0;
        if (PayloadKernelVaToPa(fake, &fake_pa) && fake_pa)
        {
            fake_pfn = fake_pa >> 12;
            PayloadWriteHostU64(
                table + g_cached_hv_diag.ept_hook_table_off_fake_page_pfns +
                (payload_u64)PayloadReadHostU32(entry + g_cached_hv_diag.ept_hook_entry_off_fake_page_idx) *
                    sizeof(payload_u64),
                fake_pfn);
        }
    }
    if (!fake_pfn)
    {
        PayloadEhFreeEntryLocked(table, entry);
        PayloadEhTableUnlock(table);
        return 0;
    }

    PayloadWriteHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_process, process);
    PayloadWriteHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_process_cr3, process_cr3);
    PayloadWriteHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_va, va_page);
    PayloadWriteHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_orig_pfn, orig_gpa >> 12);
    PayloadWriteHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_fake_pfn, fake_pfn);
    if (view_mode > 2u)
        view_mode = 0u;
    PayloadWriteHostU8(entry + g_cached_hv_diag.ept_hook_entry_off_is_fake_page, view_mode);
    PayloadWriteHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_per_vcpu_active_bitmap, 0);

    if (full_zero)
    {
        PayloadZeroMemory((void*)fake, PAGE_SIZE);
    }
    else if (!PayloadPmoReadGuestBufferCr3(process_cr3, va_page, (void*)fake, PAGE_SIZE))
    {
        // 读原页失败时严禁以全 0x00 页继续安装，立即释放回滚。
        PayloadEhFreeEntryLocked(table, entry);
        PayloadEhTableUnlock(table);
        return 0;
    }

    PayloadEhTableUnlock(table);
    if (freshly) *freshly = true;
    return entry;
}

static payload_u64 PayloadEhGetFakeHvaForEntry(payload_u64 entry, payload_u64 target_va)
{
    payload_u64 table = PayloadEhTableBase();
    payload_u64 fake = PayloadEhFakePageBase(table, entry);
    if (!fake)
        return 0;
    return fake + (target_va & 0xFFFull);
}

static void PayloadEhApplyEnableTransition(payload_u64 fake_target_hva)
{
    if (!PayloadIsKernelPointer(fake_target_hva))
        return;
    unsigned char* p = (unsigned char*)fake_target_hva;
    p[0] = 0x0F;
    p[1] = 0x01;
    p[2] = 0xC1;
    _mm_mfence();
    __invlpg((void*)fake_target_hva);
}

static bool PayloadPmoFindHookSlot(payload_u64 type,
                                   payload_u64 target_va,
                                   payload_u64* out_slot,
                                   payload_u64* out_address,
                                   payload_u64* out_blank)
{
    if (out_slot) *out_slot = 0;
    if (out_address) *out_address = 0;
    if (out_blank) *out_blank = 0;

    if (!type ||
        !PayloadIsKernelPointer(g_cached_hv_diag.vt_hook_table_ptr) ||
        !g_cached_hv_diag.vt_hook_slot_count ||
        !g_cached_hv_diag.vt_hook_slot_size ||
        !g_cached_hv_diag.vt_hook_slot_off_occupied ||
        !g_cached_hv_diag.vt_hook_slot_off_data_type)
    {
        return false;
    }

    payload_u64 count = g_cached_hv_diag.vt_hook_slot_count;
    if (count > 64)
        count = 64;

    for (payload_u64 i = 0; i < count; ++i)
    {
        payload_u64 slot = g_cached_hv_diag.vt_hook_table_ptr +
            i * g_cached_hv_diag.vt_hook_slot_size;
        if (!PayloadIsKernelPointer(slot))
            break;
        if (!PayloadReadHostU8(slot + g_cached_hv_diag.vt_hook_slot_off_occupied))
            continue;
        payload_u64 slot_type = PayloadReadHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_data_type);
        if (slot_type != type)
            continue;
        payload_u64 address =
            PayloadReadHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_data_address);
        if (target_va && address != target_va)
            continue;
        if (!target_va && !address)
            continue;
        if (out_slot) *out_slot = slot;
        if (out_address) *out_address = address;
        if (out_blank && g_cached_hv_diag.vt_hook_slot_off_data_blank_memory)
            *out_blank = PayloadReadHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_data_blank_memory);
        return true;
    }
    return false;
}

static bool PayloadPmoFindFreeHookSlot(payload_u64* out_slot)
{
    if (out_slot) *out_slot = 0;
    if (!out_slot ||
        !PayloadIsKernelPointer(g_cached_hv_diag.vt_hook_table_ptr) ||
        !g_cached_hv_diag.vt_hook_slot_count ||
        !g_cached_hv_diag.vt_hook_slot_size ||
        !g_cached_hv_diag.vt_hook_slot_off_occupied ||
        g_cached_hv_diag.vt_hook_slot_size < 0xC1ull)
    {
        return false;
    }

    payload_u64 count = g_cached_hv_diag.vt_hook_slot_count;
    if (count > 64)
        count = 64;

    for (payload_u64 i = 0; i < count; ++i)
    {
        payload_u64 slot = g_cached_hv_diag.vt_hook_table_ptr +
            i * g_cached_hv_diag.vt_hook_slot_size;
        if (!PayloadIsKernelPointer(slot))
            break;
        if (!PayloadReadHostU8(slot + g_cached_hv_diag.vt_hook_slot_off_occupied))
        {
            *out_slot = slot;
            return true;
        }
    }
    return false;
}

static bool PayloadInstructionHasRipRelativeOrBranch(const hde64s* hs)
{
    if (!hs)
        return true;
    if (hs->flags & F_RELATIVE)
        return true;
    if ((hs->flags & F_MODRM) && hs->modrm_mod == 0 && hs->modrm_rm == 5)
        return true;
    return false;
}

static bool PayloadBytesContainRipRelativeOrBranch(const unsigned char* bytes, unsigned int total_size)
{
    if (!bytes || !total_size || total_size > 20)
        return true;
    unsigned int off = 0;
    while (off < total_size)
    {
        hde64s hs = {};
        unsigned int len = hde64_disasm(bytes + off, &hs);
        if (!len || (hs.flags & F_ERROR) || off + len > total_size)
            return true;
        if (PayloadInstructionHasRipRelativeOrBranch(&hs))
            return true;
        off += len;
    }
    return false;
}

static bool PayloadPmoDisasmTarget(payload_u64 guest_cr3,
                                   payload_u64 target_va,
                                   unsigned int* out_size,
                                   payload_u64* out_next_va,
                                   unsigned char* old_bytes,
                                   unsigned char* next_old)
{
    if (!out_size || !out_next_va || !old_bytes || !next_old)
        return false;

    unsigned char code[32] = {};
    if (!PayloadPmoReadGuestBufferCr3(guest_cr3, target_va, code, sizeof(code)))
        return false;

    unsigned int size = 0;
    while (size < 3 && size < sizeof(code))
    {
        hde64s hs = {};
        unsigned int len = hde64_disasm(code + size, &hs);
        if (!len || (hs.flags & F_ERROR))
            return false;
        if (PayloadInstructionHasRipRelativeOrBranch(&hs))
            return false;
        size += len;
    }
    if (!size || size > 20)
        return false;
    if ((target_va & 0xFFFull) + 3 > PAGE_SIZE)
        return false;

    PayloadZeroMemory(old_bytes, 20);
    PayloadZeroMemory(next_old, 20);
    PayloadCopyMemory(old_bytes, code, size);

    unsigned char next_buf[8] = {};
    if (PayloadPmoReadGuestBufferCr3(guest_cr3, target_va + size, next_buf, 3))
        PayloadCopyMemory(next_old, next_buf, 3);

    *out_size = size;
    *out_next_va = target_va + size;
    return true;
}

static bool PayloadPmoAllocTrampoline(payload_u64 target_va,
                                      const unsigned char* old_bytes,
                                      unsigned int old_size,
                                      bool is_kernel,
                                      payload_u64* out_tramp_va,
                                      payload_u64* out_bp_rip,
                                      payload_u64* out_target_resume)
{
    if (out_tramp_va) *out_tramp_va = 0;
    if (out_bp_rip) *out_bp_rip = 0;
    if (out_target_resume) *out_target_resume = 0;
    if (!target_va || !old_bytes || !old_size || old_size > 20)
        return false;
    if (PayloadBytesContainRipRelativeOrBranch(old_bytes, old_size))
        return false;

    payload_u64 pool = g_payload_tramp_pool_base;
    payload_tramp_match meta = {};
    if (!PayloadIsKernelPointer(pool) || !PayloadTrampPoolLooksValid(pool, &meta))
    {
        pool = PayloadDiagTrampPoolBase();
        if (!PayloadIsKernelPointer(pool) || !PayloadTrampPoolLooksValid(pool, &meta))
            return false;
        g_payload_tramp_pool_base = pool;
    }

    payload_u64 slot_count = is_kernel ? meta.kernel_slot_count : meta.user_slot_count;
    payload_u64 ready = is_kernel ? meta.kernel_ready : meta.user_ready;
    if (!ready || !slot_count)
        return false;

    payload_u64 slots_base = pool + (is_kernel
        ? PAYLOAD_TRAMP_POOL_KERNEL_SLOTS_OFF
        : PAYLOAD_TRAMP_POOL_USER_SLOTS_OFF);
    payload_u64 pages_base = pool + (is_kernel
        ? PAYLOAD_TRAMP_POOL_KERNEL_PAGES_OFF
        : PAYLOAD_TRAMP_POOL_USER_PAGES_OFF);
    payload_u64 page_count = PayloadReadHostU32(pool + (is_kernel
        ? PAYLOAD_TRAMP_POOL_KERNEL_PAGE_COUNT_OFF
        : PAYLOAD_TRAMP_POOL_USER_PAGE_COUNT_OFF));
    if (!page_count || page_count > PAYLOAD_TRAMP_MAX_PAGES)
        return false;

    unsigned int needed = old_size + 1;
    for (payload_u64 i = 0; i < slot_count; ++i)
    {
        payload_u64 slot = slots_base + i * PAYLOAD_TRAMP_SLOT_SIZE;
        if (PayloadReadHostU8(slot + PAYLOAD_TRAMP_SLOT_OFF_OCCUPIED))
            continue;

        unsigned int page_index = *(volatile unsigned short*)(slot + 0x18ull);
        unsigned int page_off = *(volatile unsigned short*)(slot + 0x1Aull);
        unsigned int capacity = PayloadReadHostU8(slot + 0x1Cull);
        if (page_index >= page_count ||
            page_off >= PAGE_SIZE ||
            capacity < needed ||
            page_off + capacity > PAGE_SIZE)
        {
            continue;
        }

        payload_u64 page = pages_base + (payload_u64)page_index * PAYLOAD_TRAMP_PAGE_SIZE;
        payload_u64 guest_page = PayloadReadHostU64(page + PAYLOAD_TRAMP_PAGE_OFF_GUEST_PAGE);
        payload_u64 exec_pfn = PayloadReadHostU64(page + PAYLOAD_TRAMP_PAGE_OFF_EXEC_PFN);
        if (!PayloadIsCanonical(guest_page) || !exec_pfn)
            continue;

        payload_u64 exec_pa = (exec_pfn << 12) + page_off;
        if (!PayloadHostPhysicalRangeMapped(exec_pa, needed))
            continue;

        auto exec = (unsigned char*)(PAYLOAD_HOST_PHYSICAL_MEMORY_BASE + exec_pa);
        PayloadCopyMemory(exec, old_bytes, old_size);
        exec[old_size] = 0xCC;

        payload_u64 tramp_va = guest_page + page_off;
        payload_u64 bp_rip = tramp_va + old_size;
        payload_u64 target_resume = target_va + old_size;
        PayloadWriteHostU64(slot + PAYLOAD_TRAMP_SLOT_OFF_TRAMP_VA, tramp_va);
        PayloadWriteHostU64(slot + PAYLOAD_TRAMP_SLOT_OFF_BP_RIP, bp_rip);
        PayloadWriteHostU64(slot + PAYLOAD_TRAMP_SLOT_OFF_TARGET_RESUME, target_resume);
        PayloadWriteHostU8(slot + PAYLOAD_TRAMP_SLOT_OFF_OCCUPIED, 1);

        if (out_tramp_va) *out_tramp_va = tramp_va;
        if (out_bp_rip) *out_bp_rip = bp_rip;
        if (out_target_resume) *out_target_resume = target_resume;
        return true;
    }

    return false;
}

static void PayloadPmoFreeTrampoline(payload_u64 tramp_va)
{
    if (!tramp_va)
        return;

    payload_u64 pool = g_payload_tramp_pool_base;
    payload_tramp_match meta = {};
    if (!PayloadIsKernelPointer(pool) || !PayloadTrampPoolLooksValid(pool, &meta))
    {
        pool = PayloadDiagTrampPoolBase();
        if (!PayloadIsKernelPointer(pool) || !PayloadTrampPoolLooksValid(pool, &meta))
            return;
    }

    auto release_slots = [&](payload_u64 slots_base, payload_u64 count) -> bool
    {
        if (!slots_base || count > PAYLOAD_TRAMP_MAX_SLOTS)
            return false;
        for (payload_u64 i = 0; i < count; ++i)
        {
            payload_u64 slot = slots_base + i * PAYLOAD_TRAMP_SLOT_SIZE;
            if (!PayloadReadHostU8(slot + PAYLOAD_TRAMP_SLOT_OFF_OCCUPIED))
                continue;
            if (PayloadReadHostU64(slot + PAYLOAD_TRAMP_SLOT_OFF_TRAMP_VA) != tramp_va)
                continue;
            PayloadWriteHostU64(slot + PAYLOAD_TRAMP_SLOT_OFF_TRAMP_VA, 0);
            PayloadWriteHostU64(slot + PAYLOAD_TRAMP_SLOT_OFF_BP_RIP, 0);
            PayloadWriteHostU64(slot + PAYLOAD_TRAMP_SLOT_OFF_TARGET_RESUME, 0);
            PayloadWriteHostU8(slot + PAYLOAD_TRAMP_SLOT_OFF_OCCUPIED, 0);
            return true;
        }
        return false;
    };

    if (!release_slots(pool + PAYLOAD_TRAMP_POOL_USER_SLOTS_OFF, meta.user_slot_count))
        release_slots(pool + PAYLOAD_TRAMP_POOL_KERNEL_SLOTS_OFF, meta.kernel_slot_count);
}

static bool PayloadPmoWriteLegacyHookSlotNative(payload_u64 slot,
                                                payload_u64 target_va,
                                                payload_u64 next_va,
                                                const unsigned char* old_bytes,
                                                const unsigned char* next_old,
                                                unsigned int old_size,
                                                payload_u64 process,
                                                payload_u64 blank,
                                                payload_u64 type,
                                                bool filter_by_process,
                                                bool auto_enable,
                                                payload_u64 fake_target_hva,
                                                payload_u64 tramp_va,
                                                payload_u64 bp_rip,
                                                payload_u64 target_resume)
{
    if (!PayloadIsKernelPointer(slot) ||
        !target_va ||
        !old_bytes ||
        !next_old ||
        !old_size ||
        !type ||
        !tramp_va ||
        !bp_rip ||
        !target_resume)
    {
        return false;
    }

    payload_u64 slot_size = g_cached_hv_diag.vt_hook_slot_size;
    if (!slot_size || slot_size > 0x1000 || slot_size < 0xC1ull)
        return false;

    PayloadZeroMemory((void*)slot, slot_size);
    PayloadWriteHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_data_address, target_va);
    PayloadWriteHostU64(slot + PAYLOAD_VT_HOOK_DATA_OFF_NEXT_ADDRESS, next_va);
    PayloadCopyMemory((void*)(slot + PAYLOAD_VT_HOOK_DATA_OFF_OLD_BYTE), old_bytes, 20);
    PayloadCopyMemory((void*)(slot + PAYLOAD_VT_HOOK_DATA_OFF_NEXT_OLD_BYTE), next_old, 20);
    *(volatile unsigned int*)(slot + PAYLOAD_VT_HOOK_DATA_OFF_SIZE) = (unsigned int)old_size;
    if (g_cached_hv_diag.vt_hook_slot_off_data_process)
        PayloadWriteHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_data_process, process);
    if (g_cached_hv_diag.vt_hook_slot_off_data_blank_memory)
        PayloadWriteHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_data_blank_memory, blank);
    PayloadWriteHostU64(slot + PAYLOAD_VT_HOOK_DATA_OFF_FAKE_MEMORY, fake_target_hva);
    if (g_cached_hv_diag.vt_hook_slot_off_data_type)
        PayloadWriteHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_data_type, type);
    if (g_cached_hv_diag.vt_hook_slot_off_data_dispatch_mode)
        PayloadWriteHostU8(slot + g_cached_hv_diag.vt_hook_slot_off_data_dispatch_mode, 0);
    if (g_cached_hv_diag.vt_hook_slot_off_data_filter_by_process)
        PayloadWriteHostU8(slot + g_cached_hv_diag.vt_hook_slot_off_data_filter_by_process, filter_by_process ? 1 : 0);
    if (g_cached_hv_diag.vt_hook_slot_off_data_is_enable)
        PayloadWriteHostU8(slot + g_cached_hv_diag.vt_hook_slot_off_data_is_enable, auto_enable ? 1 : 0);

    PayloadWriteHostU64(slot + PAYLOAD_VT_HOOK_OFF_FAKE_MEM_HVA, fake_target_hva);
    PayloadWriteHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_trampoline_va, tramp_va);
    PayloadWriteHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_bp_rip, bp_rip);
    PayloadWriteHostU64(slot + g_cached_hv_diag.vt_hook_slot_off_target_resume, target_resume);
    PayloadWriteHostU8(slot + g_cached_hv_diag.vt_hook_slot_off_occupied, 1);
    return true;
}

static bool PayloadPmoInstallLegacyHookNative(payload_u64 process,
                                              payload_u64 target_va,
                                              payload_u64 blank,
                                              payload_u64 type,
                                              bool filter_by_process,
                                              bool auto_enable,
                                              payload_u64 fallback_guest_cr3,
                                              payload_native_hook_install_result* result)
{
    payload_native_hook_install_result local = {};
    local.stage = PAYLOAD_GB_STAGE_NONE;
    local.target = target_va;
    local.blank = blank;
    if (result)
        *result = local;

    if (!target_va || !type)
    {
        local.stage = PAYLOAD_GB_STAGE_VFUNC;
        if (result) *result = local;
        return false;
    }

    payload_u64 existing_slot = 0;
    payload_u64 existing_target = 0;
    payload_u64 existing_blank = 0;
    if (PayloadPmoFindHookSlot(type, target_va, &existing_slot, &existing_target, &existing_blank))
    {
        local.stage = PAYLOAD_GB_STAGE_ALREADY;
        local.target = existing_target;
        local.blank = existing_blank;
        local.slot = existing_slot;
        if (result) *result = local;
        return true;
    }

    if (!g_hv_diag_cache_ready ||
        !PayloadIsKernelPointer(g_cached_hv_diag.vt_hook_table_ptr) ||
        !g_cached_hv_diag.vt_hook_slot_off_data_type ||
        !g_cached_hv_diag.vt_hook_slot_off_bp_rip ||
        !g_cached_hv_diag.vt_hook_slot_off_target_resume ||
        !PayloadEhDiagReady())
    {
        local.stage = PAYLOAD_GB_STAGE_NO_DIAG;
        if (result) *result = local;
        return false;
    }

    if (_InterlockedCompareExchange(&s_payload_native_hook_install_lock, 1, 0) != 0)
    {
        local.stage = PAYLOAD_GB_STAGE_LOCK_BUSY;
        if (result) *result = local;
        return false;
    }

    bool ok = false;
    payload_u64 entry = 0;
    bool entry_freshly_allocated = false;
    payload_u64 tramp_va = 0;
    payload_u64 slot = 0;
    bool ept_queue_attempted = false;

    do
    {
        if (PayloadPmoFindHookSlot(type, target_va, &existing_slot, &existing_target, &existing_blank))
        {
            local.stage = PAYLOAD_GB_STAGE_ALREADY;
            local.target = existing_target;
            local.blank = existing_blank;
            local.slot = existing_slot;
            ok = true;
            break;
        }

        payload_u64 target_cr3 = PayloadPmoEffectiveCr3(process, target_va, fallback_guest_cr3);
        if (!target_cr3)
        {
            local.stage = PAYLOAD_GB_STAGE_NO_CR3;
            break;
        }

        unsigned int instr_size = 0;
        payload_u64 next_va = 0;
        unsigned char old_bytes[20] = {};
        unsigned char next_old[20] = {};
        if (!PayloadPmoDisasmTarget(
                target_cr3,
                target_va,
                &instr_size,
                &next_va,
                old_bytes,
                next_old))
        {
            local.stage = PAYLOAD_GB_STAGE_DISASM;
            break;
        }

        entry = PayloadEhPrepareEntry(
            process,
            target_cr3,
            target_va,
            false,
            false,
            &entry_freshly_allocated);
        if (!entry)
        {
            local.stage = PAYLOAD_GB_STAGE_FAKE_ALLOC;
            break;
        }
        local.entry = entry;

        payload_u64 fake_target_hva = PayloadEhGetFakeHvaForEntry(entry, target_va);
        if (!PayloadIsKernelPointer(fake_target_hva))
        {
            local.stage = PAYLOAD_GB_STAGE_COPY_PAGE;
            break;
        }
        local.fake = fake_target_hva;
        local.orig_pfn =
            PayloadReadHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_orig_pfn);
        local.exec_pfn =
            PayloadReadHostU64(entry + g_cached_hv_diag.ept_hook_entry_off_fake_pfn);
        if (!local.orig_pfn || !local.exec_pfn)
        {
            local.stage = PAYLOAD_GB_STAGE_FAKE_PA;
            break;
        }

        payload_u64 bp_rip = 0;
        payload_u64 target_resume = 0;
        bool is_kernel = PayloadIsKernelPointer(target_va);
        if (!PayloadPmoAllocTrampoline(
                target_va,
                old_bytes,
                instr_size,
                is_kernel,
                &tramp_va,
                &bp_rip,
                &target_resume))
        {
            local.stage = PAYLOAD_GB_STAGE_TRAMP;
            break;
        }
        local.tramp = tramp_va;

        if (!PayloadPmoFindFreeHookSlot(&slot) ||
            !PayloadPmoWriteLegacyHookSlotNative(
                slot,
                target_va,
                next_va,
                old_bytes,
                next_old,
                instr_size,
                process,
                blank,
                type,
                filter_by_process,
                false,
                fake_target_hva,
                tramp_va,
                bp_rip,
                target_resume))
        {
            local.stage = PAYLOAD_GB_STAGE_SLOT;
            break;
        }
        local.slot = slot;

        if (auto_enable)
        {
            PayloadEhApplyEnableTransition(fake_target_hva);
            if (g_cached_hv_diag.vt_hook_slot_off_data_is_enable)
                PayloadWriteHostU8(slot + g_cached_hv_diag.vt_hook_slot_off_data_is_enable, 1);
        }

        payload_u64 pending = 0;
        bool force_deferred_policy = (type >= 22 && type <= 26);
        payload_native_ept_install_policy install_policy =
            force_deferred_policy
                ? PAYLOAD_NATIVE_EPT_POLICY_DEFERRED
                : (PayloadIsKernelPointer(target_va)
                    ? PAYLOAD_NATIVE_EPT_POLICY_IMMEDIATE_ALL
                    : PAYLOAD_NATIVE_EPT_POLICY_DEFERRED);
        if (type >= 18 && type <= 21)
            install_policy = (payload_native_ept_install_policy)VT_MM4_INSTALL_EPT_POLICY;
        ept_queue_attempted = true;
        if (!PayloadEptQueueNativeInstallAllEx(
                local.orig_pfn,
                local.exec_pfn,
                false,
                entry,
                &pending,
                install_policy))
        {
            local.stage = PAYLOAD_GB_STAGE_EPT;
            local.pending = pending;
            break;
        }
        local.pending = pending;

        local.stage = PAYLOAD_GB_STAGE_DONE;
        ok = true;
    } while (false);

    if (!ok)
    {
        if (entry && ept_queue_attempted)
            PayloadEptClearNativePending(entry, local.orig_pfn, local.exec_pfn);
        if (slot && g_cached_hv_diag.vt_hook_slot_off_occupied)
            PayloadWriteHostU8(slot + g_cached_hv_diag.vt_hook_slot_off_occupied, 0);
        if (tramp_va)
            PayloadPmoFreeTrampoline(tramp_va);
        if (entry && entry_freshly_allocated)
        {
            payload_u64 eh_table = PayloadEhTableBase();
            if (eh_table && PayloadEhTableLock(eh_table))
            {
                PayloadEhFreeEntryLocked(eh_table, entry);
                PayloadEhTableUnlock(eh_table);
            }
        }
    }

    _InterlockedExchange(&s_payload_native_hook_install_lock, 0);
    if (result)
        *result = local;
    return ok;
}
