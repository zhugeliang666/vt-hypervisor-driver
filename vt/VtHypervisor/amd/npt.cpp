#include "npt.h"
#include "../base.h"
#include "../vt/page-tables.h"
#include "../base.h"

namespace svm {

namespace {

constexpr u64 paging_nx_bit = 1ull << 63;

static void init_hook_lists(npt_data& npt) {
	npt.hooks.active_list_head = nullptr;
	npt.hooks.free_list_head = &npt.hooks.buffer[0];

	for (size_t i = 0; i < npt.hooks.capacity - 1; ++i)
		npt.hooks.buffer[i].next = &npt.hooks.buffer[i + 1];

	npt.hooks.buffer[npt.hooks.capacity - 1].next = nullptr;
}

static u64 phys_pfn(void* va) {
	return MmGetPhysicalAddress(va).QuadPart >> 12;
}

static u64 phys_pa(void* va) {
	return MmGetPhysicalAddress(va).QuadPart;
}

// NPT 的页表页来自 npt_data::free_pts[]，其物理页可能位于 Host 物理
// 线性窗口（当前窗口为 512 GiB）之外。VM-exit 期间不能依赖
// MmGetVirtualForPhysical()，因为当前 CR3 是自有 Host CR3；同时也不能
// 让 host_physical_to_virtual() 把这些已由本 vCPU 映射的页误判为不可达。
// 优先按 PFN 回查本 vCPU 的页表页，只有不属于本地页表池时才回退到
// Host 物理窗口。该路径仅访问页表元数据，不放宽任意物理内存读取范围。
static void* npt_page_virtual(npt_data& npt, u64 const pfn)
{
	if (!pfn)
		return nullptr;

	size_t const used =
		npt.num_used_free_pts < npt_free_pt_count
			? npt.num_used_free_pts
			: npt_free_pt_count;
	for (size_t i = 0; i < used; ++i)
	{
		if (npt.free_pt_pfns[i] == pfn)
			return npt.free_pts[i];
	}

	return hv::host_physical_to_virtual(pfn << 12);
}

static void fill_pt_from_2mb(pte_64* const pt, pde_2mb_64 const& large_pde) {
	u64 const base_pfn = large_pde.page_frame_number << 9;

	for (size_t i = 0; i < 512; ++i) {
		auto& pte = pt[i];
		pte.flags = 0;
		pte.present = large_pde.present;
		pte.write = large_pde.write;
		pte.supervisor = large_pde.supervisor;
		pte.page_level_write_through = large_pde.page_level_write_through;
		pte.page_level_cache_disable = large_pde.page_level_cache_disable;
		pte.pat = large_pde.pat;
		pte.global = large_pde.global;
		pte.page_frame_number = base_pfn + i;
		pte.execute_disable = large_pde.execute_disable;
	}
}

static bool split_2mb_pde(npt_data& npt, u64 const physical_address) {
	auto const large_pde = get_npt_pde_2mb(npt, physical_address);
	if (!large_pde || !large_pde->large_page)
		return large_pde != nullptr;

	if (npt.num_used_free_pts >= npt_free_pt_count) {
		_InterlockedIncrement64(
			reinterpret_cast<volatile LONG64*>(&npt.split_failures));
		return false;
	}

	size_t const pt_idx = npt.num_used_free_pts++;
	auto const pt = npt.free_pts[pt_idx];
	fill_pt_from_2mb(pt, *large_pde);

	auto& pde = *reinterpret_cast<pde_64*>(large_pde);
	pde.flags = 0;
	pde.present = 1;
	pde.write = 1;
	// AMD NPT uses the normal x86 U/S bit.  DBVM sets US=1 for all nested
	// paging levels so user-模式 guest accesses are not blocked by NPT.
	pde.supervisor = 1;
	pde.page_frame_number = npt.free_pt_pfns[pt_idx];
	mark_npt_structure_changed(npt);
	return true;
}

static void sync_exec_view_high_pml4(npt_data& npt) {
	// 同步 >=512 GiB（pml4[1..511]）动态高物理地址映射到执行视图并置位 NX，
	// 避免 Hook 页内访问大 BAR/MMIO 时在执行视图与普通根之间陷入 #NPF 活锁。
	for (size_t i = 1; i < 512; ++i) {
		if (npt.pml4[i].present) {
			npt.exec_view.pml4[i].flags = npt.pml4[i].flags | paging_nx_bit;
		} else {
			npt.exec_view.pml4[i].flags = 0;
		}
	}
}

static void init_exec_view(npt_data& npt) {
	auto& exec = npt.exec_view;
	RtlZeroMemory(&exec, sizeof(exec));

	auto& pml4e = exec.pml4[0];
	pml4e.flags = 0;
	pml4e.present = 1;
	pml4e.write = 1;
	pml4e.supervisor = 1;
	pml4e.page_frame_number = phys_pfn(exec.pdpt);
	pml4e.execute_disable = 0;

	for (size_t i = 0; i < npt_pd_count; ++i) {
		exec.pdpt[i].flags = npt.pdpt[i].flags;
		exec.pdpt[i].execute_disable = 1;
	}
	sync_exec_view_high_pml4(npt);

	exec.pml4_pa = phys_pa(exec.pml4);
	for (size_t i = 0; i < npt_exec_view_max_blocks; ++i) {
		exec.pd_pfns[i] = phys_pfn(exec.pd_pool[i]);
		exec.pt_pfns[i] = phys_pfn(exec.pt_pool[i]);
	}
	for (size_t i = 0; i < npt_pd_count; ++i)
		exec.pdpt_block_index[i] = 0xFFFFu;
}

static pte_64* normal_pt_for_2mb(npt_data& npt, u64 const physical_address) {
	if (!get_npt_pte(npt, physical_address, true))
		return nullptr;

	u64 const pdpt_idx = (physical_address >> 30) & 0x1ff;
	u64 const pd_idx = (physical_address >> 21) & 0x1ff;
	auto& pde = npt.pds[pdpt_idx][pd_idx];
	if (!pde.present)
		return nullptr;



	return reinterpret_cast<pte_64*>(npt_page_virtual(npt, pde.page_frame_number));
}

static u64 hook_exec_pfn(npt_hook_node const& hook) {
	return hook.view_mode == 1 ? hook.orig_pfn : hook.exec_pfn;
}

static u64 hook_read_pfn(npt_hook_node const& hook) {
	return hook.view_mode == 0 ? hook.orig_pfn :
		hook.view_mode == 1 ? hook.exec_pfn :
		0;
}

static bool npt_exec_view_capacity_valid(npt_data const& npt, u64 const candidate_pfn) {
	u64 pdpt_blocks[npt_exec_view_max_blocks] = {};
	u64 pt_blocks[npt_exec_view_max_blocks] = {};
	size_t pdpt_count = 0;
	size_t pt_count = 0;

	auto add_pfn = [&](u64 const pfn) {
		if ((pfn >> 27) != 0)
			return false;

		u64 const pdpt_block = (pfn >> 18) & 0x1ffull;
		bool pdpt_seen = false;
		for (size_t i = 0; i < pdpt_count; ++i) {
			if (pdpt_blocks[i] == pdpt_block) {
				pdpt_seen = true;
				break;
			}
		}
		if (!pdpt_seen) {
			if (pdpt_count >= npt_exec_view_max_blocks)
				return false;
			pdpt_blocks[pdpt_count++] = pdpt_block;
		}

		u64 const pt_block = pfn & ~0x1ffull;
		for (size_t i = 0; i < pt_count; ++i) {
			if (pt_blocks[i] == pt_block)
				return true;
		}
		if (pt_count >= npt_exec_view_max_blocks)
			return false;
		pt_blocks[pt_count++] = pt_block;
		return true;
	};

	for (auto hook = npt.hooks.active_list_head; hook; hook = hook->next) {
		if (!add_pfn(hook->orig_pfn))
			return false;
	}
	return add_pfn(candidate_pfn);
}

} // namespace

void prepare_npt(npt_data& npt) {
	RtlZeroMemory(&npt, sizeof(npt));

	auto& pml4e = npt.pml4[0];
	pml4e.flags = 0;
	pml4e.present = 1;
	pml4e.write = 1;
	pml4e.supervisor = 1;
	pml4e.page_frame_number = phys_pfn(npt.pdpt);

	for (size_t pdpt_idx = 0; pdpt_idx < npt_pd_count; ++pdpt_idx) {
		auto& pdpte = npt.pdpt[pdpt_idx];
		pdpte.flags = 0;
		pdpte.present = 1;
		pdpte.write = 1;
		pdpte.supervisor = 1;
		pdpte.page_frame_number = phys_pfn(npt.pds_2mb[pdpt_idx]);

		for (size_t pd_idx = 0; pd_idx < 512; ++pd_idx) {
			auto& pde = npt.pds_2mb[pdpt_idx][pd_idx];
			pde.flags = 0;
			pde.present = 1;
			pde.write = 1;
			pde.supervisor = 1;
			pde.large_page = 1;
			pde.page_frame_number = ((pdpt_idx * 512ull) + pd_idx);
		}
	}

	for (size_t i = 0; i < npt_free_pt_count; ++i)
		npt.free_pt_pfns[i] = phys_pfn(npt.free_pts[i]);
	npt.dummy_page_pfn = phys_pfn(npt.dummy_page);
	npt.hook_generation = 1;
	npt.mapping_generation = 1;
	init_hook_lists(npt);
	init_exec_view(npt);
}

pdpte_64* get_npt_pdpte(npt_data& npt, u64 const physical_address) {
	u64 const pml4_idx = (physical_address >> 39) & 0x1ff;
	u64 const pdpt_idx = (physical_address >> 30) & 0x1ff;

	if (pml4_idx == 0) {
		if (pdpt_idx >= npt_pd_count)
			return nullptr;
		return &npt.pdpt[pdpt_idx];
	}

	auto const& pml4e = npt.pml4[pml4_idx];
	if (!pml4e.present)
		return nullptr;

	auto const pdpt = reinterpret_cast<pdpte_64*>(
		npt_page_virtual(npt, pml4e.page_frame_number));
	if (!pdpt)
		return nullptr;

	return &pdpt[pdpt_idx];
}

pde_2mb_64* get_npt_pde_2mb(npt_data& npt, u64 const physical_address) {
	u64 const pml4_idx = (physical_address >> 39) & 0x1ff;
	u64 const pdpt_idx = (physical_address >> 30) & 0x1ff;
	u64 const pd_idx = (physical_address >> 21) & 0x1ff;

	if (pml4_idx == 0) {
		if (pdpt_idx >= npt_pd_count)
			return nullptr;
		return &npt.pds_2mb[pdpt_idx][pd_idx];
	}

	auto const pdpte = get_npt_pdpte(npt, physical_address);
	if (!pdpte || !pdpte->present)
		return nullptr;

	auto const pd = reinterpret_cast<pde_2mb_64*>(
		npt_page_virtual(npt, pdpte->page_frame_number));
	if (!pd)
		return nullptr;

	return &pd[pd_idx];
}

bool ensure_npt_mapped(npt_data& npt, u64 const physical_address) {
	u64 const pml4_idx = (physical_address >> 39) & 0x1ff;
	u64 const pdpt_idx = (physical_address >> 30) & 0x1ff;
	u64 const pd_idx = (physical_address >> 21) & 0x1ff;
	u64 const pt_idx = (physical_address >> 12) & 0x1ff;

	if (pml4_idx >= 512)
		return false;

	auto& pml4e = npt.pml4[pml4_idx];
	if (!pml4e.present) {
		if (pml4_idx == 0 || npt.num_used_free_pts >= npt_free_pt_count)
		{
			_InterlockedIncrement64(
				reinterpret_cast<volatile LONG64*>(&npt.dynamic_map_failures));
			return false;
		}
		size_t const page_idx = npt.num_used_free_pts++;
		RtlZeroMemory(npt.free_pts[page_idx], PAGE_SIZE);
		pml4e.flags = 0;
		pml4e.present = 1;
		pml4e.write = 1;
		pml4e.supervisor = 1;
		pml4e.page_frame_number = npt.free_pt_pfns[page_idx];
		npt.exec_view.pml4[pml4_idx].flags = pml4e.flags | paging_nx_bit;
	}

	auto const pdpte = get_npt_pdpte(npt, physical_address);
	if (!pdpte)
		return false;

	if (!pdpte->present) {
		if ((pml4_idx == 0 && pdpt_idx < npt_pd_count) ||
			npt.num_used_free_pts >= npt_free_pt_count) {
			_InterlockedIncrement64(
				reinterpret_cast<volatile LONG64*>(&npt.dynamic_map_failures));
			return false;
		}
		size_t const page_idx = npt.num_used_free_pts++;
		auto const dyn_pd = reinterpret_cast<pde_2mb_64*>(npt.free_pts[page_idx]);
		u64 const base_2mb_pfn = (pml4_idx << 18) | (pdpt_idx << 9);
		for (size_t i = 0; i < 512; ++i) {
			auto& pde = dyn_pd[i];
			pde.flags = 0;
			pde.present = 1;
			pde.write = 1;
			pde.supervisor = 1;
			pde.large_page = 1;
			pde.page_frame_number = base_2mb_pfn + i;
		}
		pdpte->flags = 0;
		pdpte->present = 1;
		pdpte->write = 1;
		pdpte->supervisor = 1;
		pdpte->page_frame_number = npt.free_pt_pfns[page_idx];
		mark_npt_mapping_changed(npt);
		return true;
	}

	auto const pde_2mb = get_npt_pde_2mb(npt, physical_address);
	if (!pde_2mb)
		return false;

	if (!pde_2mb->present) {
		pde_2mb->flags = 0;
		pde_2mb->present = 1;
		pde_2mb->write = 1;
		pde_2mb->supervisor = 1;
		pde_2mb->large_page = 1;
		pde_2mb->page_frame_number = (pml4_idx << 18) | (pdpt_idx << 9) | pd_idx;
		mark_npt_mapping_changed(npt);
		return true;
	}

	if (pde_2mb->large_page) {
		pde_2mb->write = 1;
		pde_2mb->supervisor = 1;
		pde_2mb->execute_disable = 0;
		return true;
	}

	auto const& pde = *reinterpret_cast<pde_64*>(pde_2mb);
	auto const pt = reinterpret_cast<pte_64*>(
		npt_page_virtual(npt, pde.page_frame_number));
	if (!pt)
		return false;

	auto& pte = pt[pt_idx];
	if (!pte.present) {
		pte.flags = 0;
		pte.present = 1;
		pte.write = 1;
		pte.supervisor = 1;
		pte.page_frame_number = physical_address >> 12;
		pte.execute_disable = 0;
		mark_npt_mapping_changed(npt);
	}
	return true;
}

pte_64* get_npt_pte(npt_data& npt, u64 const physical_address, bool const force_split) {
	auto pde_2mb = get_npt_pde_2mb(npt, physical_address);
	if (!pde_2mb || !pde_2mb->present) {
		// 高于初始 512 GiB identity leaf 的页需要先建立动态 PML4/PDPT/PD
		// 路径。隐藏 PFN 的 VM-exit 路径直接调用本函数；若此处只返回空指针，
		// Guest 随后的首次访问会再次触发 NPF，handle_npf 在映射失败时注入
		// #GP(0)，最终把普通内核线程转成 BugCheck 0x7E。
		if (!force_split || (physical_address >> 52) != 0 ||
			!ensure_npt_mapped(npt, physical_address))
			return nullptr;

		pde_2mb = get_npt_pde_2mb(npt, physical_address);
		if (!pde_2mb || !pde_2mb->present)
			return nullptr;
	}

	if (pde_2mb->large_page) {
		if (!force_split)
			return nullptr;

		if (!split_2mb_pde(npt, physical_address))
			return nullptr;
	}

	auto const pt_idx = (physical_address >> 12) & 0x1ff;
	auto const& pde = *reinterpret_cast<pde_64*>(pde_2mb);
	if (!pde.present)
		return nullptr;

	auto const pt = reinterpret_cast<pte_64*>(npt_page_virtual(npt, pde.page_frame_number));
	if (!pt)
		return nullptr;

	return &pt[pt_idx];
}

bool install_npt_hook(npt_data& npt,
	u64 const original_page_pfn,
	u64 const executable_page_pfn,
	u8 const view_mode)
{
	if (view_mode > 2)
		return false;

	if (auto const existing = find_npt_hook(npt, original_page_pfn))
		return existing->exec_pfn == executable_page_pfn &&
			existing->view_mode == view_mode;

	if (!npt.hooks.free_list_head)
		return false;

	if (!npt_exec_view_capacity_valid(npt, original_page_pfn))
		return false;

	auto const pte = get_npt_pte(npt, original_page_pfn << 12, true);
	if (!pte)
		return false;

	auto const node = npt.hooks.free_list_head;
	npt.hooks.free_list_head = node->next;
	node->next = npt.hooks.active_list_head;
	npt.hooks.active_list_head = node;
	node->orig_pfn = original_page_pfn;
	node->exec_pfn = executable_page_pfn;
	node->view_mode = view_mode;

	// AMD NPT lacks independent 读取 permission. Keep the 默认 读取 view
	// mapped in the normal NPT root and force 执行 through NX.  The
	// optimized NPF handler switches VMCB.N_CR3 to exec_view, where only the
	// active cloaked page is executable and all other execution paths are NX.
	pte->present = 1;
	pte->write = 1;
	pte->supervisor = 1;
	// 普通 NPT 根用于读写视图。模式 2 使用预置 dummy PFN，因此读取
	// Shellcode 页得到全零；执行访问由 NX 触发 NPF 后切换到 exec_view。
	pte->page_frame_number = node->view_mode == 2
		? npt.dummy_page_pfn
		: hook_read_pfn(*node);
	pte->execute_disable = 1;
	mark_npt_structure_changed(npt);
	return true;
}

void remove_npt_hook(npt_data& npt, u64 const original_page_pfn) {
	npt_hook_node* prev = nullptr;
	auto node = npt.hooks.active_list_head;
	while (node) {
		if (node->orig_pfn == original_page_pfn)
			break;
		prev = node;
		node = node->next;
	}

	if (!node)
		return;

	if (prev)
		prev->next = node->next;
	else
		npt.hooks.active_list_head = node->next;

	node->next = npt.hooks.free_list_head;
	npt.hooks.free_list_head = node;

	auto const pte = get_npt_pte(npt, original_page_pfn << 12, false);
	if (pte) {
		pte->present = 1;
		pte->write = 1;
		pte->supervisor = 1;
		pte->page_frame_number = original_page_pfn;
		pte->execute_disable = 0;
		mark_npt_structure_changed(npt);
	}

	if (npt.exec_view.active)
		deactivate_npt_exec_view(npt);
}

npt_hook_node* find_npt_hook(npt_data& npt, u64 const original_page_pfn) {
	for (auto hook = npt.hooks.active_list_head; hook; hook = hook->next) {
		if (hook->orig_pfn == original_page_pfn)
			return hook;
	}

	return nullptr;
}

u64 npt_exec_root_pa(npt_data& npt) {
	if (!npt.exec_view.pml4_pa)
		npt.exec_view.pml4_pa = phys_pa(npt.exec_view.pml4);
	return npt.exec_view.pml4_pa;
}

bool npt_exec_view_active(npt_data const& npt) {
	return npt.exec_view.active;
}

bool activate_npt_exec_view(npt_data& npt, npt_hook_node const& hook) {
	auto& exec = npt.exec_view;
	if (exec.failed_hook_generation == npt.hook_generation)
		return false;

	// 同一代内只尝试一次：容量/映射失败后保持单步安全网，不每次 #NPF 重建。
	auto fail = [&]() {
		exec.failed_hook_generation = npt.hook_generation;
		exec.active = false;
		return false;
	};

	if (!npt_exec_view_capacity_valid(npt, hook.orig_pfn))
		return fail();

	if (exec.cached_hook_generation == npt.hook_generation && exec.pt_count != 0) {
		sync_exec_view_high_pml4(npt);
		exec.active = true;
		exec.active_orig_pfn = hook.orig_pfn;
		exec.active_exec_pfn = hook_exec_pfn(hook);
		exec.active_base_pfn = hook.orig_pfn & ~0x1ffull;
		return true;
	}

	// 构建一份覆盖所有活动 Hook 页的执行视图。普通根仍负责读取，执行
	// 根只把注册页（以及跨页指令所需的相邻未挂钩页）放行，避免单页视图
	// 在 0x4FFF/0x5000 之类边界上反复切根。
	for (size_t i = 0; i < npt_pd_count; ++i) {
		exec.pdpt[i].flags = npt.pdpt[i].flags;
		exec.pdpt[i].execute_disable = 1;
		exec.pdpt_block_index[i] = 0xFFFFu;
	}
	sync_exec_view_high_pml4(npt);
	exec.pd_count = 0;
	exec.pt_count = 0;

	for (auto node = npt.hooks.active_list_head; node; node = node->next) {
		u64 const node_pa = node->orig_pfn << 12;
		if (((node_pa >> 39) & 0x1ff) != 0)
			return fail();

		u64 const pdpt_idx = (node_pa >> 30) & 0x1ff;
		u64 const pd_idx = (node_pa >> 21) & 0x1ff;
		u64 const base_pfn = node->orig_pfn & ~0x1ffull;

		uint16_t pd_slot = exec.pdpt_block_index[pdpt_idx];
		if (pd_slot == 0xFFFFu) {
			if (exec.pd_count >= npt_exec_view_max_blocks)
				return fail();
			pd_slot = exec.pd_count++;
			exec.pdpt_block_index[pdpt_idx] = pd_slot;
			for (size_t i = 0; i < 512; ++i) {
				exec.pd_pool[pd_slot][i].flags =
					npt.pds_2mb[pdpt_idx][i].flags | paging_nx_bit;
			}
			auto& pdpte = exec.pdpt[pdpt_idx];
			pdpte.flags = 0;
			pdpte.present = 1;
			pdpte.write = 1;
			pdpte.supervisor = 1;
			pdpte.page_frame_number = exec.pd_pfns[pd_slot];
			pdpte.execute_disable = 0;
		}

		uint16_t pt_slot = 0xFFFFu;
		for (uint16_t i = 0; i < exec.pt_count; ++i) {
			if (exec.pt_base_pfns[i] == base_pfn) {
				pt_slot = i;
				break;
			}
		}
		if (pt_slot == 0xFFFFu) {
			if (exec.pt_count >= npt_exec_view_max_blocks)
				return fail();
			pt_slot = exec.pt_count++;
			auto const normal_pt = normal_pt_for_2mb(npt, node_pa);
			if (!normal_pt)
				return fail();
			exec.pt_base_pfns[pt_slot] = base_pfn;
			for (size_t i = 0; i < 512; ++i) {
				exec.pt_pool[pt_slot][i].flags = normal_pt[i].flags | paging_nx_bit;
			}
		}

		auto& pde = exec.pd_pool[pd_slot][pd_idx];
		pde.flags = 0;
		pde.present = 1;
		pde.write = 1;
		pde.supervisor = 1;
		pde.page_frame_number = exec.pt_pfns[pt_slot];
		pde.execute_disable = 0;
	}

	for (auto node = npt.hooks.active_list_head; node; node = node->next) {
		u64 const node_pa = node->orig_pfn << 12;
		u64 const pdpt_idx = (node_pa >> 30) & 0x1ff;
		u64 const pd_idx = (node_pa >> 21) & 0x1ff;
		u64 const pt_idx = (node_pa >> 12) & 0x1ff;
		const uint16_t pd_slot = exec.pdpt_block_index[pdpt_idx];
		uint16_t pt_slot = 0xFFFFu;
		for (uint16_t i = 0; i < exec.pt_count; ++i) {
			if (exec.pt_base_pfns[i] == (node->orig_pfn & ~0x1ffull)) {
				pt_slot = i;
				break;
			}
		}
		if (pd_slot == 0xFFFFu || pt_slot == 0xFFFFu)
			return fail();

		auto& pte = exec.pt_pool[pt_slot][pt_idx];
		pte.present = 1;
		pte.write = 1;
		pte.supervisor = 1;
		pte.page_frame_number = hook_exec_pfn(*node);
		pte.execute_disable = 0;
	}

	exec.active = true;
	exec.active_orig_pfn = hook.orig_pfn;
	exec.active_exec_pfn = hook_exec_pfn(hook);
	exec.active_base_pfn = hook.orig_pfn & ~0x1ffull;
	exec.cached_hook_generation = npt.hook_generation;
	exec.failed_hook_generation = 0;
	exec.tlb_flush_required = true;
	return true;
}

void deactivate_npt_exec_view(npt_data& npt) {
	npt.exec_view.active = false;
	npt.exec_view.active_orig_pfn = 0;
	npt.exec_view.active_exec_pfn = 0;
	npt.exec_view.active_base_pfn = 0;
}

void mark_npt_structure_changed(npt_data& npt) {
	++npt.hook_generation;
	if (!npt.hook_generation)
		npt.hook_generation = 1;
}

void mark_npt_mapping_changed(npt_data& npt) {
	++npt.mapping_generation;
	if (!npt.mapping_generation)
		npt.mapping_generation = 1;
}

} // namespace svm
