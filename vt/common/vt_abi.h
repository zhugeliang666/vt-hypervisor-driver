#pragma once

// 全 VT 框架轻量共享 ABI 单一真相源（SSOT）：
// 由 VtHypervisor、VtResidentPayload、VtBootstrapDriver 与 loader 共同包含，
// 禁止在各模块手抄版本号或 flags 魔数。

#define MAPCTL_HV_DIAG_MAGIC          0x4D41504856444731ull // MAPHVDG1
#define MAPCTL_HV_DIAG_BASE_U64_COUNT 17ull
#define MAPCTL_HV_DIAG_LAYOUT_VERSION 27ull

// mapctl_hv_diag::flags 位域定义（严禁复用 bit 1 给非 AMD 语义）
#define MAPCTL_HV_DIAG_FLAG_INTEL_VMX        (1ull << 0) // 0x001: Intel VT-x 后端
#define MAPCTL_HV_DIAG_FLAG_AMD_SVM          (1ull << 1) // 0x002: AMD SVM 后端
#define MAPCTL_HV_DIAG_FLAG_PAYLOAD_SUPPLIED (1ull << 8) // 0x100: 由 ResidentPayload 桥接回填

// 94~97 号跨端统一 Hypercall 编号单一真相源
#define VT_ABI_HC_VERIFY_HIDE_PFN_LIST 94ull
#define VT_ABI_HC_UNHIDE_PFN_LIST      95ull
#define VT_ABI_HC_SET_MACHENIKE_STATUS 96ull
#define VT_ABI_HC_GET_MACHENIKE_STATUS 97ull
