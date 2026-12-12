#include "UsbIdentitySpoofer.h"
#include "usb_hub.h"

#if ENABLE_TRANSPORT_MODES

/*
 * ============================================================================
 * UsbIdentitySpoofer — ADR-0198 S1（单目标定稿）
 *
 * 铁律：
 * 1. 唯一目标：框架 UsbHub_Init 已穿透定位并 ObReferenceObject 保活的 USBHUB3 PDO
 *    （UsbHub_GetTargetPdo）。不遍历 DeviceObject->NextDevice，不发任何 IRP，
 *    不写任何 MajorFunction 槽位，ACE 的 dispatch 自校验（0x14000B159）无从命中。
 * 2. 只改 4 个 WCHAR：VID_/PID_ 锚点、&MI、实例段一律原样，Length / MaximumLength /
 *    Buffer 三字段绝不触碰，因此零分配、零所有权转移、卸载可逆。
 * 3. 门禁：扩展指针 → devnode 的取值路径先按 ACE 实测 0x138，失败再以 8 字节步长
 *    自学习 0x80..0x180；每个候选必须通过 高半区 + MmIsAddressValid + UNICODE_STRING
 *    字段合理性 + VID_/PID_ 锚点 四重校验，严禁裸解引用（ADR-0046）。
 * 4. 幂等三态：当前值 == 真实值 → 写入伪造值；当前值 == 伪造值 → 跳过；
 *    其余值 → 不动（防误伤同锚点其他设备）。
 * ============================================================================
 */

namespace
{
// ACE-CORE302706 实测取值路径（ADR-0198）：
//   *(PVOID*)(DevObj + 0x138) = 内存扩展，*(PVOID*)(扩展 + 0x28) = _DEVICE_NODE，
//   InstancePath 恒为 _DEVICE_NODE + 0x28（0x140027645: lea 0x28(%rdi),%rbx）。
const ULONG MK_DEVOBJ_EXT_OFFSET = 0x138;
const ULONG MK_DEVNODE_IN_EXT = 0x28;
const ULONG MK_INSTANCE_PATH_OFF = 0x28;
const ULONG MK_EXT_SCAN_LO = 0x080;
const ULONG MK_EXT_SCAN_HI = 0x180;
const ULONG MK_PATH_MAX_CHARS = 0x200;
const ULONG MK_MAX_TRACKED_PDOS = 32;
const ULONG MK_USBCCGP_SCAN_LIMIT = 128;
const ULONG MK_USBC_TAG = 0x43627355UL; // 'UsbC'
const ULONG MK_FDOC_TAG = 0x436F6446UL; // 'FdoC'

// 2s 自愈节拍（QPC 单位由频率换算）
const LONGLONG MK_ENFORCE_INTERVAL_SEC = 2;

struct MK_USB_ID_MAP
{
    USHORT RealVid, RealPid, FakeVid, FakePid;
};

// 现场实测：GMK 宏键盘复合设备 → 伪装为罗技统一接收器
const MK_USB_ID_MAP kIdMap[] = {
    {0x0EA0, 0x7301, 0x046D, 0xC52B},
};
const ULONG kIdMapCount = sizeof(kIdMap) / sizeof(kIdMap[0]);

struct MK_TARGET_NODE
{
    PDEVICE_OBJECT Pdo;
    BOOLEAN IsParent;
    BOOLEAN HasRef;
};

struct MK_USB_SPOOF_REC
{
    PDEVICE_OBJECT Pdo;
    USHORT RealVid, RealPid, FakeVid, FakePid;
    BOOLEAN IsParent;
    BOOLEAN Active;
};

MK_USB_SPOOF_REC g_Recs[MK_MAX_TRACKED_PDOS] = {};
MACHENIKE_KERNEL_INTERFACE *g_SpoofUserVar = NULL;
LONGLONG g_NextEnforceTick = 0;

#if ENABLE_DBG_LOG
enum SPOOF_DBG_STATE
{
    SPOOF_DBG_NONE = 0,
    SPOOF_DBG_NOT_READY,
    SPOOF_DBG_NO_PDO,
    SPOOF_DBG_SWEEP
};

SPOOF_DBG_STATE g_LastDbgState = SPOOF_DBG_NONE;
PDEVICE_OBJECT g_LastDbgHubPdo = NULL;
ULONG g_LastDbgTotal = 0;
ULONG g_LastDbgAlready = 0;
ULONG g_LastDbgUnmapped = 0;
ULONG g_LastDbgFailed = 0;

BOOLEAN ShouldLogSimple(SPOOF_DBG_STATE st)
{
    if (g_LastDbgState == st && g_LastDbgHubPdo == NULL)
        return FALSE;
    g_LastDbgState = st;
    g_LastDbgHubPdo = NULL;
    g_LastDbgTotal = 0;
    g_LastDbgAlready = 0;
    g_LastDbgUnmapped = 0;
    g_LastDbgFailed = 0;
    return TRUE;
}

BOOLEAN ShouldLogSweep(_In_ PDEVICE_OBJECT hubPdo, ULONG total, ULONG applied, ULONG already, ULONG unmapped, ULONG failed)
{
    if (applied == 0 && g_LastDbgState == SPOOF_DBG_SWEEP && g_LastDbgHubPdo == hubPdo && g_LastDbgTotal == total &&
        g_LastDbgAlready == already && g_LastDbgUnmapped == unmapped && g_LastDbgFailed == failed)
    {
        return FALSE;
    }
    g_LastDbgState = SPOOF_DBG_SWEEP;
    g_LastDbgHubPdo = hubPdo;
    g_LastDbgTotal = total;
    g_LastDbgAlready = already;
    g_LastDbgUnmapped = unmapped;
    g_LastDbgFailed = failed;
    return TRUE;
}

VOID ResetLogState(VOID)
{
    g_LastDbgState = SPOOF_DBG_NONE;
    g_LastDbgHubPdo = NULL;
    g_LastDbgTotal = 0;
    g_LastDbgAlready = 0;
    g_LastDbgUnmapped = 0;
    g_LastDbgFailed = 0;
}

VOID FormatPathAscii(_In_opt_ PUNICODE_STRING pPath, _Out_writes_(cbOut) CHAR *pszOut, ULONG cbOut)
{
    if (!pszOut || cbOut == 0)
        return;
    pszOut[0] = '\0';
    if (!pPath || !pPath->Buffer || pPath->Length < sizeof(WCHAR))
        return;
    ULONG cch = pPath->Length / sizeof(WCHAR);
    if (cch >= cbOut)
        cch = cbOut - 1;
    for (ULONG i = 0; i < cch; ++i)
    {
        const WCHAR wc = pPath->Buffer[i];
        pszOut[i] = (wc >= 0x20 && wc <= 0x7E) ? (CHAR)wc : '?';
    }
    pszOut[cch] = '\0';
}
#endif

__forceinline BOOLEAN KvaSpotOk(_In_opt_ PVOID p)
{
    const ULONG_PTR v = (ULONG_PTR)p;
    return (v >= 0xFFFF800000000000ULL && v < 0xFFFFFFFFFF000000ULL);
}

__forceinline BOOLEAN RangeOk(_In_opt_ const VOID *p, _In_ SIZE_T cb)
{
    if (!p || cb == 0 || !g_SpoofUserVar || !g_SpoofUserVar->Func.MmIsAddressValid)
        return FALSE;
    const ULONG_PTR start = (ULONG_PTR)p;
    const ULONG_PTR end = start + (cb - 1);
    if (end < start || !KvaSpotOk((PVOID)start) || !KvaSpotOk((PVOID)end))
        return FALSE;
    const ULONG_PTR lastPage = end & ~(ULONG_PTR)(PAGE_SIZE - 1);
    for (ULONG_PTR page = start & ~(ULONG_PTR)(PAGE_SIZE - 1);; page += PAGE_SIZE)
    {
        if (!g_SpoofUserVar->Func.MmIsAddressValid((PVOID)page))
            return FALSE;
        if (page >= lastPage)
            break;
    }
    return TRUE;
}

__forceinline WCHAR UpcaseW(WCHAR c) { return (c >= L'a' && c <= L'z') ? (WCHAR)(c - 0x20) : c; }

__forceinline BOOLEAN IsHexW(WCHAR c)
{
    return (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'F') || (c >= L'a' && c <= L'f');
}

__forceinline USHORT Hex4(_In_reads_(4) const WCHAR *p)
{
    USHORT v = 0;
    for (ULONG i = 0; i < 4; ++i)
    {
        const WCHAR c = UpcaseW(p[i]);
        const USHORT d = (c <= L'9') ? (USHORT)(c - L'0') : (USHORT)(c - L'A' + 10);
        v = (USHORT)((v << 4) | d);
    }
    return v;
}

VOID FormatHex4(_Out_writes_(4) WCHAR *p, USHORT v)
{
    for (ULONG i = 0; i < 4; ++i)
    {
        const USHORT nib = (USHORT)((v >> ((3 - i) * 4)) & 0xF);
        p[i] = (WCHAR)(nib <= 9 ? (L'0' + nib) : (L'A' + nib - 10));
    }
}

// UNICODE_STRING 合理性 + 全串逐页映射 + 锚点存在性（VID_ 与 PID_ 同时出现才认可是设备实例路径）
BOOLEAN PathUsable(_In_opt_ PUNICODE_STRING pPath)
{
    if (!RangeOk(pPath, sizeof(UNICODE_STRING)))
        return FALSE;
    const USHORT len = pPath->Length;
    const USHORT maxLen = pPath->MaximumLength;
    const WCHAR *buf = pPath->Buffer;
    if (len == 0 || (len & 1) || len > MK_PATH_MAX_CHARS * sizeof(WCHAR) || maxLen < len)
        return FALSE;
    if (!RangeOk(buf, len))
        return FALSE;

    const ULONG cch = len / sizeof(WCHAR);
    BOOLEAN fVid = FALSE, fPid = FALSE;
    for (ULONG i = 0; i + 4 <= cch; ++i)
    {
        const WCHAR *s = buf + i;
        if (UpcaseW(s[1]) != L'I' || UpcaseW(s[2]) != L'D' || s[3] != L'_')
            continue;
        const WCHAR h0 = UpcaseW(s[0]);
        if (h0 == L'V')
            fVid = TRUE;
        else if (h0 == L'P')
            fPid = TRUE;
        if (fVid && fPid)
            return TRUE;
    }
    return FALSE;
}

// 候选指针视为 _DEVICE_NODE：InstancePath 内嵌在 +0x28
PUNICODE_STRING TryAsDevNode(_In_opt_ PVOID pDevNode)
{
    if (!KvaSpotOk(pDevNode))
        return NULL;
    PUNICODE_STRING pPath = (PUNICODE_STRING)((PUCHAR)pDevNode + MK_INSTANCE_PATH_OFF);
    return PathUsable(pPath) ? pPath : NULL;
}

// 候选指针视为设备扩展：+0x28 可能是 devnode 指针，也可能是 devnode 本体
PUNICODE_STRING TryAsExtension(_In_opt_ PVOID pExt, _Out_opt_ PBOOLEAN pDirectNode)
{
    if (!KvaSpotOk(pExt))
        return NULL;
    const PUCHAR pField = (const PUCHAR)pExt + MK_DEVNODE_IN_EXT;
    if (RangeOk(pField, sizeof(ULONG_PTR)))
    {
        const ULONG_PTR inner = *(const ULONG_PTR *)pField;
        PUNICODE_STRING pPath = TryAsDevNode((PVOID)inner);
        if (pPath)
        {
            if (pDirectNode)
                *pDirectNode = FALSE;
            return pPath;
        }
    }
    PUNICODE_STRING pDirect = TryAsDevNode(pExt);
    if (pDirect && pDirectNode)
        *pDirectNode = TRUE;
    return pDirect;
}

PUNICODE_STRING ResolveInstancePath(_In_ PDEVICE_OBJECT pTarget, _Out_opt_ PULONG pFoundOff, _Out_opt_ PBOOLEAN pDirectNode)
{
    if (!KvaSpotOk(pTarget))
        return NULL;

    // 主路径：ACE 实测偏移
    const PUCHAR pPrimary = (const PUCHAR)pTarget + MK_DEVOBJ_EXT_OFFSET;
    if (RangeOk(pPrimary, sizeof(ULONG_PTR)))
    {
        PUNICODE_STRING pPath = TryAsExtension((PVOID)*(const ULONG_PTR *)pPrimary, pDirectNode);
        if (pPath)
        {
            if (pFoundOff)
                *pFoundOff = MK_DEVOBJ_EXT_OFFSET;
            return pPath;
        }
    }

    // 回退：8 字节步长自学习（字段按 8 字节对齐，ADR-0198 修正 2）
    for (ULONG off = MK_EXT_SCAN_LO; off <= MK_EXT_SCAN_HI; off += sizeof(PVOID))
    {
        if (off == MK_DEVOBJ_EXT_OFFSET)
            continue;
        const PUCHAR pSlot = (const PUCHAR)pTarget + off;
        if (!RangeOk(pSlot, sizeof(ULONG_PTR)))
            continue;
        PUNICODE_STRING pPath = TryAsExtension((PVOID)*(const ULONG_PTR *)pSlot, pDirectNode);
        if (pPath)
        {
            if (pFoundOff)
                *pFoundOff = off;
            return pPath;
        }
    }
    return NULL;
}

BOOLEAN ParseVidPid(_In_opt_ PUNICODE_STRING pPath, _Out_ USHORT *pVid, _Out_ USHORT *pPid)
{
    if (!pPath || !pPath->Buffer || !pVid || !pPid)
        return FALSE;

    const ULONG cch = pPath->Length / sizeof(WCHAR);
    BOOLEAN fVid = FALSE, fPid = FALSE;
    for (ULONG i = 0; i + 8 <= cch; ++i)
    {
        const WCHAR *s = pPath->Buffer + i;
        const BOOLEAN bVid = (UpcaseW(s[0]) == L'V' && UpcaseW(s[1]) == L'I' && UpcaseW(s[2]) == L'D' && s[3] == L'_');
        const BOOLEAN bPid = (UpcaseW(s[0]) == L'P' && UpcaseW(s[1]) == L'I' && UpcaseW(s[2]) == L'D' && s[3] == L'_');
        if (!bVid && !bPid)
            continue;

        const WCHAR *h = s + 4;
        if (!IsHexW(h[0]) || !IsHexW(h[1]) || !IsHexW(h[2]) || !IsHexW(h[3]))
            continue;

        if (bVid && !fVid)
        {
            *pVid = Hex4(h);
            fVid = TRUE;
        }
        else if (bPid && !fPid)
        {
            *pPid = Hex4(h);
            fPid = TRUE;
        }
        if (fVid && fPid)
            return TRUE;
    }
    return FALSE;
}

const MK_USB_ID_MAP *FindMapByReal(USHORT vid, USHORT pid)
{
    for (ULONG i = 0; i < kIdMapCount; ++i)
    {
        if (kIdMap[i].RealVid == vid && kIdMap[i].RealPid == pid)
            return &kIdMap[i];
    }
    return NULL;
}

const MK_USB_ID_MAP *FindMapByFake(USHORT vid, USHORT pid)
{
    for (ULONG i = 0; i < kIdMapCount; ++i)
    {
        if (kIdMap[i].FakeVid == vid && kIdMap[i].FakePid == pid)
            return &kIdMap[i];
    }
    return NULL;
}

// 复用 usb_hub.c 实测路径：验证 usbccgp 子 PDO ('PdoC') 是否指向同一父 USBHUB3 PDO 的 'FdoC'
BOOLEAN ChildBelongsToHubPdo(_In_ PDEVICE_OBJECT pCand, _In_ PDEVICE_OBJECT pHubPdo)
{
    PVOID pExt = pCand->DeviceExtension;
    if (!RangeOk(pExt, 0x168))
        return FALSE;

    const PUCHAR pChildExt = (const PUCHAR)pExt;
    for (ULONG off = 0x80; off <= 0x160; off += sizeof(PVOID))
    {
        const ULONG checkOff = (off == 0x80) ? 0xF0 : ((off == 0xF0) ? 0x80 : off);
        const ULONG_PTR candFdoExt = *(const ULONG_PTR *)(pChildExt + checkOff);
        if ((candFdoExt & 0x7) != 0 || candFdoExt == (ULONG_PTR)pExt || candFdoExt < 8)
            continue;
        const PUCHAR pFdoExt = (const PUCHAR)candFdoExt;
        if (!RangeOk(pFdoExt - 8, 0x28))
            continue;
        if (*(const ULONG *)(pFdoExt - 8) == MK_USBC_TAG && *(const ULONG *)pFdoExt == MK_FDOC_TAG &&
            *(PDEVICE_OBJECT const *)(pFdoExt + 0x18) == pHubPdo)
        {
            return TRUE;
        }
    }
    return FALSE;
}

VOID AppendUniqueNode(_Inout_updates_(maxCount) MK_TARGET_NODE *nodes, _Inout_ PULONG pCount, ULONG maxCount,
                      _In_opt_ PDEVICE_OBJECT pDev, BOOLEAN isParent)
{
    if (!pDev || !pCount || *pCount >= maxCount)
        return;
    for (ULONG i = 0; i < *pCount; ++i)
    {
        if (nodes[i].Pdo == pDev)
            return;
    }
    BOOLEAN hasRef = FALSE;
    if (g_SpoofUserVar && g_SpoofUserVar->Func.ObfReferenceObject && g_SpoofUserVar->Func.ObfDereferenceObject)
    {
        g_SpoofUserVar->Func.ObfReferenceObject(pDev);
        hasRef = TRUE;
    }
    nodes[*pCount].Pdo = pDev;
    nodes[*pCount].IsParent = isParent;
    nodes[*pCount].HasRef = hasRef;
    (*pCount)++;
}

VOID ReleaseTargetPdos(_Inout_updates_(count) MK_TARGET_NODE *nodes, ULONG count)
{
    for (ULONG i = 0; i < count; ++i)
    {
        if (nodes[i].HasRef && nodes[i].Pdo && g_SpoofUserVar && g_SpoofUserVar->Func.ObfDereferenceObject)
            g_SpoofUserVar->Func.ObfDereferenceObject(nodes[i].Pdo);
        nodes[i].Pdo = NULL;
        nodes[i].HasRef = FALSE;
    }
}

ULONG CollectTargetPdos(_In_ PDEVICE_OBJECT pHubPdo, _In_opt_ PDEVICE_OBJECT pLowerPdo,
                        _Out_writes_(maxCount) MK_TARGET_NODE *nodes, ULONG maxCount)
{
    ULONG count = 0;
    AppendUniqueNode(nodes, &count, maxCount, pHubPdo, TRUE);

    if (pLowerPdo && pLowerPdo != pHubPdo && RangeOk(pLowerPdo, sizeof(DEVICE_OBJECT)))
    {
        PDRIVER_OBJECT pDrv = pLowerPdo->DriverObject;
        if (RangeOk(pDrv, sizeof(DRIVER_OBJECT)))
        {
            const BOOLEAN canRef =
                (g_SpoofUserVar && g_SpoofUserVar->Func.ObfReferenceObject && g_SpoofUserVar->Func.ObfDereferenceObject);
            if (canRef)
                g_SpoofUserVar->Func.ObfReferenceObject(pDrv);

            PDEVICE_OBJECT pCand = pDrv->DeviceObject;
            for (ULONG iter = 0; iter < MK_USBCCGP_SCAN_LIMIT && pCand && count < maxCount; ++iter)
            {
                if (!RangeOk(pCand, sizeof(DEVICE_OBJECT)))
                    break;
                PDEVICE_OBJECT pNext = pCand->NextDevice;
                if (pCand != pHubPdo && ChildBelongsToHubPdo(pCand, pHubPdo))
                    AppendUniqueNode(nodes, &count, maxCount, pCand, FALSE);
                pCand = pNext;
            }

            if (canRef)
                g_SpoofUserVar->Func.ObfDereferenceObject(pDrv);
        }
        // 兜底确保当前通信子 PDO (如 MI_05) 不遗漏
        AppendUniqueNode(nodes, &count, maxCount, pLowerPdo, FALSE);
    }
    return count;
}

VOID RecordSpoofedPdo(_In_ PDEVICE_OBJECT pPdo, BOOLEAN isParent, _In_ const MK_USB_ID_MAP *pMap)
{
    MK_USB_SPOOF_REC *pFree = NULL;
    for (ULONG i = 0; i < MK_MAX_TRACKED_PDOS; ++i)
    {
        if (g_Recs[i].Active && g_Recs[i].Pdo == pPdo)
        {
            pFree = &g_Recs[i];
            break;
        }
        if (!g_Recs[i].Active && !pFree)
            pFree = &g_Recs[i];
    }
    if (!pFree)
        return;
    pFree->Pdo = pPdo;
    pFree->RealVid = pMap->RealVid;
    pFree->RealPid = pMap->RealPid;
    pFree->FakeVid = pMap->FakeVid;
    pFree->FakePid = pMap->FakePid;
    pFree->IsParent = isParent;
    pFree->Active = TRUE;
}

#if ENABLE_DBG_LOG
VOID VerifyAndLogAllPdos(_In_ PDEVICE_OBJECT pHubPdo, _In_opt_ PDEVICE_OBJECT pLowerPdo, _In_z_ PCSTR pszPhase)
{
    MK_TARGET_NODE verifyNodes[MK_MAX_TRACKED_PDOS] = {};
    const ULONG count = CollectTargetPdos(pHubPdo, pLowerPdo, verifyNodes, MK_MAX_TRACKED_PDOS);
    ULONG verifiedFake = 0, stillReal = 0, other = 0, failed = 0;

    DBG("[*] UsbIdentitySpoofer: %s verify traversal begin (hubPdo=%p, lowerPdo=%p, count=%u)", pszPhase, pHubPdo,
        pLowerPdo, count);
    for (ULONG i = 0; i < count; ++i)
    {
        const MK_TARGET_NODE &n = verifyNodes[i];
        PCSTR role = n.IsParent ? "PARENT" : "CHILD ";
        ULONG foundOff = 0;
        BOOLEAN directNode = FALSE;
        PUNICODE_STRING pPath = ResolveInstancePath(n.Pdo, &foundOff, &directNode);
        if (!pPath)
        {
            ++failed;
            DBG("[-]   [%u] %s pdo=%p [RESOLVE_FAIL]", i, role, n.Pdo);
            continue;
        }
        CHAR pathBuf[160];
        FormatPathAscii(pPath, pathBuf, sizeof(pathBuf));
        USHORT vid = 0, pid = 0;
        if (!ParseVidPid(pPath, &vid, &pid))
        {
            ++failed;
            DBG("[-]   [%u] %s pdo=%p off=0x%X direct=%u [PARSE_FAIL] path=%s", i, role, n.Pdo, foundOff,
                directNode ? 1U : 0U, pathBuf);
            continue;
        }
        PCSTR tag = "OTHER";
        if (FindMapByFake(vid, pid))
        {
            tag = "SPOOFED";
            ++verifiedFake;
        }
        else if (FindMapByReal(vid, pid))
        {
            tag = "REAL";
            ++stillReal;
        }
        else
        {
            ++other;
        }
        DBG("[+]   [%u] %s pdo=%p off=0x%X direct=%u id=%04X:%04X [%s] path=%s", i, role, n.Pdo, foundOff,
            directNode ? 1U : 0U, vid, pid, tag, pathBuf);
    }
    DBG("[+] UsbIdentitySpoofer: %s verify traversal end (total=%u, spoofed=%u, real=%u, other=%u, failed=%u)", pszPhase,
        count, verifiedFake, stillReal, other, failed);
    ReleaseTargetPdos(verifyNodes, count);
}
#endif

// 三态等长覆写：仅当锚点后 4 位 hex == from 时改写为 to，返回命中数
ULONG SpoofVidPidInPath(_In_ PUNICODE_STRING pPath, USHORT fromVid, USHORT fromPid, USHORT toVid, USHORT toPid)
{
    if (!pPath || !pPath->Buffer)
        return 0;

    const ULONG cch = pPath->Length / sizeof(WCHAR);
    ULONG hits = 0;
    for (ULONG i = 0; i + 8 <= cch; ++i)
    {
        WCHAR *s = pPath->Buffer + i;
        const BOOLEAN bVid = (UpcaseW(s[0]) == L'V' && UpcaseW(s[1]) == L'I' && UpcaseW(s[2]) == L'D' && s[3] == L'_');
        const BOOLEAN bPid = (UpcaseW(s[0]) == L'P' && UpcaseW(s[1]) == L'I' && UpcaseW(s[2]) == L'D' && s[3] == L'_');
        if (!bVid && !bPid)
            continue;

        WCHAR *h = s + 4;
        if (!IsHexW(h[0]) || !IsHexW(h[1]) || !IsHexW(h[2]) || !IsHexW(h[3]))
            continue;

        const USHORT cur = Hex4(h);
        const USHORT from = bVid ? fromVid : fromPid;
        const USHORT to = bVid ? toVid : toPid;
        if (cur != from || cur == to)
            continue;

        FormatHex4(h, to);
        ++hits;
    }
    return hits;
}

// 2s 节流：QPC 不可用时退化为每次调用都执行（幂等且极轻，不失安全）
BOOLEAN EnforceDue(VOID)
{
    if (!g_SpoofUserVar || !g_SpoofUserVar->Func.KeQueryPerformanceCounter)
        return TRUE;

    LARGE_INTEGER freq = {0};
    LARGE_INTEGER now = g_SpoofUserVar->Func.KeQueryPerformanceCounter(&freq);
    if (freq.QuadPart <= 0)
        return TRUE;

    const LONGLONG interval = freq.QuadPart * MK_ENFORCE_INTERVAL_SEC;
    if (g_NextEnforceTick == 0 || now.QuadPart >= g_NextEnforceTick)
    {
        g_NextEnforceTick = now.QuadPart + interval;
        return TRUE;
    }
    return FALSE;
}
} // namespace

NTSTATUS UsbIdentitySpoofer::Initialize(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!UserVar)
        return STATUS_INVALID_PARAMETER;

    g_SpoofUserVar = UserVar;
    for (ULONG i = 0; i < MK_MAX_TRACKED_PDOS; ++i)
        g_Recs[i].Active = FALSE;
    g_NextEnforceTick = 0;
#if ENABLE_DBG_LOG
    ResetLogState();
#endif

    DBG("[+] UsbIdentitySpoofer: init (%u map entries, target %04X:%04X -> %04X:%04X, mmValid=%p)", kIdMapCount,
        kIdMap[0].RealVid, kIdMap[0].RealPid, kIdMap[0].FakeVid, kIdMap[0].FakePid, UserVar->Func.MmIsAddressValid);
    return STATUS_SUCCESS;
}

VOID UsbIdentitySpoofer::Enforce(VOID)
{
    if (!g_SpoofUserVar)
        return;

    if (!UsbHub_IsReady())
    {
#if ENABLE_DBG_LOG
        if (ShouldLogSimple(SPOOF_DBG_NOT_READY))
            DBG("[*] UsbIdentitySpoofer: skip enforce (UsbHub not ready)");
#endif
        return;
    }

    PDEVICE_OBJECT pHubPdo = UsbHub_GetTargetPdo();
    if (!pHubPdo)
    {
#if ENABLE_DBG_LOG
        if (ShouldLogSimple(SPOOF_DBG_NO_PDO))
            DBG("[*] UsbIdentitySpoofer: skip enforce (target PDO is NULL)");
#endif
        return;
    }

    PDEVICE_OBJECT pLowerPdo = UsbHub_GetLowerPdo();
    MK_TARGET_NODE nodes[MK_MAX_TRACKED_PDOS] = {};
    const ULONG count = CollectTargetPdos(pHubPdo, pLowerPdo, nodes, MK_MAX_TRACKED_PDOS);

    ULONG appliedCount = 0, alreadyCount = 0, unmappedCount = 0, failedCount = 0;
    for (ULONG i = 0; i < count; ++i)
    {
        const MK_TARGET_NODE &n = nodes[i];
        ULONG foundOff = 0;
        BOOLEAN directNode = FALSE;
        PUNICODE_STRING pPath = ResolveInstancePath(n.Pdo, &foundOff, &directNode);
        if (!pPath)
        {
            ++failedCount;
            continue;
        }

        USHORT curVid = 0, curPid = 0;
        if (!ParseVidPid(pPath, &curVid, &curPid))
        {
            ++failedCount;
            continue;
        }

        const MK_USB_ID_MAP *pMap = FindMapByReal(curVid, curPid);
        if (!pMap)
        {
            if (FindMapByFake(curVid, curPid))
                ++alreadyCount;
            else
                ++unmappedCount;
            continue;
        }

        const ULONG hits = SpoofVidPidInPath(pPath, pMap->RealVid, pMap->RealPid, pMap->FakeVid, pMap->FakePid);
        if (!hits)
        {
            ++failedCount;
            continue;
        }

        RecordSpoofedPdo(n.Pdo, n.IsParent, pMap);
        ++appliedCount;
    }

    ReleaseTargetPdos(nodes, count);

#if ENABLE_DBG_LOG
    if (ShouldLogSweep(pHubPdo, count, appliedCount, alreadyCount + appliedCount, unmappedCount, failedCount))
    {
        DBG("[+] UsbIdentitySpoofer: sweep done (total=%u, newlyApplied=%u, alreadySpoofed=%u, unmapped=%u, failed=%u)",
            count, appliedCount, alreadyCount, unmappedCount, failedCount);
        VerifyAndLogAllPdos(pHubPdo, pLowerPdo, "enforce");
    }
#endif
}

VOID UsbIdentitySpoofer::Restore(VOID)
{
    // 复位节流计时，避免 <2s 热插拔重连后首轮 Enforce 被跳过
    g_NextEnforceTick = 0;
#if ENABLE_DBG_LOG
    ResetLogState();
#endif

    ULONG activeCount = 0;
    for (ULONG i = 0; i < MK_MAX_TRACKED_PDOS; ++i)
    {
        if (g_Recs[i].Active)
            ++activeCount;
    }
    if (activeCount == 0)
    {
        DBG("[*] UsbIdentitySpoofer: skip restore (inactive)");
        return;
    }

    PDEVICE_OBJECT pHubPdo = UsbHub_IsReady() ? UsbHub_GetTargetPdo() : NULL;
    PDEVICE_OBJECT pLowerPdo = UsbHub_IsReady() ? UsbHub_GetLowerPdo() : NULL;
    ULONG restoredCount = 0;

    if (pHubPdo)
    {
        MK_TARGET_NODE liveNodes[MK_MAX_TRACKED_PDOS] = {};
        const ULONG liveCount = CollectTargetPdos(pHubPdo, pLowerPdo, liveNodes, MK_MAX_TRACKED_PDOS);

        // 仅还原仍在当前存活列表中的 PDO，避免设备拔出后解引用悬空指针 (ADR-0198 修正 4)
        for (ULONG i = 0; i < MK_MAX_TRACKED_PDOS; ++i)
        {
            if (!g_Recs[i].Active)
                continue;
            BOOLEAN isLive = FALSE;
            for (ULONG j = 0; j < liveCount; ++j)
            {
                if (liveNodes[j].Pdo == g_Recs[i].Pdo)
                {
                    isLive = TRUE;
                    break;
                }
            }
            if (!isLive)
                continue;
            PUNICODE_STRING pPath = ResolveInstancePath(g_Recs[i].Pdo, NULL, NULL);
            if (pPath && SpoofVidPidInPath(pPath, g_Recs[i].FakeVid, g_Recs[i].FakePid, g_Recs[i].RealVid, g_Recs[i].RealPid) > 0)
                ++restoredCount;
        }
        ReleaseTargetPdos(liveNodes, liveCount);
        DBG("[+] UsbIdentitySpoofer: restore done (restored=%u, tracked=%u)", restoredCount, activeCount);
#if ENABLE_DBG_LOG
        VerifyAndLogAllPdos(pHubPdo, pLowerPdo, "restore");
#endif
    }
    else
    {
        DBG("[-] UsbIdentitySpoofer: skip restore (UsbHub not ready or PDO NULL, tracked=%u)", activeCount);
    }

    for (ULONG i = 0; i < MK_MAX_TRACKED_PDOS; ++i)
        g_Recs[i].Active = FALSE;
}

/* C 侧桥接：Transport 层（*.c）无 C++ 类视图，统一走这两个导出 */
extern "C" VOID UsbIdentitySpoofer_Tick(_In_ MACHENIKE_KERNEL_INTERFACE *UserVar)
{
    if (!g_SpoofUserVar && UserVar)
        (VOID)UsbIdentitySpoofer::Initialize(UserVar);
    if (!EnforceDue())
        return;
    UsbIdentitySpoofer::Enforce();
}

extern "C" VOID UsbIdentitySpoofer_Restore(VOID) { UsbIdentitySpoofer::Restore(); }

#else
typedef int dummy_usb_identity_spoofer_translation_unit;
#endif
