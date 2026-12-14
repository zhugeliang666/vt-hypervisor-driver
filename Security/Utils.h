#pragma once
#include <ntdef.h>

#ifndef ROTL64
static __forceinline UINT64 ROTL64(UINT64 x, int b) { return (x << b) | (x >> (64 - b)); }
#endif

#ifndef SIPROUND
#define SIPROUND                                                                                                                           \
    do                                                                                                                                     \
    {                                                                                                                                      \
        v0 += v1;                                                                                                                          \
        v1 = ROTL64(v1, 13);                                                                                                               \
        v1 ^= v0;                                                                                                                          \
        v0 = ROTL64(v0, 32);                                                                                                               \
        v2 += v3;                                                                                                                          \
        v3 = ROTL64(v3, 16);                                                                                                               \
        v3 ^= v2;                                                                                                                          \
        v0 += v3;                                                                                                                          \
        v3 = ROTL64(v3, 21);                                                                                                               \
        v3 ^= v0;                                                                                                                          \
        v2 += v1;                                                                                                                          \
        v1 = ROTL64(v1, 17);                                                                                                               \
        v1 ^= v2;                                                                                                                          \
        v2 = ROTL64(v2, 32);                                                                                                               \
    } while (0)
#endif


#ifdef __cplusplus
// ============================================================
// 编译期宽字符串混淆宏（消除 OLLVM 未加密 L"..." 落盘明文）
// ============================================================
template <SIZE_T... Is> struct MkIdxSeq {};
template <SIZE_T N, SIZE_T... Is> struct MakeMkIdxSeq : MakeMkIdxSeq<N - 1, N - 1, Is...> {};
template <SIZE_T... Is> struct MakeMkIdxSeq<0, Is...> { typedef MkIdxSeq<Is...> Type; };

template <SIZE_T N, USHORT Key>
struct ObfWStrData {
    USHORT buf[N];
    template <SIZE_T... Is>
    constexpr ObfWStrData(const WCHAR (&s)[N], MkIdxSeq<Is...>)
        : buf{ static_cast<USHORT>(static_cast<USHORT>(s[Is]) ^ static_cast<USHORT>(Key + Is * 0x1337U))... } {}
};

template <SIZE_T N, USHORT Key>
struct ObfWStrStack {
    WCHAR plain[N];
    FORCEINLINE ObfWStrStack(const ObfWStrData<N, Key> &enc) {
        volatile USHORT vkey = Key;
        for (SIZE_T i = 0; i < N; i++) {
            plain[i] = static_cast<WCHAR>(enc.buf[i] ^ static_cast<USHORT>(vkey + i * 0x1337U));
        }
    }
    FORCEINLINE operator const WCHAR *() const { return plain; }
};

#define MK_OBF_WSTR(ws) \
    ([&]() -> ObfWStrStack<sizeof(ws) / sizeof(WCHAR), static_cast<USHORT>((__LINE__ * 0x9E37U) ^ 0xA55AU)> { \
        static constexpr ObfWStrData<sizeof(ws) / sizeof(WCHAR), static_cast<USHORT>((__LINE__ * 0x9E37U) ^ 0xA55AU)> enc( \
            ws, MakeMkIdxSeq<sizeof(ws) / sizeof(WCHAR)>::Type()); \
        return ObfWStrStack<sizeof(ws) / sizeof(WCHAR), static_cast<USHORT>((__LINE__ * 0x9E37U) ^ 0xA55AU)>(enc); \
    }())

// ============================================================
// Utils: 驱动内核基础工具类 (纯静态类：哈希计算、导出表解析、字符转换)
// ============================================================
class Utils
{
  public:
    static ULONG HashStringA(IN const PCHAR s, IN SIZE_T Length, IN BOOLEAN bIgnoreCase);
    static ULONG HashStringW(IN const PWCHAR s, IN SIZE_T Length, IN BOOLEAN bIgnoreCase);
    static BOOLEAN HexCharToNibble(IN WCHAR c, OUT UCHAR *n);
    static BOOLEAN GetModuleExport(IN ULONG_PTR BaseAddress, IN ULONG U32FunctionName, OUT ULONG_PTR *FunctionAddress);
    static BOOLEAN GetModuleTextSection(IN ULONG_PTR BaseAddress, OUT ULONG_PTR *TextBase, OUT ULONG_PTR *TextEnd);
    static BOOLEAN IsValidKernelRange(IN const void *ptr, IN SIZE_T size);
    static ULONG_PTR DecodeInlineHookTarget(IN ULONG_PTR fnAddr, OUT BOOLEAN *pbBreakTrapOut = NULL);

    static UINT64 SipHash24(IN const UCHAR key[16], IN const UCHAR *data, IN SIZE_T len);
    static ULONG CalcAdler32(IN const UCHAR *data, IN SIZE_T len);
    static void Rc4Encrypt(IN OUT UCHAR *data, IN ULONG len, IN const UCHAR *key, IN ULONG keyLen);
    static void Rc4Decrypt(IN OUT UCHAR *data, IN ULONG len, IN const UCHAR *key, IN ULONG keyLen);
    static void Sha256(IN const UCHAR *data, IN SIZE_T len, OUT UCHAR digest[32]);
    static BOOLEAN VerifyServerEcdsaP256(IN const UCHAR *message, IN SIZE_T messageLen, IN const UCHAR sig64[64]);

    static FORCEINLINE ULONG HashStringImulMagicExA(IN const PCHAR s, IN SIZE_T Length, IN BOOLEAN bIgnoreCase)
    {
        return HashStringA(s, Length, bIgnoreCase);
    }
    static FORCEINLINE ULONG HashStringImulMagicExW(IN const PWCHAR s, IN SIZE_T Length, IN BOOLEAN bIgnoreCase)
    {
        return HashStringW(s, Length, bIgnoreCase);
    }
};

extern "C"
{
#endif

    UINT64 Utils_SipHash24(IN const UCHAR key[16], IN const UCHAR *data, IN SIZE_T len);
    ULONG Utils_CalcAdler32(IN const UCHAR *data, IN SIZE_T len);
    void Utils_Rc4Encrypt(IN OUT UCHAR *data, IN ULONG len, IN const UCHAR *key, IN ULONG keyLen);
    void Utils_Rc4Decrypt(IN OUT UCHAR *data, IN ULONG len, IN const UCHAR *key, IN ULONG keyLen);


    ULONG Utils_HashStringImulMagicExA(IN const PCHAR s, IN SIZE_T Length, IN BOOLEAN bIgnoreCase);
    ULONG Utils_HashStringImulMagicExW(IN const PWCHAR s, IN SIZE_T Length, IN BOOLEAN bIgnoreCase);
    BOOLEAN Utils_HexCharToNibble(IN WCHAR c, OUT UCHAR *n);
    BOOLEAN Utils_GetModuleExport(IN ULONG_PTR BaseAddress, IN ULONG U32FunctionName, OUT ULONG_PTR *FunctionAddress);

#ifdef __cplusplus
}
#endif
