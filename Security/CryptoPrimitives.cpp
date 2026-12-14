#include "Common.h"
#include "Utils.h"

// ============================================================
// 密码学与哈希安全算法原语 (独立编译单元，专享重度 LLVM 混淆)
// 包含: SipHash24, CalcAdler32, Rc4Encrypt, Rc4Decrypt
// ============================================================

UINT64 Utils::SipHash24(IN const UCHAR key[16], IN const UCHAR *data, IN SIZE_T len)
{
    UINT64 k0 = *(const UINT64 *)(key);
    UINT64 k1 = *(const UINT64 *)(key + 8);
    UINT64 v0 = k0 ^ 0x736f6d6570736575ULL;
    UINT64 v1 = k1 ^ 0x646f72616e646f6dULL;
    UINT64 v2 = k0 ^ 0x6c7967656e657261ULL;
    UINT64 v3 = k1 ^ 0x7465646279746573ULL;

    SIZE_T nblocks = len / 8;
    for (SIZE_T i = 0; i < nblocks; i++)
    {
        UINT64 m = *(const UINT64 *)(data + i * 8);
        v3 ^= m;
        SIPROUND;
        SIPROUND;
        v0 ^= m;
    }

    const UCHAR *end = data + nblocks * 8;
    UINT64 b = ((UINT64)len) << 56;
    SIZE_T left = len & 7;
    for (SIZE_T j = left - 1; j < left; j--)
    {
        b |= ((UINT64)end[j]) << (j * 8);
    }
    v3 ^= b;
    SIPROUND;
    SIPROUND;
    v0 ^= b;
    v2 ^= 0xff;
    SIPROUND;
    SIPROUND;
    SIPROUND;
    SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

ULONG Utils::CalcAdler32(IN const UCHAR *data, IN SIZE_T len)
{
    if (!data || len == 0)
        return 1;
    ULONG a = 1, b = 0;
    for (SIZE_T i = 0; i < len; i++)
    {
        a = (a + data[i]) % 65521;
        b = (b + a) % 65521;
    }
    return (b << 16) | a;
}

void Utils::Rc4Encrypt(IN OUT UCHAR *data, IN ULONG len, IN const UCHAR *key, IN ULONG keyLen)
{
    if (!data || len == 0 || !key || keyLen == 0)
        return;

    UCHAR S[256];
    for (ULONG i = 0; i < 256; i++)
        S[i] = (UCHAR)i;
    ULONG j = 0;
    for (ULONG i = 0; i < 256; i++)
    {
        j = (j + S[i] + key[i % keyLen]) & 0xFF;
        UCHAR tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
    }
    ULONG i = 0;
    j = 0;
    for (ULONG k = 0; k < len; k++)
    {
        i = (i + 1) & 0xFF;
        j = (j + S[i]) & 0xFF;
        UCHAR tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
        data[k] ^= S[(S[i] + S[j]) & 0xFF];
    }
}

void Utils::Rc4Decrypt(IN OUT UCHAR *data, IN ULONG len, IN const UCHAR *key, IN ULONG keyLen)
{
    Rc4Encrypt(data, len, key, keyLen);
}

// 零 IAT 纯 C SHA-256 与 NIST P-256 ECDSA 验签原语 (遵守 ADR-0001)
static __forceinline ULONG Ror32(ULONG x, int n) { return (x >> n) | (x << (32 - n)); }

void Utils::Sha256(IN const UCHAR *data, IN SIZE_T len, OUT UCHAR out32[32])
{
    static const ULONG K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    ULONG H[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };

    auto processBlock = [&](const UCHAR *blk) {
        ULONG W[64];
        for (int i = 0; i < 16; i++) {
            W[i] = ((ULONG)blk[i*4] << 24) | ((ULONG)blk[i*4+1] << 16) | ((ULONG)blk[i*4+2] << 8) | blk[i*4+3];
        }
        for (int i = 16; i < 64; i++) {
            ULONG s0 = Ror32(W[i-15], 7) ^ Ror32(W[i-15], 18) ^ (W[i-15] >> 3);
            ULONG s1 = Ror32(W[i-2], 17) ^ Ror32(W[i-2], 19) ^ (W[i-2] >> 10);
            W[i] = W[i-16] + s0 + W[i-7] + s1;
        }
        ULONG a=H[0], b=H[1], c=H[2], d=H[3], e=H[4], f=H[5], g=H[6], h=H[7];
        for (int i = 0; i < 64; i++) {
            ULONG S1 = Ror32(e, 6) ^ Ror32(e, 11) ^ Ror32(e, 25);
            ULONG ch = (e & f) ^ ((~e) & g);
            ULONG temp1 = h + S1 + ch + K[i] + W[i];
            ULONG S0 = Ror32(a, 2) ^ Ror32(a, 13) ^ Ror32(a, 22);
            ULONG maj = (a & b) ^ (a & c) ^ (b & c);
            ULONG temp2 = S0 + maj;
            h = g; g = f; f = e; e = d + temp1; d = c; c = b; b = a; a = temp1 + temp2;
        }
        H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
    };

    UCHAR buf[64];
    SIZE_T pos = 0;
    while (pos + 64 <= len) {
        processBlock(data + pos);
        pos += 64;
    }
    SIZE_T rem = len - pos;
    for (SIZE_T i = 0; i < 64; i++) buf[i] = (i < rem) ? data[pos + i] : 0;
    buf[rem] = 0x80;
    if (rem >= 56) {
        processBlock(buf);
        for (SIZE_T i = 0; i < 64; i++) buf[i] = 0;
    }
    UINT64 bitLen = (UINT64)len * 8ULL;
    for (int i = 0; i < 8; i++) buf[56 + i] = (UCHAR)(bitLen >> ((7 - i) * 8));
    processBlock(buf);

    for (int i = 0; i < 8; i++) {
        out32[i*4+0] = (UCHAR)(H[i] >> 24);
        out32[i*4+1] = (UCHAR)(H[i] >> 16);
        out32[i*4+2] = (UCHAR)(H[i] >> 8);
        out32[i*4+3] = (UCHAR)(H[i]);
    }
}

// 256-bit 无符号大整数 (小端序 8x uint32) 用于纯 C NIST P-256 验签
struct U256 { ULONG w[8]; };

static const U256 P256_P = {{ 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000, 0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF }};
static const U256 P256_N = {{ 0xFC632551, 0xF3B9CAC2, 0xA7179E84, 0xBCE6FAAD, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000, 0xFFFFFFFF }};
static const U256 P256_B = {{ 0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6, 0x651D06B0, 0x769886BC, 0xB3EBBD55, 0xAA3A93E7, 0x5AC635D8 }};
static const U256 P256_GX = {{ 0xD898C296, 0xF4A13945, 0x2DEB33A0, 0x77037D81, 0x63A440F2, 0xF8BCE6E5, 0xE12C4247, 0x6B17D1F2 }};
static const U256 P256_GY = {{ 0x37BF51F5, 0xCBB64068, 0x6B315ECE, 0x2BCE3357, 0x7C0F9E16, 0x8EE7EB4A, 0xFE1A7F9B, 0x4FE342E2 }};

static void BeBytesToU256(const UCHAR b[32], U256 *out) {
    for (int i = 0; i < 8; i++) {
        int off = (7 - i) * 4;
        out->w[i] = ((ULONG)b[off] << 24) | ((ULONG)b[off+1] << 16) | ((ULONG)b[off+2] << 8) | b[off+3];
    }
}
static int Cmp256(const U256 *a, const U256 *b) {
    for (int i = 7; i >= 0; i--) {
        if (a->w[i] != b->w[i]) return (a->w[i] > b->w[i]) ? 1 : -1;
    }
    return 0;
}
static BOOLEAN IsZero256(const U256 *a) {
    for (int i = 0; i < 8; i++) if (a->w[i] != 0) return FALSE;
    return TRUE;
}
static ULONG Add256Raw(const U256 *a, const U256 *b, U256 *r) {
    UINT64 c = 0;
    for (int i = 0; i < 8; i++) {
        UINT64 s = (UINT64)a->w[i] + b->w[i] + c;
        r->w[i] = (ULONG)s;
        c = s >> 32;
    }
    return (ULONG)c;
}
static ULONG Sub256Raw(const U256 *a, const U256 *b, U256 *r) {
    INT64 borrow = 0;
    for (int i = 0; i < 8; i++) {
        INT64 d = (INT64)a->w[i] - (INT64)b->w[i] - borrow;
        if (d < 0) { d += 0x100000000LL; borrow = 1; } else { borrow = 0; }
        r->w[i] = (ULONG)d;
    }
    return (ULONG)borrow;
}
static void ModAdd(const U256 *a, const U256 *b, const U256 *m, U256 *r) {
    ULONG c = Add256Raw(a, b, r);
    if (c || Cmp256(r, m) >= 0) Sub256Raw(r, m, r);
}
static void ModSub(const U256 *a, const U256 *b, const U256 *m, U256 *r) {
    if (Sub256Raw(a, b, r)) Add256Raw(r, m, r);
}
static void ModMul(const U256 *a, const U256 *b, const U256 *m, U256 *r) {
    U256 res = { 0 };
    U256 cur = *a;
    for (int i = 0; i < 256; i++) {
        if ((b->w[i >> 5] >> (i & 31)) & 1U) ModAdd(&res, &cur, m, &res);
        ModAdd(&cur, &cur, m, &cur);
    }
    *r = res;
}
static void ModInv(const U256 *a, const U256 *m, U256 *r) {
    // Fermat: a^(m-2) mod m (P256_P 与 P256_N 均为素数)
    U256 two = {{2,0,0,0,0,0,0,0}};
    U256 exp;
    Sub256Raw(m, &two, &exp);
    U256 res = {{1,0,0,0,0,0,0,0}};
    U256 base = *a;
    for (int i = 0; i < 256; i++) {
        if ((exp.w[i >> 5] >> (i & 31)) & 1U) ModMul(&res, &base, m, &res);
        ModMul(&base, &base, m, &base);
    }
    *r = res;
}

struct EcPt { U256 x, y; BOOLEAN inf; };
struct EcPtJac { U256 X, Y, Z; BOOLEAN inf; };

static void EcDoubleJac(const EcPtJac *p, EcPtJac *r) {
    if (p->inf || IsZero256(&p->Y) || IsZero256(&p->Z)) { r->inf = TRUE; return; }
    U256 z2, xmz2, xpz2, prod, m, y2, y4, s, s2, x3, y3, z3, twoY, eightY4;
    U256 three = {{3,0,0,0,0,0,0,0}}, eight = {{8,0,0,0,0,0,0,0}};

    ModMul(&p->Z, &p->Z, &P256_P, &z2);
    ModSub(&p->X, &z2, &P256_P, &xmz2);
    ModAdd(&p->X, &z2, &P256_P, &xpz2);
    ModMul(&xmz2, &xpz2, &P256_P, &prod);
    ModMul(&prod, &three, &P256_P, &m);

    ModMul(&p->Y, &p->Y, &P256_P, &y2);
    ModMul(&p->X, &y2, &P256_P, &s);
    ModAdd(&s, &s, &P256_P, &s);
    ModAdd(&s, &s, &P256_P, &s); // S = 4 * X * Y^2

    ModMul(&m, &m, &P256_P, &x3);
    ModAdd(&s, &s, &P256_P, &s2);
    ModSub(&x3, &s2, &P256_P, &x3);

    ModSub(&s, &x3, &P256_P, &y3);
    ModMul(&m, &y3, &P256_P, &y3);
    ModMul(&y2, &y2, &P256_P, &y4);
    ModMul(&y4, &eight, &P256_P, &eightY4);
    ModSub(&y3, &eightY4, &P256_P, &y3);

    ModAdd(&p->Y, &p->Y, &P256_P, &twoY);
    ModMul(&twoY, &p->Z, &P256_P, &z3);

    r->X = x3; r->Y = y3; r->Z = z3; r->inf = FALSE;
}

static void EcAddJac(const EcPtJac *p, const EcPtJac *q, EcPtJac *r) {
    if (p->inf) { *r = *q; return; }
    if (q->inf) { *r = *p; return; }
    U256 z1z1, z2z2, u1, u2, s1, s2, h, rr, hh, hhh, v, v2, x3, y3, z3, t;

    ModMul(&p->Z, &p->Z, &P256_P, &z1z1);
    ModMul(&q->Z, &q->Z, &P256_P, &z2z2);
    ModMul(&p->X, &z2z2, &P256_P, &u1);
    ModMul(&q->X, &z1z1, &P256_P, &u2);
    ModMul(&q->Z, &z2z2, &P256_P, &t);
    ModMul(&p->Y, &t, &P256_P, &s1);
    ModMul(&p->Z, &z1z1, &P256_P, &t);
    ModMul(&q->Y, &t, &P256_P, &s2);

    if (Cmp256(&u1, &u2) == 0) {
        if (Cmp256(&s1, &s2) == 0) { EcDoubleJac(p, r); return; }
        r->inf = TRUE; return;
    }

    ModSub(&u2, &u1, &P256_P, &h);
    ModSub(&s2, &s1, &P256_P, &rr);
    ModMul(&h, &h, &P256_P, &hh);
    ModMul(&h, &hh, &P256_P, &hhh);
    ModMul(&u1, &hh, &P256_P, &v);

    ModMul(&rr, &rr, &P256_P, &x3);
    ModSub(&x3, &hhh, &P256_P, &x3);
    ModAdd(&v, &v, &P256_P, &v2);
    ModSub(&x3, &v2, &P256_P, &x3);

    ModSub(&v, &x3, &P256_P, &y3);
    ModMul(&rr, &y3, &P256_P, &y3);
    ModMul(&s1, &hhh, &P256_P, &t);
    ModSub(&y3, &t, &P256_P, &y3);

    ModMul(&p->Z, &q->Z, &P256_P, &t);
    ModMul(&t, &h, &P256_P, &z3);

    r->X = x3; r->Y = y3; r->Z = z3; r->inf = FALSE;
}

static void EcMulJac(const EcPt *pt, const U256 *k, EcPtJac *r) {
    EcPtJac acc; acc.inf = TRUE;
    U256 one = {{1,0,0,0,0,0,0,0}};
    EcPtJac cur = { pt->x, pt->y, one, FALSE };
    for (int i = 0; i < 256; i++) {
        if ((k->w[i >> 5] >> (i & 31)) & 1U) EcAddJac(&acc, &cur, &acc);
        EcDoubleJac(&cur, &cur);
    }
    *r = acc;
}

BOOLEAN Utils::VerifyServerEcdsaP256(IN const UCHAR *msg, IN SIZE_T msgLen, IN const UCHAR sig64[64])
{
    if (!msg || !sig64) return FALSE;
    static const UCHAR s_PubX[32] = {
        0xC9,0x84,0x17,0x8A,0x12,0xBA,0xAA,0x39,0x96,0xD0,0x49,0xCC,0xFF,0x8F,0x3E,0x96,
        0xA9,0x21,0x8B,0xE8,0x1F,0xAB,0x89,0x8C,0xC6,0xE2,0xC9,0x65,0x92,0xAD,0xA3,0x56
    };
    static const UCHAR s_PubY[32] = {
        0x9B,0x98,0xD0,0x3D,0x5D,0x81,0xCF,0xA7,0x58,0x12,0xBE,0xFA,0x2D,0x4D,0x68,0x28,
        0x2F,0xB0,0x27,0x77,0xAC,0xA6,0x82,0xE6,0x2F,0xC6,0x55,0x55,0x43,0xE4,0x2F,0x5B
    };
    UCHAR digest[32];
    Sha256(msg, msgLen, digest);

    U256 r, s, z;
    BeBytesToU256(sig64, &r);
    BeBytesToU256(sig64 + 32, &s);
    BeBytesToU256(digest, &z);
    if (IsZero256(&r) || Cmp256(&r, &P256_N) >= 0) return FALSE;
    if (IsZero256(&s) || Cmp256(&s, &P256_N) >= 0) return FALSE;
    if (Cmp256(&z, &P256_N) >= 0) Sub256Raw(&z, &P256_N, &z);

    U256 w, u1, u2;
    ModInv(&s, &P256_N, &w);
    ModMul(&z, &w, &P256_N, &u1);
    ModMul(&r, &w, &P256_N, &u2);

    EcPt G = { P256_GX, P256_GY, FALSE };
    EcPt Q; Q.inf = FALSE;
    BeBytesToU256(s_PubX, &Q.x);
    BeBytesToU256(s_PubY, &Q.y);

    EcPtJac p1, p2, sum;
    EcMulJac(&G, &u1, &p1);
    EcMulJac(&Q, &u2, &p2);
    EcAddJac(&p1, &p2, &sum);
    if (sum.inf || IsZero256(&sum.Z)) return FALSE;

    U256 z2, z2inv, rx;
    ModMul(&sum.Z, &sum.Z, &P256_P, &z2);
    ModInv(&z2, &P256_P, &z2inv);
    ModMul(&sum.X, &z2inv, &P256_P, &rx);
    if (Cmp256(&rx, &P256_N) >= 0) Sub256Raw(&rx, &P256_N, &rx);
    return (Cmp256(&rx, &r) == 0) ? TRUE : FALSE;
}

extern "C"
{
    UINT64 Utils_SipHash24(IN const UCHAR key[16], IN const UCHAR *data, IN SIZE_T len)
    {
        return Utils::SipHash24(key, data, len);
    }
    ULONG Utils_CalcAdler32(IN const UCHAR *data, IN SIZE_T len)
    {
        return Utils::CalcAdler32(data, len);
    }
    void Utils_Rc4Encrypt(IN OUT UCHAR *data, IN ULONG len, IN const UCHAR *key, IN ULONG keyLen)
    {
        Utils::Rc4Encrypt(data, len, key, keyLen);
    }
    void Utils_Rc4Decrypt(IN OUT UCHAR *data, IN ULONG len, IN const UCHAR *key, IN ULONG keyLen)
    {
        Utils::Rc4Decrypt(data, len, key, keyLen);
    }
}
