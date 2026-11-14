/*
 * SRP-6a サーバ側 + 3072bit 専用の多倍長演算 (モンゴメリ乗算)。
 * 作業領域は static に置いてスタック消費を抑えている (再入不可)。
 */
#include "hap_srp.h"

#include <string.h>

#include "hap_crypto.h"

/* Debug ビルド (-Og) でも暗号計算だけは最適化する。RP2040 では数倍の差になる */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("O3")
#endif

#define NW 96 /* 3072 / 32 */

typedef uint32_t bn[NW];

/* RFC 5054 / RFC 3526 の 3072bit 素数。生成元 g = 5 */
static const char N_HEX[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";

static uint8_t N_bytes[HAP_SRP_NLEN];
static bn N, R2, ONE;
static uint32_t n0inv;
static int ready;

static void bn_from_bytes(bn r, const uint8_t *b, size_t len)
{
    memset(r, 0, sizeof(bn));
    for (size_t i = 0; i < len && i < HAP_SRP_NLEN; i++)
        r[i / 4] |= (uint32_t)b[len - 1 - i] << (8 * (i % 4));
}

static void bn_to_bytes(const bn a, uint8_t out[HAP_SRP_NLEN])
{
    for (size_t i = 0; i < HAP_SRP_NLEN; i++)
        out[HAP_SRP_NLEN - 1 - i] = (uint8_t)(a[i / 4] >> (8 * (i % 4)));
}

static int bn_cmp(const bn a, const bn b)
{
    for (int i = NW - 1; i >= 0; i--) {
        if (a[i] > b[i]) return 1;
        if (a[i] < b[i]) return -1;
    }
    return 0;
}

static int bn_is_zero(const bn a)
{
    uint32_t x = 0;
    for (int i = 0; i < NW; i++) x |= a[i];
    return x == 0;
}

static void bn_sub(bn r, const bn a, const bn b)
{
    uint64_t borrow = 0;
    for (int i = 0; i < NW; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - borrow;
        r[i] = (uint32_t)d;
        borrow = (d >> 32) & 1;
    }
}

/* r = (a + b) mod N。a, b < N */
static void bn_addmod(bn r, const bn a, const bn b)
{
    uint64_t c = 0;
    for (int i = 0; i < NW; i++) {
        c += (uint64_t)a[i] + b[i];
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    if (c || bn_cmp(r, N) >= 0) bn_sub(r, r, N);
}

/*
 * モンゴメリ乗算: r = a * b / 2^3072 mod N
 *
 * RP2040 (Cortex-M0+) には 32x32→64bit の乗算命令が無く、64bit 演算はソフトウェア処理で遅い。
 * そこで M0+ では数値を 16bit ずつに区切り、1 命令で済む 16x16→32bit 乗算だけで計算する
 * (リトルエンディアンなので同じメモリを uint16_t の列として読める)。
 */
#ifndef HAP_SRP_16BIT
#if defined(__ARM_ARCH_6M__)
#define HAP_SRP_16BIT 1
#else
#define HAP_SRP_16BIT 0
#endif
#endif

#if HAP_SRP_16BIT

#if defined(__GNUC__)
typedef uint16_t __attribute__((may_alias)) limb16;
#else
typedef uint16_t limb16;
#endif
#define NH (2 * NW)

static void montmul(bn r, const bn a32, const bn b32)
{
    static uint32_t t32[NW + 1];
    limb16 *t = (limb16 *)t32;
    const limb16 *a = (const limb16 *)a32, *b = (const limb16 *)b32, *n = (const limb16 *)N;
    const uint32_t n0 = n0inv & 0xffff;
    uint32_t c;
    int i, j;

    memset(t32, 0, sizeof t32);
    for (i = 0; i < NH; i++) {
        const uint32_t bi = b[i];
        uint32_t m;

        c = 0;
        for (j = 0; j < NH; j++) {
            c += (uint32_t)a[j] * bi + t[j];
            t[j] = (limb16)c;
            c >>= 16;
        }
        c += t[NH];
        t[NH] = (limb16)c;
        t[NH + 1] = (limb16)(c >> 16);

        m = (t[0] * n0) & 0xffff;
        c = (m * n[0] + t[0]) >> 16;
        for (j = 1; j < NH; j++) {
            c += m * n[j] + t[j];
            t[j - 1] = (limb16)c;
            c >>= 16;
        }
        c += t[NH];
        t[NH - 1] = (limb16)c;
        t[NH] = (limb16)(t[NH + 1] + (c >> 16));
    }
    if (t[NH] || bn_cmp(t32, N) >= 0) bn_sub(r, t32, N);
    else memcpy(r, t32, sizeof(bn));
}

#else

static void montmul(bn r, const bn a, const bn b)
{
    static uint32_t t[NW + 2];
    uint64_t c;
    int i, j;

    memset(t, 0, sizeof t);
    for (i = 0; i < NW; i++) {
        uint32_t bi = b[i], m;

        c = 0;
        for (j = 0; j < NW; j++) {
            c += (uint64_t)a[j] * bi + t[j];
            t[j] = (uint32_t)c;
            c >>= 32;
        }
        c += t[NW];
        t[NW] = (uint32_t)c;
        t[NW + 1] = (uint32_t)(c >> 32);

        m = t[0] * n0inv;
        c = (uint64_t)m * N[0] + t[0];
        c >>= 32;
        for (j = 1; j < NW; j++) {
            c += (uint64_t)m * N[j] + t[j];
            t[j - 1] = (uint32_t)c;
            c >>= 32;
        }
        c += t[NW];
        t[NW - 1] = (uint32_t)c;
        t[NW] = t[NW + 1] + (uint32_t)(c >> 32);
    }
    if (t[NW] || bn_cmp(t, N) >= 0) bn_sub(r, t, N);
    else memcpy(r, t, sizeof(bn));
}

#endif

static void bn_mulmod(bn r, const bn a, const bn b)
{
    static bn t;
    montmul(t, a, b);
    montmul(r, t, R2);
}

/* r = base ^ exp mod N。exp はビッグエンディアンのバイト列。4bit ずつまとめて処理する */
static void bn_modexp(bn r, const bn base, const uint8_t *exp, size_t elen)
{
    static bn tbl[16], acc;
    int started = 0;

    montmul(tbl[0], ONE, R2); /* モンゴメリ表現の 1 */
    montmul(tbl[1], base, R2);
    for (int i = 2; i < 16; i++) montmul(tbl[i], tbl[i - 1], tbl[1]);
    memcpy(acc, tbl[0], sizeof(bn));

    for (size_t i = 0; i < 2 * elen; i++) {
        int nib = (i & 1) ? (exp[i / 2] & 15) : (exp[i / 2] >> 4);
        if (started)
            for (int k = 0; k < 4; k++) montmul(acc, acc, acc);
        if (nib) {
            montmul(acc, acc, tbl[nib]);
            started = 1;
        }
    }
    montmul(r, acc, ONE);
}

static void srp_setup(void)
{
    uint32_t y = 1;

    if (ready) return;
    for (int i = 0; i < HAP_SRP_NLEN; i++) {
        uint8_t v = 0;
        for (int k = 0; k < 2; k++) {
            char ch = N_HEX[2 * i + k];
            v = (uint8_t)((v << 4) | (ch <= '9' ? ch - '0' : ch - 'A' + 10));
        }
        N_bytes[i] = v;
    }
    bn_from_bytes(N, N_bytes, HAP_SRP_NLEN);

    /* n0inv = -N^-1 mod 2^32 (ニュートン法) */
    for (int i = 0; i < 5; i++) y *= 2 - N[0] * y;
    n0inv = (uint32_t)0 - y;

    memset(ONE, 0, sizeof ONE);
    ONE[0] = 1;

    /* R2 = 2^(2*3072) mod N */
    memcpy(R2, ONE, sizeof(bn));
    for (int i = 0; i < 2 * 32 * NW; i++) bn_addmod(R2, R2, R2);
    ready = 1;
}

void hap_srp_set_verifier(hap_srp_t *s, const char *user, const char *password, const uint8_t salt[16])
{
    static bn v, t;
    uint8_t h[64];
    hap_sha512_ctx c;

    srp_setup();
    memcpy(s->salt, salt, 16);

    /* x = H(salt | H(user ":" password)),  v = g^x */
    hap_sha512_init(&c);
    hap_sha512_update(&c, user, strlen(user));
    hap_sha512_update(&c, ":", 1);
    hap_sha512_update(&c, password, strlen(password));
    hap_sha512_final(&c, h);
    hap_sha512_init(&c);
    hap_sha512_update(&c, salt, 16);
    hap_sha512_update(&c, h, 64);
    hap_sha512_final(&c, h);

    memset(t, 0, sizeof t);
    t[0] = 5;
    bn_modexp(v, t, h, 64);
    bn_to_bytes(v, s->v);
}

void hap_srp_set_key(hap_srp_t *s, const uint8_t b[32])
{
    static bn v, t, u;
    static uint8_t pad[HAP_SRP_NLEN];
    uint8_t h[64];
    hap_sha512_ctx c;

    srp_setup();
    memcpy(s->b, b, 32);
    bn_from_bytes(v, s->v, HAP_SRP_NLEN);
    memset(t, 0, sizeof t);
    t[0] = 5;

    /* k = H(N | PAD(g)) */
    memset(pad, 0, sizeof pad);
    pad[HAP_SRP_NLEN - 1] = 5;
    hap_sha512_init(&c);
    hap_sha512_update(&c, N_bytes, HAP_SRP_NLEN);
    hap_sha512_update(&c, pad, HAP_SRP_NLEN);
    hap_sha512_final(&c, h);

    /* B = k*v + g^b */
    bn_from_bytes(u, h, 64);
    bn_mulmod(u, u, v);
    bn_modexp(t, t, b, 32);
    bn_addmod(t, t, u);
    bn_to_bytes(t, s->B);
}

int hap_srp_finish(hap_srp_t *s, const char *user, const uint8_t *A, size_t a_len)
{
    static bn a, v, t;
    static uint8_t pad[HAP_SRP_NLEN];
    uint8_t h[64], hn[64], hu[64];
    static const uint8_t g = 5;
    hap_sha512_ctx c;

    srp_setup();
    if (a_len == 0 || a_len > HAP_SRP_NLEN) return -1;
    bn_from_bytes(a, A, a_len);
    if (bn_cmp(a, N) >= 0 || bn_is_zero(a)) return -1;

    /* u = H(PAD(A) | PAD(B)) */
    bn_to_bytes(a, pad);
    hap_sha512_init(&c);
    hap_sha512_update(&c, pad, HAP_SRP_NLEN);
    hap_sha512_update(&c, s->B, HAP_SRP_NLEN);
    hap_sha512_final(&c, h);

    /* S = (A * v^u)^b,  K = H(S) */
    bn_from_bytes(v, s->v, HAP_SRP_NLEN);
    bn_modexp(t, v, h, 64);
    bn_mulmod(t, t, a);
    bn_modexp(t, t, s->b, 32);
    bn_to_bytes(t, pad);
    hap_sha512(pad, HAP_SRP_NLEN, s->K);

    /* M1 = H(H(N) xor H(g) | H(user) | salt | A | B | K) */
    hap_sha512(N_bytes, HAP_SRP_NLEN, hn);
    hap_sha512(&g, 1, h);
    for (int i = 0; i < 64; i++) hn[i] ^= h[i];
    hap_sha512(user, strlen(user), hu);
    hap_sha512_init(&c);
    hap_sha512_update(&c, hn, 64);
    hap_sha512_update(&c, hu, 64);
    hap_sha512_update(&c, s->salt, 16);
    hap_sha512_update(&c, A, a_len);
    hap_sha512_update(&c, s->B, HAP_SRP_NLEN);
    hap_sha512_update(&c, s->K, 64);
    hap_sha512_final(&c, s->M1);

    /* M2 = H(A | M1 | K) */
    hap_sha512_init(&c);
    hap_sha512_update(&c, A, a_len);
    hap_sha512_update(&c, s->M1, 64);
    hap_sha512_update(&c, s->K, 64);
    hap_sha512_final(&c, s->M2);
    return 0;
}
