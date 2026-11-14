/*
 * HAP 用暗号プリミティブ。
 * Curve25519 / Ed25519 は TweetNaCl (public domain) と同じ 16bit x 16 リム方式。
 */
#include "hap_crypto.h"

#include <string.h>

/* Debug ビルド (-Og) でも暗号計算だけは最適化する。RP2040 では数倍の差になる */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("O3")
#endif

int hap_ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}

/* ------------------------------------------------------------------ SHA-512 */

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha512_block(uint64_t st[8], const uint8_t *p)
{
    uint64_t w[16], s[8], t1, t2;
    int i;

    for (i = 0; i < 16; i++) {
        uint64_t v = 0;
        for (int j = 0; j < 8; j++) v = (v << 8) | p[8 * i + j];
        w[i] = v;
    }
    memcpy(s, st, sizeof s);
    for (i = 0; i < 80; i++) {
        if (i >= 16) {
            uint64_t a = w[(i + 1) & 15], b = w[(i + 14) & 15];
            w[i & 15] += (ROR64(a, 1) ^ ROR64(a, 8) ^ (a >> 7)) + w[(i + 9) & 15] +
                         (ROR64(b, 19) ^ ROR64(b, 61) ^ (b >> 6));
        }
        t1 = s[7] + (ROR64(s[4], 14) ^ ROR64(s[4], 18) ^ ROR64(s[4], 41)) +
             ((s[4] & s[5]) ^ (~s[4] & s[6])) + K512[i] + w[i & 15];
        t2 = (ROR64(s[0], 28) ^ ROR64(s[0], 34) ^ ROR64(s[0], 39)) +
             ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
        s[7] = s[6]; s[6] = s[5]; s[5] = s[4]; s[4] = s[3] + t1;
        s[3] = s[2]; s[2] = s[1]; s[1] = s[0]; s[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) st[i] += s[i];
}

void hap_sha512_init(hap_sha512_ctx *c)
{
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    memcpy(c->h, iv, sizeof iv);
    c->total = 0;
    c->n = 0;
}

void hap_sha512_update(hap_sha512_ctx *c, const void *data, size_t len)
{
    const uint8_t *p = data;
    c->total += len;
    while (len) {
        size_t k = 128 - c->n;
        if (k > len) k = len;
        memcpy(c->buf + c->n, p, k);
        c->n += k; p += k; len -= k;
        if (c->n == 128) {
            sha512_block(c->h, c->buf);
            c->n = 0;
        }
    }
}

void hap_sha512_final(hap_sha512_ctx *c, uint8_t out[64])
{
    uint64_t bits = c->total * 8;
    c->buf[c->n++] = 0x80;
    if (c->n > 112) {
        memset(c->buf + c->n, 0, 128 - c->n);
        sha512_block(c->h, c->buf);
        c->n = 0;
    }
    memset(c->buf + c->n, 0, 128 - c->n);
    for (int i = 0; i < 8; i++) c->buf[127 - i] = (uint8_t)(bits >> (8 * i));
    sha512_block(c->h, c->buf);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) out[8 * i + j] = (uint8_t)(c->h[i] >> (56 - 8 * j));
}

void hap_sha512(const void *data, size_t len, uint8_t out[64])
{
    hap_sha512_ctx c;
    hap_sha512_init(&c);
    hap_sha512_update(&c, data, len);
    hap_sha512_final(&c, out);
}

/* ------------------------------------------------------------ HMAC / HKDF */

static void hmac_sha512(const uint8_t *key, size_t klen,
                        const uint8_t *d1, size_t l1, const uint8_t *d2, size_t l2,
                        uint8_t out[64])
{
    uint8_t k[128], pad[128];
    hap_sha512_ctx c;

    memset(k, 0, sizeof k);
    if (klen > 128) hap_sha512(key, klen, k);
    else memcpy(k, key, klen);

    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x36;
    hap_sha512_init(&c);
    hap_sha512_update(&c, pad, 128);
    hap_sha512_update(&c, d1, l1);
    hap_sha512_update(&c, d2, l2);
    hap_sha512_final(&c, out);

    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x5c;
    hap_sha512_init(&c);
    hap_sha512_update(&c, pad, 128);
    hap_sha512_update(&c, out, 64);
    hap_sha512_final(&c, out);
}

void hap_hkdf(const uint8_t *ikm, size_t ikm_len, const char *salt, const char *info, uint8_t out[32])
{
    uint8_t prk[64], okm[64];
    static const uint8_t one = 1;
    hmac_sha512((const uint8_t *)salt, strlen(salt), ikm, ikm_len, NULL, 0, prk);
    hmac_sha512(prk, 64, (const uint8_t *)info, strlen(info), &one, 1, okm);
    memcpy(out, okm, 32);
}

/* ------------------------------------------------------ ChaCha20-Poly1305 */

#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d)                    \
    a += b; d ^= a; d = ROL32(d, 16);     \
    c += d; b ^= c; b = ROL32(b, 12);     \
    a += b; d ^= a; d = ROL32(d, 8);      \
    c += d; b ^= c; b = ROL32(b, 7)

static uint32_t ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, uint8_t ks[64])
{
    uint32_t in[16], x[16];
    int i;

    in[0] = 0x61707865; in[1] = 0x3320646e; in[2] = 0x79622d32; in[3] = 0x6b206574;
    for (i = 0; i < 8; i++) in[4 + i] = ld32(key + 4 * i);
    in[12] = counter;
    for (i = 0; i < 3; i++) in[13 + i] = ld32(nonce + 4 * i);

    memcpy(x, in, sizeof x);
    for (i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (i = 0; i < 16; i++) {
        uint32_t v = x[i] + in[i];
        ks[4 * i] = (uint8_t)v;
        ks[4 * i + 1] = (uint8_t)(v >> 8);
        ks[4 * i + 2] = (uint8_t)(v >> 16);
        ks[4 * i + 3] = (uint8_t)(v >> 24);
    }
}

static void chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                       const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t ks[64];
    while (len) {
        size_t k = len < 64 ? len : 64;
        chacha_block(key, nonce, counter++, ks);
        for (size_t i = 0; i < k; i++) out[i] = in[i] ^ ks[i];
        in += k; out += k; len -= k;
    }
}

typedef struct {
    uint32_t r[17], h[17];
} poly_t;

static void poly_add(uint32_t *h, const uint32_t *c)
{
    uint32_t u = 0;
    for (int j = 0; j < 17; j++) {
        u += h[j] + c[j];
        h[j] = u & 255;
        u >>= 8;
    }
}

static void poly_init(poly_t *p, const uint8_t key[16])
{
    for (int j = 0; j < 17; j++) p->r[j] = p->h[j] = 0;
    for (int j = 0; j < 16; j++) p->r[j] = key[j];
    p->r[3] &= 15; p->r[4] &= 252; p->r[7] &= 15; p->r[8] &= 252;
    p->r[11] &= 15; p->r[12] &= 252; p->r[15] &= 15;
}

/* データを 16 バイト境界までゼロ詰めして吸収する (AEAD 用) */
static void poly_update_padded(poly_t *p, const uint8_t *m, size_t n)
{
    uint32_t c[17], x[17], u;
    uint32_t *h = p->h, *r = p->r;

    while (n > 0) {
        size_t j, k = n < 16 ? n : 16;
        for (j = 0; j < 16; j++) c[j] = j < k ? m[j] : 0;
        c[16] = 1;
        m += k; n -= k;
        poly_add(h, c);
        for (int i = 0; i < 17; i++) {
            x[i] = 0;
            for (int q = 0; q < 17; q++)
                x[i] += h[q] * ((q <= i) ? r[i - q] : 320 * r[i + 17 - q]);
        }
        for (int i = 0; i < 17; i++) h[i] = x[i];
        u = 0;
        for (j = 0; j < 16; j++) { u += h[j]; h[j] = u & 255; u >>= 8; }
        u += h[16]; h[16] = u & 3;
        u = 5 * (u >> 2);
        for (j = 0; j < 16; j++) { u += h[j]; h[j] = u & 255; u >>= 8; }
        u += h[16]; h[16] = u;
    }
}

static void poly_final(poly_t *p, const uint8_t s[16], uint8_t tag[16])
{
    static const uint32_t minusp[17] = {5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 252};
    uint32_t g[17], c[17], mask;
    uint32_t *h = p->h;

    for (int j = 0; j < 17; j++) g[j] = h[j];
    poly_add(h, minusp);
    mask = (uint32_t)0 - (h[16] >> 7);
    for (int j = 0; j < 17; j++) h[j] ^= mask & (g[j] ^ h[j]);
    for (int j = 0; j < 16; j++) c[j] = s[j];
    c[16] = 0;
    poly_add(h, c);
    for (int j = 0; j < 16; j++) tag[j] = (uint8_t)h[j];
}

static void aead_tag(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t len, uint8_t tag[16])
{
    uint8_t pk[64], lens[16];
    poly_t p;

    chacha_block(key, nonce, 0, pk);
    poly_init(&p, pk);
    poly_update_padded(&p, aad, aad_len);
    poly_update_padded(&p, ct, len);
    memset(lens, 0, sizeof lens);
    for (int i = 0; i < 4; i++) {
        lens[i] = (uint8_t)(aad_len >> (8 * i));
        lens[8 + i] = (uint8_t)(len >> (8 * i));
    }
    poly_update_padded(&p, lens, 16);
    poly_final(&p, pk + 16, tag);
}

void hap_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16])
{
    chacha_xor(key, nonce, 1, in, out, len);
    aead_tag(key, nonce, aad, aad_len, out, len, tag);
}

int hap_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t len, uint8_t *out, const uint8_t tag[16])
{
    uint8_t t[16];
    aead_tag(key, nonce, aad, aad_len, in, len, t);
    if (!hap_ct_equal(t, tag, 16)) return -1;
    chacha_xor(key, nonce, 1, in, out, len);
    return 0;
}

/* ------------------------------------------------- Curve25519 体演算 (2^255-19) */

typedef int64_t gf[16];

static const gf gf0 = {0};
static const gf gf1 = {1};
static const gf c121665 = {0xDB41, 1};
static const gf ED_D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                        0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
static const gf ED_D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                         0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
static const gf ED_X = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
static const gf ED_Y = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
static const gf ED_I = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

static void set25519(gf r, const gf a)
{
    for (int i = 0; i < 16; i++) r[i] = a[i];
}

static void car25519(gf o)
{
    int64_t c;
    for (int i = 0; i < 15; i++) {
        o[i] += 65536;
        c = o[i] >> 16;
        o[i + 1] += c - 1;
        o[i] -= c * 65536;
    }
    o[15] += 65536;
    c = o[15] >> 16;
    o[0] += 38 * (c - 1); /* 2^256 = 38 (mod p) */
    o[15] -= c * 65536;
}

static void sel25519(gf p, gf q, int b)
{
    int64_t t, c = ~((int64_t)b - 1);
    for (int i = 0; i < 16; i++) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t *o, const gf n)
{
    int i, j, b;
    gf m, t;
    for (i = 0; i < 16; i++) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static int neq25519(const gf a, const gf b)
{
    uint8_t c[32], d[32];
    pack25519(c, a);
    pack25519(d, b);
    return !hap_ct_equal(c, d, 32);
}

static uint8_t par25519(const gf a)
{
    uint8_t d[32];
    pack25519(d, a);
    return d[0] & 1;
}

static void unpack25519(gf o, const uint8_t *n)
{
    for (int i = 0; i < 16; i++) o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void fadd(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void fsub(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

/*
 * o = a * b。
 * RP2040 (Cortex-M0+) は 64bit 乗算が遅いので、各リムを下位 16bit (al) と上位 (ah: 小さな符号付き値)
 * に分け、1 命令で済む 32bit 乗算だけで積を組み立てる:
 *   a*b = al*bl + (ah*bl + al*bh) * 2^16 + ah*bh * 2^32
 * リムの絶対値が 2^20 未満であれば正しい (このファイル内の使い方では 2^18 程度まで)。
 */
static void fmul(gf o, const gf a, const gf b)
{
    uint32_t al[16], bl[16];
    int32_t ah[16], bh[16], high = 0;
    int64_t t[31];
    int i, k;

    for (i = 0; i < 16; i++) {
        al[i] = (uint32_t)a[i] & 0xffff;
        ah[i] = (int32_t)(a[i] >> 16);
        bl[i] = (uint32_t)b[i] & 0xffff;
        bh[i] = (int32_t)(b[i] >> 16);
        high |= ah[i] | bh[i];
    }
    for (k = 0; k < 31; k++) {
        int lo = k < 16 ? 0 : k - 15, hi = k < 16 ? k : 15;
        uint64_t s0 = 0;

        for (i = lo; i <= hi; i++) s0 += al[i] * bl[k - i];
        t[k] = (int64_t)s0;
        if (high) {
            int32_t s1 = 0, s2 = 0;
            for (i = lo; i <= hi; i++) {
                s1 += ah[i] * (int32_t)bl[k - i] + (int32_t)al[i] * bh[k - i];
                s2 += ah[i] * bh[k - i];
            }
            t[k] += (int64_t)s1 * 65536 + (int64_t)s2 * 4294967296LL;
        }
    }
    for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void fsq(gf o, const gf a)
{
    fmul(o, a, a);
}

static void inv25519(gf o, const gf i)
{
    gf c;
    int a;
    set25519(c, i);
    for (a = 253; a >= 0; a--) {
        fsq(c, c);
        if (a != 2 && a != 4) fmul(c, c, i);
    }
    set25519(o, c);
}

static void pow2523(gf o, const gf i)
{
    gf c;
    int a;
    set25519(c, i);
    for (a = 250; a >= 0; a--) {
        fsq(c, c);
        if (a != 1) fmul(c, c, i);
    }
    set25519(o, c);
}

/* ------------------------------------------------------------------ X25519 */

void hap_x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32])
{
    uint8_t z[32];
    static int64_t x[80];
    static gf a, b, c, d, e, f;
    int r, i;

    for (i = 0; i < 31; i++) z[i] = n[i];
    z[31] = (n[31] & 127) | 64;
    z[0] &= 248;
    unpack25519(x, p);
    for (i = 0; i < 16; i++) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;
    for (i = 254; i >= 0; --i) {
        r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        fadd(e, a, c);
        fsub(a, a, c);
        fadd(c, b, d);
        fsub(b, b, d);
        fsq(d, e);
        fsq(f, a);
        fmul(a, c, a);
        fmul(c, b, e);
        fadd(e, a, c);
        fsub(a, a, c);
        fsq(b, a);
        fsub(c, d, f);
        fmul(a, c, c121665);
        fadd(a, a, d);
        fmul(c, c, a);
        fmul(a, d, f);
        fmul(d, b, x);
        fsq(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    for (i = 0; i < 16; i++) {
        x[i + 16] = a[i];
        x[i + 32] = c[i];
        x[i + 48] = b[i];
        x[i + 64] = d[i];
    }
    inv25519(x + 32, x + 32);
    fmul(x + 16, x + 16, x + 32);
    pack25519(q, x + 16);
}

void hap_x25519_base(uint8_t pk[32], const uint8_t sk[32])
{
    static const uint8_t nine[32] = {9};
    hap_x25519(pk, sk, nine);
}

/* ----------------------------------------------------------------- Ed25519 */

static void ed_add(gf p[4], gf q[4])
{
    static gf a, b, c, d, t, e, f, g, h; /* スタック節約のため static (再入不可) */

    fsub(a, p[1], p[0]);
    fsub(t, q[1], q[0]);
    fmul(a, a, t);
    fadd(b, p[0], p[1]);
    fadd(t, q[0], q[1]);
    fmul(b, b, t);
    fmul(c, p[3], q[3]);
    fmul(c, c, ED_D2);
    fmul(d, p[2], q[2]);
    fadd(d, d, d);
    fsub(e, b, a);
    fsub(f, d, c);
    fadd(g, d, c);
    fadd(h, b, a);

    fmul(p[0], e, f);
    fmul(p[1], h, g);
    fmul(p[2], g, f);
    fmul(p[3], e, h);
}

static void ed_cswap(gf p[4], gf q[4], uint8_t b)
{
    for (int i = 0; i < 4; i++) sel25519(p[i], q[i], b);
}

static void ed_pack(uint8_t *r, gf p[4])
{
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    fmul(tx, p[0], zi);
    fmul(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= par25519(tx) << 7;
}

static void ed_scalarmult(gf p[4], gf q[4], const uint8_t *s)
{
    set25519(p[0], gf0);
    set25519(p[1], gf1);
    set25519(p[2], gf1);
    set25519(p[3], gf0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = (s[i / 8] >> (i & 7)) & 1;
        ed_cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        ed_cswap(p, q, b);
    }
}

static void ed_scalarbase(gf p[4], const uint8_t *s)
{
    static gf q[4];
    set25519(q[0], ED_X);
    set25519(q[1], ED_Y);
    set25519(q[2], gf1);
    fmul(q[3], ED_X, ED_Y);
    ed_scalarmult(p, q, s);
}

static const int64_t ED_L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                                 0xa2, 0xde, 0xf9, 0xde, 0x14, 0,    0,    0,    0,    0,    0,
                                 0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};

static void modL(uint8_t *r, int64_t x[64])
{
    int64_t carry;
    int i, j;

    for (i = 63; i >= 32; --i) {
        carry = 0;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * ED_L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * ED_L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++) x[j] -= carry * ED_L[j];
    for (i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void ed_reduce(uint8_t *r)
{
    int64_t x[64];
    int i;
    for (i = 0; i < 64; i++) x[i] = (uint64_t)r[i];
    for (i = 0; i < 64; i++) r[i] = 0;
    modL(r, x);
}

static void ed_expand(uint8_t d[64], const uint8_t seed[32])
{
    hap_sha512(seed, 32, d);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;
}

void hap_ed25519_pubkey(uint8_t pk[32], const uint8_t seed[32])
{
    uint8_t d[64];
    static gf p[4];
    ed_expand(d, seed);
    ed_scalarbase(p, d);
    ed_pack(pk, p);
}

void hap_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t len,
                      const uint8_t seed[32], const uint8_t pk[32])
{
    uint8_t d[64], h[64], r[64];
    static int64_t x[64];
    static gf p[4];
    hap_sha512_ctx c;
    int i, j;

    ed_expand(d, seed);

    hap_sha512_init(&c);
    hap_sha512_update(&c, d + 32, 32);
    hap_sha512_update(&c, msg, len);
    hap_sha512_final(&c, r);
    ed_reduce(r);
    ed_scalarbase(p, r);
    ed_pack(sig, p);

    hap_sha512_init(&c);
    hap_sha512_update(&c, sig, 32);
    hap_sha512_update(&c, pk, 32);
    hap_sha512_update(&c, msg, len);
    hap_sha512_final(&c, h);
    ed_reduce(h);

    for (i = 0; i < 64; i++) x[i] = 0;
    for (i = 0; i < 32; i++) x[i] = (uint64_t)r[i];
    for (i = 0; i < 32; i++)
        for (j = 0; j < 32; j++) x[i + j] += h[i] * (int64_t)d[j];
    modL(sig + 32, x);
}

static int ed_unpackneg(gf r[4], const uint8_t p[32])
{
    gf t, chk, num, den, den2, den4, den6;

    set25519(r[2], gf1);
    unpack25519(r[1], p);
    fsq(num, r[1]);
    fmul(den, num, ED_D);
    fsub(num, num, r[2]);
    fadd(den, r[2], den);

    fsq(den2, den);
    fsq(den4, den2);
    fmul(den6, den4, den2);
    fmul(t, den6, num);
    fmul(t, t, den);

    pow2523(t, t);
    fmul(t, t, num);
    fmul(t, t, den);
    fmul(t, t, den);
    fmul(r[0], t, den);

    fsq(chk, r[0]);
    fmul(chk, chk, den);
    if (neq25519(chk, num)) fmul(r[0], r[0], ED_I);

    fsq(chk, r[0]);
    fmul(chk, chk, den);
    if (neq25519(chk, num)) return -1;

    if (par25519(r[0]) == (p[31] >> 7)) fsub(r[0], gf0, r[0]);

    fmul(r[3], r[0], r[1]);
    return 0;
}

int hap_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t len, const uint8_t pk[32])
{
    uint8_t t[32], h[64];
    static gf p[4], q[4];
    hap_sha512_ctx c;

    if (sig[63] & 0xe0) return -1;
    if (ed_unpackneg(q, pk)) return -1;

    hap_sha512_init(&c);
    hap_sha512_update(&c, sig, 32);
    hap_sha512_update(&c, pk, 32);
    hap_sha512_update(&c, msg, len);
    hap_sha512_final(&c, h);
    ed_reduce(h);

    ed_scalarmult(p, q, h);
    ed_scalarbase(q, sig + 32);
    ed_add(p, q);
    ed_pack(t, p);

    return hap_ct_equal(sig, t, 32) ? 0 : -1;
}
