/*
 * HAP に必要な暗号プリミティブ (外部ライブラリ非依存)
 *   SHA-512 / HKDF-SHA512 / ChaCha20-Poly1305 / X25519 / Ed25519
 */
#ifndef HAP_CRYPTO_H
#define HAP_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t h[8];
    uint64_t total;
    uint8_t buf[128];
    size_t n;
} hap_sha512_ctx;

void hap_sha512_init(hap_sha512_ctx *c);
void hap_sha512_update(hap_sha512_ctx *c, const void *data, size_t len);
void hap_sha512_final(hap_sha512_ctx *c, uint8_t out[64]);
void hap_sha512(const void *data, size_t len, uint8_t out[64]);

/* HKDF-SHA512。salt / info は C 文字列、出力は 32 バイト固定 */
void hap_hkdf(const uint8_t *ikm, size_t ikm_len, const char *salt, const char *info, uint8_t out[32]);

/* ChaCha20-Poly1305 (RFC 8439)。out <= in の重なりは可 */
void hap_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, size_t aad_len,
                      const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16]);
/* 0 = 成功, -1 = タグ不一致 (その場合 out は書き換えない) */
int hap_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12],
                     const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t len, uint8_t *out, const uint8_t tag[16]);

void hap_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void hap_x25519_base(uint8_t pk[32], const uint8_t sk[32]);

void hap_ed25519_pubkey(uint8_t pk[32], const uint8_t seed[32]);
void hap_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t len,
                      const uint8_t seed[32], const uint8_t pk[32]);
/* 0 = 正しい署名 */
int hap_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t len, const uint8_t pk[32]);

/* 定数時間比較。等しければ 1 */
int hap_ct_equal(const uint8_t *a, const uint8_t *b, size_t n);

#endif
