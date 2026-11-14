/*
 * SRP-6a (3072bit, SHA-512) のアクセサリ(サーバ)側。HomeKit の Pair Setup 用。
 */
#ifndef HAP_SRP_H
#define HAP_SRP_H

#include <stddef.h>
#include <stdint.h>

#define HAP_SRP_NLEN 384

typedef struct {
    uint8_t salt[16];
    uint8_t b[32];              /* 秘密指数 */
    uint8_t v[HAP_SRP_NLEN];    /* verifier */
    uint8_t B[HAP_SRP_NLEN];    /* 公開鍵 (アクセサリ) */
    uint8_t K[64];              /* セッション鍵 */
    uint8_t M1[64];             /* コントローラから届くはずの証明 */
    uint8_t M2[64];             /* アクセサリが返す証明 */
} hap_srp_t;

/* salt (乱数) とパスワードから verifier v を計算する (重い)。
 * 結果はパスワードが変わらない限り使い回せる */
void hap_srp_set_verifier(hap_srp_t *s, const char *user, const char *password, const uint8_t salt[16]);

/* 秘密指数 b (乱数) から公開鍵 B を計算する (重い)。ペアリング試行ごとに新しくする */
void hap_srp_set_key(hap_srp_t *s, const uint8_t b[32]);

/* コントローラの公開鍵 A から K, M1, M2 を計算する (重い)。A が不正なら -1 */
int hap_srp_finish(hap_srp_t *s, const char *user, const uint8_t *A, size_t a_len);

#endif
