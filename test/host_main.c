/*
 * PC 上でライブラリのコアを動かすテスト用ハーネス。
 * hap_port_*.c の代わりに標準入出力を「TCP 接続 1 本」に見立てる。
 * test/hap_test.py から起動して使う。
 *
 * 入力:  [u32 長さ][データ]   長さ 0xFFFFFFFF = 切断して再接続 / 0xFFFFFFFE = TXT レコードを返す
 * 出力:  [u8 サーバ側から切断されたか][u32 長さ][データ]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#include "../pico_homekit/src/hap_crypto.h"
#include "../pico_homekit/src/hap_internal.h"

static const char *store_path;
static uint8_t inbuf[1 << 16], outbuf[1 << 20];
static size_t in_len, in_pos, out_len;
static int pending_ev, closed_by_core, mdns_updates, identified;

/* ---- ポート層 ---- */

bool hap_port_start(const char *name, const char *hostname, uint16_t port)
{
    (void)name; (void)hostname; (void)port;
    return true;
}

void hap_port_random(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) buf[i] = (uint8_t)(rand() >> 4);
}

bool hap_port_storage_load(void *data, size_t len)
{
    FILE *f = fopen(store_path, "rb");
    bool ok;
    if (!f) return false;
    ok = fread(data, 1, len, f) == len;
    fclose(f);
    return ok;
}

bool hap_port_storage_save(const void *data, size_t len)
{
    FILE *f = fopen(store_path, "wb");
    if (!f) return false;
    fwrite(data, 1, len, f);
    fclose(f);
    return true;
}

int hap_port_conn_event(int id)
{
    int e = pending_ev;
    if (id != 0) return HAP_CONN_NONE;
    pending_ev = HAP_CONN_NONE;
    return e;
}

int hap_port_recv(int id, uint8_t *buf, size_t max)
{
    size_t n = in_len - in_pos;
    if (id != 0 || closed_by_core) return 0;
    /* わざと細切れに渡して再構成処理を試す */
    if (n > 700) n = 700;
    if (n > max) n = max;
    memcpy(buf, inbuf + in_pos, n);
    in_pos += n;
    return (int)n;
}

bool hap_port_send(int id, const uint8_t *data, size_t len)
{
    if (id != 0 || out_len + len > sizeof outbuf) return false;
    memcpy(outbuf + out_len, data, len);
    out_len += len;
    return true;
}

void hap_port_close(int id)
{
    if (id == 0) closed_by_core = 1;
}

void hap_port_mdns_update(void)
{
    mdns_updates++;
}

void hap_port_network_changed(void)
{
}

/* ---- テスト用アクセサリ ---- */

static hk_characteristic_t temp = HK_CHAR_CURRENT_TEMPERATURE(.value = {.f = 20.5f});

static void on_write(hk_characteristic_t *ch, hk_value_t v)
{
    (void)ch;
    fprintf(stderr, "[harness] on=%d\n", v.b);
}

static void brightness_write(hk_characteristic_t *ch, hk_value_t v)
{
    (void)ch;
    /* 42 が書かれたら温度が変わったことにする (イベント通知のテスト) */
    if (v.i == 42) homekit_notify(&temp, HK_FLOAT(23.5f));
}

static void identify(void)
{
    identified++;
}

static hk_characteristic_t on = HK_CHAR_ON(.on_write = on_write);
static hk_characteristic_t brightness = HK_CHAR_BRIGHTNESS(.value = {.i = 100}, .on_write = brightness_write);
static hk_characteristic_t name = HK_CHAR_NAME("Test \"Lamp\"");
static hk_characteristic_t *light_chars[] = {&on, &brightness, &name, NULL};
static hk_service_t light = {.type = HK_SERVICE_LIGHTBULB, .primary = true, .characteristics = light_chars};

static hk_characteristic_t *temp_chars[] = {&temp, NULL};
static hk_service_t temp_service = {.type = HK_SERVICE_TEMPERATURE_SENSOR, .characteristics = temp_chars};

static hk_service_t *services[] = {&light, &temp_service, NULL};

static const hk_config_t config = {
    .name = "Test Light",
    .manufacturer = "Test",
    .model = "Host",
    .serial_number = "0001",
    .firmware_revision = "1.0.0",
    .setup_code = "482-91-573",
    .category = HK_CATEGORY_LIGHTBULB,
    .services = services,
    .on_identify = identify,
};

/* ---- 暗号プリミティブの既知ベクタを出力する ---- */

static void hex(const char *label, const uint8_t *b, size_t n)
{
    printf("%s=", label);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static void unhex(uint8_t *out, const char *s)
{
    for (size_t i = 0; s[2 * i]; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static int selftest(void)
{
    uint8_t a[64], b[64], c[64], big[300], out[300], tag[16];

    hap_sha512("abc", 3, a);
    hex("sha512_abc", a, 64);
    for (int i = 0; i < 300; i++) big[i] = (uint8_t)(i * 7 + 1);
    hap_sha512(big, 300, a);
    hex("sha512_300", a, 64);

    hap_hkdf(big, 64, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", a);
    hex("hkdf", a, 32);

    /* RFC 8032 TEST 1 / TEST 3 */
    unhex(a, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    hap_ed25519_pubkey(b, a);
    hex("ed_pk1", b, 32);
    hap_ed25519_sign(c, (const uint8_t *)"", 0, a, b);
    hex("ed_sig1", c, 64);
    printf("ed_verify1=%d\n", hap_ed25519_verify(c, (const uint8_t *)"", 0, b));
    c[5] ^= 1;
    printf("ed_verify1_bad=%d\n", hap_ed25519_verify(c, (const uint8_t *)"", 0, b));

    for (int i = 0; i < 32; i++) a[i] = (uint8_t)(i + 3);
    hap_ed25519_pubkey(b, a);
    hex("ed_pk2", b, 32);
    hap_ed25519_sign(c, big, 300, a, b);
    hex("ed_sig2", c, 64);
    printf("ed_verify2=%d\n", hap_ed25519_verify(c, big, 300, b));
    printf("ed_verify2_badmsg=%d\n", hap_ed25519_verify(c, big, 299, b));

    /* RFC 7748 */
    unhex(a, "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    unhex(b, "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    hap_x25519(c, a, b);
    hex("x25519", c, 32);
    for (int i = 0; i < 32; i++) a[i] = (uint8_t)(200 - i);
    hap_x25519_base(c, a);
    hex("x25519_base", c, 32);

    /* ChaCha20-Poly1305: 鍵 80..9f, nonce 07000000 40..47, AAD 12 バイト */
    for (int i = 0; i < 32; i++) a[i] = (uint8_t)(0x80 + i);
    unhex(b, "070000004041424344454647");
    unhex(c, "50515253c0c1c2c3c4c5c6c7");
    hap_aead_encrypt(a, b, c, 12, big, 300, out, tag);
    hex("aead_ct", out, 300);
    hex("aead_tag", tag, 16);
    printf("aead_dec=%d\n", hap_aead_decrypt(a, b, c, 12, out, 300, out, tag));
    printf("aead_roundtrip=%d\n", memcmp(out, big, 300) == 0);
    tag[0] ^= 1;
    printf("aead_dec_bad=%d\n", hap_aead_decrypt(a, b, c, 12, out, 300, out, tag));
    return 0;
}

static int read_exact(void *p, size_t n)
{
    return fread(p, 1, n, stdin) == n;
}

int main(int argc, char **argv)
{
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    if (argc >= 2 && !strcmp(argv[1], "selftest")) return selftest();
    if (argc < 2) {
        fprintf(stderr, "usage: %s <store file> | selftest\n", argv[0]);
        return 2;
    }
    store_path = argv[1];
    srand((unsigned)time(NULL));

    if (!homekit_init(&config)) {
        fprintf(stderr, "homekit_init failed\n");
        return 1;
    }
    pending_ev = HAP_CONN_OPENED;

    for (;;) {
        uint8_t hdr[4], ohdr[5];
        uint32_t len;

        if (!read_exact(hdr, 4)) break;
        len = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
        out_len = 0;

        if (len == 0xFFFFFFFFu) {
            pending_ev = HAP_CONN_CLOSED;
            homekit_poll();
            closed_by_core = 0;
            pending_ev = HAP_CONN_OPENED;
            homekit_poll();
        } else if (len == 0xFFFFFFFEu) {
            char item[64];
            for (int i = 0;; i++) {
                int n = hap_core_txt_item(i, item, sizeof item);
                if (n <= 0) break;
                out_len += (size_t)sprintf((char *)outbuf + out_len, "%s\n", item);
            }
            out_len += (size_t)sprintf((char *)outbuf + out_len, "mdns_updates=%d\nidentified=%d\n", mdns_updates, identified);
        } else {
            if (len > sizeof inbuf || !read_exact(inbuf, len)) break;
            in_len = len;
            in_pos = 0;
            for (int i = 0; i < 8; i++) homekit_poll();
        }

        ohdr[0] = (uint8_t)closed_by_core;
        ohdr[1] = (uint8_t)out_len;
        ohdr[2] = (uint8_t)(out_len >> 8);
        ohdr[3] = (uint8_t)(out_len >> 16);
        ohdr[4] = (uint8_t)(out_len >> 24);
        fwrite(ohdr, 1, 5, stdout);
        fwrite(outbuf, 1, out_len, stdout);
        fflush(stdout);
    }
    return 0;
}
