/* TLV8 (HAP のペアリングで使う Type-Length-Value 形式) */
#ifndef HAP_TLV_H
#define HAP_TLV_H

#include <stddef.h>
#include <stdint.h>

enum {
    TLV_METHOD = 0x00,
    TLV_IDENTIFIER = 0x01,
    TLV_SALT = 0x02,
    TLV_PUBLIC_KEY = 0x03,
    TLV_PROOF = 0x04,
    TLV_ENCRYPTED_DATA = 0x05,
    TLV_STATE = 0x06,
    TLV_ERROR = 0x07,
    TLV_SIGNATURE = 0x0A,
    TLV_PERMISSIONS = 0x0B,
    TLV_SEPARATOR = 0xFF,
};

/* type の値を out にコピーして長さを返す (255 バイト超の分割も連結する)。
 * 見つからない / max を超える / 形式が壊れている場合は -1 */
int hap_tlv_get(const uint8_t *buf, size_t len, uint8_t type, uint8_t *out, size_t max);

/* buf[pos] から追記して新しい pos を返す。255 バイト超は自動で分割する。
 * 容量 cap を超える場合は何も書かず cap + 1 を返す */
size_t hap_tlv_add(uint8_t *buf, size_t pos, size_t cap, uint8_t type, const uint8_t *data, size_t len);

#endif
