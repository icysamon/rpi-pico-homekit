#include "hap_tlv.h"

#include <string.h>

int hap_tlv_get(const uint8_t *buf, size_t len, uint8_t type, uint8_t *out, size_t max)
{
    size_t i = 0, n = 0;
    int found = 0;

    while (i + 2 <= len) {
        uint8_t t = buf[i], l = buf[i + 1];
        if (i + 2 + l > len) return -1;
        if (t == type) {
            if (n + l > max) return -1;
            memcpy(out + n, buf + i + 2, l);
            n += l;
            found = 1;
            if (l < 255) break; /* 分割の続きは長さ 255 の直後にだけ来る */
        } else if (found) {
            break;
        }
        i += 2 + (size_t)l;
    }
    return found ? (int)n : -1;
}

size_t hap_tlv_add(uint8_t *buf, size_t pos, size_t cap, uint8_t type, const uint8_t *data, size_t len)
{
    size_t need = len + 2 * (len / 255 + 1);

    if (pos > cap || need > cap - pos) return cap + 1;
    do {
        size_t k = len > 255 ? 255 : len;
        buf[pos++] = type;
        buf[pos++] = (uint8_t)k;
        if (k) memcpy(buf + pos, data, k);
        pos += k; data += k; len -= k;
    } while (len);
    return pos;
}
