/*
 * HAP (HomeKit Accessory Protocol) over IP のコア。プラットフォーム非依存。
 *   - Pair Setup / Pair Verify / Pairings
 *   - 暗号化セッション上の HTTP (/accessories, /characteristics など)
 *   - イベント通知
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "hap_crypto.h"
#include "hap_internal.h"
#include "hap_srp.h"
#include "hap_tlv.h"

#if HAP_MAX_CONNECTIONS > 16
#error "HAP_MAX_CONNECTIONS は 16 以下"
#endif

#define FRAME_MAX 1024 /* 暗号化フレーム 1 個の平文最大長 */
#define TLV_BUF_SIZE 1400
#define MAX_IDS 32     /* 1 リクエストで扱うキャラクタリスティック数 */
#define STORE_MAGIC 0x31504b48u /* "HKP1" */

/* HAP ステータスコード */
#define ST_OK 0
#define ST_PRIVILEGE (-70401)
#define ST_READ_ONLY (-70404)
#define ST_WRITE_ONLY (-70405)
#define ST_NO_NOTIFY (-70406)
#define ST_NOT_FOUND (-70409)
#define ST_INVALID (-70410)

/* ペアリング TLV のエラーコード */
enum { ERR_UNKNOWN = 1, ERR_AUTH = 2, ERR_MAX_PEERS = 4, ERR_MAX_TRIES = 5, ERR_UNAVAILABLE = 6, ERR_BUSY = 7 };

#define CT_TLV "application/pairing+tlv8"
#define CT_JSON "application/hap+json"

/* ---------------------------------------------------------------- 永続データ */

typedef struct {
    uint8_t used, perms, id_len;
    uint8_t id[36];
    uint8_t ltpk[32];
} pairing_t;

typedef struct {
    uint32_t magic;
    uint32_t config_hash;
    uint16_t config_number;
    uint8_t device_id[6];
    uint8_t ltsk[32]; /* Ed25519 の秘密シード */
    uint8_t ltpk[32];
    pairing_t pairings[HAP_MAX_PAIRINGS];
} store_t;

/* ---------------------------------------------------------------- 接続状態 */

typedef struct {
    bool open, encrypted, upgrade, dead, close_after;
    int8_t pairing;
    uint8_t pv_state;
    uint8_t pv_ios_pk[32], pv_acc_pk[32], pv_shared[32], pv_key[32];
    uint8_t rd_key[32], wr_key[32]; /* rd: コントローラ→アクセサリ / wr: 逆方向 */
    uint64_t rd_cnt, wr_cnt;
    uint16_t raw_len, req_len;
    uint8_t raw[FRAME_MAX + 18];
    uint8_t req[HAP_REQ_SIZE + 1];
} conn_t;

static const hk_config_t *cfg;
static store_t store;
static char device_id_str[18];
static conn_t conns[HAP_MAX_CONNECTIONS];
static hk_service_t *services[HAP_MAX_SERVICES + 3];
static uint8_t tbuf[TLV_BUF_SIZE];

/* Pair Setup は同時に 1 接続だけ */
static struct {
    int conn;
    uint8_t state;
    unsigned fails;
    bool v_ready, key_ready; /* SRP の重い計算を先に済ませてあるか */
    uint8_t key[32];
    hap_srp_t srp;
} ps = {.conn = -1};

/* ------------------------------------------------- 組み込みサービス (必須分) */

static void identify_write(hk_characteristic_t *ch, hk_value_t v)
{
    (void)ch; (void)v;
    if (cfg->on_identify) cfg->on_identify();
}

static hk_characteristic_t bi_identify = {.type = "14", .format = HK_FORMAT_BOOL, .perms = HK_PERM_WRITE, .on_write = identify_write};
static hk_characteristic_t bi_manufacturer = {.type = "20", .format = HK_FORMAT_STRING, .perms = HK_PERM_READ};
static hk_characteristic_t bi_model = {.type = "21", .format = HK_FORMAT_STRING, .perms = HK_PERM_READ};
static hk_characteristic_t bi_name = {.type = "23", .format = HK_FORMAT_STRING, .perms = HK_PERM_READ};
static hk_characteristic_t bi_serial = {.type = "30", .format = HK_FORMAT_STRING, .perms = HK_PERM_READ};
static hk_characteristic_t bi_firmware = {.type = "52", .format = HK_FORMAT_STRING, .perms = HK_PERM_READ};
static hk_characteristic_t *bi_info_chars[] = {&bi_identify, &bi_manufacturer, &bi_model, &bi_name, &bi_serial, &bi_firmware, NULL};
static hk_service_t bi_info = {.type = "3E", .characteristics = bi_info_chars};

static hk_characteristic_t bi_version = {.type = "37", .format = HK_FORMAT_STRING, .perms = HK_PERM_READ, .value = {.s = "1.1.0"}};
static hk_characteristic_t *bi_proto_chars[] = {&bi_version, NULL};
static hk_service_t bi_proto = {.type = "A2", .characteristics = bi_proto_chars};

static hk_characteristic_t *find_char(unsigned iid)
{
    for (int s = 0; services[s]; s++)
        for (hk_characteristic_t **p = services[s]->characteristics; *p; p++)
            if ((*p)->_iid == iid) return *p;
    return NULL;
}

/* ---------------------------------------------------------------- ペアリング表 */

static void store_save(void)
{
    hap_port_storage_save(&store, sizeof store);
}

static int pairing_find(const uint8_t *id, size_t n)
{
    for (int i = 0; i < HAP_MAX_PAIRINGS; i++)
        if (store.pairings[i].used && store.pairings[i].id_len == n && memcmp(store.pairings[i].id, id, n) == 0)
            return i;
    return -1;
}

static int pairing_free_slot(void)
{
    for (int i = 0; i < HAP_MAX_PAIRINGS; i++)
        if (!store.pairings[i].used) return i;
    return -1;
}

bool homekit_is_paired(void)
{
    for (int i = 0; i < HAP_MAX_PAIRINGS; i++)
        if (store.pairings[i].used) return true;
    return false;
}

static bool have_admin(void)
{
    for (int i = 0; i < HAP_MAX_PAIRINGS; i++)
        if (store.pairings[i].used && (store.pairings[i].perms & 1)) return true;
    return false;
}

/* ---------------------------------------------------------------- 送信 */

static void nonce_str(uint8_t n[12], const char *s)
{
    memset(n, 0, 4);
    memcpy(n + 4, s, 8);
}

static void nonce_cnt(uint8_t n[12], uint64_t cnt)
{
    memset(n, 0, 4);
    for (int i = 0; i < 8; i++) n[4 + i] = (uint8_t)(cnt >> (8 * i));
}

static void conn_send(conn_t *c, const uint8_t *data, size_t len)
{
    static uint8_t frame[FRAME_MAX + 18];
    int id = (int)(c - conns);

    if (c->dead || !len) return;
    if (c->encrypted) {
        uint8_t nonce[12];
        frame[0] = (uint8_t)len;
        frame[1] = (uint8_t)(len >> 8);
        nonce_cnt(nonce, c->wr_cnt++);
        hap_aead_encrypt(c->wr_key, nonce, frame, 2, data, len, frame + 2, frame + 2 + len);
        data = frame;
        len += 18;
    }
    if (!hap_port_send(id, data, len)) c->dead = true;
}

/* 出力ストリーム。count モードでは長さだけ数える (Content-Length を先に知るため) */
static struct {
    conn_t *c;
    bool count;
    size_t total, n;
    uint8_t buf[FRAME_MAX];
} out;

static void out_start(conn_t *c, bool count)
{
    out.c = c;
    out.count = count;
    out.total = 0;
    out.n = 0;
}

static void out_flush(void)
{
    if (out.count || !out.n) return;
    conn_send(out.c, out.buf, out.n);
    out.n = 0;
}

static void out_write(const void *data, size_t len)
{
    const uint8_t *p = data;
    if (out.count) {
        out.total += len;
        return;
    }
    while (len) {
        size_t k = FRAME_MAX - out.n;
        if (k > len) k = len;
        memcpy(out.buf + out.n, p, k);
        out.n += k; p += k; len -= k;
        if (out.n == FRAME_MAX) out_flush();
    }
}

static void o_s(const char *s)
{
    out_write(s, strlen(s));
}

static void o_f(const char *fmt, ...)
{
    char b[128];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n >= (int)sizeof b) n = sizeof b - 1;
    out_write(b, (size_t)n);
}

static const char *reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 204: return "No Content";
    case 207: return "Multi-Status";
    case 400: return "Bad Request";
    case 404: return "Not Found";
    case 470: return "Connection Authorization Required";
    default: return "Error";
    }
}

static void o_header(int status, const char *ctype, size_t len)
{
    o_f("HTTP/1.1 %d %s\r\n", status, reason(status));
    if (status != 204) {
        o_f("Content-Type: %s\r\n", ctype);
        o_f("Content-Length: %u\r\n", (unsigned)len);
    }
    o_s("\r\n");
}

static void respond(conn_t *c, int status, const char *ctype, const void *body, size_t len)
{
    out_start(c, false);
    o_header(status, ctype, len);
    out_write(body, len);
    out_flush();
}

static void respond_status(conn_t *c, int http, int hap_status)
{
    char b[40];
    int n = snprintf(b, sizeof b, "{\"status\":%d}", hap_status);
    respond(c, http, CT_JSON, b, (size_t)n);
}

/* gen を 2 回走らせる: 1 回目で長さを数え、2 回目で実際に送る */
static void respond_json(conn_t *c, int status, void (*gen)(void))
{
    size_t len;
    out_start(c, true);
    gen();
    len = out.total;
    out_start(c, false);
    o_header(status, CT_JSON, len);
    gen();
    out_flush();
}

/* ---------------------------------------------------------------- JSON 生成 */

static const char *const format_names[] = {"bool", "uint8", "uint16", "uint32", "int", "float", "string"};

static void o_jstr(const char *s)
{
    o_s("\"");
    for (; s && *s; s++) {
        if (*s == '"' || *s == '\\') out_write("\\", 1);
        if ((unsigned char)*s >= 0x20) out_write(s, 1);
    }
    o_s("\"");
}

static void o_value(const hk_characteristic_t *ch)
{
    switch (ch->format) {
    case HK_FORMAT_BOOL: o_s(ch->value.b ? "true" : "false"); break;
    case HK_FORMAT_FLOAT: o_f("%g", (double)ch->value.f); break;
    case HK_FORMAT_STRING: o_jstr(ch->value.s); break;
    default: o_f("%ld", (long)ch->value.i); break;
    }
}

static void o_perms(const hk_characteristic_t *ch)
{
    const char *sep = "";
    o_s(",\"perms\":[");
    if (ch->perms & HK_PERM_READ) { o_s("\"pr\""); sep = ","; }
    if (ch->perms & HK_PERM_WRITE) { o_s(sep); o_s("\"pw\""); sep = ","; }
    if (ch->perms & HK_PERM_NOTIFY) { o_s(sep); o_s("\"ev\""); }
    o_s("]");
}

static void o_meta(const hk_characteristic_t *ch)
{
    o_f(",\"format\":\"%s\"", format_names[ch->format]);
    if (ch->unit) o_f(",\"unit\":\"%s\"", ch->unit);
    if (ch->has_range)
        o_f(",\"minValue\":%g,\"maxValue\":%g,\"minStep\":%g",
            (double)ch->min_value, (double)ch->max_value, (double)ch->min_step);
}

static void gen_accessories(void)
{
    o_s("{\"accessories\":[{\"aid\":1,\"services\":[");
    for (int s = 0; services[s]; s++) {
        const hk_service_t *sv = services[s];
        if (s) o_s(",");
        o_f("{\"iid\":%u,\"type\":\"%s\"", sv->_iid, sv->type);
        if (sv->primary) o_s(",\"primary\":true");
        o_s(",\"characteristics\":[");
        for (hk_characteristic_t **p = sv->characteristics; *p; p++) {
            const hk_characteristic_t *ch = *p;
            if (p != sv->characteristics) o_s(",");
            o_f("{\"iid\":%u,\"type\":\"%s\"", ch->_iid, ch->type);
            o_perms(ch);
            o_meta(ch);
            if (ch->perms & HK_PERM_READ) {
                o_s(",\"value\":");
                o_value(ch);
            }
            o_s("}");
        }
        o_s("]}");
    }
    o_s("]}]}");
}

/* /characteristics の読み書きで共有する作業領域 */
static struct {
    unsigned aid, iid;
    int status;
} rq[MAX_IDS];
static int rq_n;
static bool rq_meta, rq_perms, rq_type, rq_ev, rq_multi;
static uint16_t rq_bit;

static void gen_read(void)
{
    o_s("{\"characteristics\":[");
    for (int i = 0; i < rq_n; i++) {
        const hk_characteristic_t *ch = rq[i].aid == 1 ? find_char(rq[i].iid) : NULL;
        if (i) o_s(",");
        o_f("{\"aid\":%u,\"iid\":%u", rq[i].aid, rq[i].iid);
        if (rq[i].status == ST_OK && ch) {
            o_s(",\"value\":");
            o_value(ch);
            if (rq_perms) o_perms(ch);
            if (rq_type) o_f(",\"type\":\"%s\"", ch->type);
            if (rq_meta) o_meta(ch);
            if (rq_ev) o_f(",\"ev\":%s", (ch->_subs & rq_bit) ? "true" : "false");
        }
        if (rq_multi) o_f(",\"status\":%d", rq[i].status);
        o_s("}");
    }
    o_s("]}");
}

static void gen_write_result(void)
{
    o_s("{\"characteristics\":[");
    for (int i = 0; i < rq_n; i++) {
        if (i) o_s(",");
        o_f("{\"aid\":%u,\"iid\":%u,\"status\":%d}", rq[i].aid, rq[i].iid, rq[i].status);
    }
    o_s("]}");
}

static void gen_events(void)
{
    bool first = true;
    o_s("{\"characteristics\":[");
    for (int s = 0; services[s]; s++)
        for (hk_characteristic_t **p = services[s]->characteristics; *p; p++) {
            if (!((*p)->_pending & rq_bit)) continue;
            if (!first) o_s(",");
            first = false;
            o_f("{\"aid\":1,\"iid\":%u,\"value\":", (*p)->_iid);
            o_value(*p);
            o_s("}");
        }
    o_s("]}");
}

/* ---------------------------------------------------------------- JSON 解析 */

typedef struct {
    const char *p;
} jp_t;

typedef struct {
    enum { JV_NULL, JV_BOOL, JV_NUM, JV_STR } t;
    bool b;
    double num;
    char str[256];
} jval_t;

static void jp_ws(jp_t *j)
{
    while (*j->p == ' ' || *j->p == '\t' || *j->p == '\r' || *j->p == '\n') j->p++;
}

static bool jp_ch(jp_t *j, char ch)
{
    jp_ws(j);
    if (*j->p != ch) return false;
    j->p++;
    return true;
}

static bool jp_string(jp_t *j, char *out, size_t max)
{
    size_t n = 0;
    if (!jp_ch(j, '"')) return false;
    while (*j->p && *j->p != '"') {
        char ch = *j->p++;
        if (ch == '\\') {
            ch = *j->p++;
            if (!ch) return false;
            if (ch == 'n') ch = '\n';
            else if (ch == 't') ch = '\t';
            else if (ch == 'r') ch = '\r';
            else if (ch == 'u') ch = '?'; /* \uXXXX は未対応 (16 進 4 桁は読み飛ばす) */
        }
        if (n + 1 < max) out[n++] = ch;
    }
    if (*j->p != '"') return false;
    j->p++;
    out[n] = 0;
    return true;
}

/* 任意の値を 1 つ読み飛ばす (入れ子の配列・オブジェクトも) */
static bool jp_skip(jp_t *j)
{
    int depth = 0;
    jp_ws(j);
    for (;;) {
        char ch = *j->p;
        if (!ch) return false;
        if (ch == '"') {
            j->p++;
            while (*j->p && *j->p != '"') {
                if (*j->p == '\\' && j->p[1]) j->p++;
                j->p++;
            }
            if (!*j->p) return false;
            j->p++;
            if (depth == 0) return true;
        } else if (ch == '{' || ch == '[') {
            depth++;
            j->p++;
        } else if (ch == '}' || ch == ']') {
            if (depth == 0) return true; /* 親の閉じ括弧: 値はここまで */
            j->p++;
            if (--depth == 0) return true;
        } else if (ch == ',' && depth == 0) {
            return true;
        } else {
            j->p++;
        }
    }
}

static bool jp_value(jp_t *j, jval_t *v)
{
    jp_ws(j);
    if (*j->p == '"') {
        v->t = JV_STR;
        return jp_string(j, v->str, sizeof v->str);
    }
    if (!strncmp(j->p, "true", 4)) { v->t = JV_BOOL; v->b = true; j->p += 4; return true; }
    if (!strncmp(j->p, "false", 5)) { v->t = JV_BOOL; v->b = false; j->p += 5; return true; }
    if (!strncmp(j->p, "null", 4)) { v->t = JV_NULL; j->p += 4; return true; }
    if (*j->p == '-' || (*j->p >= '0' && *j->p <= '9')) {
        char *end;
        v->t = JV_NUM;
        v->num = strtod(j->p, &end);
        if (end == j->p) return false;
        j->p = end;
        return true;
    }
    v->t = JV_NULL;
    return jp_skip(j);
}

/* ---------------------------------------------------------------- 書き込み処理 */

static int apply_write(conn_t *c, unsigned aid, unsigned iid, const jval_t *val, const jval_t *ev)
{
    uint16_t bit = (uint16_t)(1u << (c - conns));
    hk_characteristic_t *ch = aid == 1 ? find_char(iid) : NULL;

    if (!ch) return ST_NOT_FOUND;

    if (ev) {
        bool on = ev->t == JV_BOOL ? ev->b : (ev->t == JV_NUM && ev->num != 0);
        if (!(ch->perms & HK_PERM_NOTIFY)) return ST_NO_NOTIFY;
        if (on) ch->_subs |= bit;
        else ch->_subs &= (uint16_t)~bit;
    }

    if (val) {
        hk_value_t v;
        double num;

        if (!(ch->perms & HK_PERM_WRITE)) return ST_READ_ONLY;
        if (ch->format == HK_FORMAT_STRING) {
            if (val->t != JV_STR) return ST_INVALID;
            v.s = val->str;
        } else {
            if (val->t == JV_BOOL) num = val->b ? 1 : 0;
            else if (val->t == JV_NUM) num = val->num;
            else return ST_INVALID;
            if (ch->has_range && (num < (double)ch->min_value || num > (double)ch->max_value)) return ST_INVALID;
            if (ch->format == HK_FORMAT_BOOL) {
                if (num != 0 && num != 1) return ST_INVALID;
                v.b = num != 0;
            } else if (ch->format == HK_FORMAT_FLOAT) {
                v.f = (float)num;
            } else {
                v.i = (int32_t)num;
            }
            ch->value = v;
        }
        if (ch->on_write) ch->on_write(ch, v);
        /* 書き込んだ本人以外の購読者へ通知 */
        if (ch->perms & HK_PERM_NOTIFY) ch->_pending |= ch->_subs & (uint16_t)~bit;
    }
    return ST_OK;
}

static bool parse_write_obj(conn_t *c, jp_t *j)
{
    static jval_t val, ev, tmp;
    bool has_val = false, has_ev = false;
    unsigned aid = 0, iid = 0;
    char key[24];

    if (!jp_ch(j, '{')) return false;
    if (!jp_ch(j, '}')) {
        do {
            if (!jp_string(j, key, sizeof key) || !jp_ch(j, ':')) return false;
            if (!strcmp(key, "value")) {
                if (!jp_value(j, &val)) return false;
                has_val = true;
            } else if (!strcmp(key, "ev")) {
                if (!jp_value(j, &ev)) return false;
                has_ev = true;
            } else {
                if (!jp_value(j, &tmp)) return false;
                if (tmp.t == JV_NUM && !strcmp(key, "aid")) aid = (unsigned)tmp.num;
                if (tmp.t == JV_NUM && !strcmp(key, "iid")) iid = (unsigned)tmp.num;
            }
        } while (jp_ch(j, ','));
        if (!jp_ch(j, '}')) return false;
    }
    if (rq_n >= MAX_IDS) return false;
    rq[rq_n].aid = aid;
    rq[rq_n].iid = iid;
    rq[rq_n].status = apply_write(c, aid, iid, has_val ? &val : NULL, has_ev ? &ev : NULL);
    rq_n++;
    return true;
}

static void handle_put_characteristics(conn_t *c, const char *body)
{
    jp_t j = {body};
    bool ok = jp_ch(&j, '{'), any_err = false;
    char key[24];

    rq_n = 0;
    while (ok) {
        if (!jp_string(&j, key, sizeof key) || !jp_ch(&j, ':')) { ok = false; break; }
        if (!strcmp(key, "characteristics")) {
            if (!jp_ch(&j, '[')) { ok = false; break; }
            if (!jp_ch(&j, ']')) {
                do {
                    if (!parse_write_obj(c, &j)) { ok = false; break; }
                } while (jp_ch(&j, ','));
                if (!ok || !jp_ch(&j, ']')) { ok = false; break; }
            }
        } else if (!jp_skip(&j)) {
            ok = false;
            break;
        }
        if (!jp_ch(&j, ',')) break;
    }
    if (!ok || rq_n == 0) {
        respond_status(c, 400, ST_INVALID);
        return;
    }
    for (int i = 0; i < rq_n; i++)
        if (rq[i].status != ST_OK) any_err = true;
    if (any_err) respond_json(c, 207, gen_write_result);
    else respond(c, 204, NULL, NULL, 0);
}

static void handle_get_characteristics(conn_t *c, char *query)
{
    rq_n = 0;
    rq_meta = rq_perms = rq_type = rq_ev = rq_multi = false;
    rq_bit = (uint16_t)(1u << (c - conns));

    while (query && *query) {
        char *amp = strchr(query, '&');
        if (amp) *amp = 0;
        if (!strncmp(query, "id=", 3)) {
            char *p = query + 3;
            while (*p && rq_n < MAX_IDS) {
                unsigned aid = (unsigned)strtoul(p, &p, 10), iid;
                if (*p != '.') break;
                iid = (unsigned)strtoul(p + 1, &p, 10);
                rq[rq_n].aid = aid;
                rq[rq_n].iid = iid;
                rq_n++;
                if (*p == ',') p++;
                else if (!strncmp(p, "%2C", 3) || !strncmp(p, "%2c", 3)) p += 3;
                else break;
            }
        } else if (!strcmp(query, "meta=1")) rq_meta = true;
        else if (!strcmp(query, "perms=1")) rq_perms = true;
        else if (!strcmp(query, "type=1")) rq_type = true;
        else if (!strcmp(query, "ev=1")) rq_ev = true;
        query = amp ? amp + 1 : NULL;
    }
    if (rq_n == 0) {
        respond_status(c, 400, ST_INVALID);
        return;
    }
    for (int i = 0; i < rq_n; i++) {
        const hk_characteristic_t *ch = rq[i].aid == 1 ? find_char(rq[i].iid) : NULL;
        rq[i].status = !ch ? ST_NOT_FOUND : !(ch->perms & HK_PERM_READ) ? ST_WRITE_ONLY : ST_OK;
        if (rq[i].status != ST_OK) rq_multi = true;
    }
    respond_json(c, rq_multi ? 207 : 200, gen_read);
}

/* ---------------------------------------------------------------- Pair Setup */

static void respond_tlv(conn_t *c, size_t n)
{
    if (n > TLV_BUF_SIZE) {
        c->dead = true;
        return;
    }
    respond(c, 200, CT_TLV, tbuf, n);
}

static void respond_tlv_error(conn_t *c, uint8_t state, uint8_t err)
{
    size_t n = hap_tlv_add(tbuf, 0, TLV_BUF_SIZE, TLV_STATE, &state, 1);
    n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_ERROR, &err, 1);
    respond_tlv(c, n);
}

static void ps_reset(void)
{
    ps.conn = -1;
    ps.state = 0;
    ps.key_ready = false; /* 秘密指数は試行ごとに使い捨て。verifier は使い回す */
    memset(ps.srp.b, 0, sizeof ps.srp.b);
    memset(ps.srp.K, 0, sizeof ps.srp.K);
    memset(ps.srp.M1, 0, sizeof ps.srp.M1);
    memset(ps.srp.M2, 0, sizeof ps.srp.M2);
    memset(ps.key, 0, sizeof ps.key);
}

/* Pair Setup の最初の応答に必要な重い計算を 1 段階だけ進める。
 * 未ペアリングで暇なときに homekit_poll() から呼んで先に済ませておき、
 * iPhone を待たせる時間を減らす。もう進めるものが無ければ false */
static bool ps_prepare_step(void)
{
    if (!ps.v_ready) {
        uint8_t salt[16];
        hap_port_random(salt, sizeof salt);
        hap_srp_set_verifier(&ps.srp, "Pair-Setup", cfg->setup_code, salt);
        ps.v_ready = true;
        return true;
    }
    if (!ps.key_ready) {
        uint8_t b[32];
        hap_port_random(b, sizeof b);
        hap_srp_set_key(&ps.srp, b);
        ps.key_ready = true;
        return true;
    }
    return false;
}

static void pair_setup(conn_t *c, const uint8_t *body, size_t len)
{
    int id = (int)(c - conns);
    uint8_t state = 0, nonce[12];
    size_t n;

    if (hap_tlv_get(body, len, TLV_STATE, &state, 1) != 1) {
        respond_tlv_error(c, 2, ERR_UNKNOWN);
        return;
    }

    if (state == 1) {
        if (homekit_is_paired()) { respond_tlv_error(c, 2, ERR_UNAVAILABLE); return; }
        if (ps.fails >= 100) { respond_tlv_error(c, 2, ERR_MAX_TRIES); return; }
        if (ps.conn >= 0 && ps.conn != id) { respond_tlv_error(c, 2, ERR_BUSY); return; }

        if (ps.conn == id) ps_reset(); /* 同じ接続からのやり直し */
        while (ps_prepare_step()) {}
        ps.conn = id;
        ps.state = 2;

        state = 2;
        n = hap_tlv_add(tbuf, 0, TLV_BUF_SIZE, TLV_STATE, &state, 1);
        n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_PUBLIC_KEY, ps.srp.B, HAP_SRP_NLEN);
        n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_SALT, ps.srp.salt, 16);
        respond_tlv(c, n);
        return;
    }

    if (ps.conn != id) {
        respond_tlv_error(c, (uint8_t)(state + 1), ERR_UNKNOWN);
        return;
    }

    if (state == 3 && ps.state == 2) {
        static uint8_t A[HAP_SRP_NLEN];
        uint8_t proof[64];
        int alen = hap_tlv_get(body, len, TLV_PUBLIC_KEY, A, sizeof A);

        if (alen <= 0 || hap_tlv_get(body, len, TLV_PROOF, proof, 64) != 64 ||
            hap_srp_finish(&ps.srp, "Pair-Setup", A, (size_t)alen) != 0 ||
            !hap_ct_equal(proof, ps.srp.M1, 64)) {
            ps.fails++;
            ps_reset();
            respond_tlv_error(c, 4, ERR_AUTH);
            return;
        }
        hap_hkdf(ps.srp.K, 64, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", ps.key);
        ps.state = 4;

        state = 4;
        n = hap_tlv_add(tbuf, 0, TLV_BUF_SIZE, TLV_STATE, &state, 1);
        n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_PROOF, ps.srp.M2, 64);
        respond_tlv(c, n);
        return;
    }

    if (state == 5 && ps.state == 4) {
        static uint8_t enc[256], sub[200];
        uint8_t cid[36], ltpk[32], sig[64], x[32], info[32 + 36 + 32];
        int el = hap_tlv_get(body, len, TLV_ENCRYPTED_DATA, enc, sizeof enc), il, slot;
        size_t sn;

        nonce_str(nonce, "PS-Msg05");
        if (el < 16 || hap_aead_decrypt(ps.key, nonce, NULL, 0, enc, (size_t)el - 16, enc, enc + el - 16) != 0) {
            ps_reset();
            respond_tlv_error(c, 6, ERR_AUTH);
            return;
        }
        el -= 16;
        il = hap_tlv_get(enc, (size_t)el, TLV_IDENTIFIER, cid, sizeof cid);
        if (il <= 0 || hap_tlv_get(enc, (size_t)el, TLV_PUBLIC_KEY, ltpk, 32) != 32 ||
            hap_tlv_get(enc, (size_t)el, TLV_SIGNATURE, sig, 64) != 64) {
            ps_reset();
            respond_tlv_error(c, 6, ERR_AUTH);
            return;
        }
        /* コントローラの署名を検証 */
        hap_hkdf(ps.srp.K, 64, "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info", x);
        memcpy(info, x, 32);
        memcpy(info + 32, cid, (size_t)il);
        memcpy(info + 32 + il, ltpk, 32);
        if (hap_ed25519_verify(sig, info, 64 + (size_t)il, ltpk) != 0) {
            ps_reset();
            respond_tlv_error(c, 6, ERR_AUTH);
            return;
        }
        slot = pairing_find(cid, (size_t)il);
        if (slot < 0) slot = pairing_free_slot();
        if (slot < 0) {
            ps_reset();
            respond_tlv_error(c, 6, ERR_MAX_PEERS);
            return;
        }
        store.pairings[slot].used = 1;
        store.pairings[slot].perms = 1; /* 最初のコントローラは管理者 */
        store.pairings[slot].id_len = (uint8_t)il;
        memcpy(store.pairings[slot].id, cid, (size_t)il);
        memcpy(store.pairings[slot].ltpk, ltpk, 32);
        store_save();

        /* アクセサリ側の署名を作って返す */
        hap_hkdf(ps.srp.K, 64, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info", x);
        memcpy(info, x, 32);
        memcpy(info + 32, device_id_str, 17);
        memcpy(info + 49, store.ltpk, 32);
        hap_ed25519_sign(sig, info, 81, store.ltsk, store.ltpk);

        sn = hap_tlv_add(sub, 0, sizeof sub - 16, TLV_IDENTIFIER, (const uint8_t *)device_id_str, 17);
        sn = hap_tlv_add(sub, sn, sizeof sub - 16, TLV_PUBLIC_KEY, store.ltpk, 32);
        sn = hap_tlv_add(sub, sn, sizeof sub - 16, TLV_SIGNATURE, sig, 64);
        nonce_str(nonce, "PS-Msg06");
        hap_aead_encrypt(ps.key, nonce, NULL, 0, sub, sn, sub, sub + sn);

        state = 6;
        n = hap_tlv_add(tbuf, 0, TLV_BUF_SIZE, TLV_STATE, &state, 1);
        n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_ENCRYPTED_DATA, sub, sn + 16);
        respond_tlv(c, n);

        ps_reset();
        ps.fails = 0;
        hap_port_mdns_update(); /* sf=1 → sf=0 */
        return;
    }

    ps_reset();
    respond_tlv_error(c, (uint8_t)(state + 1), ERR_UNKNOWN);
}

/* ---------------------------------------------------------------- Pair Verify */

static void pair_verify(conn_t *c, const uint8_t *body, size_t len)
{
    uint8_t state = 0, nonce[12], sig[64], info[32 + 36 + 32], sub[120];
    size_t n, sn;

    if (hap_tlv_get(body, len, TLV_STATE, &state, 1) != 1) {
        respond_tlv_error(c, 2, ERR_UNKNOWN);
        return;
    }

    if (state == 1) {
        uint8_t sk[32];

        if (hap_tlv_get(body, len, TLV_PUBLIC_KEY, c->pv_ios_pk, 32) != 32) {
            respond_tlv_error(c, 2, ERR_UNKNOWN);
            return;
        }
        hap_port_random(sk, sizeof sk);
        hap_x25519_base(c->pv_acc_pk, sk);
        hap_x25519(c->pv_shared, sk, c->pv_ios_pk);
        memset(sk, 0, sizeof sk);

        memcpy(info, c->pv_acc_pk, 32);
        memcpy(info + 32, device_id_str, 17);
        memcpy(info + 49, c->pv_ios_pk, 32);
        hap_ed25519_sign(sig, info, 81, store.ltsk, store.ltpk);

        sn = hap_tlv_add(sub, 0, sizeof sub - 16, TLV_IDENTIFIER, (const uint8_t *)device_id_str, 17);
        sn = hap_tlv_add(sub, sn, sizeof sub - 16, TLV_SIGNATURE, sig, 64);
        hap_hkdf(c->pv_shared, 32, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info", c->pv_key);
        nonce_str(nonce, "PV-Msg02");
        hap_aead_encrypt(c->pv_key, nonce, NULL, 0, sub, sn, sub, sub + sn);
        c->pv_state = 2;

        state = 2;
        n = hap_tlv_add(tbuf, 0, TLV_BUF_SIZE, TLV_STATE, &state, 1);
        n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_PUBLIC_KEY, c->pv_acc_pk, 32);
        n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_ENCRYPTED_DATA, sub, sn + 16);
        respond_tlv(c, n);
        return;
    }

    if (state == 3 && c->pv_state == 2) {
        uint8_t enc[160], cid[36];
        int el = hap_tlv_get(body, len, TLV_ENCRYPTED_DATA, enc, sizeof enc), il, slot;

        c->pv_state = 0;
        nonce_str(nonce, "PV-Msg03");
        if (el < 16 || hap_aead_decrypt(c->pv_key, nonce, NULL, 0, enc, (size_t)el - 16, enc, enc + el - 16) != 0) {
            respond_tlv_error(c, 4, ERR_AUTH);
            return;
        }
        el -= 16;
        il = hap_tlv_get(enc, (size_t)el, TLV_IDENTIFIER, cid, sizeof cid);
        if (il <= 0 || hap_tlv_get(enc, (size_t)el, TLV_SIGNATURE, sig, 64) != 64 ||
            (slot = pairing_find(cid, (size_t)il)) < 0) {
            respond_tlv_error(c, 4, ERR_AUTH);
            return;
        }
        memcpy(info, c->pv_ios_pk, 32);
        memcpy(info + 32, cid, (size_t)il);
        memcpy(info + 32 + il, c->pv_acc_pk, 32);
        if (hap_ed25519_verify(sig, info, 64 + (size_t)il, store.pairings[slot].ltpk) != 0) {
            respond_tlv_error(c, 4, ERR_AUTH);
            return;
        }

        state = 4;
        n = hap_tlv_add(tbuf, 0, TLV_BUF_SIZE, TLV_STATE, &state, 1);
        respond_tlv(c, n);

        /* この応答までは平文。以降の通信を暗号化する */
        hap_hkdf(c->pv_shared, 32, "Control-Salt", "Control-Read-Encryption-Key", c->wr_key);
        hap_hkdf(c->pv_shared, 32, "Control-Salt", "Control-Write-Encryption-Key", c->rd_key);
        c->rd_cnt = c->wr_cnt = 0;
        c->pairing = (int8_t)slot;
        c->upgrade = true;
        return;
    }

    c->pv_state = 0;
    respond_tlv_error(c, (uint8_t)(state + 1), ERR_UNKNOWN);
}

/* ---------------------------------------------------------------- /pairings */

static void drop_sessions_of(int slot)
{
    for (int i = 0; i < HAP_MAX_CONNECTIONS; i++)
        if (conns[i].open && conns[i].encrypted && (slot < 0 || conns[i].pairing == slot))
            conns[i].close_after = true;
}

static void handle_pairings(conn_t *c, const uint8_t *body, size_t len)
{
    uint8_t state = 0, method = 0xff, cid[36], ltpk[32], perms = 0;
    size_t n;
    int il, slot;

    if (hap_tlv_get(body, len, TLV_STATE, &state, 1) != 1 || state != 1 ||
        hap_tlv_get(body, len, TLV_METHOD, &method, 1) != 1) {
        respond_tlv_error(c, 2, ERR_UNKNOWN);
        return;
    }
    if (c->pairing < 0 || !store.pairings[c->pairing].used || !(store.pairings[c->pairing].perms & 1)) {
        respond_tlv_error(c, 2, ERR_AUTH);
        return;
    }
    state = 2;
    n = hap_tlv_add(tbuf, 0, TLV_BUF_SIZE, TLV_STATE, &state, 1);

    switch (method) {
    case 3: /* 追加 */
        il = hap_tlv_get(body, len, TLV_IDENTIFIER, cid, sizeof cid);
        if (il <= 0 || hap_tlv_get(body, len, TLV_PUBLIC_KEY, ltpk, 32) != 32 ||
            hap_tlv_get(body, len, TLV_PERMISSIONS, &perms, 1) != 1) {
            respond_tlv_error(c, 2, ERR_UNKNOWN);
            return;
        }
        slot = pairing_find(cid, (size_t)il);
        if (slot >= 0) {
            if (memcmp(store.pairings[slot].ltpk, ltpk, 32) != 0) {
                respond_tlv_error(c, 2, ERR_UNKNOWN);
                return;
            }
        } else if ((slot = pairing_free_slot()) < 0) {
            respond_tlv_error(c, 2, ERR_MAX_PEERS);
            return;
        }
        store.pairings[slot].used = 1;
        store.pairings[slot].perms = perms;
        store.pairings[slot].id_len = (uint8_t)il;
        memcpy(store.pairings[slot].id, cid, (size_t)il);
        memcpy(store.pairings[slot].ltpk, ltpk, 32);
        store_save();
        break;

    case 4: /* 削除 */
        il = hap_tlv_get(body, len, TLV_IDENTIFIER, cid, sizeof cid);
        if (il <= 0) {
            respond_tlv_error(c, 2, ERR_UNKNOWN);
            return;
        }
        slot = pairing_find(cid, (size_t)il);
        if (slot >= 0) {
            memset(&store.pairings[slot], 0, sizeof(pairing_t));
            drop_sessions_of(slot);
            if (!have_admin()) {
                /* 管理者がいなくなったら全ペアリングを消して未ペアリング状態に戻す */
                memset(store.pairings, 0, sizeof store.pairings);
                drop_sessions_of(-1);
            }
            store_save();
            hap_port_mdns_update();
        }
        break;

    case 5: /* 一覧 */
        for (int i = 0, first = 1; i < HAP_MAX_PAIRINGS; i++) {
            const pairing_t *p = &store.pairings[i];
            if (!p->used) continue;
            if (!first) n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_SEPARATOR, NULL, 0);
            first = 0;
            n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_IDENTIFIER, p->id, p->id_len);
            n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_PUBLIC_KEY, p->ltpk, 32);
            n = hap_tlv_add(tbuf, n, TLV_BUF_SIZE, TLV_PERMISSIONS, &p->perms, 1);
        }
        break;

    default:
        respond_tlv_error(c, 2, ERR_UNKNOWN);
        return;
    }
    respond_tlv(c, n);
}

/* ---------------------------------------------------------------- HTTP */

static void dispatch(conn_t *c, const char *method, const char *path, char *query, uint8_t *body, size_t len)
{
    bool post = !strcmp(method, "POST"), get = !strcmp(method, "GET"), put = !strcmp(method, "PUT");

    if (post && !strcmp(path, "/pair-setup")) {
        pair_setup(c, body, len);
    } else if (post && !strcmp(path, "/pair-verify")) {
        pair_verify(c, body, len);
    } else if (post && !strcmp(path, "/identify")) {
        if (homekit_is_paired()) {
            respond_status(c, 400, ST_PRIVILEGE);
        } else {
            if (cfg->on_identify) cfg->on_identify();
            respond(c, 204, NULL, NULL, 0);
        }
    } else if (!c->encrypted) {
        respond_status(c, 470, ST_PRIVILEGE);
    } else if (get && !strcmp(path, "/accessories")) {
        respond_json(c, 200, gen_accessories);
    } else if (get && !strcmp(path, "/characteristics")) {
        handle_get_characteristics(c, query);
    } else if (put && !strcmp(path, "/characteristics")) {
        handle_put_characteristics(c, (const char *)body);
    } else if (post && !strcmp(path, "/pairings")) {
        handle_pairings(c, body, len);
    } else if (put && !strcmp(path, "/prepare")) {
        respond_status(c, 200, ST_OK);
    } else {
        respond_status(c, 404, ST_NOT_FOUND);
    }
}

static long header_content_length(const char *h, size_t n)
{
    for (size_t i = 0; i + 15 < n; i++)
        if ((i == 0 || h[i - 1] == '\n') && strncasecmp(h + i, "content-length:", 15) == 0)
            return strtol(h + i + 15, NULL, 10);
    return 0;
}

/* req に完全なリクエストがあれば 1 つ処理して true を返す */
static bool handle_request(conn_t *c)
{
    uint8_t *r = c->req, *body, saved;
    size_t n = c->req_len, hl = 0, total;
    char *sp, *path, *e, *query;
    long cl;

    for (size_t i = 0; i + 3 < n; i++)
        if (r[i] == '\r' && r[i + 1] == '\n' && r[i + 2] == '\r' && r[i + 3] == '\n') {
            hl = i + 4;
            break;
        }
    if (!hl) {
        if (n >= HAP_REQ_SIZE) c->dead = true;
        return false;
    }
    r[n] = 0;
    cl = header_content_length((const char *)r, hl);
    if (cl < 0 || hl + (size_t)cl > HAP_REQ_SIZE) {
        c->dead = true;
        return false;
    }
    total = hl + (size_t)cl;
    if (n < total) return false;

    sp = memchr(r, ' ', hl);
    if (!sp) {
        c->dead = true;
        return false;
    }
    *sp = 0;
    path = sp + 1;
    for (e = path; *e && *e != ' ' && *e != '\r'; e++) {}
    *e = 0;
    query = strchr(path, '?');
    if (query) *query++ = 0;

    body = r + hl;
    saved = body[cl];
    body[cl] = 0;
    dispatch(c, (const char *)r, path, query, body, (size_t)cl);
    body[cl] = saved;

    memmove(r, r + total, n - total);
    c->req_len = (uint16_t)(n - total);
    if (c->upgrade) {
        c->upgrade = false;
        c->encrypted = true;
    }
    return true;
}

static void conn_reset(int id)
{
    uint16_t bit = (uint16_t)(1u << id);
    memset(&conns[id], 0, sizeof(conn_t));
    conns[id].pairing = -1;
    for (int s = 0; services[s]; s++)
        for (hk_characteristic_t **p = services[s]->characteristics; *p; p++) {
            (*p)->_subs &= (uint16_t)~bit;
            (*p)->_pending &= (uint16_t)~bit;
        }
    if (ps.conn == id) ps_reset();
}

static void process_conn(int id)
{
    conn_t *c = &conns[id];

    for (int guard = 0; guard < 32 && !c->dead && !c->close_after; guard++) {
        bool handled;
        int n;

        if (c->encrypted) {
            n = hap_port_recv(id, c->raw + c->raw_len, sizeof c->raw - c->raw_len);
            if (n > 0) c->raw_len = (uint16_t)(c->raw_len + n);
            while (c->raw_len >= 2 && !c->dead) {
                size_t flen = c->raw[0] | ((size_t)c->raw[1] << 8);
                uint8_t nonce[12];

                if (flen > FRAME_MAX) { c->dead = true; break; }
                if (c->raw_len < flen + 18) break;
                if (c->req_len + flen > HAP_REQ_SIZE) {
                    /* 空きが無い: 溜まっているリクエストを先に片付ける */
                    if (!handle_request(c)) c->dead = true;
                    continue;
                }
                nonce_cnt(nonce, c->rd_cnt++);
                if (hap_aead_decrypt(c->rd_key, nonce, c->raw, 2, c->raw + 2, flen,
                                     c->req + c->req_len, c->raw + 2 + flen) != 0) {
                    c->dead = true;
                    break;
                }
                c->req_len = (uint16_t)(c->req_len + flen);
                memmove(c->raw, c->raw + flen + 18, c->raw_len - (flen + 18));
                c->raw_len = (uint16_t)(c->raw_len - (flen + 18));
            }
            if (c->dead) break;
        } else {
            n = hap_port_recv(id, c->req + c->req_len, HAP_REQ_SIZE - c->req_len);
            if (n > 0) c->req_len = (uint16_t)(c->req_len + n);
        }
        handled = handle_request(c);
        if (n <= 0 && !handled) break;
    }
}

static void flush_events(void)
{
    for (int id = 0; id < HAP_MAX_CONNECTIONS; id++) {
        conn_t *c = &conns[id];
        uint16_t bit = (uint16_t)(1u << id);
        bool any = false;
        size_t len;

        for (int s = 0; services[s]; s++)
            for (hk_characteristic_t **p = services[s]->characteristics; *p; p++)
                if ((*p)->_pending & bit) any = true;
        if (!any) continue;

        if (c->open && c->encrypted && !c->dead) {
            rq_bit = bit;
            out_start(c, true);
            gen_events();
            len = out.total;
            out_start(c, false);
            o_f("EVENT/1.0 200 OK\r\nContent-Type: %s\r\nContent-Length: %u\r\n\r\n", CT_JSON, (unsigned)len);
            gen_events();
            out_flush();
        }
        for (int s = 0; services[s]; s++)
            for (hk_characteristic_t **p = services[s]->characteristics; *p; p++)
                (*p)->_pending &= (uint16_t)~bit;
    }
}

/* ---------------------------------------------------------------- 公開 API */

static void format_device_id(void)
{
    const uint8_t *d = store.device_id;
    snprintf(device_id_str, sizeof device_id_str, "%02X:%02X:%02X:%02X:%02X:%02X", d[0], d[1], d[2], d[3], d[4], d[5]);
}

static void new_identity(void)
{
    uint16_t cn = store.magic == STORE_MAGIC ? store.config_number : 1;
    uint32_t ch = store.magic == STORE_MAGIC ? store.config_hash : 0;

    memset(&store, 0, sizeof store);
    store.magic = STORE_MAGIC;
    store.config_number = cn ? cn : 1;
    store.config_hash = ch;
    hap_port_random(store.device_id, 6);
    hap_port_random(store.ltsk, 32);
    hap_ed25519_pubkey(store.ltpk, store.ltsk);
    format_device_id();
}

static uint32_t fnv(uint32_t h, const char *s)
{
    for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u;
    return (h ^ 0xff) * 16777619u;
}

/* サービス構成とアクセサリ情報のハッシュ。変わったら c# (構成番号) を進めて iOS に再取得させる */
static uint32_t config_hash(void)
{
    uint32_t h = 2166136261u;
    const char *info[] = {cfg->name, cfg->manufacturer, cfg->model, cfg->serial_number, cfg->firmware_revision};
    for (unsigned i = 0; i < sizeof info / sizeof info[0]; i++) h = fnv(h, info[i] ? info[i] : "");
    for (int s = 0; services[s]; s++) {
        h = fnv(h, services[s]->type);
        for (hk_characteristic_t **p = services[s]->characteristics; *p; p++) {
            h = fnv(h, (*p)->type);
            h = (h ^ (uint32_t)((*p)->format << 8 | (*p)->perms)) * 16777619u;
        }
    }
    return h ? h : 1;
}

static bool setup_code_ok(const char *s)
{
    if (!s || strlen(s) != 10) return false;
    for (int i = 0; i < 10; i++) {
        if (i == 3 || i == 6) {
            if (s[i] != '-') return false;
        } else if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return true;
}

bool homekit_init(const hk_config_t *config)
{
    char hostname[24];
    unsigned iid = 1;
    uint32_t h;
    int n = 0;

    if (!config || !config->name || !config->services || !setup_code_ok(config->setup_code)) return false;
    cfg = config;

    bi_manufacturer.value.s = cfg->manufacturer ? cfg->manufacturer : "Unknown";
    bi_model.value.s = cfg->model ? cfg->model : "Pico W";
    bi_name.value.s = cfg->name;
    bi_serial.value.s = cfg->serial_number ? cfg->serial_number : "0000";
    bi_firmware.value.s = cfg->firmware_revision ? cfg->firmware_revision : "1.0.0";

    services[n++] = &bi_info;
    services[n++] = &bi_proto;
    for (hk_service_t **p = cfg->services; *p; p++) {
        if (n >= HAP_MAX_SERVICES + 2) return false;
        services[n++] = *p;
    }
    services[n] = NULL;

    /* インスタンス ID を振る。アクセサリ情報サービスは必ず 1 */
    for (int s = 0; services[s]; s++) {
        services[s]->_iid = (uint16_t)iid++;
        for (hk_characteristic_t **p = services[s]->characteristics; *p; p++) {
            (*p)->_iid = (uint16_t)iid++;
            (*p)->_subs = (*p)->_pending = 0;
        }
    }

    if (!hap_port_storage_load(&store, sizeof store) || store.magic != STORE_MAGIC) {
        store.magic = 0;
        new_identity();
        store.config_hash = config_hash();
        store_save();
    }
    format_device_id();

    h = config_hash();
    if (h != store.config_hash) {
        store.config_hash = h;
        store.config_number = (uint16_t)(store.config_number == 65535 ? 1 : store.config_number + 1);
        store_save();
    }

    for (int i = 0; i < HAP_MAX_CONNECTIONS; i++) conn_reset(i);
    ps_reset();

    snprintf(hostname, sizeof hostname, "PicoHK-%02X%02X%02X", store.device_id[3], store.device_id[4], store.device_id[5]);
    return hap_port_start(cfg->name, hostname, HAP_TCP_PORT);
}

void homekit_poll(void)
{
    if (!cfg) return;

    for (int id = 0; id < HAP_MAX_CONNECTIONS; id++) {
        int ev = hap_port_conn_event(id);
        if (ev == HAP_CONN_OPENED) {
            conn_reset(id);
            conns[id].open = true;
        } else if (ev == HAP_CONN_CLOSED) {
            conn_reset(id);
        }
        if (conns[id].open) process_conn(id);
    }

    flush_events();

    for (int id = 0; id < HAP_MAX_CONNECTIONS; id++)
        if (conns[id].open && (conns[id].dead || conns[id].close_after)) {
            hap_port_close(id);
            conn_reset(id);
        }

    if (ps.conn < 0 && !homekit_is_paired()) ps_prepare_step();
}

void homekit_notify(hk_characteristic_t *ch, hk_value_t value)
{
    ch->value = value;
    if (ch->perms & HK_PERM_NOTIFY) ch->_pending |= ch->_subs;
}

void homekit_reset(void)
{
    if (!cfg) return;
    for (int id = 0; id < HAP_MAX_CONNECTIONS; id++)
        if (conns[id].open) {
            hap_port_close(id);
            conn_reset(id);
        }
    ps_reset();
    ps.fails = 0;
    ps.v_ready = false;
    new_identity();
    store_save();
    hap_port_mdns_update();
}

int hap_core_txt_item(int index, char *buf, size_t max)
{
    if (!cfg) return 0;
    switch (index) {
    case 0: return snprintf(buf, max, "c#=%u", (unsigned)store.config_number);
    case 1: return snprintf(buf, max, "ff=0");
    case 2: return snprintf(buf, max, "id=%s", device_id_str);
    case 3: return snprintf(buf, max, "md=%s", cfg->model ? cfg->model : "Pico W");
    case 4: return snprintf(buf, max, "pv=1.1");
    case 5: return snprintf(buf, max, "s#=1");
    case 6: return snprintf(buf, max, "sf=%d", homekit_is_paired() ? 0 : 1);
    case 7: return snprintf(buf, max, "ci=%d", (int)cfg->category);
    default: return 0;
    }
}

void homekit_network_changed(void)
{
    if (!cfg) return;
    /* 切断中の接続は相手に届かないので閉じる。iPhone 等は mDNS で見つけ直して接続し直す */
    for (int id = 0; id < HAP_MAX_CONNECTIONS; id++)
        if (conns[id].open) {
            hap_port_close(id);
            conn_reset(id);
        }
    hap_port_network_changed();
}
