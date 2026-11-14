/*
 * pico_homekit - Raspberry Pi Pico W 用 HomeKit アクセサリライブラリ (HAP over IP)
 *
 * 使い方の流れ:
 *   1. hk_characteristic_t / hk_service_t を static 変数として定義する
 *   2. Wi-Fi に接続したあと homekit_init() を呼ぶ
 *   3. メインループで homekit_poll() を呼び続ける
 *
 * homekit_poll() / homekit_notify() は同じコンテキスト (通常はメインループ) から
 * 呼ぶこと。割り込みハンドラからは呼ばない。
 */
#ifndef HOMEKIT_H
#define HOMEKIT_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- 値 ---- */

typedef enum {
    HK_FORMAT_BOOL,
    HK_FORMAT_UINT8,
    HK_FORMAT_UINT16,
    HK_FORMAT_UINT32,
    HK_FORMAT_INT,
    HK_FORMAT_FLOAT,
    HK_FORMAT_STRING,
} hk_format_t;

/* format に応じて使うメンバが決まる: BOOL→b / 整数系→i / FLOAT→f / STRING→s */
typedef union {
    bool b;
    int32_t i;
    float f;
    const char *s;
} hk_value_t;

#define HK_BOOL(x)   ((hk_value_t){.b = (x)})
#define HK_INT(x)    ((hk_value_t){.i = (x)})
#define HK_FLOAT(x)  ((hk_value_t){.f = (x)})
#define HK_STRING(x) ((hk_value_t){.s = (x)})

/* ---- キャラクタリスティック ---- */

#define HK_PERM_READ   0x01 /* pr: 読み出し可 */
#define HK_PERM_WRITE  0x02 /* pw: 書き込み可 */
#define HK_PERM_NOTIFY 0x04 /* ev: 変化通知可 */
#define HK_PERM_RWN    (HK_PERM_READ | HK_PERM_WRITE | HK_PERM_NOTIFY)
#define HK_PERM_RN     (HK_PERM_READ | HK_PERM_NOTIFY)

typedef struct hk_characteristic hk_characteristic_t;

/* iPhone 等から値が書き込まれたときに呼ばれる。ch->value は更新済み。
 * (STRING の場合だけ ch->value は更新されず、value.s はコールバック中のみ有効) */
typedef void (*hk_write_cb_t)(hk_characteristic_t *ch, hk_value_t value);

struct hk_characteristic {
    const char *type;       /* HAP の UUID。Apple 定義のものは短縮形 ("25" など) */
    hk_format_t format;
    uint8_t perms;
    hk_value_t value;       /* 現在値。変更は homekit_notify() で行う */
    const char *unit;       /* "celsius" "percentage" "arcdegrees" "lux" "seconds" または NULL */
    bool has_range;
    float min_value, max_value, min_step;
    hk_write_cb_t on_write;
    void *user;             /* 自由に使えるポインタ */

    /* 以下はライブラリが使う */
    uint16_t _iid;
    uint16_t _subs;
    uint16_t _pending;
};

typedef struct {
    const char *type;
    bool primary;
    hk_characteristic_t **characteristics; /* NULL 終端の配列 */
    uint16_t _iid;
} hk_service_t;

/* ---- 定義用マクロ ----
 * 例: static hk_characteristic_t on = HK_CHAR_ON(.value = {.b = false}, .on_write = my_cb);
 */
#define HK_RANGE(min_, max_, step_) \
    .has_range = true, .min_value = (min_), .max_value = (max_), .min_step = (step_)

#define HK_CHARACTERISTIC(type_, format_, perms_, ...) \
    { .type = (type_), .format = (format_), .perms = (perms_), ##__VA_ARGS__ }

#define HK_CHAR_NAME(name_) \
    HK_CHARACTERISTIC("23", HK_FORMAT_STRING, HK_PERM_READ, .value = {.s = (name_)})
#define HK_CHAR_ON(...) \
    HK_CHARACTERISTIC("25", HK_FORMAT_BOOL, HK_PERM_RWN, ##__VA_ARGS__)
#define HK_CHAR_BRIGHTNESS(...) \
    HK_CHARACTERISTIC("8", HK_FORMAT_INT, HK_PERM_RWN, .unit = "percentage", HK_RANGE(0, 100, 1), ##__VA_ARGS__)
#define HK_CHAR_HUE(...) \
    HK_CHARACTERISTIC("13", HK_FORMAT_FLOAT, HK_PERM_RWN, .unit = "arcdegrees", HK_RANGE(0, 360, 1), ##__VA_ARGS__)
#define HK_CHAR_SATURATION(...) \
    HK_CHARACTERISTIC("2F", HK_FORMAT_FLOAT, HK_PERM_RWN, .unit = "percentage", HK_RANGE(0, 100, 1), ##__VA_ARGS__)
#define HK_CHAR_COLOR_TEMPERATURE(...) \
    HK_CHARACTERISTIC("CE", HK_FORMAT_UINT32, HK_PERM_RWN, HK_RANGE(140, 500, 1), ##__VA_ARGS__)
#define HK_CHAR_OUTLET_IN_USE(...) \
    HK_CHARACTERISTIC("26", HK_FORMAT_BOOL, HK_PERM_RN, ##__VA_ARGS__)
#define HK_CHAR_ACTIVE(...) \
    HK_CHARACTERISTIC("B0", HK_FORMAT_UINT8, HK_PERM_RWN, HK_RANGE(0, 1, 1), ##__VA_ARGS__)
#define HK_CHAR_ROTATION_SPEED(...) \
    HK_CHARACTERISTIC("29", HK_FORMAT_FLOAT, HK_PERM_RWN, .unit = "percentage", HK_RANGE(0, 100, 1), ##__VA_ARGS__)
#define HK_CHAR_CURRENT_TEMPERATURE(...) \
    HK_CHARACTERISTIC("11", HK_FORMAT_FLOAT, HK_PERM_RN, .unit = "celsius", HK_RANGE(-40, 100, 0.1f), ##__VA_ARGS__)
#define HK_CHAR_CURRENT_HUMIDITY(...) \
    HK_CHARACTERISTIC("10", HK_FORMAT_FLOAT, HK_PERM_RN, .unit = "percentage", HK_RANGE(0, 100, 1), ##__VA_ARGS__)
#define HK_CHAR_CURRENT_LIGHT_LEVEL(...) \
    HK_CHARACTERISTIC("6B", HK_FORMAT_FLOAT, HK_PERM_RN, .unit = "lux", HK_RANGE(0.0001f, 100000, 0.0001f), ##__VA_ARGS__)
#define HK_CHAR_CONTACT_SENSOR_STATE(...) \
    HK_CHARACTERISTIC("6A", HK_FORMAT_UINT8, HK_PERM_RN, HK_RANGE(0, 1, 1), ##__VA_ARGS__)
#define HK_CHAR_MOTION_DETECTED(...) \
    HK_CHARACTERISTIC("22", HK_FORMAT_BOOL, HK_PERM_RN, ##__VA_ARGS__)
#define HK_CHAR_OCCUPANCY_DETECTED(...) \
    HK_CHARACTERISTIC("71", HK_FORMAT_UINT8, HK_PERM_RN, HK_RANGE(0, 1, 1), ##__VA_ARGS__)
#define HK_CHAR_LEAK_DETECTED(...) \
    HK_CHARACTERISTIC("70", HK_FORMAT_UINT8, HK_PERM_RN, HK_RANGE(0, 1, 1), ##__VA_ARGS__)
/* センサー系サービスに付けられる状態表示 (0=正常 / 1=故障) と (動作中か) */
#define HK_CHAR_STATUS_FAULT(...) \
    HK_CHARACTERISTIC("77", HK_FORMAT_UINT8, HK_PERM_RN, HK_RANGE(0, 1, 1), ##__VA_ARGS__)
#define HK_CHAR_STATUS_ACTIVE(...) \
    HK_CHARACTERISTIC("75", HK_FORMAT_BOOL, HK_PERM_RN, ##__VA_ARGS__)

/* サービスの UUID */
#define HK_SERVICE_FAN                "40"
#define HK_SERVICE_LIGHTBULB          "43"
#define HK_SERVICE_OUTLET             "47"
#define HK_SERVICE_SWITCH             "49"
#define HK_SERVICE_CONTACT_SENSOR     "80"
#define HK_SERVICE_HUMIDITY_SENSOR    "82"
#define HK_SERVICE_LEAK_SENSOR        "83"
#define HK_SERVICE_LIGHT_SENSOR       "84"
#define HK_SERVICE_MOTION_SENSOR      "85"
#define HK_SERVICE_OCCUPANCY_SENSOR   "86"
#define HK_SERVICE_TEMPERATURE_SENSOR "8A"
#define HK_SERVICE_FAN_V2             "B7"

/* アクセサリのカテゴリ (ホームアプリでのアイコンに影響) */
typedef enum {
    HK_CATEGORY_OTHER = 1,
    HK_CATEGORY_BRIDGE = 2,
    HK_CATEGORY_FAN = 3,
    HK_CATEGORY_GARAGE = 4,
    HK_CATEGORY_LIGHTBULB = 5,
    HK_CATEGORY_DOOR_LOCK = 6,
    HK_CATEGORY_OUTLET = 7,
    HK_CATEGORY_SWITCH = 8,
    HK_CATEGORY_THERMOSTAT = 9,
    HK_CATEGORY_SENSOR = 10,
} hk_category_t;

typedef struct {
    const char *name;          /* ホームアプリに表示される名前 */
    const char *manufacturer;
    const char *model;
    const char *serial_number;
    const char *firmware_revision; /* "1.0.0" 形式 */
    const char *setup_code;    /* "XXX-XX-XXX" 形式の 8 桁。111-11-111 や 123-45-678 等の単純なものは iOS に拒否される */
    hk_category_t category;
    hk_service_t **services;   /* NULL 終端の配列 */
    void (*on_identify)(void); /* ペアリング時の「アクセサリを確認」。NULL 可 */
} hk_config_t;

/* 初期化してサーバと mDNS 広告を開始する。Wi-Fi 接続後に呼ぶこと。
 * config と、そこから指される構造体は呼び出し後も有効でなければならない。 */
bool homekit_init(const hk_config_t *config);

/* 通信処理を進める。メインループから頻繁に呼ぶ。
 * 初回ペアリング中は暗号計算のため数秒〜十数秒戻らないことがある。 */
void homekit_poll(void);

/* 値を更新し、購読中の iPhone 等へ通知する (ボタンやセンサーで値が変わったとき) */
void homekit_notify(hk_characteristic_t *ch, hk_value_t value);

bool homekit_is_paired(void);

/* ペアリング情報を消して新しいアクセサリとしてやり直す */
void homekit_reset(void);

/* Wi-Fi が再接続した (IP が変わったかもしれない) ときに呼ぶ。
 * 古い接続を閉じ、mDNS の広告をやり直して iPhone 等に見つけ直してもらう */
void homekit_network_changed(void);

#ifdef __cplusplus
}
#endif

#endif
