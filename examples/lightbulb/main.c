/*
 * サンプル: Pico W の基板上 LED を HomeKit の「電球」として公開する。
 *
 * ホームアプリで「アクセサリを追加」→「その他のオプション」からこのアクセサリを選び、
 * 下の SETUP_CODE を入力するとペアリングできる。
 */
#include <stdio.h>

#include "hardware/watchdog.h"
#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"

#include "homekit.h"
#include "wifi_config.h" /* WIFI_SSID / WIFI_PASSWORD */

#define SETUP_CODE "482-91-573"

#define WIFI_CHECK_INTERVAL_MS 5000            /* Wi-Fi の接続状態を確認する間隔 */
#define WIFI_RETRY_INTERVAL_MS 15000           /* 切断中に接続をやり直す間隔 */
#define WIFI_REBOOT_AFTER_MS   (3 * 60 * 1000) /* これだけ繋がらなければ再起動 (ペアリングは消えない) */

/* iPhone から On/Off が書き込まれたとき */
static void led_write(hk_characteristic_t *ch, hk_value_t value)
{
    (void)ch;
    cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, value.b);
    printf("LED %s\n", value.b ? "on" : "off");
}

/* ペアリング時の「アクセサリを確認」: LED を点滅させる */
static void identify(void)
{
    for (int i = 0; i < 6; i++) {
        cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, i & 1);
        sleep_ms(150);
    }
}

static hk_characteristic_t light_on = HK_CHAR_ON(.value = {.b = false}, .on_write = led_write);
static hk_characteristic_t light_name = HK_CHAR_NAME("Pico LED");

static hk_characteristic_t *light_chars[] = {&light_on, &light_name, NULL};
static hk_service_t light_service = {
    .type = HK_SERVICE_LIGHTBULB,
    .primary = true,
    .characteristics = light_chars,
};

static hk_service_t *services[] = {&light_service, NULL};

static const hk_config_t config = {
    .name = "Pico Light",
    .manufacturer = "Raspberry Pi",
    .model = "Pico W",
    .serial_number = "PICO-0001",
    .firmware_revision = "1.0.0",
    .setup_code = SETUP_CODE,
    .category = HK_CATEGORY_LIGHTBULB,
    .services = services,
    .on_identify = identify,
};

/* ---- Wi-Fi の監視 ---- */

static const char *link_status_str(int st)
{
    switch (st) {
    case CYW43_LINK_DOWN: return "down";
    case CYW43_LINK_JOIN: return "joined (no IP yet)";
    case CYW43_LINK_NOIP: return "no IP";
    case CYW43_LINK_UP: return "up";
    case CYW43_LINK_FAIL: return "failed";
    case CYW43_LINK_NONET: return "SSID not found";
    case CYW43_LINK_BADAUTH: return "bad password";
    default: return "?";
    }
}

/* ルーターの再起動や電波状況で切れたら自動で繋ぎ直す。
 * 一定時間戻らなければ Wi-Fi チップごとやり直すため再起動する */
static void wifi_watch(void)
{
    static absolute_time_t next_check;
    static absolute_time_t next_retry;
    static absolute_time_t down_since;
    static int last = CYW43_LINK_UP;

    if (!time_reached(next_check)) return;
    next_check = make_timeout_time_ms(WIFI_CHECK_INTERVAL_MS);

    int st = cyw43_tcpip_link_status(&cyw43_state, CYW43_ITF_STA);
    uint32_t uptime_s = to_ms_since_boot(get_absolute_time()) / 1000;

    if (st == CYW43_LINK_UP) {
        if (last != CYW43_LINK_UP) {
            printf("[%lus] Wi-Fi reconnected: %s\n", (unsigned long)uptime_s,
                   ip4addr_ntoa(netif_ip4_addr(netif_default)));
            homekit_network_changed();
        }
        last = st;
        return;
    }

    if (st != last) printf("[%lus] Wi-Fi link: %s\n", (unsigned long)uptime_s, link_status_str(st));
    if (last == CYW43_LINK_UP) {
        down_since = get_absolute_time();
        next_retry = get_absolute_time();
    }
    last = st;

    if (absolute_time_diff_us(down_since, get_absolute_time()) > (int64_t)WIFI_REBOOT_AFTER_MS * 1000) {
        printf("Wi-Fi did not come back, rebooting\n");
        sleep_ms(100);
        watchdog_reboot(0, 0, 0);
        while (true) tight_loop_contents();
    }

    /* JOIN / NOIP は接続処理中なので待つ。それ以外 (切断・失敗) なら繋ぎ直す */
    if (st != CYW43_LINK_JOIN && st != CYW43_LINK_NOIP && time_reached(next_retry)) {
        next_retry = make_timeout_time_ms(WIFI_RETRY_INTERVAL_MS);
        printf("reconnecting to Wi-Fi ...\n");
        cyw43_arch_wifi_connect_async(WIFI_SSID, WIFI_PASSWORD, CYW43_AUTH_WPA2_AES_PSK);
    }
}

int main(void)
{
    stdio_init_all();

    if (cyw43_arch_init()) {
        printf("cyw43 init failed\n");
        return 1;
    }
    cyw43_arch_enable_sta_mode();
    /* 省電力を弱める (mDNS のマルチキャストを取りこぼしにくくする) */
    cyw43_wifi_pm(&cyw43_state, CYW43_PERFORMANCE_PM);

    printf("Connecting to Wi-Fi \"%s\" ...\n", WIFI_SSID);
    while (cyw43_arch_wifi_connect_timeout_ms(WIFI_SSID, WIFI_PASSWORD, CYW43_AUTH_WPA2_AES_PSK, 30000)) {
        printf("retrying ...\n");
    }
    printf("Connected: %s\n", ip4addr_ntoa(netif_ip4_addr(netif_default)));

    if (!homekit_init(&config)) {
        printf("homekit_init failed\n");
        return 1;
    }
    printf("HomeKit ready. setup code: %s (%s)\n", SETUP_CODE, homekit_is_paired() ? "paired" : "not paired");

    while (true) {
        homekit_poll();
        wifi_watch();

        /* ここに自分の処理を書く。例: ボタンで LED を切り替えたら iPhone にも知らせる
         *
         *   if (button_pressed()) {
         *       bool on = !light_on.value.b;
         *       cyw43_arch_gpio_put(CYW43_WL_GPIO_LED_PIN, on);
         *       homekit_notify(&light_on, HK_BOOL(on));
         *   }
         */
        sleep_ms(5);
    }
}
