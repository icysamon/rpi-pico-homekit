/*
 * サンプル: Pico W の基板上 LED を HomeKit の「電球」として公開する。
 *
 * ホームアプリで「アクセサリを追加」→「その他のオプション」からこのアクセサリを選び、
 * 下の SETUP_CODE を入力するとペアリングできる。
 */
#include <stdio.h>

#include "pico/cyw43_arch.h"
#include "pico/stdlib.h"

#include "homekit.h"
#include "wifi_config.h" /* WIFI_SSID / WIFI_PASSWORD */

#define SETUP_CODE "482-91-573"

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
