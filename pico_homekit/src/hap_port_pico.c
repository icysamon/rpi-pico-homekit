/*
 * Raspberry Pi Pico W / Pico 2 W 用のプラットフォーム依存部。
 *   - TCP サーバ (lwIP raw API)
 *   - mDNS 広告 (_hap._tcp)
 *   - フラッシュへの保存
 *   - 乱数
 *
 * lwIP のコールバック (割り込み/バックグラウンド側) ではデータを溜めるだけにして、
 * 重い処理はすべて homekit_poll() を呼んだ側のコンテキストで行う。
 */
#include <string.h>

#include "hardware/flash.h"
#include "hardware/sync.h"
#include "lwip/apps/mdns.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "pico/cyw43_arch.h"
#include "pico/rand.h"
#include "pico/stdlib.h"

#include "hap_internal.h"

/* ペアリング情報を置くフラッシュ上の位置 (既定: 末尾から 3 セクタ目。
 * 末尾 2 セクタは BTstack が使うことがあるため避けている) */
#ifndef HAP_FLASH_OFFSET
#define HAP_FLASH_OFFSET (PICO_FLASH_SIZE_BYTES - 3 * FLASH_SECTOR_SIZE)
#endif

#define SEND_TIMEOUT_MS 5000

enum { SLOT_FREE = 0, SLOT_NEW, SLOT_OPEN, SLOT_CLOSED };

typedef struct {
    volatile uint8_t state;
    struct tcp_pcb *pcb;
    struct pbuf *rx;
} slot_t;

static slot_t slots[HAP_MAX_CONNECTIONS];
static struct tcp_pcb *listen_pcb;
static struct netif *hap_netif;

/* ---------------------------------------------------------------- 乱数 */

void hap_port_random(uint8_t *buf, size_t len)
{
    while (len) {
        uint64_t r = get_rand_64();
        size_t k = len < 8 ? len : 8;
        memcpy(buf, &r, k);
        buf += k;
        len -= k;
    }
}

/* ---------------------------------------------------------------- フラッシュ */

bool hap_port_storage_load(void *data, size_t len)
{
    if (len > FLASH_SECTOR_SIZE) return false;
    memcpy(data, (const void *)(XIP_BASE + HAP_FLASH_OFFSET), len);
    return true;
}

bool hap_port_storage_save(const void *data, size_t len)
{
    static uint8_t page[FLASH_SECTOR_SIZE];
    size_t padded = (len + FLASH_PAGE_SIZE - 1) & ~(size_t)(FLASH_PAGE_SIZE - 1);
    uint32_t ints;

    if (len > FLASH_SECTOR_SIZE) return false;
    memset(page, 0xff, sizeof page);
    memcpy(page, data, len);

    /* 書き込み中はフラッシュ上のコードを実行できないので割り込みを止める。
     * (core1 でもフラッシュ上のコードを動かしている場合は別途ロックアウトが必要) */
    ints = save_and_disable_interrupts();
    flash_range_erase(HAP_FLASH_OFFSET, FLASH_SECTOR_SIZE);
    flash_range_program(HAP_FLASH_OFFSET, page, padded);
    restore_interrupts(ints);

    return memcmp((const void *)(XIP_BASE + HAP_FLASH_OFFSET), data, len) == 0;
}

/* ---------------------------------------------------------------- TCP */

static void slot_free_rx(slot_t *s)
{
    if (s->rx) {
        pbuf_free(s->rx);
        s->rx = NULL;
    }
}

static err_t on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    slot_t *s = arg;
    (void)err;

    if (!s) {
        if (p) pbuf_free(p);
        tcp_abort(pcb);
        return ERR_ABRT;
    }
    if (!p) {
        /* 相手が切断した */
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_err(pcb, NULL);
        s->pcb = NULL;
        s->state = SLOT_CLOSED;
        if (tcp_close(pcb) != ERR_OK) {
            tcp_abort(pcb);
            return ERR_ABRT;
        }
        return ERR_OK;
    }
    /* tcp_recved() は homekit_poll() 側で読み出したときに呼ぶ (フロー制御) */
    if (s->rx) pbuf_cat(s->rx, p);
    else s->rx = p;
    return ERR_OK;
}

static void on_err(void *arg, err_t err)
{
    slot_t *s = arg;
    (void)err;
    if (s) {
        s->pcb = NULL; /* lwIP が既に解放済み */
        s->state = SLOT_CLOSED;
    }
}

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)arg;
    if (err != ERR_OK || !pcb) return ERR_VAL;

    for (int i = 0; i < HAP_MAX_CONNECTIONS; i++) {
        slot_t *s = &slots[i];
        if (s->state != SLOT_FREE) continue;
        s->pcb = pcb;
        s->rx = NULL;
        s->state = SLOT_NEW;
        tcp_arg(pcb, s);
        tcp_recv(pcb, on_recv);
        tcp_err(pcb, on_err);
        tcp_nagle_disable(pcb);
#if LWIP_TCP_KEEPALIVE
        ip_set_option(pcb, SOF_KEEPALIVE);
        pcb->keep_idle = 60000;
        pcb->keep_intvl = 10000;
        pcb->keep_cnt = 4;
#endif
        return ERR_OK;
    }
    tcp_abort(pcb); /* 空きスロットなし */
    return ERR_ABRT;
}

int hap_port_conn_event(int id)
{
    slot_t *s = &slots[id];
    int ev = HAP_CONN_NONE;

    if (s->state == SLOT_FREE || s->state == SLOT_OPEN) return ev;
    cyw43_arch_lwip_begin();
    if (s->state == SLOT_NEW) {
        s->state = SLOT_OPEN;
        ev = HAP_CONN_OPENED;
    } else if (s->state == SLOT_CLOSED) {
        slot_free_rx(s);
        s->state = SLOT_FREE;
        ev = HAP_CONN_CLOSED;
    }
    cyw43_arch_lwip_end();
    return ev;
}

int hap_port_recv(int id, uint8_t *buf, size_t max)
{
    slot_t *s = &slots[id];
    int n = 0;

    if (!s->rx || !max) return 0;
    cyw43_arch_lwip_begin();
    if (s->rx) {
        n = pbuf_copy_partial(s->rx, buf, (u16_t)(max > 0xffff ? 0xffff : max), 0);
        s->rx = pbuf_free_header(s->rx, (u16_t)n);
        if (s->pcb && n > 0) tcp_recved(s->pcb, (u16_t)n);
    }
    cyw43_arch_lwip_end();
    return n;
}

bool hap_port_send(int id, const uint8_t *data, size_t len)
{
    slot_t *s = &slots[id];
    absolute_time_t deadline = make_timeout_time_ms(SEND_TIMEOUT_MS);

    while (len) {
        bool fail = false;
        size_t n = 0;

        cyw43_arch_lwip_begin();
        if (!s->pcb || s->state != SLOT_OPEN) {
            fail = true;
        } else {
            n = tcp_sndbuf(s->pcb);
            if (n > len) n = len;
            if (n) {
                err_t e = tcp_write(s->pcb, data, (u16_t)n, TCP_WRITE_FLAG_COPY);
                if (e == ERR_MEM) n = 0; /* 一時的な不足: 少し待って再試行 */
                else if (e != ERR_OK) fail = true;
            }
            if (!fail) tcp_output(s->pcb);
        }
        cyw43_arch_lwip_end();

        if (fail) return false;
        data += n;
        len -= n;
        if (len && !n) {
            if (time_reached(deadline)) return false;
#if PICO_CYW43_ARCH_POLL
            cyw43_arch_poll();
#endif
            sleep_ms(2);
        }
    }
    return true;
}

void hap_port_close(int id)
{
    slot_t *s = &slots[id];

    cyw43_arch_lwip_begin();
    if (s->pcb) {
        struct tcp_pcb *pcb = s->pcb;
        s->pcb = NULL;
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_err(pcb, NULL);
        if (tcp_close(pcb) != ERR_OK) tcp_abort(pcb);
    }
    slot_free_rx(s);
    s->state = SLOT_FREE;
    cyw43_arch_lwip_end();
}

/* ---------------------------------------------------------------- mDNS */

static void txt_cb(struct mdns_service *service, void *userdata)
{
    char item[64];
    (void)userdata;
    for (int i = 0;; i++) {
        int n = hap_core_txt_item(i, item, sizeof item);
        if (n <= 0) break;
        if (n >= (int)sizeof item) n = sizeof item - 1;
        mdns_resp_add_service_txtitem(service, item, (u8_t)n);
    }
}

void hap_port_mdns_update(void)
{
    if (!hap_netif) return;
    cyw43_arch_lwip_begin();
    mdns_resp_announce(hap_netif); /* TXT は送信のたびに txt_cb で作り直される */
    cyw43_arch_lwip_end();
}

void hap_port_network_changed(void)
{
    if (!hap_netif) return;
    cyw43_arch_lwip_begin();
    mdns_resp_restart(hap_netif);
    cyw43_arch_lwip_end();
}

bool hap_port_start(const char *name, const char *hostname, uint16_t port)
{
    static bool mdns_inited;
    bool ok = false;

    cyw43_arch_lwip_begin();
    do {
        struct tcp_pcb *pcb;

        hap_netif = netif_default;
        if (!hap_netif || listen_pcb) break;

        pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
        if (!pcb) break;
        if (tcp_bind(pcb, IP_ANY_TYPE, port) != ERR_OK) {
            tcp_abort(pcb);
            break;
        }
        listen_pcb = tcp_listen_with_backlog(pcb, 4);
        if (!listen_pcb) {
            tcp_abort(pcb);
            break;
        }
        tcp_accept(listen_pcb, on_accept);

        if (!mdns_inited) {
            mdns_resp_init();
            mdns_inited = true;
        }
        if (mdns_resp_add_netif(hap_netif, hostname) != ERR_OK) break;
        if (mdns_resp_add_service(hap_netif, name, "_hap", DNSSD_PROTO_TCP, port, txt_cb, NULL) < 0) break;
        ok = true;
    } while (0);
    cyw43_arch_lwip_end();
    return ok;
}
