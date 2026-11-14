/*
 * ライブラリ内部用。コア (hap_core.c) とプラットフォーム依存部 (hap_port_*.c) の境界。
 */
#ifndef HAP_INTERNAL_H
#define HAP_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "homekit.h"

#ifndef HAP_MAX_CONNECTIONS
#define HAP_MAX_CONNECTIONS 8 /* HAP は最低 8 接続を要求する。上限 16 */
#endif
#ifndef HAP_MAX_PAIRINGS
#define HAP_MAX_PAIRINGS 16
#endif
#ifndef HAP_MAX_SERVICES
#define HAP_MAX_SERVICES 16
#endif
#ifndef HAP_REQ_SIZE
#define HAP_REQ_SIZE 1536 /* 1 リクエスト (ヘッダ + ボディ) の最大長 */
#endif
#ifndef HAP_TCP_PORT
#define HAP_TCP_PORT 5556
#endif

enum { HAP_CONN_NONE = 0, HAP_CONN_OPENED, HAP_CONN_CLOSED };

/* ---- プラットフォーム依存部が実装する ---- */

bool hap_port_start(const char *name, const char *hostname, uint16_t port);
void hap_port_random(uint8_t *buf, size_t len);
bool hap_port_storage_load(void *data, size_t len);
bool hap_port_storage_save(const void *data, size_t len);
/* 接続スロット id の状態変化を 1 つ返す (HAP_CONN_*) */
int hap_port_conn_event(int id);
/* 受信済みデータを取り出す。無ければ 0 */
int hap_port_recv(int id, uint8_t *buf, size_t max);
/* 全部送る (送信バッファが空くまで待つ)。失敗したら false */
bool hap_port_send(int id, const uint8_t *data, size_t len);
void hap_port_close(int id);
/* mDNS の TXT レコードが変わったので再広告する */
void hap_port_mdns_update(void);
/* ネットワークが変わったので mDNS を最初からやり直す (probe + announce) */
void hap_port_network_changed(void);

/* ---- コアが提供し、プラットフォーム依存部が使う ---- */

/* index 番目の TXT 項目 ("key=value") を書き、その長さを返す。もう無ければ 0 */
int hap_core_txt_item(int index, char *buf, size_t max);

#endif
