# rpi-pico-homekit

Raspberry Pi Pico W / Pico 2 W を、ブリッジなしで直接 Apple HomeKit のアクセサリにする C ライブラリ `pico_homekit` です
(ESP32 の esp-homekit / HomeSpan に相当するもの)。Pico SDK 2.x + VS Code (Raspberry Pi Pico 拡張) 向け。

- HAP over IP (Wi-Fi) を実装: Pair Setup (SRP-6a 3072bit) / Pair Verify / 暗号化セッション / イベント通知 / ペアリング管理
- 暗号処理 (SHA-512, HKDF, ChaCha20-Poly1305, X25519, Ed25519, SRP) を内蔵。mbedTLS などの追加設定は不要
- 依存は Pico SDK 付属の lwIP (TCP と mDNS) だけ
- ペアリング情報はフラッシュに保存され、電源を切っても残る

## 構成

```
pico_homekit/            ライブラリ本体
  include/homekit.h      公開 API (これだけ include すればよい)
  src/hap_core.c         HAP プロトコル本体 (プラットフォーム非依存)
  src/hap_crypto.c       暗号プリミティブ
  src/hap_srp.c          SRP と多倍長演算
  src/hap_tlv.c          TLV8
  src/hap_port_pico.c    Pico W 依存部 (lwIP / mDNS / フラッシュ / 乱数)
examples/lightbulb/      サンプル: 基板上の LED を「電球」にする
test/                    PC 上で動かすプロトコルテスト
```

## サンプルのビルドと書き込み

1. `examples/lightbulb/wifi_config.h.example` を `wifi_config.h` という名前でコピーし、自分の Wi-Fi の SSID とパスワードを書く。**2.4GHz** の Wi-Fi が必要
2. VS Code の Pico 拡張でこのフォルダを開き、**Compile Project** → **Run Project (USB)**。
   コマンドラインなら:

   ```bash
   cmake -S . -B build -G Ninja
   ```

   ```bash
   cmake --build build
   ```

   できた `build/lightbulb.uf2` を BOOTSEL モードの Pico W にコピーする
3. iPhone の「ホーム」アプリ →「＋」→「アクセサリを追加」→「その他のオプション」→ **Pico Light** を選ぶ
4. 「認定されていないアクセサリ」の警告は「このまま追加」を選び、セットアップコード **482-91-573** を入力する

Pico 2 W の場合は `CMakeLists.txt` の `PICO_BOARD` を `pico2_w` に変えてください。

> CMake が `Could NOT find Python3` で止まる場合は、pyenv の Python が未選択になっています。
> `pyenv global 3.13.13` を実行するか、`-DPython3_EXECUTABLE=<python.exe のパス>` を渡してください。

## 自分のプロジェクトで使う

`pico_homekit` フォルダと `examples/lightbulb/lwipopts.h` を自分のプロジェクトのフォルダにコピーして、`CMakeLists.txt` に:

```cmake
add_subdirectory(pico_homekit)
target_include_directories(my_app PRIVATE ${CMAKE_CURRENT_LIST_DIR})   # lwipopts.h を置いた場所
target_compile_definitions(my_app PRIVATE PICO_STACK_SIZE=0x1000)
target_link_libraries(my_app pico_stdlib pico_cyw43_arch_lwip_threadsafe_background pico_homekit)
```

コードは「キャラクタリスティック → サービス → 設定」を static 変数で定義して `homekit_init()` を呼ぶだけです:

```c
#include "homekit.h"

static void relay_write(hk_characteristic_t *ch, hk_value_t value) {
    gpio_put(RELAY_PIN, value.b);            // iPhone から操作されたとき
}

static hk_characteristic_t sw_on = HK_CHAR_ON(.on_write = relay_write);
static hk_characteristic_t *sw_chars[] = {&sw_on, NULL};
static hk_service_t sw = {.type = HK_SERVICE_SWITCH, .primary = true, .characteristics = sw_chars};
static hk_service_t *services[] = {&sw, NULL};

static const hk_config_t config = {
    .name = "Pico Switch",
    .setup_code = "482-91-573",
    .category = HK_CATEGORY_SWITCH,
    .services = services,
};

int main(void) {
    /* ... cyw43_arch_init() と Wi-Fi 接続 ... */
    homekit_init(&config);
    while (true) {
        homekit_poll();                      // 通信処理
        /* 本体側で状態が変わったら iPhone へ通知:
           homekit_notify(&sw_on, HK_BOOL(true)); */
    }
}
```

| 関数 | 役割 |
| --- | --- |
| `homekit_init(&config)` | Wi-Fi 接続後に 1 回呼ぶ。サーバと mDNS 広告を開始 |
| `homekit_poll()` | メインループから呼び続ける |
| `homekit_notify(ch, value)` | 値を更新して購読中の端末へ通知 (センサー値・物理ボタンなど) |
| `homekit_is_paired()` | ペアリング済みか |
| `homekit_reset()` | ペアリングを消して新しいアクセサリとしてやり直す |
| `homekit_network_changed()` | Wi-Fi が再接続したときに呼ぶ。古い接続を閉じて mDNS 広告をやり直す (サンプルの `wifi_watch()` 参照) |

用意してあるマクロ (`HK_CHAR_ON`, `HK_CHAR_BRIGHTNESS`, `HK_CHAR_CURRENT_TEMPERATURE` など) 以外の
キャラクタリスティックは `HK_CHARACTERISTIC("UUID", 形式, 権限, ...)` で定義できます。

`lwipopts.h` に必要な設定 (サンプルのものをそのまま使えば入っています):
`LWIP_IGMP=1` / `LWIP_MDNS_RESPONDER=1` / `LWIP_NUM_NETIF_CLIENT_DATA>=1` /
`MEMP_NUM_SYS_TIMEOUT` を +8 / `MEMP_NUM_TCP_PCB>=9`。

## 制限と注意

- **実機 (Pico W + iPhone) での動作確認はまだ行っていません。** 確認済みなのは
  (1) Pico W 向けにビルドが通ること、(2) PC 上のテストでプロトコルが仕様どおり動くこと、の 2 点です
- アクセサリは 1 台のみ (ブリッジ非対応)。BLE / Thread / カメラ / 時限書き込みは非対応
- MFi 認証は無いので、追加時に「認定されていないアクセサリ」と表示されます (趣味用途では問題なく使えます)
- RP2040 (Pico W) は暗号計算が遅く、**初回ペアリングは 10〜20 秒程度**、その後の接続確立 (Pair Verify) も
  数秒かかる見込みです (未計測の見積もり)。Pico 2 W ではかなり速くなります。この間 `homekit_poll()` は戻りません
- `homekit_poll()` / `homekit_notify()` は同じコンテキスト (メインループ) から呼んでください
- 保存先はフラッシュの末尾から 3 セクタ目です (`HAP_FLASH_OFFSET` で変更可)。保存時は一瞬割り込みを止めます。
  core1 でもフラッシュ上のコードを動かす場合は別途対策が必要です
- セットアップコードはソースに書いた固定値です。`111-11-111` や `123-45-678` のような単純なコードは iOS に拒否されます
- サービス構成を変えてファームを書き換えると、構成番号 (`c#`) が自動で進み、iOS が構成を再取得します

## テスト

`test/hap_test.py` が iPhone 役になり、PC 用にビルドしたコア (`test/host_main.c`) とペアリングから
暗号化通信までを行います。Python 側の暗号は C 側とは別に書いた参照実装なので、双方の一致が実装の検証になります。

```bash
gcc -O2 -Ipico_homekit/include test/host_main.c pico_homekit/src/hap_core.c pico_homekit/src/hap_crypto.c pico_homekit/src/hap_srp.c pico_homekit/src/hap_tlv.c -o hap_host
```

```bash
python test/hap_test.py ./hap_host
```

MSVC の場合は `/std:c17 /Zc:preprocessor /utf-8 /I test\compat` を付けてビルドします。
