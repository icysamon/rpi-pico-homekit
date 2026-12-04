# rpi-pico-homekit

`pico_homekit` is a C library that turns a Raspberry Pi Pico W / Pico 2 W into an Apple HomeKit accessory directly, with no bridge
(the equivalent of esp-homekit / HomeSpan on the ESP32). It targets Pico SDK 2.x + VS Code (Raspberry Pi Pico extension).

- Implements HAP over IP (Wi-Fi): Pair Setup (SRP-6a, 3072-bit) / Pair Verify / encrypted sessions / event notifications / pairing management
- Cryptography (SHA-512, HKDF, ChaCha20-Poly1305, X25519, Ed25519, SRP) is built in. No mbedTLS or other extra configuration needed
- The only dependency is lwIP (TCP and mDNS), which ships with the Pico SDK
- Pairing data is stored in flash and survives power cycles

## Layout

```
pico_homekit/            The library
  include/homekit.h      Public API (the only header you need to include)
  src/hap_core.c         HAP protocol core (platform-independent)
  src/hap_crypto.c       Cryptographic primitives
  src/hap_srp.c          SRP and bignum arithmetic
  src/hap_tlv.c          TLV8
  src/hap_port_pico.c    Pico W-specific code (lwIP / mDNS / flash / RNG)
examples/lightbulb/      Example: turns the on-board LED into a "lightbulb"
test/                    Protocol tests that run on a PC
```

## Building and flashing the example

1. Copy `examples/lightbulb/wifi_config.h.example` to `wifi_config.h` and fill in your Wi-Fi SSID and password. A **2.4 GHz** network is required
2. Open this folder with the Pico extension in VS Code, then run **Compile Project** → **Run Project (USB)**.
   From the command line:

   ```bash
   cmake -S . -B build -G Ninja
   ```

   ```bash
   cmake --build build
   ```

   Then copy the resulting `build/lightbulb.uf2` to the Pico W in BOOTSEL mode
3. On the iPhone, open the Home app → "+" → "Add Accessory" → "More options..." → select **Pico Light**
4. When warned about an "Uncertified Accessory", choose "Add Anyway" and enter the setup code **482-91-573**

For the Pico 2 W, change `PICO_BOARD` in `CMakeLists.txt` to `pico2_w`.

> If CMake stops with `Could NOT find Python3`, no pyenv Python version is selected.
> Run `pyenv global 3.13.13`, or pass `-DPython3_EXECUTABLE=<path to python.exe>`.

## Using it in your own project

Copy the `pico_homekit` folder and `examples/lightbulb/lwipopts.h` into your project folder, then add to your `CMakeLists.txt`:

```cmake
add_subdirectory(pico_homekit)
target_include_directories(my_app PRIVATE ${CMAKE_CURRENT_LIST_DIR})   # where lwipopts.h lives
target_compile_definitions(my_app PRIVATE PICO_STACK_SIZE=0x1000)
target_link_libraries(my_app pico_stdlib pico_cyw43_arch_lwip_threadsafe_background pico_homekit)
```

In code, define characteristics → services → configuration as static variables and call `homekit_init()`:

```c
#include "homekit.h"

static void relay_write(hk_characteristic_t *ch, hk_value_t value) {
    gpio_put(RELAY_PIN, value.b);            // called when changed from the iPhone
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
    /* ... cyw43_arch_init() and Wi-Fi connection ... */
    homekit_init(&config);
    while (true) {
        homekit_poll();                      // network processing
        /* When the state changes on the device side, notify the iPhone:
           homekit_notify(&sw_on, HK_BOOL(true)); */
    }
}
```

| Function | Purpose |
| --- | --- |
| `homekit_init(&config)` | Call once after connecting to Wi-Fi. Starts the server and mDNS advertising |
| `homekit_poll()` | Call continuously from the main loop |
| `homekit_notify(ch, value)` | Update a value and notify subscribed controllers (sensor readings, physical buttons, etc.) |
| `homekit_is_paired()` | Whether the accessory is paired |
| `homekit_reset()` | Erase pairings and start over as a new accessory |
| `homekit_network_changed()` | Call when Wi-Fi reconnects. Closes stale connections and restarts mDNS advertising (see `wifi_watch()` in the example) |

Characteristics beyond the provided macros (`HK_CHAR_ON`, `HK_CHAR_BRIGHTNESS`, `HK_CHAR_CURRENT_TEMPERATURE`, etc.)
can be defined with `HK_CHARACTERISTIC("UUID", format, permissions, ...)`.

Required `lwipopts.h` settings (already included if you use the example's file as is):
`LWIP_IGMP=1` / `LWIP_MDNS_RESPONDER=1` / `LWIP_NUM_NETIF_CLIENT_DATA>=1` /
`MEMP_NUM_SYS_TIMEOUT` +8 / `MEMP_NUM_TCP_PCB>=9`.

## Limitations and notes

- **Not yet tested on real hardware (Pico W + iPhone).** What has been verified is
  (1) it builds for the Pico W, and (2) the protocol behaves according to spec in PC-based tests
- Single accessory only (no bridge support). BLE / Thread / cameras / timed writes are not supported
- There is no MFi authentication, so the accessory shows up as "Uncertified" when added (fine for hobby use)
- Crypto is slow on the RP2040 (Pico W): **initial pairing is expected to take about 10–20 seconds**, and subsequent
  connection setup (Pair Verify) a few seconds (unmeasured estimates). The Pico 2 W is considerably faster. `homekit_poll()` does not return during this time
- Call `homekit_poll()` / `homekit_notify()` from the same context (the main loop)
- Data is stored in the third sector from the end of flash (configurable with `HAP_FLASH_OFFSET`). Interrupts are briefly disabled while saving.
  If core1 also runs code from flash, you will need additional handling
- The setup code is a fixed value written in source. Trivial codes such as `111-11-111` or `123-45-678` are rejected by iOS
- If you change the service layout and reflash, the configuration number (`c#`) is bumped automatically and iOS re-fetches the layout

## Tests

`test/hap_test.py` plays the role of the iPhone and runs everything from pairing to encrypted communication against the core
built for the PC (`test/host_main.c`). The Python-side crypto is a reference implementation written independently of the C code, so agreement between the two validates the implementation.

```bash
gcc -O2 -Ipico_homekit/include test/host_main.c pico_homekit/src/hap_core.c pico_homekit/src/hap_crypto.c pico_homekit/src/hap_srp.c pico_homekit/src/hap_tlv.c -o hap_host
```

```bash
python test/hap_test.py ./hap_host
```

With MSVC, build with `/std:c17 /Zc:preprocessor /utf-8 /I test\compat`.
