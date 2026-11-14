# pico_homekit: Pico W 用 HomeKit アクセサリライブラリ
#
# 使う側の CMakeLists.txt で:
#   add_subdirectory(pico_homekit)
#   target_link_libraries(my_app pico_cyw43_arch_lwip_threadsafe_background pico_homekit)
#
# lwipopts.h には LWIP_MDNS_RESPONDER=1 / LWIP_IGMP=1 などが必要 (examples の lwipopts.h を参照)。

add_library(pico_homekit INTERFACE)

target_sources(pico_homekit INTERFACE
    ${CMAKE_CURRENT_LIST_DIR}/src/hap_core.c
    ${CMAKE_CURRENT_LIST_DIR}/src/hap_crypto.c
    ${CMAKE_CURRENT_LIST_DIR}/src/hap_srp.c
    ${CMAKE_CURRENT_LIST_DIR}/src/hap_tlv.c
    ${CMAKE_CURRENT_LIST_DIR}/src/hap_port_pico.c
)

target_include_directories(pico_homekit INTERFACE ${CMAKE_CURRENT_LIST_DIR}/include)

target_link_libraries(pico_homekit INTERFACE
    pico_stdlib
    pico_rand
    hardware_flash
    hardware_sync
    pico_lwip_mdns
)
