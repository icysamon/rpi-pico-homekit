cmake_minimum_required(VERSION 3.13)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# == DO NOT EDIT THE FOLLOWING LINES for the Raspberry Pi Pico VS Code Extension to work ==
if(WIN32)
    set(USERHOME $ENV{USERPROFILE})
else()
    set(USERHOME $ENV{HOME})
endif()
set(sdkVersion 2.3.0)
set(toolchainVersion 15_2_Rel1)
set(picotoolVersion 2.3.0)
set(picoVscode ${USERHOME}/.pico-sdk/cmake/pico-vscode.cmake)
if (EXISTS ${picoVscode})
    include(${picoVscode})
endif()
# ====================================================================================

# pyenv-win の python (shim) は CMake から使えず "Could NOT find Python3" になることがあるので、
# 指定が無ければ python.exe の実体を探して使う
if(WIN32 AND NOT Python3_EXECUTABLE)
    file(GLOB _hk_pythons
        "$ENV{USERPROFILE}/.pyenv/pyenv-win/versions/3*/python.exe"
        "$ENV{LOCALAPPDATA}/Programs/Python/Python3*/python.exe")
    if(_hk_pythons)
        list(SORT _hk_pythons COMPARE NATURAL ORDER DESCENDING)
        list(GET _hk_pythons 0 _hk_python)
        set(Python3_EXECUTABLE "${_hk_python}" CACHE FILEPATH "Python interpreter used by the Pico SDK")
    endif()
endif()

# Pico 2 W を使う場合は pico2_w に変える
set(PICO_BOARD pico_w CACHE STRING "Board type")

include(pico_sdk_import.cmake)

project(rpi-pico-homekit C CXX ASM)

pico_sdk_init()

# Wi-Fi の SSID とパスワードは examples/lightbulb/wifi_config.h に書く

add_subdirectory(pico_homekit)

# ---- サンプル: 基板上の LED を HomeKit の電球にする ----
add_executable(lightbulb examples/lightbulb/main.c)

pico_set_program_name(lightbulb "homekit_lightbulb")
pico_set_program_version(lightbulb "1.0.0")

target_compile_definitions(lightbulb PRIVATE
    PICO_STACK_SIZE=0x1000   # 暗号処理のために既定の 2KB から上限の 4KB に増やす
)

# lwipopts.h の場所
target_include_directories(lightbulb PRIVATE ${CMAKE_CURRENT_LIST_DIR}/examples/lightbulb)

target_link_libraries(lightbulb
    pico_stdlib
    pico_cyw43_arch_lwip_threadsafe_background
    pico_homekit
    hardware_watchdog
)

pico_enable_stdio_usb(lightbulb 1)
pico_enable_stdio_uart(lightbulb 0)

pico_add_extra_outputs(lightbulb)
