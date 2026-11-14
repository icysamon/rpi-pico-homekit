@echo off
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d %~dp0
cl /nologo /std:c17 /Zc:preprocessor /utf-8 /O2 /W3 /D_CRT_SECURE_NO_WARNINGS /I ..\test\compat /I ..\pico_homekit\include ..\test\host_main.c ..\pico_homekit\src\hap_core.c ..\pico_homekit\src\hap_crypto.c ..\pico_homekit\src\hap_srp.c ..\pico_homekit\src\hap_tlv.c /Fe:hap_host.exe
