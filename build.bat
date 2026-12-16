@echo off
chcp 65001 > nul
setlocal EnableExtensions

set "GCC=C:\w64devkit\bin\gcc.exe"
set "WINDRES=C:\w64devkit\bin\windres.exe"
if not exist "%GCC%" set "GCC=gcc.exe"
if not exist "%WINDRES%" set "WINDRES=windres.exe"

if not exist "bin" mkdir "bin"

set "CFLAGS=-std=c11 -O2 -Wall -Wextra -static -D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE -s"
set "SRCS=src\main.c src\auditor.c src\hardening.c src\backup.c src\validator.c src\exporter.c"
set "LIBS=-ladvapi32 -lnetapi32 -lole32 -loleaut32 -lwbemuuid -lshell32 -liphlpapi -lws2_32 -lbcrypt"

echo [1/2] Compilando recursos y Vigia Windows x64 (bin\vigia-windows.exe)...
"%WINDRES%" -F pe-x86-64 src\vigia.rc -O coff -o bin\vigia_res_x64.o
if %errorlevel% neq 0 (
    echo [ERROR] Fallo windres x64.
    exit /b 1
)
"%GCC%" -m64 %CFLAGS% %SRCS% bin\vigia_res_x64.o -o bin\vigia-windows.exe %LIBS%
set "EC=%errorlevel%"
del /f /q bin\vigia_res_x64.o > nul 2>&1
if %EC% neq 0 (
    echo [ERROR] Fallo la compilacion x64.
    exit /b 1
)
echo [OK] Generado bin\vigia-windows.exe

if /i "%~1"=="x86" goto build_x86
if /i "%~1"=="all" goto build_x86
goto done

:build_x86
echo [2/2] Compilando recursos y Vigia Windows x86 (bin\vigia-windows-x86.exe)...
"%WINDRES%" -F pe-i386 src\vigia.rc -O coff -o bin\vigia_res_x86.o
if %errorlevel% neq 0 (
    echo [ERROR] Fallo windres x86.
    exit /b 1
)
"%GCC%" -m32 %CFLAGS% %SRCS% bin\vigia_res_x86.o -o bin\vigia-windows-x86.exe %LIBS%
set "EC=%errorlevel%"
del /f /q bin\vigia_res_x86.o > nul 2>&1
if %EC% neq 0 (
    echo [ERROR] Fallo la compilacion x86.
    exit /b 1
)
echo [OK] Generado bin\vigia-windows-x86.exe

:done
echo [OK] Compilacion finalizada con exito.
exit /b 0
