# Guía de Contribución (`CONTRIBUTING.md`)

¡Gracias por ayudar a llevar **Vigía Windows** de `v0.1.0-beta` a `v1.0.0`!

## Qué tipo de ayuda se necesita más

1. **Pruebas en vivo por edición de Windows**:
   Actualmente el proyecto está verificado en vivo en **Windows 10 Enterprise LTSC 2019 (x64)**. Si puedes probar `--report`, `--dry-run`, `--apply` + `revertir_vigia.bat` y `--verificar` en:
   - Windows 7 SP1 (x86 / x64)
   - Windows 8.1 (x86 / x64)
   - Windows 10 Home
   - Windows 11 Home / Pro

   Abre un Issue usando la plantilla de **Reporte de bug / compatibilidad** indicando tu build (`winver`) y el resultado.

2. **Parches y mejoras técnicas**:
   - **Paridad dual**: Si añades o modificas una regla de auditoría o endurecimiento en **Camino B** (`src/*.c`), mantén la coherencia con **Camino A** (`batch/vigia-windows.bat`) cuando aplique.
   - **Cero dependencias externas**: El ejecutable en C usa solo Win32 API y librerías estándar enlazadas estáticamente (`w64devkit` / MinGW-w64), y el `.bat` usa exclusivamente comandos nativos de Windows.
   - **Codificación y saltos de línea**:
     - `batch/vigia-windows.bat` y `build.bat` deben mantenerse en **UTF-8 sin BOM** (o ASCII en `build.bat`) con terminadores **CRLF**.
     - El código C en `src/` y `tests/` debe mantenerse en **UTF-8 sin BOM**.

---

## Compilación y pruebas locales (Windows)

Requiere [`w64devkit`](https://github.com/skeeto/w64devkit) en `C:\w64devkit` (o `gcc` + `windres` en `PATH`):

```cmd
:: Compilar binarios
build.bat
build.bat all

:: Compilar y ejecutar suite de pruebas unitarias
gcc -std=c11 -O2 -Wall -Wextra -DVIGIA_TEST_BUILD -D_WIN32_WINNT=0x0601 -DUNICODE -D_UNICODE ^
  src\main.c src\auditor.c src\hardening.c src\backup.c src\validator.c src\exporter.c ^
  tests\test_suite.c -o tests\test_suite.exe ^
  -ladvapi32 -lnetapi32 -lole32 -loleaut32 -lwbemuuid -lshell32 -liphlpapi -lws2_32 -lbcrypt
tests\test_suite.exe
```

---

## Flujo para Pull Requests

1. Haz fork del repositorio y crea una rama descriptiva (`fix/...` o `feat/...`).
2. Verifica que no queden archivos temporales de pruebas (`bin/`, `*.exe`, `auditoria_windows_*.md`, `backup_vigia_*/`, `vigia_baseline.json`) fuera de `.gitignore`.
3. Incluye en la descripción del PR qué probaste y en qué versión/edición de Windows.
