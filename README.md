![Vigía Windows](assets/banner.jpg)

# Vigía Windows (`v0.1.0-beta`)

[![CI](https://github.com/KennyWaddell/vigia-windows/actions/workflows/ci.yml/badge.svg)](https://github.com/KennyWaddell/vigia-windows/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/KennyWaddell/vigia-windows)](https://github.com/KennyWaddell/vigia-windows/releases/latest)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

Suite de **auditoría, endurecimiento selectivo y validación defensiva (Purple Team)** para sistemas **Windows 7 SP1 hasta Windows 11** (ediciones **Home, Pro, Enterprise, LTSC/LTSB** e ISOs modificadas/Lite).

> **Estado actual (`v0.1.0-beta`):** Versión beta funcional. Verificada en vivo en **Windows 10 Enterprise LTSC 2019 (x64)**; el soporte para Windows 7, 8.1, 10 Home y 11 está diseñado sobre APIs compatibles, pero aún **pendiente de pruebas reales** rumbo a `v1.0.0`.

Inspirado en la filosofía transparente y ligera de [`vigia-linux`](https://github.com/KennyWaddell/vigia-linux), llevado a una arquitectura de **4 fases** con **reversibilidad granular**, **distribución dual** y **cero dependencias externas**.

---

## Arquitectura Dual (Camino A + Camino B)

| Característica | Camino A: `batch/vigia-windows.bat` | Camino B: `vigia-windows.exe` (C / Win32 API) |
|---|---|---|
| **Tecnología** | Batch puro (UTF-8 sin BOM, `chcp 65001`) | C11 nativo compilado estáticamente con `w64devkit` (`-D_WIN32_WINNT=0x0601`) |
| **Peso aproximado** | ~51 KB (texto plano auditable) | ~184 KB (`bin\vigia-windows.exe` x64) / ~184 KB (`x86`) |
| **Falsos positivos AV/VT** | Prácticamente nulos al ser texto plano | Muy bajos: sin empaquetadores Python/PyInstaller ni extracción en `%Temp%` |
| **Capacidades exclusivas** | Lectura/edición directa por cualquier usuario | Detección WMI COM `SecurityCenter2`, `GetAdaptersAddresses`, SHA-256 CNG (`bcrypt.dll`), UI Unicode y exportador `aplicar_vigia_<perfil>.bat` |

---

## Flujo Operativo en 4 Fases

1. **Fase 1 — Auditoría Read-Only (`--report` / `-r`):**
   Escanea el sistema sin modificar nada, muestra etiquetas `[OK]`, `[INFO]`, `[AVISO]`, `[RIESGO]`, `[OMITIDO]`, calcula puntuación ponderada (`0–100` / `0.0–5.0`), lista el Top de mejoras prioritarias y exporta `auditoria_windows_FECHA.md` con casillas de verificación (`- [ ]`).
2. **Fase 2 — Simulación (`--dry-run`) y Respaldo Granular Automático:**
   - `--dry-run` muestra clave por clave **Valor Actual vs Valor Propuesto** antes de tocar el sistema.
   - Al aplicar (`--apply`), crea `backup_vigia_<perfil>_YYYYMMDD_HHMMSS\` (ej. `backup_vigia_basico_...` / `backup_vigia_intermedio_...`) sin depender de Puntos de Restauración: exporta ramas `.reg` como respaldo y genera **`revertir_vigia.bat`** con **reversión quirúrgica por valor** (`reg add` para valores previos y `reg delete` para claves/valores nuevos), además de restaurar Firewall (`firewall_backup.wfw`), DNS previo por interfaz, `auditpol`, `secedit`, `nx` de `bcdedit`, tamaños `wevtutil` y el `StartType` original de los servicios.
3. **Fase 3 — Endurecimiento Selectivo por Perfiles (Compatible con Windows Home):**
   No depende de `gpedit.msc`. Aplica cambios vía API Win32 / Registro y binarios nativos (`netsh`, `sc`, `auditpol` por GUIDs universales, `wevtutil`, `bcdedit`):
   - **Perfil Básico (`--profile basic`):** Cero fricción para uso diario (deshabilita LLMNR, NBT-NS, WPAD, SMBv1, WDigest; exige firma SMB, UAC en Secure Desktop, extensiones visibles, bloqueo AutoRun/USB, MotW, SEHOP, DEP, SmartScreen, deshabilita servicios de red prescindibles y activa auditoría Event ID 4688 + PowerShell logging). En Windows 10 1709+ donde `mrxsmb10` ya no está instalado, la auditoría lo marca como `[OK]` y `--apply` añade `SMB1=0` de refuerzo.
   - **Perfil Intermedio / Zero Trust (`--profile intermediate`):** Añade UAC con contraseña en Secure Desktop (si la cuenta local tiene contraseña), `RunAsPPL` (Windows 8.1+ / build >= 9600), micro-segmentación outbound de LOLBins en Firewall (`System32` y `SysWOW64`), bloqueo de Windows Script Host (WSH) y macros Office (`2016–2024/365`, más `2007/2010/2013` si están instalados), IFEO en ediciones Home o SRP temporal en Pro/Enterprise/LTSC, y reglas ASR de Defender en Win10/11.
4. **Fase 4 — Validación Atómica Purple Team y Baseline Drift (`--verificar`):**
   Re-lee claves endurecidas (detectando bloqueos por Tamper Protection o AV), ejecuta una prueba benigna con `cscript.exe` (sin diálogos bloqueantes), comprueba en la tabla UDP local que **5355 (LLMNR)** y **137 (NBT-NS)** no escuchen, y guarda/compara hashes **SHA-256** + puntos de persistencia (`Run`, `RunOnce`, servicios y tareas no-Microsoft) en `vigia_baseline.json`.

---

## Uso Rápido

```cmd
:: Auditoría read-only y reporte Markdown (no requiere Admin)
vigia-windows.exe --report

:: Simulación de cambios para Perfil Intermedio (cero modificaciones)
vigia-windows.exe --dry-run --profile intermediate

:: Aplicar Perfil Básico con DNS Quad9 (requiere Administrador; genera revertir_vigia.bat)
vigia-windows.exe --apply --profile basic --dns quad9

:: Aplicar Perfil Intermedio Zero Trust (requiere Administrador)
vigia-windows.exe --apply --profile intermediate --dns adguard

:: Validación Purple Team y detección de deriva (baseline drift)
vigia-windows.exe --verificar

:: Exportar script autónomo aplicar_vigia_intermedio.bat sin modificar el equipo (solo Camino B)
vigia-windows.exe --export-bat --profile intermediate

:: Equivalente con Camino A (Batch puro, sin compilar)
batch\vigia-windows.bat --report
```

> **Doble clic:** Si ejecutas `vigia-windows.exe` o `batch\vigia-windows.bat` sin parámetros, se abre un menú interactivo. El reporte Markdown (`auditoria_windows_YYYY-MM-DD.md`) y los respaldos (`backup_vigia_*`) se guardan en el directorio desde el que ejecutes el programa.

### Opciones adicionales y avanzadas
- `--nextdns-id <id>`: Configura tu ID de perfil NextDNS para DNS-over-HTTPS en Windows 11.
- `--disable-spooler`: Deshabilita la cola de impresión (**desactiva impresoras físicas y Microsoft Print to PDF**).
- `--srp-appdata`: Extiende reglas SRP a `%AppData%` y `%LocalAppData%` en Pro+ (puede afectar apps como navegadores, Discord o VS Code).
- `--ps-transcript`: Activa transcripción de PowerShell en `C:\PSTranscripts`.
- `--sysmon`: Genera `sysmon-vigia.xml` y aplica Sysmon en Win10/11 si `Sysmon64.exe`/`Sysmon.exe` está presente localmente (solo Camino B).
- `--no-color` / `--plain`: Desactiva colores ANSI o fuerza salida ASCII pura.
- `-y` / `--yes`: Acepta confirmaciones en modo `--apply` sin pausa interactiva (solo Camino B).

---

## Matriz de Compatibilidad

| Sistema Operativo | Camino A (`.bat`) | Camino B (`.exe`) | Estado y notas de adaptación |
|---|---|---|---|
| **Windows 7 SP1 (32/64-bit)** | Sí | Sí (`vigia-windows-x86.exe` en 32-bit, `vigia-windows.exe` en 64-bit) | Compatible por API (`_WIN32_WINNT=0x0601`, `msvcrt.dll`); pendiente prueba en vivo en VM |
| **Windows 8.1 (32/64-bit)** | Sí | Sí (`x86` / `x64`) | Compatible por diseño (SmartScreen básico, sin ASR ni DoH); pendiente prueba en vivo |
| **Windows 10 Home** | Sí | Sí (`x64` / `x86`) | Usa bloqueo **IFEO** (`systray.exe`) en lugar de SRP; pendiente prueba en vivo |
| **Windows 10 Pro / LTSC** | Sí | Sí (`x64` / `x86`) | **Verificado en vivo** (LTSC 2019 Build 17763 x64); SRP temporal + ASR condicional |
| **Windows 11 Home / Pro** | Sí | Sí (`x64`) | Compatible por diseño (incluye soporte DoH nativo); pendiente prueba en vivo |

> **Nota de pruebas:** Hasta la fecha, la ejecución real se ha probado únicamente en **Windows 10 Enterprise LTSC 2019 (x64)**. En Windows 7 SP1, Windows 8.1, Windows 10 Home y Windows 11 la compatibilidad se basa en APIs Win32 y comandos nativos documentados (en teoría deberían funcionar correctamente, pero están pendientes de validación en vivo antes de la versión `v1.0.0`).

---

## Compilación (Camino B)

> Nota: [.gitignore](.gitignore) excluye la carpeta `bin/` del repositorio Git. Si clonas el código fuente, compila los ejecutables con `build.bat` (o descarga los binarios precompilados desde [GitHub Releases](https://github.com/KennyWaddell/vigia-windows/releases)).

Requiere [`w64devkit`](https://github.com/skeeto/w64devkit) en `C:\w64devkit` (o `gcc` en `PATH`):

```cmd
build.bat        & :: Compila bin\vigia-windows.exe (x64)
build.bat all    & :: Compila x64 y bin\vigia-windows-x86.exe (-m32)
```

> **Pruebas unitarias:** La suite de pruebas de lógica interna y parser CLI se encuentra en [tests/test_suite.c](tests/test_suite.c).

---

## Limitaciones técnicas

- `vigia-windows` reduce significativamente la superficie de ataque, pero **no sustituye** a un motor antimalware actualizado.
- No detiene a un usuario que ejecute manualmente binarios maliciosos otorgándoles privilegios de **Administrador**.
- No suple la ausencia de parches de seguridad del kernel en sistemas sin soporte oficial (Windows 7 / Windows 8.1).

## Guía de defensa en profundidad (OPSEC)

- **Firewall saliente ligero:** Combina este endurecimiento con **[simplewall](https://github.com/henrypp/simplewall)** en modo lista blanca para controlar conexiones salientes de cada programa.
- **Contraseñas seguras:** Usa contraseñas locales aleatorias de **>= 12 caracteres** gestionadas en **[KeePassXC](https://keepassxc.org/)**.
- **Inspección previa de descargas:** Analiza ejecutables `.exe` y comprimidos `.zip` sospechosos en **VirusTotal** y verifica sus hashes **SHA-256** antes de abrirlos.
- **Higiene de software:** Evita activadores piratas (KMS, cracks, repacks), mantén tu navegador actualizado y endurecido con bloqueo agresivo de publicidad y rastreadores (p. ej. uBlock Origin).

---

## Licencia

Distribuido bajo la licencia **GNU General Public License v3.0 (GPLv3)**. Consulta el archivo [LICENSE](LICENSE) para más detalles.

## Créditos

Creado por **Kenny Waddell** — [github.com/KennyWaddell](https://github.com/KennyWaddell)
