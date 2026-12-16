# Registro de Cambios (`CHANGELOG.md`)

Todos los cambios relevantes de este proyecto se documentan en este archivo.

## [Unreleased]
- Añadidos `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, plantillas de Issues, Dependabot y flujo de CI en GitHub Actions.

## [0.1.0-beta] - 2026-12-15
### Añadido
- **Arquitectura dual**:
  - **Camino A**: `batch/vigia-windows.bat` en Batch puro (UTF-8 sin BOM, `chcp 65001`).
  - **Camino B**: suite nativa en C11 / Win32 API (`src/*.c`, compilable con `build.bat` para `x64` y `x86`).
- **Flujo en 4 fases**:
  - Auditoría read-only (`--report` / `-r`) con puntuación ponderada y exportación a Markdown.
  - Simulación (`--dry-run`) y respaldo granular automático (`backup_vigia_*` + `revertir_vigia.bat`).
  - Endurecimiento selectivo por perfiles (`--profile basic` e `--profile intermediate`) compatible con ediciones Home (IFEO) y Pro/Enterprise/LTSC (SRP temporal + ASR).
  - Validación Purple Team y detección de deriva (`--verificar`) con SHA-256 CNG y `vigia_baseline.json`.
  - Exportación de script autónomo (`--export-bat`, Camino B) y soporte opcional de DNS/DoH, `--disable-spooler`, `--srp-appdata`, `--ps-transcript` y `--sysmon`.
- **Suite unitaria**: `tests/test_suite.c` (SHA-256, parser CLI, puntuación, filtrado de reglas, exportador `.bat` y detección del sistema).
