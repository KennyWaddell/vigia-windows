# Política de Seguridad (`SECURITY.md`)

## Versiones con soporte

| Versión | Estado | Soporte de seguridad |
|---|---|---|
| `v0.1.0-beta` | Beta funcional | Sí (correcciones activas rumbo a `v1.0.0`) |

---

## Cómo reportar una vulnerabilidad

Si detectas un fallo de seguridad en `vigia-windows` (por ejemplo: evasión de validación, escalada de privilegios accidental, corrupción de registro en el script de reversión o inyección de comandos en parámetros):

1. **No abras un Issue público** con detalles explotables.
2. Usa la función **Private Vulnerability Reporting** en la pestaña **Security → Advisories → Report a vulnerability** de este repositorio en GitHub.
3. Incluye:
   - Versión o commit afectado (`vigia-windows.exe --version` o `batch\vigia-windows.bat --version`).
   - Edición y build de Windows (`winver`).
   - Camino afectado (**Camino A** `.bat` o **Camino B** `.exe`).
   - Pasos reproducibles y comportamiento esperado vs. observado.

---

## Alcance y limitaciones conocidas

- `vigia-windows` reduce superficie de ataque, pero **no sustituye** a un motor antimalware actualizado.
- No detiene ejecutables maliciosos a los que el propio usuario otorgue elevación de **Administrador**.
- No compensa la falta de parches de seguridad en sistemas fuera de soporte oficial (Windows 7 / Windows 8.1).
