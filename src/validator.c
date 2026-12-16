#include "vigia.h"
#include <tcpmib.h>
#include <udpmib.h>

static void json_escape(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; src && src[i] && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            dst[j++] = '\\'; dst[j++] = 'n';
        } else if (c == '\r') {
            /* omitir CR */
        } else if (c < 0x20) {
            dst[j++] = ' ';
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static bool check_udp_port_listening(uint16_t target_port, DWORD *out_pid) {
    ULONG families[2] = { AF_INET, AF_INET6 };
    for (int f = 0; f < 2; f++) {
        ULONG sz = 0;
        GetExtendedUdpTable(NULL, &sz, FALSE, families[f], UDP_TABLE_OWNER_PID, 0);
        if (sz == 0) continue;
        void *buf = malloc(sz);
        if (!buf) continue;
        if (GetExtendedUdpTable(buf, &sz, FALSE, families[f], UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
            if (families[f] == AF_INET) {
                PMIB_UDPTABLE_OWNER_PID tbl = (PMIB_UDPTABLE_OWNER_PID)buf;
                for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
                    uint16_t p = ntohs((u_short)tbl->table[i].dwLocalPort);
                    if (p == target_port) {
                        if (out_pid) *out_pid = tbl->table[i].dwOwningPid;
                        free(buf);
                        return true;
                    }
                }
            } else {
                PMIB_UDP6TABLE_OWNER_PID tbl6 = (PMIB_UDP6TABLE_OWNER_PID)buf;
                for (DWORD i = 0; i < tbl6->dwNumEntries; i++) {
                    uint16_t p = ntohs((u_short)tbl6->table[i].dwLocalPort);
                    if (p == target_port) {
                        if (out_pid) *out_pid = tbl6->table[i].dwOwningPid;
                        free(buf);
                        return true;
                    }
                }
            }
        }
        free(buf);
    }
    return false;
}

static void run_wscript_benign_probe(void) {
    DWORD wsh_en = 1;
    bool wsh_disabled = (reg_read_dword(HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows Script Host\\Settings",
                                        L"Enabled", &wsh_en) && wsh_en == 0);
    wchar_t dbg[128] = {0};
    bool ifeo_blocked = reg_read_sz(HIVE_HKLM,
                                    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\cscript.exe",
                                    L"Debugger", dbg, 128) && dbg[0] != L'\0';

    wchar_t temp_dir[MAX_PATH], vbs_path[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, temp_dir)) wcscpy(temp_dir, L"C:\\Windows\\Temp\\");
    _snwprintf(vbs_path, MAX_PATH - 1, L"%ls\\vigia_probe_benigno.vbs", temp_dir);

    FILE *f = _wfopen(vbs_path, L"wb");
    if (!f) {
        ui_log(NULL, LOG_OMITIDO, L"Prueba WSH omitida (no se pudo crear script temporal).");
        return;
    }
    fputs("WScript.Quit 42\r\n", f);
    fclose(f);

    /* Usamos cscript.exe (consola) para validar el bloqueo WSH sin abrir popup modal de wscript.exe */
    wchar_t cmd[512];
    _snwprintf(cmd, 511, L"cscript.exe //B //T:2 \"%ls\"", vbs_path);
    DWORD ec = 999;
    bool launched = run_cmd_silent(cmd, &ec);
    DeleteFileW(vbs_path);

    if (!launched || ec != 42) {
        ui_log(NULL, LOG_OK, L"Prueba benigna WSH (cscript.exe): ejecución bloqueada correctamente (código=%lu, WSH=%ls, IFEO=%ls).",
               ec, wsh_disabled ? L"Off" : L"On", ifeo_blocked ? L"On" : L"Off");
    } else {
        if (wsh_disabled || ifeo_blocked) {
            ui_log(NULL, LOG_RIESGO, L"Prueba benigna WSH (cscript.exe): el script se ejecutó pese al bloqueo configurado.");
        } else {
            ui_log(NULL, LOG_INFO, L"Prueba benigna WSH (cscript.exe): WSH permitido (esperado en Perfil Básico / sin endurecer).");
        }
    }
}

typedef struct {
    char items[256][320];
    int count;
} PersistList;

static void persist_add(PersistList *pl, const char *prefix, const wchar_t *name, const wchar_t *val) {
    if (!pl || pl->count >= 256) return;
    char n8[128], v8[180], raw[320];
    wide_to_utf8(name, n8, sizeof(n8));
    wide_to_utf8(val, v8, sizeof(v8));
    _snprintf(raw, sizeof(raw) - 1, "%s|%s=%s", prefix, n8, v8);
    raw[sizeof(raw) - 1] = '\0';
    for (int i = 0; i < pl->count; i++) {
        if (strcmp(pl->items[i], raw) == 0) return;
    }
    memcpy(pl->items[pl->count++], raw, sizeof(raw));
}

static void collect_run_key(PersistList *pl, RegHive hive, const wchar_t *subkey, const char *label) {
    HKEY hKey = NULL;
    HKEY root = (hive == HIVE_HKCU) ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) return;

    DWORD idx = 0;
    while (1) {
        wchar_t vname[160], data[256];
        DWORD vn_cch = 159, type = 0, cb = sizeof(data) - sizeof(wchar_t);
        LONG rc = RegEnumValueW(hKey, idx++, vname, &vn_cch, NULL, &type, (LPBYTE)data, &cb);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
            data[cb / sizeof(wchar_t)] = L'\0';
            persist_add(pl, label, vname, data);
        }
    }
    RegCloseKey(hKey);
}

static bool is_native_windows_svc_path(const wchar_t *img) {
    if (!img || !*img) return false;
    const wchar_t *p = (*img == L'"') ? img + 1 : img;
    static const wchar_t *prefixes[] = {
        L"C:\\Windows\\System32\\",
        L"C:\\Windows\\SysWOW64\\",
        L"C:\\Windows\\servicing\\",
        L"%SystemRoot%\\System32\\",
        L"%SystemRoot%\\SysWOW64\\",
        L"%SystemRoot%\\servicing\\",
        L"%windir%\\System32\\",
        L"%windir%\\SysWOW64\\",
        L"%windir%\\servicing\\",
        L"\\SystemRoot\\System32\\",
        L"svchost.exe"
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        size_t len = wcslen(prefixes[i]);
        if (_wcsnicmp(p, prefixes[i], len) == 0) return true;
    }
    return false;
}

static void collect_non_ms_services(PersistList *pl) {
    HKEY hRoot = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services",
                      0, KEY_READ | KEY_WOW64_64KEY, &hRoot) != ERROR_SUCCESS) return;
    DWORD idx = 0;
    wchar_t sub[160];
    while (1) {
        DWORD cch = 159;
        if (RegEnumKeyExW(hRoot, idx++, sub, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        wchar_t full[320];
        _snwprintf(full, 319, L"SYSTEM\\CurrentControlSet\\Services\\%ls", sub);
        DWORD stype = 0, start = 4;
        if (!reg_read_dword(HIVE_HKLM, full, L"Type", &stype)) continue;
        if ((stype & 0x30) == 0) continue; /* Solo servicios Win32, no drivers de kernel */
        if (reg_read_dword(HIVE_HKLM, full, L"Start", &start) && start == 4) continue;

        wchar_t img[256] = {0};
        if (reg_read_sz(HIVE_HKLM, full, L"ImagePath", img, 256)) {
            if (is_native_windows_svc_path(img)) continue;
            persist_add(pl, "SVC", sub, img);
        }
    }
    RegCloseKey(hRoot);
}

static void collect_non_ms_tasks(PersistList *pl) {
    const size_t cap = 131072;
    char *buf = (char *)malloc(cap);
    if (!buf) return;
    DWORD ec = 1;
    if (run_cmd_capture(L"schtasks /query /fo CSV /nh", buf, cap, &ec) && ec == 0) {
        char *line = strtok(buf, "\r\n");
        while (line) {
            if (line[0] == '"' && strncmp(line, "\"\\Microsoft\\Windows\\", 20) != 0) {
                char *q2 = strchr(line + 1, '"');
                if (q2) {
                    *q2 = '\0';
                    wchar_t wtask[200];
                    utf8_to_wide(line + 1, wtask, 200);
                    persist_add(pl, "TASK", wtask, L"scheduled");
                }
            }
            line = strtok(NULL, "\r\n");
        }
    }
    free(buf);
}

static void build_registry_baseline_hash(const SystemInfo *sys, char out_hex[65]) {
    size_t count = 0;
    const RegChangeSpec *specs = vigia_get_reg_specs(&count);
    size_t cap = 32768;
    char *canon = (char *)malloc(cap);
    if (!canon) {
        strcpy(out_hex, "0000000000000000000000000000000000000000000000000000000000000000");
        return;
    }
    size_t pos = 0;
    canon[0] = '\0';

    for (size_t i = 0; i < count; i++) {
        (void)sys;
        char val_u8[256] = "<absent>";
        if (specs[i].val_type == RTYPE_DWORD) {
            DWORD v = 0;
            if (reg_read_dword(specs[i].hive, specs[i].subkey, specs[i].value_name, &v)) {
                _snprintf(val_u8, sizeof(val_u8) - 1, "DWORD:%lu", v);
            }
        } else {
            wchar_t wv[160] = {0};
            if (reg_read_sz(specs[i].hive, specs[i].subkey, specs[i].value_name, wv, 160)) {
                wide_to_utf8(wv, val_u8, sizeof(val_u8));
            }
        }
        char sub_u8[256], nam_u8[128], entry[700];
        wide_to_utf8(specs[i].subkey, sub_u8, sizeof(sub_u8));
        wide_to_utf8(specs[i].value_name, nam_u8, sizeof(nam_u8));
        int n = _snprintf(entry, sizeof(entry) - 1, "%s\\%s\\%s=%s\n",
                          specs[i].hive == HIVE_HKCU ? "HKCU" : "HKLM", sub_u8, nam_u8, val_u8);
        if (n > 0 && pos + (size_t)n < cap) {
            memcpy(canon + pos, entry, (size_t)n);
            pos += (size_t)n;
            canon[pos] = '\0';
        }
    }

    sha256_bytes_hex((const uint8_t *)canon, pos, out_hex);
    free(canon);
}

static bool extract_json_field(const char *json, const char *key, char *out, size_t cap) {
    char pat[96];
    _snprintf(pat, sizeof(pat) - 1, "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p = strchr(p + strlen(pat), '"');
    if (!p) return false;
    p++;
    const char *q = strchr(p, '"');
    if (!q) return false;
    size_t len = (size_t)(q - p);
    if (len >= cap) len = cap - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return true;
}

int run_verification(const SystemInfo *sys, const RunOptions *opt) {
    ui_print_banner(sys, opt->profile >= PROFILE_INTERMEDIATE
                    ? L"Fase 4 · Validación Purple Team (Perfil Intermedio)"
                    : L"Fase 4 · Validación Purple Team (Perfil Básico)");

    bool has_prev_baseline = (GetFileAttributesW(L"vigia_baseline.json") != INVALID_FILE_ATTRIBUTES);

    /* 1. Re-lectura de claves según perfil evaluado */
    ui_section(1, 4, L"Integridad de Claves Endurecidas (Tamper / AV Check)");
    size_t count = 0;
    const RegChangeSpec *specs = vigia_get_reg_specs(&count);
    int matched = 0, drifted = 0;

    for (size_t i = 0; i < count; i++) {
        if (!vigia_spec_applies(&specs[i], sys, opt)) continue;
        bool ok = false;
        if (specs[i].val_type == RTYPE_DWORD) {
            DWORD cur = 0;
            ok = reg_read_dword(specs[i].hive, specs[i].subkey, specs[i].value_name, &cur) && cur == specs[i].dword_val;
        } else {
            wchar_t cur[160] = {0};
            ok = reg_read_sz(specs[i].hive, specs[i].subkey, specs[i].value_name, cur, 160) &&
                 _wcsicmp(cur, specs[i].str_val) == 0;
        }
        if (ok) {
            matched++;
        } else {
            drifted++;
            ui_log(NULL, has_prev_baseline ? LOG_AVISO : LOG_INFO,
                   L"%ls: %ls\\%ls",
                   has_prev_baseline ? L"No coincide" : L"Sin aplicar",
                   specs[i].subkey, specs[i].value_name);
        }
    }
    if (drifted == 0) {
        ui_log(NULL, LOG_OK, L"Todas las claves del perfil (%d) coinciden sin bloqueos de Tamper Protection.", matched);
    } else {
        ui_log(NULL, LOG_AVISO, L"%d clave(s) coinciden, %d clave(s) pendientes o distintas al perfil %ls.",
               matched, drifted, opt->profile >= PROFILE_INTERMEDIATE ? L"Intermedio" : L"Básico");
    }

    /* 2. Prueba benigna wscript.exe */
    ui_section(2, 4, L"Prueba Benigna de Ejecución (Purple Team)");
    run_wscript_benign_probe();

    /* 3. Validación de puertos UDP 5355 (LLMNR) y 137 (NBT-NS) */
    ui_section(3, 4, L"Verificación de Puertos UDP 5355 (LLMNR) y 137 (NBT-NS)");
    DWORD pid5355 = 0, pid137 = 0;
    if (!check_udp_port_listening(5355, &pid5355)) {
        ui_log(NULL, LOG_OK, L"Puerto UDP 5355 (LLMNR) cerrado / sin escucha.");
    } else {
        ui_log(NULL, LOG_RIESGO, L"Puerto UDP 5355 (LLMNR) sigue escuchando (PID %lu; requiere reinicio o revisar directiva).", pid5355);
    }
    if (!check_udp_port_listening(137, &pid137)) {
        ui_log(NULL, LOG_OK, L"Puerto UDP 137 (NBT-NS) cerrado / sin escucha.");
    } else {
        ui_log(NULL, LOG_AVISO, L"Puerto UDP 137 (NBT-NS) sigue escuchando (PID %lu; aplica NetbiosOptions=2 o reconecta interfaz).", pid137);
    }

    /* 4. Instantánea SHA-256 y Detección de Baseline Drift */
    ui_section(4, 4, L"Instantánea SHA-256 y Persistencia (vigia_baseline.json)");
    char cur_hash[65];
    build_registry_baseline_hash(sys, cur_hash);

    PersistList *pl = (PersistList *)calloc(1, sizeof(PersistList));
    if (pl) {
        collect_run_key(pl, HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM_RUN");
        collect_run_key(pl, HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM_RUNONCE");
        collect_run_key(pl, HIVE_HKCU, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU_RUN");
        collect_run_key(pl, HIVE_HKCU, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKCU_RUNONCE");
        collect_non_ms_services(pl);
        collect_non_ms_tasks(pl);
    }

    wchar_t whash[80];
    utf8_to_wide(cur_hash, whash, 80);
    ui_log(NULL, LOG_INFO, L"SHA-256 actual de claves endurecidas: %ls", whash);

    /* Comparar contra vigia_baseline.json previo si existe */
    FILE *prev = _wfopen(L"vigia_baseline.json", L"rb");
    if (prev) {
        fseek(prev, 0, SEEK_END);
        long fsz = ftell(prev);
        fseek(prev, 0, SEEK_SET);
        if (fsz > 0 && fsz < 1048576) {
            char *old_json = (char *)malloc((size_t)fsz + 1);
            if (old_json) {
                fread(old_json, 1, (size_t)fsz, prev);
                old_json[fsz] = '\0';
                char old_hash[65] = {0};
                if (extract_json_field(old_json, "registry_sha256", old_hash, sizeof(old_hash))) {
                    if (strcmp(old_hash, cur_hash) == 0) {
                        ui_log(NULL, LOG_OK, L"Sin deriva (baseline drift): el hash SHA-256 del Registro coincide con vigia_baseline.json.");
                    } else {
                        ui_log(NULL, LOG_RIESGO, L"¡Baseline Drift detectado! El hash de claves endurecidas cambió respecto al snapshot anterior.");
                    }
                }
                if (pl) {
                    int new_pers = 0;
                    for (int i = 0; i < pl->count; i++) {
                        char esc[640], quoted[660];
                        json_escape(pl->items[i], esc, sizeof(esc));
                        _snprintf(quoted, sizeof(quoted) - 1, "\"%s\"", esc);
                        quoted[sizeof(quoted) - 1] = '\0';
                        if (strstr(old_json, quoted) == NULL) {
                            new_pers++;
                            wchar_t witem[320];
                            utf8_to_wide(pl->items[i], witem, 320);
                            ui_log(NULL, LOG_RIESGO, L"Nueva persistencia detectada desde último baseline: %ls", witem);
                        }
                    }
                    if (new_pers == 0) {
                        ui_log(NULL, LOG_OK, L"Sin nuevas entradas en Run, RunOnce, servicios ni tareas programadas (%d elementos base).", pl->count);
                    }
                }
                free(old_json);
            }
        }
        fclose(prev);
    }

    /* Guardar snapshot actualizado */
    FILE *jf = _wfopen(L"vigia_baseline.json", L"wb");
    if (jf) {
        SYSTEMTIME lt;
        GetLocalTime(&lt);
        fprintf(jf, "{\n");
        fprintf(jf, "  \"version\": \"%s\",\n", VIGIA_VERSION_A);
        fprintf(jf, "  \"timestamp\": \"%04d-%02d-%02dT%02d:%02d:%02d\",\n",
                lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute, lt.wSecond);
        fprintf(jf, "  \"build\": %lu,\n", sys->build_number);
        fprintf(jf, "  \"registry_sha256\": \"%s\",\n", cur_hash);
        fprintf(jf, "  \"persistence_items\": [\n");
        if (pl) {
            for (int i = 0; i < pl->count; i++) {
                char esc[640];
                json_escape(pl->items[i], esc, sizeof(esc));
                fprintf(jf, "    \"%s\"%s\n", esc, (i + 1 < pl->count) ? "," : "");
            }
        }
        fprintf(jf, "  ]\n}\n");
        fclose(jf);
        ui_log(NULL, LOG_OK, L"Baseline actualizado en vigia_baseline.json.");
    }

    free(pl);
    ui_wprintf(L"\n");
    return 0;
}
