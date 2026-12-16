/* Vigía Windows - Licencia GPL-3.0-or-later */
#include "vigia.h"
#include <stdarg.h>

static HANDLE g_hOut = INVALID_HANDLE_VALUE;
static WORD   g_orig_attr = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
static bool   g_is_console = false;
static bool   g_use_vt = false;
static bool   g_use_color = true;
static bool   g_use_unicode_box = true;

void utf8_to_wide(const char *src, wchar_t *dst, size_t dst_cch) {
    if (!dst || dst_cch == 0) return;
    dst[0] = L'\0';
    if (!src || !*src) return;
    MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dst_cch);
    dst[dst_cch - 1] = L'\0';
}

void wide_to_utf8(const wchar_t *src, char *dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    dst[0] = '\0';
    if (!src || !*src) return;
    WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)dst_cap, NULL, NULL);
    dst[dst_cap - 1] = '\0';
}

static void write_wide_raw(const wchar_t *text) {
    if (!text) return;
    size_t len = wcslen(text);
    if (len == 0) return;

    if (g_is_console && g_hOut != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteConsoleW(g_hOut, text, (DWORD)len, &written, NULL);
    } else {
        int needed = WideCharToMultiByte(CP_UTF8, 0, text, (int)len, NULL, 0, NULL, NULL);
        if (needed > 0) {
            char *buf = (char *)malloc((size_t)needed + 1);
            if (buf) {
                WideCharToMultiByte(CP_UTF8, 0, text, (int)len, buf, needed, NULL, NULL);
                fwrite(buf, 1, (size_t)needed, stdout);
                free(buf);
            }
        }
    }
}

void ui_wprintf(const wchar_t *fmt, ...) {
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(buf, 2047, fmt, ap);
    va_end(ap);
    buf[2047] = L'\0';
    write_wide_raw(buf);
}

void ui_init(SystemInfo *sys, const RunOptions *opt) {
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);

    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    g_is_console = (g_hOut != INVALID_HANDLE_VALUE && GetConsoleMode(g_hOut, &mode));
    g_use_color = !(opt && opt->no_color) && g_is_console;
    g_use_vt = false;

    if (g_is_console) {
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        if (GetConsoleScreenBufferInfo(g_hOut, &csbi)) {
            g_orig_attr = csbi.wAttributes;
        }
        if (SetConsoleMode(g_hOut, mode | 0x0004)) { /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
            g_use_vt = true;
        }
    }

    bool win10_plus = (sys && sys->build_number >= 10586);
    g_use_unicode_box = !(opt && opt->plain_ascii) && (win10_plus || !g_is_console);

    if (sys) {
        sys->is_console = g_is_console;
        sys->use_vt = g_use_vt;
        sys->use_unicode_box = g_use_unicode_box;
    }
}

void ui_print_color(WORD win_attr, const char *ansi_code, const wchar_t *text) {
    if (!g_use_color) {
        write_wide_raw(text);
        return;
    }
    if (g_use_vt && ansi_code && *ansi_code) {
        wchar_t wansi[64];
        utf8_to_wide(ansi_code, wansi, 64);
        write_wide_raw(wansi);
        write_wide_raw(text);
        write_wide_raw(L"\x1b[0m");
    } else if (g_is_console && g_hOut != INVALID_HANDLE_VALUE) {
        SetConsoleTextAttribute(g_hOut, win_attr);
        write_wide_raw(text);
        SetConsoleTextAttribute(g_hOut, g_orig_attr);
    } else {
        write_wide_raw(text);
    }
}

void ui_hr(const SystemInfo *sys) {
    bool uni = sys ? sys->use_unicode_box : g_use_unicode_box;
    const wchar_t *line = uni
        ? L"  ────────────────────────────────────────────────────────────────────────\n"
        : L"  ------------------------------------------------------------------------\n";
    ui_print_color(FOREGROUND_INTENSITY, "\x1b[90m", line);
}

void ui_print_banner(const SystemInfo *sys, const wchar_t *subtitle) {
    bool uni = sys ? sys->use_unicode_box : g_use_unicode_box;
    const wchar_t *top = uni
        ? L"\n  ╭──────────────────────────────────────────────────────────────────────\n"
        : L"\n  +----------------------------------------------------------------------\n";
    const wchar_t *bot = uni
        ? L"  ╰──────────────────────────────────────────────────────────────────────\n"
        : L"  +----------------------------------------------------------------------\n";
    const wchar_t *bar = uni ? L"│" : L"|";

    ui_print_color(FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY, "\x1b[36m", top);

    wchar_t row1[160];
    _snwprintf(row1, 159, L"  %ls  VIGÍA WINDOWS v%ls  ·  Auditoría & Hardening\n", bar, VIGIA_VERSION);
    ui_print_color(FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY,
                   "\x1b[1;97m", row1);

    wchar_t row2[160];
    _snwprintf(row2, 159, L"  %ls  %ls\n", bar, subtitle ? subtitle : L"Auditoría y Endurecimiento");
    ui_print_color(FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY, "\x1b[36m", row2);
    ui_print_color(FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY, "\x1b[36m", bot);
}

void ui_section(int idx, int total, const wchar_t *title) {
    wchar_t hdr[256];
    _snwprintf(hdr, 255, L"\n  [%d/%d] %ls\n", idx, total, title);
    ui_print_color(FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY, "\x1b[1;36m", hdr);
    ui_hr(NULL);
}

void ui_kv(const wchar_t *key, const wchar_t *val) {
    wchar_t kbuf[64];
    _snwprintf(kbuf, 63, L"  %-16ls : ", key);
    ui_print_color(FOREGROUND_INTENSITY, "\x1b[90m", kbuf);
    ui_wprintf(L"%ls\n", val ? val : L"");
}

void ui_log(AuditState *st, LogLevel lvl, const wchar_t *fmt, ...) {
    wchar_t msg[460];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(msg, 459, fmt, ap);
    va_end(ap);
    msg[459] = L'\0';

    const wchar_t *tag = L"[INFO]   ";
    WORD attr = FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
    const char *ansi = "\x1b[36m";

    switch (lvl) {
        case LOG_OK:
            tag = L"[OK]     ";
            attr = FOREGROUND_GREEN | FOREGROUND_INTENSITY;
            ansi = "\x1b[32m";
            if (st) st->cnt_ok++;
            break;
        case LOG_INFO:
            tag = L"[INFO]   ";
            attr = FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
            ansi = "\x1b[96m";
            if (st) st->cnt_info++;
            break;
        case LOG_AVISO:
            tag = L"[AVISO]  ";
            attr = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
            ansi = "\x1b[33m";
            if (st) st->cnt_aviso++;
            break;
        case LOG_RIESGO:
            tag = L"[RIESGO] ";
            attr = FOREGROUND_RED | FOREGROUND_INTENSITY;
            ansi = "\x1b[1;31m";
            if (st) st->cnt_riesgo++;
            break;
        case LOG_OMITIDO:
            tag = L"[OMITIDO]";
            attr = FOREGROUND_INTENSITY;
            ansi = "\x1b[90m";
            if (st) st->cnt_omitido++;
            break;
    }

    write_wide_raw(L"  ");
    ui_print_color(attr, ansi, tag);
    write_wide_raw(L" ");
    write_wide_raw(msg);
    write_wide_raw(L"\n");

    if (st && st->line_count < VIGIA_MAX_LINES) {
        st->lines[st->line_count].level = lvl;
        wcsncpy(st->lines[st->line_count].text, msg, 511);
        st->lines[st->line_count].text[511] = L'\0';
        st->line_count++;
    }
}

void ui_progress_bar(const SystemInfo *sys, int pct, double score5) {
    bool uni = sys ? sys->use_unicode_box : g_use_unicode_box;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    int width = 24;
    int filled = (pct * width + 50) / 100;

    wchar_t bar[64];
    int pos = 0;
    bar[pos++] = L'[';
    for (int i = 0; i < width; i++) {
        bar[pos++] = (i < filled) ? (uni ? L'█' : L'#') : (uni ? L'░' : L'-');
    }
    bar[pos++] = L']';
    bar[pos] = L'\0';

    WORD attr = (pct >= 80) ? (FOREGROUND_GREEN | FOREGROUND_INTENSITY)
              : (pct >= 50) ? (FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY)
                            : (FOREGROUND_RED | FOREGROUND_INTENSITY);
    const char *ansi = (pct >= 80) ? "\x1b[32m" : (pct >= 50) ? "\x1b[33m" : "\x1b[31m";

    const wchar_t *tier = (pct >= 85) ? L"Postura Sólida"
                        : (pct >= 65) ? L"Postura Aceptable"
                        : (pct >= 40) ? L"Postura Mejorable"
                                      : L"Exposición Alta";

    write_wide_raw(L"  Postura de Seguridad: ");
    ui_print_color(attr, ansi, bar);
    ui_wprintf(L"  %d/100 (%.1f/5.0) · %ls\n", pct, score5, tier);
}

bool ui_confirm_prompt(const wchar_t *question) {
    ui_wprintf(L"  %ls [s/N]: ", question);
    fflush(stdout);
    wchar_t line[32] = {0};
    if (!fgetws(line, 31, stdin)) return false;
    return (line[0] == L's' || line[0] == L'S' || line[0] == L'y' || line[0] == L'Y');
}

/* --- Helpers de Registro (con KEY_WOW64_64KEY) --- */

static HKEY hive_to_hkey(RegHive h) {
    return (h == HIVE_HKCU) ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
}

const wchar_t *reg_hive_str(RegHive hive) {
    return (hive == HIVE_HKCU) ? L"HKCU" : L"HKLM";
}

bool reg_key_exists(RegHive hive, const wchar_t *subkey) {
    HKEY hKey = NULL;
    LONG rc = RegOpenKeyExW(hive_to_hkey(hive), subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey);
    if (rc == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

bool reg_value_exists(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, DWORD *out_type) {
    HKEY hKey = NULL;
    if (RegOpenKeyExW(hive_to_hkey(hive), subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0, cb = 0;
    LONG rc = RegQueryValueExW(hKey, val_name, NULL, &type, NULL, &cb);
    RegCloseKey(hKey);
    if (rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA) {
        if (out_type) *out_type = type;
        return true;
    }
    return false;
}

bool reg_read_dword(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, DWORD *out) {
    HKEY hKey = NULL;
    if (RegOpenKeyExW(hive_to_hkey(hive), subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0, val = 0, cb = sizeof(val);
    LONG rc = RegQueryValueExW(hKey, val_name, NULL, &type, (LPBYTE)&val, &cb);
    RegCloseKey(hKey);
    if (rc == ERROR_SUCCESS && type == REG_DWORD) {
        if (out) *out = val;
        return true;
    }
    return false;
}

bool reg_read_sz(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, wchar_t *out, DWORD cch) {
    if (!out || cch == 0) return false;
    out[0] = L'\0';
    HKEY hKey = NULL;
    if (RegOpenKeyExW(hive_to_hkey(hive), subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) != ERROR_SUCCESS) {
        return false;
    }
    DWORD type = 0;
    DWORD cb = cch * sizeof(wchar_t);
    LONG rc = RegQueryValueExW(hKey, val_name, NULL, &type, (LPBYTE)out, &cb);
    RegCloseKey(hKey);
    if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        out[cch - 1] = L'\0';
        return true;
    }
    out[0] = L'\0';
    return false;
}

bool reg_write_dword(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, DWORD data) {
    HKEY hKey = NULL;
    LONG rc = RegCreateKeyExW(hive_to_hkey(hive), subkey, 0, NULL, REG_OPTION_NON_VOLATILE,
                              KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &hKey, NULL);
    if (rc != ERROR_SUCCESS) return false;
    rc = RegSetValueExW(hKey, val_name, 0, REG_DWORD, (const BYTE *)&data, sizeof(data));
    RegCloseKey(hKey);
    return (rc == ERROR_SUCCESS);
}

bool reg_write_sz(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, const wchar_t *data) {
    if (!data) data = L"";
    HKEY hKey = NULL;
    LONG rc = RegCreateKeyExW(hive_to_hkey(hive), subkey, 0, NULL, REG_OPTION_NON_VOLATILE,
                              KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &hKey, NULL);
    if (rc != ERROR_SUCCESS) return false;
    DWORD cb = (DWORD)((wcslen(data) + 1) * sizeof(wchar_t));
    rc = RegSetValueExW(hKey, val_name, 0, REG_SZ, (const BYTE *)data, cb);
    RegCloseKey(hKey);
    return (rc == ERROR_SUCCESS);
}

/* --- Ejecución de subprocesos y SHA-256 CNG --- */

bool run_cmd_capture(const wchar_t *cmdline, char *out_buf, size_t out_cap, DWORD *out_exit) {
    if (out_buf && out_cap > 0) out_buf[0] = '\0';
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE hRead = NULL, hWrite = NULL;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return false;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));

    wchar_t *mutable_cmd = _wcsdup(cmdline);
    if (!mutable_cmd) {
        CloseHandle(hRead);
        CloseHandle(hWrite);
        return false;
    }

    BOOL ok = CreateProcessW(NULL, mutable_cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    free(mutable_cmd);
    CloseHandle(hWrite);

    if (!ok) {
        CloseHandle(hRead);
        return false;
    }

    size_t total = 0;
    char tmp[1024];
    DWORD nread = 0;
    while (ReadFile(hRead, tmp, sizeof(tmp), &nread, NULL) && nread > 0) {
        if (out_buf && out_cap > 1 && total + 1 < out_cap) {
            size_t avail = out_cap - 1 - total;
            size_t copy_n = (nread < avail) ? nread : avail;
            memcpy(out_buf + total, tmp, copy_n);
            total += copy_n;
        }
    }
    if (out_buf && out_cap > 0) out_buf[total] = '\0';

    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    if (out_exit) *out_exit = code;

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hRead);
    return true;
}

bool run_cmd_silent(const wchar_t *cmdline, DWORD *out_exit) {
    char discard[64];
    return run_cmd_capture(cmdline, discard, sizeof(discard), out_exit);
}

bool sha256_bytes_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    DWORD obj_len = 0, cb_res = 0;
    uint8_t *hash_obj = NULL;
    uint8_t digest[32];
    bool success = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) != 0) goto cleanup;
    if (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&obj_len, sizeof(obj_len), &cb_res, 0) != 0) goto cleanup;
    hash_obj = (uint8_t *)malloc(obj_len);
    if (!hash_obj) goto cleanup;
    if (BCryptCreateHash(hAlg, &hHash, hash_obj, obj_len, NULL, 0, 0) != 0) goto cleanup;
    if (len > 0 && data != NULL) {
        if (BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0) != 0) goto cleanup;
    }
    if (BCryptFinishHash(hHash, digest, sizeof(digest), 0) != 0) goto cleanup;

    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2]     = hex[(digest[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = hex[digest[i] & 0xF];
    }
    out_hex[64] = '\0';
    success = true;

cleanup:
    if (hHash) BCryptDestroyHash(hHash);
    if (hash_obj) free(hash_obj);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    return success;
}

/* --- CLI Parser & Puntuación --- */

static DnsProvider parse_dns_arg(const wchar_t *s) {
    if (!s) return DNS_NONE;
    if (_wcsicmp(s, L"quad9") == 0) return DNS_QUAD9;
    if (_wcsicmp(s, L"adguard") == 0) return DNS_ADGUARD;
    if (_wcsicmp(s, L"nextdns") == 0) return DNS_NEXTDNS;
    if (_wcsicmp(s, L"cloudflare") == 0) return DNS_CLOUDFLARE;
    if (_wcsicmp(s, L"mullvad") == 0) return DNS_MULLVAD;
    return DNS_NONE;
}

int parse_cli_args(int argc, wchar_t **argv, RunOptions *opt) {
    ZeroMemory(opt, sizeof(*opt));
    opt->mode = (argc <= 1) ? MODE_INTERACTIVE : MODE_REPORT;
    opt->profile = PROFILE_BASIC;
    opt->dns_provider = DNS_NONE;

    for (int i = 1; i < argc; i++) {
        const wchar_t *a = argv[i];
        if (wcscmp(a, L"--report") == 0 || wcscmp(a, L"-r") == 0) {
            opt->mode = MODE_REPORT;
        } else if (wcscmp(a, L"--dry-run") == 0) {
            opt->mode = MODE_DRY_RUN;
        } else if (wcscmp(a, L"--apply") == 0) {
            opt->mode = MODE_APPLY;
        } else if (wcscmp(a, L"--verificar") == 0 || wcscmp(a, L"--verify") == 0) {
            opt->mode = MODE_VERIFY;
        } else if (wcscmp(a, L"--export-bat") == 0) {
            opt->mode = MODE_EXPORT_BAT;
        } else if (wcscmp(a, L"--help") == 0 || wcscmp(a, L"-h") == 0) {
            opt->mode = MODE_HELP;
        } else if (wcscmp(a, L"--version") == 0 || wcscmp(a, L"-v") == 0) {
            opt->mode = MODE_VERSION;
        } else if (wcscmp(a, L"--profile") == 0 && i + 1 < argc) {
            const wchar_t *p = argv[++i];
            if (_wcsicmp(p, L"intermediate") == 0 || _wcsicmp(p, L"intermedio") == 0 || _wcsicmp(p, L"zerotrust") == 0) {
                opt->profile = PROFILE_INTERMEDIATE;
            } else if (_wcsicmp(p, L"basic") == 0 || _wcsicmp(p, L"basico") == 0) {
                opt->profile = PROFILE_BASIC;
            } else {
                return -1;
            }
        } else if (wcscmp(a, L"--dns") == 0 && i + 1 < argc) {
            opt->dns_provider = parse_dns_arg(argv[++i]);
            if (opt->dns_provider == DNS_NONE) return -1;
        } else if (wcscmp(a, L"--nextdns-id") == 0 && i + 1 < argc) {
            const wchar_t *nid = argv[++i];
            if (!nid || !*nid) return -1;
            for (const wchar_t *p = nid; *p; p++) {
                bool ok_ch = ((*p >= L'a' && *p <= L'z') || (*p >= L'A' && *p <= L'Z') ||
                              (*p >= L'0' && *p <= L'9') || *p == L'-' || *p == L'_');
                if (!ok_ch) return -1;
            }
            wcsncpy(opt->nextdns_id, nid, 63);
            opt->nextdns_id[63] = L'\0';
        } else if (wcscmp(a, L"--disable-spooler") == 0) {
            opt->opt_spooler = true;
        } else if (wcscmp(a, L"--srp-appdata") == 0) {
            opt->opt_srp_appdata = true;
        } else if (wcscmp(a, L"--ps-transcript") == 0) {
            opt->opt_ps_transcript = true;
        } else if (wcscmp(a, L"--sysmon") == 0) {
            opt->opt_sysmon = true;
        } else if (wcscmp(a, L"--no-color") == 0) {
            opt->no_color = true;
        } else if (wcscmp(a, L"--plain") == 0) {
            opt->no_color = true;
            opt->plain_ascii = true;
        } else if (wcscmp(a, L"-y") == 0 || wcscmp(a, L"--yes") == 0) {
            opt->yes_confirm = true;
        } else {
            return -1;
        }
    }
    return 0;
}

#ifndef VIGIA_TEST_BUILD
static void print_help(const SystemInfo *sys) {
    ui_print_banner(sys, L"Ayuda y Parámetros CLI");
    ui_wprintf(L"\n  Autor: %ls (%ls) · Licencia: GPLv3\n", VIGIA_AUTHOR, VIGIA_REPO);
    ui_wprintf(L"  Uso: vigia-windows.exe [modo] [opciones]\n\n");
    ui_wprintf(L"  Modos:\n");
    ui_wprintf(L"    (sin flags)           Abre el menú interactivo\n");
    ui_wprintf(L"    -r, --report          Auditoría read-only y exporta auditoria_windows_FECHA.md\n");
    ui_wprintf(L"    --dry-run             Simula cambios (Valor actual vs Valor propuesto)\n");
    ui_wprintf(L"    --apply               Crea respaldo granular + revertir_vigia.bat y endurece\n");
    ui_wprintf(L"    --verificar           Pruebas Purple Team + baseline SHA-256 (vigia_baseline.json)\n");
    ui_wprintf(L"    --export-bat          Genera aplicar_vigia_<perfil>.bat según el perfil elegido\n");
    ui_wprintf(L"    -v, --version         Muestra la versión\n");
    ui_wprintf(L"    -h, --help            Muestra esta ayuda\n\n");
    ui_wprintf(L"  Opciones de endurecimiento:\n");
    ui_wprintf(L"    --profile <nivel>     basic (cero fricción) | intermediate (Zero Trust)\n");
    ui_wprintf(L"    --dns <proveedor>     quad9 | adguard | nextdns | cloudflare | mullvad\n");
    ui_wprintf(L"    --nextdns-id <id>     ID de perfil NextDNS para DoH en Windows 11\n");
    ui_wprintf(L"    --disable-spooler     Deshabilita Spooler (bloquea impresoras y Print to PDF)\n");
    ui_wprintf(L"    --srp-appdata         Bloquea ejecución en %%AppData%% / %%LocalAppData%% (Pro+)\n");
    ui_wprintf(L"    --ps-transcript       Activa transcripción PowerShell en C:\\PSTranscripts\n");
    ui_wprintf(L"    --sysmon              Configura Sysmon local (Win10/11) si está presente\n");
    ui_wprintf(L"    --no-color / --plain  Salida sin colores / ASCII puro\n");
    ui_wprintf(L"    -y, --yes             Acepta confirmaciones sin pausa interactiva\n\n");
}

static int read_menu_choice(void) {
    wchar_t buf[32] = {0};
    if (!fgetws(buf, 31, stdin)) return 0;
    return _wtoi(buf);
}

static void interactive_choose_dns(RunOptions *opt) {
    ui_wprintf(L"\n  ¿Configurar DNS privado en interfaces activas?\n");
    ui_wprintf(L"    0) Mantener DNS actual\n");
    ui_wprintf(L"    1) Quad9 (9.9.9.9 / bloqueo malware)\n");
    ui_wprintf(L"    2) AdGuard (94.140.14.14 / filtro ads+trackers)\n");
    ui_wprintf(L"    3) Cloudflare Malware (1.1.1.2)\n");
    ui_wprintf(L"    4) Mullvad (194.242.2.2)\n");
    ui_wprintf(L"    5) NextDNS (45.90.28.0)\n");
    ui_wprintf(L"  Opción [0-5]: ");
    int c = read_menu_choice();
    switch (c) {
        case 1: opt->dns_provider = DNS_QUAD9; break;
        case 2: opt->dns_provider = DNS_ADGUARD; break;
        case 3: opt->dns_provider = DNS_CLOUDFLARE; break;
        case 4: opt->dns_provider = DNS_MULLVAD; break;
        case 5: opt->dns_provider = DNS_NEXTDNS; break;
        default: opt->dns_provider = DNS_NONE; break;
    }
}

static void print_profile_summary(ProfileLevel prof, const SystemInfo *sys) {
    ui_hr(sys);
    if (prof >= PROFILE_INTERMEDIATE) {
        ui_wprintf(L"  Resumen de cambios — Perfil Intermedio (Zero Trust):\n");
        ui_wprintf(L"    · Todo lo del Perfil Básico (LLMNR/NBT-NS/WPAD/SMBv1/Firma SMB, UAC, WDigest, NTLMv2,\n");
        ui_wprintf(L"      USB sin ejecución, MotW, SEHOP, DEP, SmartScreen, servicios de red, PS/4688/64MB)\n");
        ui_wprintf(L"    · Firewall outbound bloqueando LOLBins (mshta, wscript, cscript, regsvr32, hh, certutil)\n");
        ui_wprintf(L"    · Bloqueo de Windows Script Host (WSH) y macros de Office (2007-2024/365 detectados)\n");
        if (sys->build_number >= 9600) ui_wprintf(L"    · LSA Protection (RunAsPPL) y UAC solicitando contraseña en Secure Desktop\n");
        ui_wprintf(L"    · %ls\n", sys->is_home ? L"Bloqueo IFEO en edición Home" : L"Reglas SRP en carpetas temporales (AppData opcional)");
    } else {
        ui_wprintf(L"  Resumen de cambios — Perfil Básico (Cero fricción):\n");
        ui_wprintf(L"    · Red       : deshabilita LLMNR, NBT-NS, WPAD, SMBv1; exige firma SMB y activa Firewall\n");
        ui_wprintf(L"    · Identidad : UAC en Secure Desktop, WDigest=0, solo NTLMv2, RestrictAnonymous\n");
        ui_wprintf(L"    · Ejecución : extensiones visibles, bloqueo AutoRun/USB, preserva MotW\n");
        ui_wprintf(L"    · Memoria   : SEHOP, DEP OptOut, SmartScreen Block, desactiva Asistencia Remota\n");
        ui_wprintf(L"    · Servicios : deshabilita RemoteRegistry, WinRM, SSDPSRV, upnphost (conserva Spooler)\n");
        ui_wprintf(L"    · Auditoría : PowerShell RemoteSigned + logging, Event ID 4688 CmdLine, logs 64 MB\n");
    }
    ui_hr(sys);
}

static void run_interactive(SystemInfo *sys, RunOptions *base_opt) {
    while (1) {
        RunOptions opt = *base_opt;
        opt.profile = PROFILE_BASIC;
        opt.dns_provider = DNS_NONE;
        opt.opt_spooler = false;
        opt.opt_srp_appdata = false;
        opt.opt_ps_transcript = false;

        ui_print_banner(sys, L"Menú Interactivo · Selecciona una fase");
        ui_kv(L"Sistema", sys->os_name);
        wchar_t build_str[96];
        _snwprintf(build_str, 95, L"Build %lu · %ls · RAM %llu MB · %ls",
                   sys->build_number, sys->is_64bit ? L"x64" : L"x86",
                   (unsigned long long)sys->ram_mb,
                   sys->is_admin ? L"Administrador" : L"Usuario estándar");
        ui_kv(L"Entorno", build_str);
        ui_kv(L"Antivirus", sys->av_detected ? sys->av_names : L"No detectado en SecurityCenter2");
        ui_kv(L"Autor", L"Kenny Waddell (https://github.com/KennyWaddell/) · GPLv3");
        ui_hr(sys);

        ui_wprintf(L"\n");
        ui_wprintf(L"    [1] Fase 1 · Auditoría Read-Only + Reporte (no modifica nada)\n");
        ui_wprintf(L"    [2] Fase 2 · Simulación --dry-run (no modifica nada)\n");
        ui_wprintf(L"    [3] Fase 3 · Aplicar Endurecimiento Perfil Básico (Cero fricción)\n");
        ui_wprintf(L"    [4] Fase 3 · Aplicar Endurecimiento Perfil Intermedio (Zero Trust)\n");
        ui_wprintf(L"    [5] Fase 4 · Validación Purple Team & Baseline Drift (--verificar)\n");
        ui_wprintf(L"    [6] Exportar script autónomo aplicar_vigia_<perfil>.bat\n");
        ui_wprintf(L"    [0] Salir\n\n");
        ui_wprintf(L"  Selecciona una opción [0-6]: ");

        int choice = read_menu_choice();
        if (choice == 0) break;

        if (choice == 1) {
            AuditState st;
            ZeroMemory(&st, sizeof(st));
            run_audit(sys, &opt, &st, true);
        } else if (choice == 2) {
            opt.profile = PROFILE_INTERMEDIATE;
            run_dry_run(sys, &opt);
        } else if (choice == 3 || choice == 4) {
            if (!sys->is_admin) {
                ui_log(NULL, LOG_RIESGO, L"Aplicar cambios requiere ejecutar vigia-windows.exe como Administrador.");
            } else {
                opt.profile = (choice == 4) ? PROFILE_INTERMEDIATE : PROFILE_BASIC;
                print_profile_summary(opt.profile, sys);
                if (ui_confirm_prompt(L"¿Ver tabla detallada clave por clave (--dry-run) antes de continuar?")) {
                    run_dry_run(sys, &opt);
                }
                interactive_choose_dns(&opt);
                if (opt.profile == PROFILE_INTERMEDIATE) {
                    opt.opt_spooler = ui_confirm_prompt(L"¿Deshabilitar también Cola de Impresión (Spooler)? (Desactiva impresoras y Print to PDF)");
                    if (!sys->is_home) {
                        opt.opt_srp_appdata = ui_confirm_prompt(L"¿Bloquear ejecución en %%AppData%%/%%LocalAppData%% por SRP? (Puede afectar Chrome/Discord/VS Code)");
                    }
                    opt.opt_ps_transcript = ui_confirm_prompt(L"¿Activar transcripción PowerShell en C:\\PSTranscripts?");
                }
                if (opt.yes_confirm || ui_confirm_prompt(L"¿Crear respaldo granular y aplicar endurecimiento ahora?")) {
                    wchar_t bdir[MAX_PATH] = {0};
                    if (create_backup_and_revert(sys, &opt, bdir, MAX_PATH) == 0) {
                        apply_hardening(sys, &opt);
                    }
                }
            }
        } else if (choice == 5) {
            ui_wprintf(L"  Perfil a validar (1=Básico [default], 2=Intermedio): ");
            int vp = read_menu_choice();
            opt.profile = (vp == 2) ? PROFILE_INTERMEDIATE : PROFILE_BASIC;
            run_verification(sys, &opt);
        } else if (choice == 6) {
            ui_wprintf(L"  Perfil para exportar script (1=Básico, 2=Intermedio): ");
            int p = read_menu_choice();
            opt.profile = (p == 2) ? PROFILE_INTERMEDIATE : PROFILE_BASIC;
            export_apply_bat(sys, &opt,
                             opt.profile >= PROFILE_INTERMEDIATE
                             ? L"aplicar_vigia_intermedio.bat"
                             : L"aplicar_vigia_basico.bat");
        } else {
            ui_log(NULL, LOG_AVISO, L"Opción no válida.");
        }

        ui_wprintf(L"\n  Presiona ENTER para volver al menú...");
        wchar_t dummy[8];
        fgetws(dummy, 7, stdin);
    }
}

int main(void) {
    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return 1;

    RunOptions opt;
    if (parse_cli_args(argc, argv, &opt) != 0) {
        SystemInfo tmp;
        ZeroMemory(&tmp, sizeof(tmp));
        ui_init(&tmp, &opt);
        ui_log(NULL, LOG_RIESGO, L"Argumentos inválidos. Usa --help para ver las opciones.");
        LocalFree(argv);
        return 1;
    }

    SystemInfo sys;
    detect_system_info(&sys);
    ui_init(&sys, &opt);

    int rc = 0;
    switch (opt.mode) {
        case MODE_VERSION:
            ui_wprintf(L"vigia-windows v%ls (GPLv3) · %ls (%ls)\n",
                       VIGIA_VERSION, VIGIA_AUTHOR, VIGIA_REPO);
            break;
        case MODE_HELP:
            print_help(&sys);
            break;
        case MODE_INTERACTIVE:
            run_interactive(&sys, &opt);
            break;
        case MODE_REPORT: {
            AuditState st;
            ZeroMemory(&st, sizeof(st));
            rc = run_audit(&sys, &opt, &st, true);
            break;
        }
        case MODE_DRY_RUN:
            rc = run_dry_run(&sys, &opt);
            break;
        case MODE_APPLY: {
            if (!sys.is_admin) {
                ui_print_banner(&sys, L"Fase 2 y 3 · Endurecimiento");
                ui_log(NULL, LOG_RIESGO, L"Permisos insuficientes: ejecuta como Administrador para aplicar cambios.");
                rc = 1;
                break;
            }
            wchar_t bdir[MAX_PATH] = {0};
            rc = create_backup_and_revert(&sys, &opt, bdir, MAX_PATH);
            if (rc == 0) rc = apply_hardening(&sys, &opt);
            break;
        }
        case MODE_VERIFY:
            rc = run_verification(&sys, &opt);
            break;
        case MODE_EXPORT_BAT:
            rc = export_apply_bat(&sys, &opt,
                                  opt.profile >= PROFILE_INTERMEDIATE
                                  ? L"aplicar_vigia_intermedio.bat"
                                  : L"aplicar_vigia_basico.bat");
            break;
    }

    LocalFree(argv);
    return rc;
}
#endif
