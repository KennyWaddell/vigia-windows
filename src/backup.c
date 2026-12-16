#include "vigia.h"

static void format_reg_current(const RegChangeSpec *sp, wchar_t *buf, size_t cch) {
    if (sp->val_type == RTYPE_DWORD) {
        DWORD cur = 0;
        if (reg_read_dword(sp->hive, sp->subkey, sp->value_name, &cur)) {
            _snwprintf(buf, cch - 1, L"%lu (0x%lX)", cur, cur);
        } else {
            wcsncpy(buf, L"<no existe>", cch - 1);
        }
    } else {
        wchar_t cur[128] = {0};
        if (reg_read_sz(sp->hive, sp->subkey, sp->value_name, cur, 128)) {
            _snwprintf(buf, cch - 1, L"\"%ls\"", cur);
        } else {
            wcsncpy(buf, L"<no existe>", cch - 1);
        }
    }
    buf[cch - 1] = L'\0';
}

static void format_reg_proposed(const RegChangeSpec *sp, wchar_t *buf, size_t cch) {
    if (sp->val_type == RTYPE_DWORD) {
        _snwprintf(buf, cch - 1, L"%lu (0x%lX)", sp->dword_val, sp->dword_val);
    } else {
        _snwprintf(buf, cch - 1, L"\"%ls\"", sp->str_val ? sp->str_val : L"");
    }
    buf[cch - 1] = L'\0';
}

static const wchar_t *start_type_to_sc(DWORD start_type, bool delayed) {
    if (start_type == SERVICE_AUTO_START) return delayed ? L"delayed-auto" : L"auto";
    if (start_type == SERVICE_DEMAND_START) return L"demand";
    if (start_type == SERVICE_DISABLED) return L"disabled";
    if (start_type == SERVICE_SYSTEM_START) return L"system";
    if (start_type == SERVICE_BOOT_START) return L"boot";
    return L"demand";
}

static bool query_svc_state(const wchar_t *name, DWORD *out_start, bool *out_delayed, bool *out_running) {
    SC_HANDLE hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hScm) return false;
    SC_HANDLE hSvc = OpenServiceW(hScm, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    if (!hSvc) {
        CloseServiceHandle(hScm);
        return false;
    }

    bool ok = false;
    DWORD need = 0;
    QueryServiceConfigW(hSvc, NULL, 0, &need);
    if (need > 0) {
        LPQUERY_SERVICE_CONFIGW cfg = (LPQUERY_SERVICE_CONFIGW)malloc(need);
        if (cfg && QueryServiceConfigW(hSvc, cfg, need, &need)) {
            *out_start = cfg->dwStartType;
            ok = true;
        }
        free(cfg);
    }

    *out_delayed = false;
    if (ok && *out_start == SERVICE_AUTO_START) {
        SERVICE_DELAYED_AUTO_START_INFO dai;
        DWORD dneed = 0;
        if (QueryServiceConfig2W(hSvc, SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                                 (LPBYTE)&dai, sizeof(dai), &dneed)) {
            *out_delayed = (dai.fDelayedAutostart != FALSE);
        }
    }

    SERVICE_STATUS_PROCESS ssp;
    DWORD sneed = 0;
    *out_running = false;
    if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &sneed)) {
        *out_running = (ssp.dwCurrentState == SERVICE_RUNNING);
    }

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return ok;
}

int run_dry_run(const SystemInfo *sys, const RunOptions *opt) {
    ui_print_banner(sys, opt->profile >= PROFILE_INTERMEDIATE
                    ? L"Fase 2 · Simulación (--dry-run) · Perfil Intermedio"
                    : L"Fase 2 · Simulación (--dry-run) · Perfil Básico");
    ui_log(NULL, LOG_INFO, L"Modo simulación activo: no se escribirá nada en el sistema.");
    ui_hr(sys);

    size_t count = 0;
    const RegChangeSpec *specs = vigia_get_reg_specs(&count);
    int pending = 0;

    ui_wprintf(L"\n  %-14ls %-44ls %-18ls -> %-18ls\n",
               L"[Módulo]", L"Clave / Valor", L"Actual", L"Propuesto");
    ui_hr(sys);

    for (size_t i = 0; i < count; i++) {
        if (!vigia_spec_applies(&specs[i], sys, opt)) continue;
        wchar_t cur[128], prop[128], keyval[128], mod_col[24];
        format_reg_current(&specs[i], cur, 128);
        format_reg_proposed(&specs[i], prop, 128);
        _snwprintf(mod_col, 23, L"[M%d %ls]", specs[i].module_id, specs[i].module_name);

        const wchar_t *vname = specs[i].value_name;
        if (wcscmp(vname, L"blockcontentexecutionfrominternet") == 0) {
            vname = L"blockFromInternet";
        }
        if (wcsstr(specs[i].subkey, L"Office\\16.0\\word")) {
            _snwprintf(keyval, 127, L"HKCU\\word\\%ls", vname);
        } else if (wcsstr(specs[i].subkey, L"Office\\16.0\\excel")) {
            _snwprintf(keyval, 127, L"HKCU\\excel\\%ls", vname);
        } else if (wcsstr(specs[i].subkey, L"Office\\16.0\\powerpoint")) {
            _snwprintf(keyval, 127, L"HKCU\\ppt\\%ls", vname);
        } else {
            _snwprintf(keyval, 127, L"%ls\\%ls", reg_hive_str(specs[i].hive), vname);
        }

        bool same = (wcscmp(cur, prop) == 0);
        if (!same) pending++;
        ui_wprintf(L"  %-14ls %-44.44ls %-18.18ls -> %-18.18ls %ls\n",
                   mod_col, keyval, cur, prop, same ? L"(sin cambio)" : L"*");
    }

    ui_wprintf(L"\n");
    ui_log(NULL, LOG_INFO, L"[M1] NetBIOS sobre TCP/IP: se fijaría NetbiosOptions = 2 en subclaves Tcpip_*.");
    ui_log(NULL, LOG_INFO, L"[M1] Firewall: allprofiles state on + droppedconnections enable.");
    if (opt->profile >= PROFILE_INTERMEDIATE) {
        ui_log(NULL, LOG_INFO, L"[M1] Firewall Outbound LOLBins: bloqueo para mshta, wscript, cscript, regsvr32, hh, certutil.");
    }
    if (opt->dns_provider != DNS_NONE) {
        const DnsProfileInfo *d = vigia_get_dns_info(opt->dns_provider);
        ui_log(NULL, LOG_INFO, L"[M1] DNS propuesto: %ls (%ls)%ls.",
               d->name, d->ipv4_1, sys->is_win11 ? L" + DoH nativo Win11" : L"");
    }
    if (opt->profile >= PROFILE_INTERMEDIATE && !sys->is_home) {
        ui_log(NULL, LOG_INFO, L"[M3] SRP temporal: C:\\Windows\\Temp\\*, %%Temp%%\\*, C:\\Windows\\Tasks\\*%ls.",
               opt->opt_srp_appdata ? L" + AppData/LocalAppData" : L"");
    }
    if (opt->profile >= PROFILE_INTERMEDIATE &&
        (vigia_is_office_installed(L"12.0") || vigia_is_office_installed(L"14.0") || vigia_is_office_installed(L"15.0"))) {
        ui_log(NULL, LOG_INFO, L"[M3] Office legado (2007/2010/2013) detectado: se aplicará vbawarnings=3 y FileBlock.");
    }
    ui_log(NULL, LOG_INFO, L"[M4] DEP: bcdedit /set {current} nx OptOut.");

    size_t svc_cnt = 0;
    const ServiceSpec *svcs = vigia_get_service_specs(&svc_cnt);
    for (size_t i = 0; i < svc_cnt; i++) {
        if (opt->profile < svcs[i].min_profile) continue;
        if (svcs[i].optional_spooler && !opt->opt_spooler) continue;
        DWORD st_cur = 0;
        bool del = false, run = false;
        if (query_svc_state(svcs[i].name, &st_cur, &del, &run)) {
            ui_wprintf(L"  [M5 Servicio] %-22ls Actual: %-12ls -> Propuesto: disabled\n",
                       svcs[i].name, start_type_to_sc(st_cur, del));
        }
    }

    ui_log(NULL, LOG_INFO, L"[M6] auditpol (6 subcategorías por GUID) + Security/PS logs a 64 MB.");
    ui_hr(sys);
    ui_wprintf(L"  Total de claves de Registro con cambios pendientes: %d\n\n", pending);
    return 0;
}

static void fputs_utf8(FILE *f, const wchar_t *wstr) {
    if (!f || !wstr) return;
    char buf[2048];
    wide_to_utf8(wstr, buf, sizeof(buf));
    fputs(buf, f);
}

static void parse_bcdedit_nx(char *out_nx, size_t cap) {
    strncpy(out_nx, "OptIn", cap - 1);
    out_nx[cap - 1] = '\0';

    char buf[4096] = {0};
    DWORD ec = 1;
    if (!run_cmd_capture(L"bcdedit /enum {current}", buf, sizeof(buf), &ec) || ec != 0) return;

    char *line = strtok(buf, "\r\n");
    while (line) {
        while (*line == ' ' || *line == '\t') line++;
        if (strncmp(line, "nx", 2) == 0 && (line[2] == ' ' || line[2] == '\t')) {
            char *val = line + 2;
            while (*val == ' ' || *val == '\t') val++;
            char *end = val;
            while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n') end++;
            *end = '\0';
            if (*val) {
                strncpy(out_nx, val, cap - 1);
                out_nx[cap - 1] = '\0';
            }
            break;
        }
        line = strtok(NULL, "\r\n");
    }
}

static unsigned long long query_wevtutil_maxsize(const wchar_t *channel) {
    wchar_t cmd[256];
    _snwprintf(cmd, 255, L"wevtutil gl \"%ls\"", channel);
    char buf[2048] = {0};
    DWORD ec = 1;
    if (!run_cmd_capture(cmd, buf, sizeof(buf), &ec) || ec != 0) return 20971520ULL;
    const char *p = strstr(buf, "maxSize:");
    if (!p) return 20971520ULL;
    return _strtoui64(p + 8, NULL, 10);
}

static void emit_dns_restore_cmds(FILE *rev, const wchar_t *proto, const wchar_t *iface_name, const wchar_t *dns_list) {
    if (!dns_list || dns_list[0] == L'\0') {
        wchar_t line[512];
        _snwprintf(line, 511, L"netsh interface %ls set dnsservers name=\"%ls\" source=dhcp > nul 2>&1\r\n",
                   proto, iface_name);
        fputs_utf8(rev, line);
        return;
    }
    wchar_t copy[256];
    wcsncpy(copy, dns_list, 255);
    copy[255] = L'\0';
    int idx = 1;
    wchar_t *ctx = NULL;
    for (wchar_t *tok = wcstok(copy, L", ;", &ctx); tok; tok = wcstok(NULL, L", ;", &ctx)) {
        if (!*tok) continue;
        wchar_t line[512];
        if (idx == 1) {
            _snwprintf(line, 511, L"netsh interface %ls set dnsservers name=\"%ls\" static %ls primary > nul 2>&1\r\n",
                       proto, iface_name, tok);
        } else {
            _snwprintf(line, 511, L"netsh interface %ls add dnsservers name=\"%ls\" %ls index=%d > nul 2>&1\r\n",
                       proto, iface_name, tok, idx);
        }
        fputs_utf8(rev, line);
        idx++;
    }
}

static bool contains_icase(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle) return false;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t j = 0;
        while (j < nlen && p[j]) {
            unsigned char c1 = (unsigned char)p[j];
            unsigned char c2 = (unsigned char)needle[j];
            if (c1 >= 'A' && c1 <= 'Z') c1 = (unsigned char)(c1 + 32);
            if (c2 >= 'A' && c2 <= 'Z') c2 = (unsigned char)(c2 + 32);
            if (c1 != c2) break;
            j++;
        }
        if (j == nlen) return true;
    }
    return false;
}

static void backup_defender_asr_rules(FILE *rev, const SystemInfo *sys, const RunOptions *opt) {
    if (opt->profile < PROFILE_INTERMEDIATE || sys->build_number < 16299 || !sys->defender_active) return;

    static const char *asr_ids[] = {
        "BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550",
        "D4F940AB-401B-4EFC-AADC-AD5F3C50688A",
        "3B576869-A4EC-4529-8536-B80A7769E899",
        "75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84",
        "D3E037E1-3EB8-44C8-A917-57927947596D",
        "5BEB7EFE-FD9A-4556-801D-275E5FFC04CC",
        "92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B",
        "9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"
    };

    char existing[4096] = {0};
    DWORD ec = 1;
    run_cmd_capture(
        L"powershell -NoProfile -ExecutionPolicy Bypass -Command \"(Get-MpPreference).AttackSurfaceReductionRules_Ids -join ','\"",
        existing, sizeof(existing), &ec);

    for (size_t i = 0; i < sizeof(asr_ids) / sizeof(asr_ids[0]); i++) {
        if (ec == 0 && contains_icase(existing, asr_ids[i])) continue;
        fprintf(rev,
                "powershell -NoProfile -ExecutionPolicy Bypass -Command \"Remove-MpPreference -AttackSurfaceReductionRules_Ids %s\" > nul 2>&1\r\n",
                asr_ids[i]);
    }
}

static void emit_exact_reg_revert(FILE *rev, RegHive hive, const wchar_t *subkey, const wchar_t *val_name,
                                  RegValType expected_type, bool delete_subkey, const wchar_t *reg64) {
    wchar_t line[1024];
    DWORD actual_type = 0;
    if (!reg_value_exists(hive, subkey, val_name, &actual_type)) {
        if (delete_subkey && !reg_key_exists(hive, subkey)) {
            _snwprintf(line, 1023, L"reg delete \"%ls\\%ls\" /f%ls > nul 2>&1\r\n",
                       reg_hive_str(hive), subkey, reg64);
        } else {
            _snwprintf(line, 1023, L"reg delete \"%ls\\%ls\" /v \"%ls\" /f%ls > nul 2>&1\r\n",
                       reg_hive_str(hive), subkey, val_name, reg64);
        }
        fputs_utf8(rev, line);
        return;
    }

    if (actual_type == REG_DWORD || expected_type == RTYPE_DWORD) {
        DWORD old_dw = 0;
        if (reg_read_dword(hive, subkey, val_name, &old_dw)) {
            _snwprintf(line, 1023,
                       L"reg add \"%ls\\%ls\" /v \"%ls\" /t REG_DWORD /d %lu /f%ls > nul 2>&1\r\n",
                       reg_hive_str(hive), subkey, val_name, old_dw, reg64);
            fputs_utf8(rev, line);
            return;
        }
    }

    wchar_t old_sz[256] = {0};
    if (reg_read_sz(hive, subkey, val_name, old_sz, 256)) {
        _snwprintf(line, 1023,
                   L"reg add \"%ls\\%ls\" /v \"%ls\" /t REG_SZ /d \"%ls\" /f%ls > nul 2>&1\r\n",
                   reg_hive_str(hive), subkey, val_name, old_sz, reg64);
        fputs_utf8(rev, line);
    }
}

int create_backup_and_revert(const SystemInfo *sys, const RunOptions *opt, wchar_t *out_dir, size_t out_cch) {
    SYSTEMTIME lt;
    GetLocalTime(&lt);
    const wchar_t *prof_tag = (opt->profile >= PROFILE_INTERMEDIATE) ? L"intermedio" : L"basico";
    wchar_t dir[MAX_PATH];
    _snwprintf(dir, MAX_PATH - 1, L"backup_vigia_%ls_%04d%02d%02d_%02d%02d%02d",
               prof_tag, lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute, lt.wSecond);
    dir[MAX_PATH - 1] = L'\0';

    if (!CreateDirectoryW(dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        ui_log(NULL, LOG_RIESGO, L"No se pudo crear la carpeta de respaldo %ls.", dir);
        return 1;
    }
    if (out_dir && out_cch > 0) {
        wcsncpy(out_dir, dir, out_cch - 1);
        out_dir[out_cch - 1] = L'\0';
    }

    ui_log(NULL, LOG_INFO, L"Creando respaldo granular en %ls\\ ...", dir);

    wchar_t rev_path[MAX_PATH];
    _snwprintf(rev_path, MAX_PATH - 1, L"%ls\\revertir_vigia.bat", dir);
    FILE *rev = _wfopen(rev_path, L"wb");
    if (!rev) {
        ui_log(NULL, LOG_RIESGO, L"No se pudo generar %ls.", rev_path);
        return 1;
    }

    fprintf(rev, "@echo off\r\n");
    fprintf(rev, "chcp 65001 > nul\r\n");
    fprintf(rev, "setlocal EnableExtensions\r\n");
    fprintf(rev, "reg query \"HKU\\S-1-5-19\" > nul 2>&1 || fltmc > nul 2>&1\r\n");
    fprintf(rev, "if %%errorlevel%% neq 0 (\r\n");
    fprintf(rev, "  echo [ERROR] Ejecuta revertir_vigia.bat como Administrador.\r\n");
    fprintf(rev, "  pause\r\n");
    fprintf(rev, "  exit /b 1\r\n");
    fprintf(rev, ")\r\n");
    fprintf(rev, "cd /d \"%%~dp0\"\r\n");
    fprintf(rev, "echo === Revirtiendo cambios de Vigia Windows ===\r\n");

    const wchar_t *reg64 = sys->is_64bit ? L" /reg:64" : L"";

    /* 1. Respaldo granular de Registro: exportar .reg como archivo y restaurar valores quirúrgicamente */
    size_t count = 0;
    const RegChangeSpec *specs = vigia_get_reg_specs(&count);
    const wchar_t *exported_keys[128];
    RegHive exported_hives[128];
    int exp_count = 0;
    int reg_idx = 1;

    for (size_t i = 0; i < count; i++) {
        if (!vigia_spec_applies(&specs[i], sys, opt)) continue;

        bool already_exp = false;
        for (int k = 0; k < exp_count; k++) {
            if (exported_hives[k] == specs[i].hive && wcscmp(exported_keys[k], specs[i].subkey) == 0) {
                already_exp = true;
                break;
            }
        }

        if (!already_exp && reg_key_exists(specs[i].hive, specs[i].subkey)) {
            if (exp_count < 128) {
                exported_hives[exp_count] = specs[i].hive;
                exported_keys[exp_count] = specs[i].subkey;
                exp_count++;
            }
            wchar_t reg_file[64], cmd[768];
            _snwprintf(reg_file, 63, L"reg_%02d.reg", reg_idx++);
            _snwprintf(cmd, 767, L"reg export \"%ls\\%ls\" \"%ls\\%ls\" /y%ls",
                       reg_hive_str(specs[i].hive), specs[i].subkey, dir, reg_file, reg64);
            DWORD ec = 1;
            run_cmd_silent(cmd, &ec);
        }

        emit_exact_reg_revert(rev, specs[i].hive, specs[i].subkey, specs[i].value_name,
                              specs[i].val_type, specs[i].delete_subkey_on_revert, reg64);
    }

    /* Respaldo quirúrgico de Office legado (12.0/14.0/15.0) si está instalado y aplica Intermedio */
    if (opt->profile >= PROFILE_INTERMEDIATE) {
        static const wchar_t *vers[] = { L"12.0", L"14.0", L"15.0" };
        static const wchar_t *apps[] = { L"word", L"excel", L"powerpoint" };
        static const wchar_t *fb_vals[] = { L"DocmFiles", L"DotmFiles", L"XlsmFiles", L"XltmFiles", L"PptmFiles" };
        static const wchar_t *fb_apps[] = { L"word", L"word", L"excel", L"excel", L"powerpoint" };
        for (int v = 0; v < 3; v++) {
            if (!vigia_is_office_installed(vers[v])) continue;
            for (int a = 0; a < 3; a++) {
                wchar_t sk[160];
                _snwprintf(sk, 159, L"Software\\Policies\\Microsoft\\Office\\%ls\\%ls\\security", vers[v], apps[a]);
                emit_exact_reg_revert(rev, HIVE_HKCU, sk, L"vbawarnings", RTYPE_DWORD, false, reg64);
                if (v == 2) {
                    emit_exact_reg_revert(rev, HIVE_HKCU, sk, L"blockcontentexecutionfrominternet", RTYPE_DWORD, false, reg64);
                }
            }
            if (v >= 1) {
                for (int f = 0; f < 5; f++) {
                    wchar_t sk[180];
                    _snwprintf(sk, 179, L"Software\\Policies\\Microsoft\\Office\\%ls\\%ls\\security\\fileblock", vers[v], fb_apps[f]);
                    emit_exact_reg_revert(rev, HIVE_HKCU, sk, fb_vals[f], RTYPE_DWORD, false, reg64);
                }
            }
        }
    }

    /* Respaldo quirúrgico de NetBT\Parameters\Interfaces\Tcpip_* */
    DWORD ec = 0;
    wchar_t netbt_cmd[512];
    _snwprintf(netbt_cmd, 511,
               L"reg export \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\" \"%ls\\netbt_backup.reg\" /y%ls",
               dir, reg64);
    run_cmd_silent(netbt_cmd, &ec);
    HKEY hNetbt = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces",
                      0, KEY_READ | KEY_WOW64_64KEY, &hNetbt) == ERROR_SUCCESS) {
        wchar_t sub[256];
        DWORD idx = 0;
        while (1) {
            DWORD cch = 255;
            if (RegEnumKeyExW(hNetbt, idx++, sub, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            if (wcsncmp(sub, L"Tcpip_", 6) != 0) continue;
            wchar_t full[512];
            _snwprintf(full, 511, L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\%ls", sub);
            emit_exact_reg_revert(rev, HIVE_HKLM, full, L"NetbiosOptions", RTYPE_DWORD, false, reg64);
        }
        RegCloseKey(hNetbt);
    }

    /* Respaldo SRP previo si aplica */
    if (opt->profile >= PROFILE_INTERMEDIATE && !sys->is_home) {
        const wchar_t *srp_key = L"SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers";
        if (reg_key_exists(HIVE_HKLM, srp_key)) {
            wchar_t scmd[512];
            _snwprintf(scmd, 511, L"reg export \"HKLM\\%ls\" \"%ls\\srp_backup.reg\" /y%ls", srp_key, dir, reg64);
            if (run_cmd_silent(scmd, &ec) && ec == 0) {
                wchar_t line[256];
                _snwprintf(line, 255, L"if exist \"srp_backup.reg\" reg import \"srp_backup.reg\"%ls > nul\r\n", reg64);
                fputs_utf8(rev, line);
            }
        }
        /* Borrar siempre las rutas determinísticas creadas por Vigía si no existían */
        for (int g = 1; g <= 5; g++) {
            wchar_t line[512];
            _snwprintf(line, 511,
                       L"reg delete \"HKLM\\%ls\\0\\Paths\\{9A1B2C30-%04d-4000-8000-0000000000%02d}\" /f%ls > nul 2>&1\r\n",
                       srp_key, g, g, reg64);
            fputs_utf8(rev, line);
        }
        if (!reg_key_exists(HIVE_HKLM, srp_key)) {
            wchar_t line[512];
            _snwprintf(line, 511, L"reg delete \"HKLM\\%ls\" /f%ls > nul 2>&1\r\n", srp_key, reg64);
            fputs_utf8(rev, line);
        }
    }

    /* 2. Respaldo de Windows Firewall completo + limpieza de reglas Vigía */
    wchar_t fw_cmd[512];
    _snwprintf(fw_cmd, 511, L"netsh advfirewall export \"%ls\\firewall_backup.wfw\"", dir);
    if (run_cmd_silent(fw_cmd, &ec) && ec == 0) {
        fprintf(rev, "if exist \"firewall_backup.wfw\" netsh advfirewall import \"firewall_backup.wfw\" > nul\r\n");
    }
    fprintf(rev, "for %%%%B in (mshta.exe wscript.exe cscript.exe regsvr32.exe hh.exe certutil.exe) do (\r\n");
    fprintf(rev, "  netsh advfirewall firewall delete rule name=\"VigiaWindows_Block_%%%%B_64\" > nul 2>&1\r\n");
    fprintf(rev, "  netsh advfirewall firewall delete rule name=\"VigiaWindows_Block_%%%%B_32\" > nul 2>&1\r\n");
    fprintf(rev, ")\r\n");

    /* 3. Snapshot de DNS y DoH por interfaz */
    if (opt->dns_provider != DNS_NONE) {
        for (int i = 0; i < sys->iface_count; i++) {
            const NetIfaceInfo *ni = &sys->ifaces[i];
            if (!ni->is_up) continue;
            emit_dns_restore_cmds(rev, L"ipv4", ni->friendly_name, ni->ipv4_dhcp ? L"" : ni->ipv4_dns);
            emit_dns_restore_cmds(rev, L"ipv6", ni->friendly_name, ni->ipv6_dns);
        }
        if (sys->is_win11) {
            const DnsProfileInfo *d = vigia_get_dns_info(opt->dns_provider);
            if (d->ipv4_1) {
                wchar_t line[256];
                _snwprintf(line, 255, L"netsh dns delete encryption server=%ls > nul 2>&1\r\n", d->ipv4_1);
                fputs_utf8(rev, line);
            }
            if (d->ipv4_2) {
                wchar_t line[256];
                _snwprintf(line, 255, L"netsh dns delete encryption server=%ls > nul 2>&1\r\n", d->ipv4_2);
                fputs_utf8(rev, line);
            }
            if (!reg_value_exists(HIVE_HKLM, L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                                  L"EnableAutoDoh", NULL)) {
                wchar_t line[256];
                _snwprintf(line, 255,
                           L"reg delete \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\" /v \"EnableAutoDoh\" /f%ls > nul 2>&1\r\n",
                           reg64);
                fputs_utf8(rev, line);
            }
        }
    }

    /* 4. Respaldo de auditpol y secedit */
    wchar_t ap_cmd[512], se_cmd[512];
    _snwprintf(ap_cmd, 511, L"auditpol /backup /file:\"%ls\\auditpol_backup.csv\"", dir);
    if (run_cmd_silent(ap_cmd, &ec) && ec == 0) {
        fprintf(rev, "if exist \"auditpol_backup.csv\" auditpol /restore /file:\"auditpol_backup.csv\" > nul\r\n");
    }
    _snwprintf(se_cmd, 511, L"secedit /export /cfg \"%ls\\secedit_backup.inf\" /quiet", dir);
    run_cmd_silent(se_cmd, &ec);

    /* 5. Snapshot de DEP (bcdedit) y tamaño de logs (wevtutil) */
    char orig_nx[32];
    parse_bcdedit_nx(orig_nx, sizeof(orig_nx));
    fprintf(rev, "bcdedit /set {current} nx %s > nul 2>&1\r\n", orig_nx);

    unsigned long long sec_sz = query_wevtutil_maxsize(L"Security");
    unsigned long long ps_sz  = query_wevtutil_maxsize(L"Microsoft-Windows-PowerShell/Operational");
    fprintf(rev, "wevtutil sl Security /ms:%llu > nul 2>&1\r\n", sec_sz);
    fprintf(rev, "wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:%llu > nul 2>&1\r\n", ps_sz);

    /* 6. Snapshot de Defender ASR y Servicios */
    backup_defender_asr_rules(rev, sys, opt);
    size_t svc_cnt = 0;
    const ServiceSpec *svcs = vigia_get_service_specs(&svc_cnt);
    for (size_t i = 0; i < svc_cnt; i++) {
        if (opt->profile < svcs[i].min_profile) continue;
        if (svcs[i].optional_spooler && !opt->opt_spooler) continue;
        DWORD st_cur = 0;
        bool del = false, run = false;
        if (query_svc_state(svcs[i].name, &st_cur, &del, &run)) {
            wchar_t line[256];
            _snwprintf(line, 255, L"sc config %ls start= %ls > nul 2>&1\r\n",
                       svcs[i].name, start_type_to_sc(st_cur, del));
            fputs_utf8(rev, line);
            if (run) {
                _snwprintf(line, 255, L"net start %ls > nul 2>&1\r\n", svcs[i].name);
                fputs_utf8(rev, line);
            }
        }
    }

    fprintf(rev, "ie4uinit.exe -show > nul 2>&1\r\n");
    fprintf(rev, "echo [OK] Reversion completada. Se recomienda reiniciar el equipo.\r\n");
    fprintf(rev, "pause\r\n");
    fclose(rev);

    ui_log(NULL, LOG_OK, L"Respaldo y script de reversión listos en %ls\\revertir_vigia.bat", dir);
    return 0;
}
