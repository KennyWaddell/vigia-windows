#include "vigia.h"

int export_apply_bat(const SystemInfo *sys, const RunOptions *opt, const wchar_t *filepath) {
    FILE *f = _wfopen(filepath, L"wb");
    if (!f) {
        ui_log(NULL, LOG_RIESGO, L"No se pudo crear %ls.", filepath);
        return 1;
    }

    const wchar_t *reg64 = sys->is_64bit ? L" /reg:64" : L"";
    char u8[1024];

    fprintf(f, "@echo off\r\n");
    fprintf(f, "chcp 65001 > nul\r\n");
    fprintf(f, "setlocal EnableExtensions\r\n");
    fprintf(f, "REM Generado por Vigia Windows v%s (%s)\r\n",
            VIGIA_VERSION_A,
            opt->profile >= PROFILE_INTERMEDIATE ? "Perfil Intermedio Zero Trust" : "Perfil Basico");
    fprintf(f, "reg query \"HKU\\S-1-5-19\" > nul 2>&1 || fltmc > nul 2>&1\r\n");
    fprintf(f, "if %%errorlevel%% neq 0 (\r\n");
    fprintf(f, "  echo [ERROR] Ejecuta este script como Administrador.\r\n");
    fprintf(f, "  pause\r\n");
    fprintf(f, "  exit /b 1\r\n");
    fprintf(f, ")\r\n\r\n");

    size_t count = 0;
    const RegChangeSpec *specs = vigia_get_reg_specs(&count);
    for (size_t i = 0; i < count; i++) {
        if (!vigia_spec_applies(&specs[i], sys, opt)) continue;
        wchar_t line[768];
        wide_to_utf8(specs[i].desc, u8, sizeof(u8));
        fprintf(f, "REM [M%d] %s\r\n", specs[i].module_id, u8);
        if (specs[i].val_type == RTYPE_DWORD) {
            _snwprintf(line, 767,
                       L"reg add \"%ls\\%ls\" /v \"%ls\" /t REG_DWORD /d %lu /f%ls > nul\r\n",
                       reg_hive_str(specs[i].hive), specs[i].subkey, specs[i].value_name,
                       specs[i].dword_val, reg64);
        } else {
            _snwprintf(line, 767,
                       L"reg add \"%ls\\%ls\" /v \"%ls\" /t REG_SZ /d \"%ls\" /f%ls > nul\r\n",
                       reg_hive_str(specs[i].hive), specs[i].subkey, specs[i].value_name,
                       specs[i].str_val ? specs[i].str_val : L"", reg64);
        }
        wide_to_utf8(line, u8, sizeof(u8));
        fputs(u8, f);
    }

    if (opt->profile >= PROFILE_INTERMEDIATE) {
        static const wchar_t *vers[] = { L"12.0", L"14.0", L"15.0" };
        static const wchar_t *apps[] = { L"word", L"excel", L"powerpoint" };
        static const wchar_t *fb_vals[] = { L"DocmFiles", L"DotmFiles", L"XlsmFiles", L"XltmFiles", L"PptmFiles" };
        static const wchar_t *fb_apps[] = { L"word", L"word", L"excel", L"excel", L"powerpoint" };
        for (int v = 0; v < 3; v++) {
            if (!vigia_is_office_installed(vers[v])) continue;
            fprintf(f, "\r\nREM [M3] Office legado (%s) detectado\r\n", v == 0 ? "2007" : (v == 1 ? "2010" : "2013"));
            for (int a = 0; a < 3; a++) {
                wchar_t line[512];
                _snwprintf(line, 511,
                           L"reg add \"HKCU\\Software\\Policies\\Microsoft\\Office\\%ls\\%ls\\security\" /v \"vbawarnings\" /t REG_DWORD /d 3 /f%ls > nul\r\n",
                           vers[v], apps[a], reg64);
                wide_to_utf8(line, u8, sizeof(u8));
                fputs(u8, f);
                if (v == 2) {
                    _snwprintf(line, 511,
                               L"reg add \"HKCU\\Software\\Policies\\Microsoft\\Office\\15.0\\%ls\\security\" /v \"blockcontentexecutionfrominternet\" /t REG_DWORD /d 1 /f%ls > nul\r\n",
                               apps[a], reg64);
                    wide_to_utf8(line, u8, sizeof(u8));
                    fputs(u8, f);
                }
            }
            if (v >= 1) {
                for (int k = 0; k < 5; k++) {
                    wchar_t line[512];
                    _snwprintf(line, 511,
                               L"reg add \"HKCU\\Software\\Policies\\Microsoft\\Office\\%ls\\%ls\\security\\fileblock\" /v \"%ls\" /t REG_DWORD /d 2 /f%ls > nul\r\n",
                               vers[v], fb_apps[k], fb_vals[k], reg64);
                    wide_to_utf8(line, u8, sizeof(u8));
                    fputs(u8, f);
                }
            }
        }
    }

    fprintf(f, "\r\nREM [M1] NetBIOS sobre TCP/IP\r\n");
    fprintf(f, "for /f \"tokens=*\" %%%%K in ('reg query \"HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\" /k /f \"Tcpip_\" 2^>nul ^| findstr /i \"Tcpip_\"') do (\r\n");
    fprintf(f, "  reg add \"%%%%K\" /v \"NetbiosOptions\" /t REG_DWORD /d 2 /f%s > nul\r\n", sys->is_64bit ? " /reg:64" : "");
    fprintf(f, ")\r\n\r\n");

    fprintf(f, "REM [M1] Windows Firewall + Logs\r\n");
    fprintf(f, "netsh advfirewall set allprofiles state on > nul\r\n");
    fprintf(f, "netsh advfirewall set allprofiles logging droppedconnections enable > nul\r\n");

    if (opt->profile >= PROFILE_INTERMEDIATE) {
        fprintf(f, "\r\nREM [M1] Micro-segmentacion outbound LOLBins\r\n");
        fprintf(f, "for %%%%B in (mshta.exe wscript.exe cscript.exe regsvr32.exe hh.exe certutil.exe) do (\r\n");
        fprintf(f, "  netsh advfirewall firewall add rule name=\"VigiaWindows_Block_%%%%B_64\" dir=out action=block program=\"%%SystemRoot%%\\System32\\%%%%B\" enable=yes profile=any > nul\r\n");
        fprintf(f, "  if exist \"%%SystemRoot%%\\SysWOW64\\%%%%B\" netsh advfirewall firewall add rule name=\"VigiaWindows_Block_%%%%B_32\" dir=out action=block program=\"%%SystemRoot%%\\SysWOW64\\%%%%B\" enable=yes profile=any > nul\r\n");
        fprintf(f, ")\r\n");
    }

    fprintf(f, "\r\nREM [M4] DEP OptOut\r\n");
    fprintf(f, "bcdedit /set {current} nx OptOut > nul\r\n");

    fprintf(f, "\r\nREM [M5] Servicios de red innecesarios\r\n");
    size_t svc_cnt = 0;
    const ServiceSpec *svcs = vigia_get_service_specs(&svc_cnt);
    for (size_t i = 0; i < svc_cnt; i++) {
        if (opt->profile < svcs[i].min_profile) continue;
        if (svcs[i].optional_spooler && !opt->opt_spooler) continue;
        wide_to_utf8(svcs[i].name, u8, sizeof(u8));
        fprintf(f, "sc stop %s > nul 2>&1 & sc config %s start= disabled > nul 2>&1\r\n", u8, u8);
    }

    fprintf(f, "\r\nREM [M6] Auditoria (GUIDs universales) y logs de 64 MB\r\n");
    fprintf(f, "for %%%%G in ({0CCE9210-69AE-11D9-BED3-505054503030} {0CCE9215-69AE-11D9-BED3-505054503030} {0CCE9216-69AE-11D9-BED3-505054503030} {0CCE922B-69AE-11D9-BED3-505054503030} {0CCE922F-69AE-11D9-BED3-505054503030} {0CCE9245-69AE-11D9-BED3-505054503030}) do (\r\n");
    fprintf(f, "  auditpol /set /subcategory:\"%%%%G\" /success:enable /failure:enable > nul\r\n");
    fprintf(f, ")\r\n");
    fprintf(f, "wevtutil sl Security /ms:67108864 > nul\r\n");
    fprintf(f, "wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:67108864 > nul\r\n");
    fprintf(f, "echo [OK] Endurecimiento exportado aplicado con exito.\r\n");
    fprintf(f, "pause\r\n");

    fclose(f);
    ui_log(NULL, LOG_OK, L"Script autónomo generado en %ls", filepath);
    return 0;
}
