#include "vigia.h"

/* --- Tablas declarativas: Fuente única de verdad --- */

static const RegChangeSpec g_reg_specs[] = {
    /* Módulo 1: Red Local */
    { 1, L"Red", HIVE_HKLM,
      L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
      L"EnableMulticast", RTYPE_DWORD, 0, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Deshabilitar LLMNR (evita envenenamiento multicast en LAN)" },

    { 1, L"Red", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Wpad",
      L"DisableWpad", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Deshabilitar WPAD (evita secuestro de proxy automático)" },

    { 1, L"Red", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
      L"SMB1", RTYPE_DWORD, 0, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Deshabilitar protocolo legado SMBv1 en servidor" },

    { 1, L"Red", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters",
      L"RequireSecuritySignature", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Exigir firma SMB en cliente (mitiga SMB relay)" },

    /* Módulo 2: Identidad, UAC y Credenciales */
    { 2, L"Identidad", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
      L"EnableLUA", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Garantizar Control de Cuentas de Usuario (UAC) activo" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
      L"PromptOnSecureDesktop", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Mostrar avisos UAC en Escritorio Seguro" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
      L"ConsentPromptBehaviorAdmin", RTYPE_DWORD, 2, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"UAC Básico: solicitar confirmación siempre a administradores" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
      L"ConsentPromptBehaviorAdmin", RTYPE_DWORD, 1, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, true, false,
      L"UAC Intermedio: solicitar contraseña en Escritorio Seguro" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
      L"UseLogonCredential", RTYPE_DWORD, 0, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Desactivar WDigest (impide credenciales en texto plano en LSASS)" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
      L"RunAsPPL", RTYPE_DWORD, 1, NULL,
      PROFILE_INTERMEDIATE, 9600, false, false, false, false, false, false,
      L"Activar LSA Protection (RunAsPPL) contra volcado de LSASS" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
      L"LmCompatibilityLevel", RTYPE_DWORD, 5, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Restringir autenticación NTLM exclusivamente a NTLMv2" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
      L"RestrictAnonymous", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Restringir enumeración anónima de cuentas y recursos" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
      L"RestrictAnonymousSAM", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Restringir enumeración anónima de la base SAM" },

    { 2, L"Identidad", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
      L"CachedLogonsCount", RTYPE_SZ, 0, L"1",
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Reducir caché de inicios de sesión a 1" },

    /* Módulo 3: Control de Ejecución, USB y MotW */
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced",
      L"HideFileExt", RTYPE_DWORD, 0, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Mostrar extensiones de archivo (mitiga doble extensión .pdf.exe)" },

    { 3, L"Ejecución", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
      L"NoDriveTypeAutoRun", RTYPE_DWORD, 0xFF, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Bloquear AutoRun en todas las unidades" },

    { 3, L"Ejecución", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
      L"NoAutorun", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Deshabilitar ejecución automática AutoPlay" },

    { 3, L"Ejecución", HIVE_HKLM,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}",
      L"Deny_Execute", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, true,
      L"Bloquear ejecución directa desde USB / medios extraíbles" },

    { 3, L"Ejecución", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments",
      L"SaveZoneInformation", RTYPE_DWORD, 2, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Preservar Mark-of-the-Web (Zone.Identifier) en descargas" },

    { 3, L"Ejecución", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows Script Host\\Settings",
      L"Enabled", RTYPE_DWORD, 0, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Deshabilitar Windows Script Host (WSH: .vbs/.js/.wsf)" },

    /* Macros de Office 2016/2019/365 (16.0) */
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Policies\\Microsoft\\Office\\16.0\\word\\security",
      L"blockcontentexecutionfrominternet", RTYPE_DWORD, 1, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Bloquear macros de Word provenientes de Internet" },
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security",
      L"blockcontentexecutionfrominternet", RTYPE_DWORD, 1, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Bloquear macros de Excel provenientes de Internet" },
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Policies\\Microsoft\\Office\\16.0\\powerpoint\\security",
      L"blockcontentexecutionfrominternet", RTYPE_DWORD, 1, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Bloquear macros de PowerPoint provenientes de Internet" },
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock",
      L"DocmFiles", RTYPE_DWORD, 2, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Bloquear archivos DOCM (Word con macros) vía FileBlock" },
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Policies\\Microsoft\\Office\\16.0\\word\\security\\fileblock",
      L"DotmFiles", RTYPE_DWORD, 2, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Bloquear plantillas DOTM con macros vía FileBlock" },
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock",
      L"XlsmFiles", RTYPE_DWORD, 2, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Bloquear archivos XLSM (Excel con macros) vía FileBlock" },
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Policies\\Microsoft\\Office\\16.0\\excel\\security\\fileblock",
      L"XltmFiles", RTYPE_DWORD, 2, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Bloquear plantillas XLTM con macros vía FileBlock" },
    { 3, L"Ejecución", HIVE_HKCU,
      L"Software\\Policies\\Microsoft\\Office\\16.0\\powerpoint\\security\\fileblock",
      L"PptmFiles", RTYPE_DWORD, 2, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, false, false, false,
      L"Bloquear archivos PPTM (PowerPoint con macros) vía FileBlock" },

    /* Bloqueo IFEO exclusivo en ediciones Home */
    { 3, L"Ejecución", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\mshta.exe",
      L"Debugger", RTYPE_SZ, 0, L"systray.exe",
      PROFILE_INTERMEDIATE, 0, false, true, false, false, false, true,
      L"Bloquear mshta.exe por IFEO (edición Home)" },
    { 3, L"Ejecución", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\wscript.exe",
      L"Debugger", RTYPE_SZ, 0, L"systray.exe",
      PROFILE_INTERMEDIATE, 0, false, true, false, false, false, true,
      L"Bloquear wscript.exe por IFEO (edición Home)" },
    { 3, L"Ejecución", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\cscript.exe",
      L"Debugger", RTYPE_SZ, 0, L"systray.exe",
      PROFILE_INTERMEDIATE, 0, false, true, false, false, false, true,
      L"Bloquear cscript.exe por IFEO (edición Home)" },

    /* Módulo 4: Memoria y Exploits */
    { 4, L"Memoria", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel",
      L"DisableExceptionChainValidation", RTYPE_DWORD, 0, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Activar SEHOP (protección de cadena de excepciones)" },

    { 4, L"Memoria", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer",
      L"SmartScreenEnabled", RTYPE_SZ, 0, L"RequireAdmin",
      PROFILE_BASIC, 9600, false, false, false, false, false, false,
      L"SmartScreen en modo estricto (RequireAdmin)" },

    { 4, L"Memoria", HIVE_HKLM,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\System",
      L"EnableSmartScreen", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 10240, false, false, false, false, false, false,
      L"Habilitar política SmartScreen en Windows 10/11" },

    { 4, L"Memoria", HIVE_HKLM,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\System",
      L"ShellSmartScreenLevel", RTYPE_SZ, 0, L"Block",
      PROFILE_BASIC, 14393, false, false, false, false, false, false,
      L"SmartScreen en modo Block para aplicaciones no reconocidas" },

    { 4, L"Memoria", HIVE_HKLM,
      L"SYSTEM\\CurrentControlSet\\Control\\Remote Assistance",
      L"fAllowToGetHelp", RTYPE_DWORD, 0, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Deshabilitar Asistencia Remota de Windows" },

    /* Módulo 6: PowerShell y Auditoría Forense */
    { 6, L"Auditoría", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell",
      L"ExecutionPolicy", RTYPE_SZ, 0, L"RemoteSigned",
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Fijar ExecutionPolicy de PowerShell en RemoteSigned" },

    { 6, L"Auditoría", HIVE_HKLM,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",
      L"EnableScriptBlockLogging", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Activar Script Block Logging de PowerShell" },

    { 6, L"Auditoría", HIVE_HKLM,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging",
      L"EnableModuleLogging", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Activar Module Logging de PowerShell" },

    { 6, L"Auditoría", HIVE_HKLM,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription",
      L"EnableTranscripting", RTYPE_DWORD, 1, NULL,
      PROFILE_INTERMEDIATE, 0, false, false, false, true, false, false,
      L"Activar transcripción PowerShell (opción avanzada)" },

    { 6, L"Auditoría", HIVE_HKLM,
      L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription",
      L"OutputDirectory", RTYPE_SZ, 0, L"C:\\PSTranscripts",
      PROFILE_INTERMEDIATE, 0, false, false, false, true, false, false,
      L"Directorio de transcripciones PowerShell en C:\\PSTranscripts" },

    { 6, L"Auditoría", HIVE_HKLM,
      L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit",
      L"ProcessCreationIncludeCmdLine_Enabled", RTYPE_DWORD, 1, NULL,
      PROFILE_BASIC, 0, false, false, false, false, false, false,
      L"Registrar línea de comandos en creación de procesos (Event ID 4688)" }
};

static const ServiceSpec g_service_specs[] = {
    { L"RemoteRegistry", L"Registro Remoto", PROFILE_BASIC, false, NULL },
    { L"WinRM",          L"Administración Remota de Windows (WinRM)", PROFILE_BASIC, false, NULL },
    { L"SSDPSRV",        L"Detección SSDP (UPnP)", PROFILE_BASIC, false, NULL },
    { L"upnphost",       L"Host de dispositivo UPnP", PROFILE_BASIC, false, NULL },
    { L"mrxsmb10",       L"Controlador cliente SMBv1", PROFILE_BASIC, false, NULL },
    { L"Spooler",        L"Cola de impresión (Print Spooler)", PROFILE_BASIC, true,
      L"Desactiva impresoras físicas y Microsoft Print to PDF" }
};

static const DnsProfileInfo g_dns_profiles[] = {
    { L"Ninguno",     NULL,             NULL,               NULL,                    NULL,                    NULL },
    { L"Quad9",       L"9.9.9.9",       L"149.112.112.112", L"2620:fe::fe",          L"2620:fe::9",           L"https://dns.quad9.net/dns-query" },
    { L"AdGuard",     L"94.140.14.14",  L"94.140.15.15",    L"2a10:50c0::ad1:ff",    L"2a10:50c0::ad2:ff",    L"https://dns.adguard-dns.com/dns-query" },
    { L"NextDNS",     L"45.90.28.0",    L"45.90.30.0",      L"2a07:a8c0::",          L"2a07:a8c1::",          L"https://dns.nextdns.io" },
    { L"Cloudflare",  L"1.1.1.2",       L"1.0.0.2",         L"2606:4700:4700::1112", L"2606:4700:4700::1002", L"https://security.cloudflare-dns.com/dns-query" },
    { L"Mullvad",     L"194.242.2.2",   L"194.242.2.3",     L"2a07:e340::2",         NULL,                    L"https://dns.mullvad.net/dns-query" }
};

const RegChangeSpec *vigia_get_reg_specs(size_t *out_count) {
    if (out_count) *out_count = sizeof(g_reg_specs) / sizeof(g_reg_specs[0]);
    return g_reg_specs;
}

const ServiceSpec *vigia_get_service_specs(size_t *out_count) {
    if (out_count) *out_count = sizeof(g_service_specs) / sizeof(g_service_specs[0]);
    return g_service_specs;
}

const DnsProfileInfo *vigia_get_dns_info(DnsProvider p) {
    if (p < DNS_NONE || p > DNS_MULLVAD) return &g_dns_profiles[0];
    return &g_dns_profiles[p];
}

bool vigia_spec_applies(const RegChangeSpec *spec, const SystemInfo *sys, const RunOptions *opt) {
    if (!spec || !sys || !opt) return false;
    if (opt->profile < spec->min_profile) return false;
    if (spec->min_build > 0 && sys->build_number < spec->min_build) return false;
    if (spec->require_home && !sys->is_home) return false;
    if (spec->require_non_home && sys->is_home) return false;
    if (spec->opt_srp_appdata && !opt->opt_srp_appdata) return false;
    if (spec->opt_ps_transcript && !opt->opt_ps_transcript) return false;

    /* UAC: en Básico aplica valor 2; en Intermedio aplica valor 1 solo si hay contraseña local */
    if (wcscmp(spec->value_name, L"ConsentPromptBehaviorAdmin") == 0) {
        if (spec->dword_val == 2 && opt->profile >= PROFILE_INTERMEDIATE && sys->has_local_password) {
            return false;
        }
        if (spec->dword_val == 1 && !sys->has_local_password) {
            return false;
        }
    }
    return true;
}

/* --- Helpers específicos de aplicación --- */

static void apply_netbt_disable(void) {
    HKEY hRoot = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces",
                      0, KEY_READ | KEY_WOW64_64KEY, &hRoot) != ERROR_SUCCESS) {
        return;
    }
    wchar_t subname[256];
    DWORD idx = 0;
    while (1) {
        DWORD cch = 255;
        LONG rc = RegEnumKeyExW(hRoot, idx++, subname, &cch, NULL, NULL, NULL, NULL);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc == ERROR_SUCCESS && wcsncmp(subname, L"Tcpip_", 6) == 0) {
            wchar_t full[512];
            _snwprintf(full, 511,
                       L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\%ls",
                       subname);
            reg_write_dword(HIVE_HKLM, full, L"NetbiosOptions", 2);
        }
    }
    RegCloseKey(hRoot);
}

static bool reg_key_exists_any_view(RegHive hive, const wchar_t *subkey) {
    HKEY root = (hive == HIVE_HKCU) ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
    HKEY hKey = NULL;
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_32KEY, &hKey) == ERROR_SUCCESS) {
        RegCloseKey(hKey);
        return true;
    }
    return false;
}

bool vigia_is_office_installed(const wchar_t *ver) {
    wchar_t k1[128], k2[128];
    _snwprintf(k1, 127, L"Software\\Microsoft\\Office\\%ls", ver);
    _snwprintf(k2, 127, L"SOFTWARE\\Microsoft\\Office\\%ls", ver);
    if (reg_key_exists_any_view(HIVE_HKCU, k1) || reg_key_exists_any_view(HIVE_HKLM, k2)) {
        return true;
    }
    if (wcscmp(ver, L"16.0") == 0 &&
        reg_key_exists_any_view(HIVE_HKLM, L"SOFTWARE\\Microsoft\\Office\\ClickToRun")) {
        return true;
    }
    return false;
}

static void apply_legacy_office_hardening(void) {
    /* 16.0 ya se aplica en g_reg_specs; aquí cubrimos 2007 (12.0), 2010 (14.0) y 2013 (15.0) si están presentes */
    static const wchar_t *apps[] = { L"word", L"excel", L"powerpoint" };

    if (vigia_is_office_installed(L"12.0")) {
        for (int a = 0; a < 3; a++) {
            wchar_t k[160];
            _snwprintf(k, 159, L"Software\\Policies\\Microsoft\\Office\\12.0\\%ls\\security", apps[a]);
            reg_write_dword(HIVE_HKCU, k, L"vbawarnings", 3);
        }
        ui_log(NULL, LOG_OK, L"[M3] Office 2007 (12.0) detectado: macros restringidas (vbawarnings=3).");
    }

    if (vigia_is_office_installed(L"14.0")) {
        for (int a = 0; a < 3; a++) {
            wchar_t k[160];
            _snwprintf(k, 159, L"Software\\Policies\\Microsoft\\Office\\14.0\\%ls\\security", apps[a]);
            reg_write_dword(HIVE_HKCU, k, L"vbawarnings", 3);
        }
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\14.0\\word\\security\\fileblock", L"DocmFiles", 2);
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\14.0\\word\\security\\fileblock", L"DotmFiles", 2);
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\14.0\\excel\\security\\fileblock", L"XlsmFiles", 2);
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\14.0\\excel\\security\\fileblock", L"XltmFiles", 2);
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\14.0\\powerpoint\\security\\fileblock", L"PptmFiles", 2);
        ui_log(NULL, LOG_OK, L"[M3] Office 2010 (14.0) detectado: vbawarnings=3 + FileBlock aplicado.");
    }

    if (vigia_is_office_installed(L"15.0")) {
        for (int a = 0; a < 3; a++) {
            wchar_t k[160];
            _snwprintf(k, 159, L"Software\\Policies\\Microsoft\\Office\\15.0\\%ls\\security", apps[a]);
            reg_write_dword(HIVE_HKCU, k, L"blockcontentexecutionfrominternet", 1);
            reg_write_dword(HIVE_HKCU, k, L"vbawarnings", 3);
        }
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\15.0\\word\\security\\fileblock", L"DocmFiles", 2);
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\15.0\\word\\security\\fileblock", L"DotmFiles", 2);
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\15.0\\excel\\security\\fileblock", L"XlsmFiles", 2);
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\15.0\\excel\\security\\fileblock", L"XltmFiles", 2);
        reg_write_dword(HIVE_HKCU, L"Software\\Policies\\Microsoft\\Office\\15.0\\powerpoint\\security\\fileblock", L"PptmFiles", 2);
        ui_log(NULL, LOG_OK, L"[M3] Office 2013 (15.0) detectado: bloqueo de macros Internet + FileBlock.");
    }
}

static int disable_service_win32(const wchar_t *svc_name) {
    SC_HANDLE hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hScm) return -1;
    SC_HANDLE hSvc = OpenServiceW(hScm, svc_name, SERVICE_CHANGE_CONFIG | SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!hSvc) {
        DWORD err = GetLastError();
        CloseServiceHandle(hScm);
        return (err == ERROR_SERVICE_DOES_NOT_EXIST) ? 0 : -1;
    }

    SERVICE_STATUS ss;
    ControlService(hSvc, SERVICE_CONTROL_STOP, &ss);
    BOOL ok = ChangeServiceConfigW(hSvc, SERVICE_NO_CHANGE, SERVICE_DISABLED,
                                   SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return ok ? 1 : -1;
}

static void apply_lolbin_firewall_rules(void) {
    static const wchar_t *lolbins[] = {
        L"mshta.exe", L"wscript.exe", L"cscript.exe",
        L"regsvr32.exe", L"hh.exe", L"certutil.exe"
    };
    wchar_t win_dir[MAX_PATH] = L"C:\\Windows";
    GetWindowsDirectoryW(win_dir, MAX_PATH);

    wchar_t wow64_dir[MAX_PATH];
    _snwprintf(wow64_dir, MAX_PATH - 1, L"%ls\\SysWOW64", win_dir);
    bool has_wow64 = (GetFileAttributesW(wow64_dir) != INVALID_FILE_ATTRIBUTES);

    for (size_t i = 0; i < sizeof(lolbins) / sizeof(lolbins[0]); i++) {
        wchar_t rule_name[128];
        wchar_t cmd[768];
        DWORD ec = 0;

        _snwprintf(rule_name, 127, L"VigiaWindows_Block_%ls_64", lolbins[i]);
        _snwprintf(cmd, 767, L"netsh advfirewall firewall delete rule name=\"%ls\"", rule_name);
        run_cmd_silent(cmd, &ec);
        _snwprintf(cmd, 767,
                   L"netsh advfirewall firewall add rule name=\"%ls\" dir=out action=block program=\"%ls\\System32\\%ls\" enable=yes profile=any",
                   rule_name, win_dir, lolbins[i]);
        run_cmd_silent(cmd, &ec);

        if (has_wow64) {
            _snwprintf(rule_name, 127, L"VigiaWindows_Block_%ls_32", lolbins[i]);
            _snwprintf(cmd, 767, L"netsh advfirewall firewall delete rule name=\"%ls\"", rule_name);
            run_cmd_silent(cmd, &ec);
            _snwprintf(cmd, 767,
                       L"netsh advfirewall firewall add rule name=\"%ls\" dir=out action=block program=\"%ls\\SysWOW64\\%ls\" enable=yes profile=any",
                       rule_name, win_dir, lolbins[i]);
            run_cmd_silent(cmd, &ec);
        }
    }
}

static void apply_dns_configuration(const SystemInfo *sys, const RunOptions *opt) {
    if (opt->dns_provider == DNS_NONE) return;
    const DnsProfileInfo *dns = vigia_get_dns_info(opt->dns_provider);
    if (!dns->ipv4_1) return;

    for (int i = 0; i < sys->iface_count; i++) {
        if (!sys->ifaces[i].is_up) continue;
        wchar_t cmd[512];
        DWORD ec = 0;

        _snwprintf(cmd, 511,
                   L"netsh interface ipv4 set dnsservers name=\"%ls\" static %ls primary",
                   sys->ifaces[i].friendly_name, dns->ipv4_1);
        run_cmd_silent(cmd, &ec);
        if (dns->ipv4_2) {
            _snwprintf(cmd, 511,
                       L"netsh interface ipv4 add dnsservers name=\"%ls\" %ls index=2",
                       sys->ifaces[i].friendly_name, dns->ipv4_2);
            run_cmd_silent(cmd, &ec);
        }

        if (dns->ipv6_1) {
            _snwprintf(cmd, 511,
                       L"netsh interface ipv6 set dnsservers name=\"%ls\" static %ls primary",
                       sys->ifaces[i].friendly_name, dns->ipv6_1);
            run_cmd_silent(cmd, &ec);
            if (dns->ipv6_2) {
                _snwprintf(cmd, 511,
                           L"netsh interface ipv6 add dnsservers name=\"%ls\" %ls index=2",
                           sys->ifaces[i].friendly_name, dns->ipv6_2);
                run_cmd_silent(cmd, &ec);
            }
        }
    }

    if (sys->is_win11 && dns->doh_template) {
        reg_write_dword(HIVE_HKLM,
                        L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                        L"EnableAutoDoh", 2);
        wchar_t tmpl[256];
        if (opt->dns_provider == DNS_NEXTDNS && opt->nextdns_id[0] != L'\0') {
            _snwprintf(tmpl, 255, L"%ls/%ls", dns->doh_template, opt->nextdns_id);
        } else {
            wcsncpy(tmpl, dns->doh_template, 255);
            tmpl[255] = L'\0';
        }
        wchar_t cmd[512];
        DWORD ec = 0;
        _snwprintf(cmd, 511,
                   L"netsh dns add encryption server=%ls dohtemplate=%ls autoupgrade=yes udpfallback=no",
                   dns->ipv4_1, tmpl);
        run_cmd_silent(cmd, &ec);
        if (dns->ipv4_2) {
            _snwprintf(cmd, 511,
                       L"netsh dns add encryption server=%ls dohtemplate=%ls autoupgrade=yes udpfallback=no",
                       dns->ipv4_2, tmpl);
            run_cmd_silent(cmd, &ec);
        }
        ui_log(NULL, LOG_OK, L"DNS-over-HTTPS (DoH) nativo de Windows 11 habilitado para %ls.", dns->name);
    }

    ui_log(NULL, LOG_OK, L"DNS configurado (%ls -> %ls) en interfaces activas.", dns->name, dns->ipv4_1);
}

static void apply_srp_rules(const RunOptions *opt) {
    static const wchar_t *base_key = L"SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers";
    reg_write_dword(HIVE_HKLM, base_key, L"DefaultLevel", 0x40000);
    reg_write_dword(HIVE_HKLM, base_key, L"TransparentEnabled", 1);
    reg_write_dword(HIVE_HKLM, base_key, L"PolicyScope", 0);
    reg_write_sz(HIVE_HKLM, base_key, L"ExecutableTypes",
                 L"ADE;ADP;BAS;BAT;CHM;CMD;COM;CPL;CRT;EXE;HLP;HTA;INF;INS;ISP;JS;JSE;LNK;MDB;MDE;MSC;MSI;MSP;MST;OCX;PCD;PIF;PS1;REG;SCR;SCT;SHS;URL;VB;VBE;VBS;WSC;WSF;WSH");

    struct { const wchar_t *guid; const wchar_t *path; bool appdata; } paths[] = {
        { L"{9A1B2C30-0001-4000-8000-000000000001}", L"C:\\Windows\\Temp\\*",  false },
        { L"{9A1B2C30-0002-4000-8000-000000000002}", L"%Temp%\\*",           false },
        { L"{9A1B2C30-0003-4000-8000-000000000003}", L"C:\\Windows\\Tasks\\*", false },
        { L"{9A1B2C30-0004-4000-8000-000000000004}", L"%AppData%\\*",        true  },
        { L"{9A1B2C30-0005-4000-8000-000000000005}", L"%LocalAppData%\\*",   true  }
    };

    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (paths[i].appdata && !opt->opt_srp_appdata) continue;
        wchar_t sub[256];
        _snwprintf(sub, 255, L"%ls\\0\\Paths\\%ls", base_key, paths[i].guid);
        reg_write_sz(HIVE_HKLM, sub, L"ItemData", paths[i].path);
        reg_write_dword(HIVE_HKLM, sub, L"SaferFlags", 0);
        reg_write_sz(HIVE_HKLM, sub, L"Description", L"Vigía Windows SRP Rule");
    }
    ui_log(NULL, LOG_OK, L"Reglas SRP aplicadas sobre rutas temporales%ls.",
           opt->opt_srp_appdata ? L" + AppData/LocalAppData" : L" (AppData preservado)");
}

static void apply_defender_asr(void) {
    /* GUIDs oficiales de Microsoft Defender Attack Surface Reduction (ASR) */
    static const wchar_t *asr_ids[] = {
        L"BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550", /* Bloquear contenido ejecutable desde cliente de correo */
        L"D4F940AB-401B-4EFC-AADC-AD5F3C50688A", /* Bloquear procesos secundarios en aplicaciones Office */
        L"3B576869-A4EC-4529-8536-B80A7769E899", /* Bloquear creación de ejecutables por Office */
        L"75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84", /* Bloquear inyección de código por Office */
        L"D3E037E1-3EB8-44C8-A917-57927947596D", /* Bloquear JS/VBS que lancen ejecutables descargados */
        L"5BEB7EFE-FD9A-4556-801D-275E5FFC04CC", /* Bloquear ejecución de scripts potencialmente ofuscados */
        L"92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B", /* Bloquear llamadas Win32 API desde macros Office */
        L"9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2"  /* Bloquear robo de credenciales de LSASS */
    };
    for (size_t i = 0; i < sizeof(asr_ids) / sizeof(asr_ids[0]); i++) {
        wchar_t cmd[512];
        DWORD ec = 0;
        _snwprintf(cmd, 511,
                   L"powershell -NoProfile -ExecutionPolicy Bypass -Command \"Add-MpPreference -AttackSurfaceReductionRules_Ids %ls -AttackSurfaceReductionRules_Actions Enabled\"",
                   asr_ids[i]);
        run_cmd_silent(cmd, &ec);
    }
    ui_log(NULL, LOG_OK, L"Reglas ASR de Microsoft Defender aplicadas (%u reglas).",
           (unsigned)(sizeof(asr_ids) / sizeof(asr_ids[0])));
}

static void apply_auditpol_and_logs(void) {
    /* GUIDs universales independientes del idioma del SO */
    static const wchar_t *guids[] = {
        L"{0CCE9210-69AE-11D9-BED3-505054503030}", /* Cambio de estado de seguridad */
        L"{0CCE9215-69AE-11D9-BED3-505054503030}", /* Inicio de sesión */
        L"{0CCE9216-69AE-11D9-BED3-505054503030}", /* Cerrar sesión */
        L"{0CCE922B-69AE-11D9-BED3-505054503030}", /* Creación de procesos */
        L"{0CCE922F-69AE-11D9-BED3-505054503030}", /* Cambio de directiva de auditoría */
        L"{0CCE9245-69AE-11D9-BED3-505054503030}"  /* Almacenamiento extraíble */
    };
    DWORD ec = 0;
    for (size_t i = 0; i < sizeof(guids) / sizeof(guids[0]); i++) {
        wchar_t cmd[256];
        _snwprintf(cmd, 255,
                   L"auditpol /set /subcategory:\"%ls\" /success:enable /failure:enable",
                   guids[i]);
        run_cmd_silent(cmd, &ec);
    }
    run_cmd_silent(L"wevtutil sl Security /ms:67108864", &ec);
    run_cmd_silent(L"wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:67108864", &ec);
}

static void handle_optional_sysmon(const SystemInfo *sys, const RunOptions *opt) {
    if (!opt->opt_sysmon) return;
    if (sys->build_number < 10240) {
        ui_log(NULL, LOG_OMITIDO, L"Sysmon opcional reservado para Windows 10/11.");
        return;
    }

    FILE *f = _wfopen(L"sysmon-vigia.xml", L"wb");
    if (f) {
        const char *xml =
            "<Sysmon schemaversion=\"4.90\">\n"
            "  <HashAlgorithms>sha256</HashAlgorithms>\n"
            "  <EventFiltering>\n"
            "    <ProcessCreate onmatch=\"exclude\" />\n"
            "    <NetworkConnect onmatch=\"include\">\n"
            "      <Image condition=\"end with\">mshta.exe</Image>\n"
            "      <Image condition=\"end with\">wscript.exe</Image>\n"
            "      <Image condition=\"end with\">cscript.exe</Image>\n"
            "      <Image condition=\"end with\">powershell.exe</Image>\n"
            "      <Image condition=\"end with\">certutil.exe</Image>\n"
            "    </NetworkConnect>\n"
            "  </EventFiltering>\n"
            "</Sysmon>\n";
        fwrite(xml, 1, strlen(xml), f);
        fclose(f);
    }

    if (GetFileAttributesW(L"Sysmon64.exe") != INVALID_FILE_ATTRIBUTES) {
        DWORD ec = 0;
        run_cmd_silent(L"Sysmon64.exe -accepteula -i sysmon-vigia.xml", &ec);
        ui_log(NULL, ec == 0 ? LOG_OK : LOG_AVISO,
               L"Sysmon64.exe ejecutado con sysmon-vigia.xml (código %lu).", ec);
    } else if (GetFileAttributesW(L"Sysmon.exe") != INVALID_FILE_ATTRIBUTES) {
        DWORD ec = 0;
        run_cmd_silent(L"Sysmon.exe -accepteula -i sysmon-vigia.xml", &ec);
        ui_log(NULL, ec == 0 ? LOG_OK : LOG_AVISO,
               L"Sysmon.exe ejecutado con sysmon-vigia.xml (código %lu).", ec);
    } else {
        ui_log(NULL, LOG_INFO,
               L"Plantilla sysmon-vigia.xml creada. Descarga Sysinternals Sysmon o instala con: winget install Microsoft.Sysinternals.Sysmon");
    }
}

int apply_hardening(const SystemInfo *sys, const RunOptions *opt) {
    ui_print_banner(sys, opt->profile >= PROFILE_INTERMEDIATE
                    ? L"Fase 3 · Aplicando Perfil Intermedio (Zero Trust)"
                    : L"Fase 3 · Aplicando Perfil Básico");

    if (opt->profile >= PROFILE_INTERMEDIATE && !sys->has_local_password) {
        ui_log(NULL, LOG_AVISO,
               L"Cuenta sin contraseña local confirmada: UAC mantendrá confirmación Sí/No (2) para evitar bloqueos.");
    }

    size_t reg_count = 0;
    const RegChangeSpec *specs = vigia_get_reg_specs(&reg_count);
    int applied = 0, failed = 0;

    for (size_t i = 0; i < reg_count; i++) {
        if (!vigia_spec_applies(&specs[i], sys, opt)) continue;
        bool ok = (specs[i].val_type == RTYPE_DWORD)
            ? reg_write_dword(specs[i].hive, specs[i].subkey, specs[i].value_name, specs[i].dword_val)
            : reg_write_sz(specs[i].hive, specs[i].subkey, specs[i].value_name, specs[i].str_val);
        if (ok) {
            applied++;
            ui_log(NULL, LOG_OK, L"[M%d] %ls", specs[i].module_id, specs[i].desc);
        } else {
            failed++;
            ui_log(NULL, LOG_RIESGO, L"[M%d] Falló escritura en %ls\\%ls",
                   specs[i].module_id, specs[i].subkey, specs[i].value_name);
        }
    }

    /* NetBT (NBT-NS) en todas las interfaces Tcpip_* */
    apply_netbt_disable();
    ui_log(NULL, LOG_OK, L"[M1] NetBIOS sobre TCP/IP (NetbiosOptions=2) deshabilitado en interfaces.");

    /* Refrescar Explorer tras HideFileExt = 0 */
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, NULL, NULL);

    /* Firewall + Logs + LOLBins */
    DWORD ec = 0;
    run_cmd_silent(L"netsh advfirewall set allprofiles state on", &ec);
    run_cmd_silent(L"netsh advfirewall set allprofiles logging droppedconnections enable", &ec);
    run_cmd_silent(L"netsh advfirewall set allprofiles logging filename \"%SystemRoot%\\System32\\LogFiles\\Firewall\\pfirewall.log\"", &ec);
    ui_log(NULL, LOG_OK, L"[M1] Windows Firewall activado en los 3 perfiles + registro de paquetes descartados.");

    if (opt->profile >= PROFILE_INTERMEDIATE) {
        apply_lolbin_firewall_rules();
        ui_log(NULL, LOG_OK, L"[M1] Micro-segmentación outbound para LOLBins aplicada.");
    }

    /* DNS y DoH */
    apply_dns_configuration(sys, opt);

    /* SRP y Office legado (2007/2010/2013) en Perfil Intermedio */
    if (opt->profile >= PROFILE_INTERMEDIATE) {
        apply_legacy_office_hardening();
        if (!sys->is_home) {
            apply_srp_rules(opt);
        }
    }

    /* DEP y ASR condicional */
    run_cmd_silent(L"bcdedit /set {current} nx OptOut", &ec);
    ui_log(NULL, ec == 0 ? LOG_OK : LOG_AVISO, L"[M4] DEP configurado en OptOut.");

    if (sys->build_number >= 16299 && sys->defender_active) {
        apply_defender_asr();
    } else {
        ui_log(NULL, LOG_OMITIDO, L"[M4] Reglas ASR de Defender omitidas (AV externo o build < 16299).");
    }

    /* Servicios */
    size_t svc_count = 0;
    const ServiceSpec *svcs = vigia_get_service_specs(&svc_count);
    for (size_t i = 0; i < svc_count; i++) {
        if (opt->profile < svcs[i].min_profile) continue;
        if (svcs[i].optional_spooler && !opt->opt_spooler) {
            ui_log(NULL, LOG_OMITIDO, L"[M5] %ls conservado (usa --disable-spooler para deshabilitarlo).", svcs[i].name);
            continue;
        }
        int svc_res = disable_service_win32(svcs[i].name);
        if (svc_res == 1) {
            ui_log(NULL, LOG_OK, L"[M5] Servicio deshabilitado: %ls", svcs[i].display);
        } else if (svc_res == 0) {
            ui_log(NULL, LOG_OMITIDO, L"[M5] Servicio %ls no presente en esta edición.", svcs[i].name);
        } else {
            ui_log(NULL, LOG_AVISO, L"[M5] No se pudo modificar servicio %ls (permisos o en uso).", svcs[i].name);
        }
    }

    /* PowerShell transcripts dir + auditpol + logs + Sysmon */
    if (opt->opt_ps_transcript) {
        CreateDirectoryW(L"C:\\PSTranscripts", NULL);
    }
    apply_auditpol_and_logs();
    ui_log(NULL, LOG_OK, L"[M6] Políticas auditpol (GUIDs) y logs de eventos ampliados a 64 MB.");
    handle_optional_sysmon(sys, opt);

    ui_hr(sys);
    ui_wprintf(L"  Resumen de aplicación: %d claves escritas, %d errores.\n", applied, failed);
    ui_wprintf(L"  Sugerencia: ejecuta 'vigia-windows.exe --verificar' para validación Purple Team.\n\n");
    return (failed > 0) ? 1 : 0;
}
