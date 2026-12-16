#include "vigia.h"

void audit_add_score(AuditState *st, int max_pts, int earned_pts) {
    if (!st || max_pts <= 0) return;
    st->max_weight += max_pts;
    if (earned_pts < 0) earned_pts = 0;
    if (earned_pts > max_pts) earned_pts = max_pts;
    st->earned_weight += earned_pts;
}

void compute_security_score(const AuditState *st, int *out_pct, double *out_5) {
    if (!st || st->max_weight <= 0) {
        if (out_pct) *out_pct = 0;
        if (out_5) *out_5 = 0.0;
        return;
    }
    int pct = (int)((st->earned_weight * 100 + st->max_weight / 2) / st->max_weight);
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    double s5 = (double)pct / 20.0;
    if (out_pct) *out_pct = pct;
    if (out_5) *out_5 = s5;
}

void audit_add_finding(AuditState *st, int weight, Severity sev, int mod_id,
                       const wchar_t *title, const wchar_t *detail, const wchar_t *action) {
    if (!st || st->finding_count >= VIGIA_MAX_FINDINGS) return;
    Finding *f = &st->findings[st->finding_count++];
    f->weight = weight;
    f->severity = sev;
    f->module_id = mod_id;
    wcsncpy(f->title, title ? title : L"", 159);
    f->title[159] = L'\0';
    wcsncpy(f->detail, detail ? detail : L"", 319);
    f->detail[319] = L'\0';
    wcsncpy(f->action, action ? action : L"", 255);
    f->action[255] = L'\0';
}

/* --- Detección de Entorno (Módulo 0) --- */

static bool check_is_admin(void) {
    BOOL is_admin = FALSE;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID admin_group = NULL;
    if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
        CheckTokenMembership(NULL, admin_group, &is_admin);
        FreeSid(admin_group);
    }
    return is_admin != FALSE;
}

static void detect_antivirus_wmi(SystemInfo *sys) {
    sys->av_detected = false;
    sys->defender_active = false;
    sys->av_names[0] = L'\0';

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    bool com_inited = (hr == S_OK || hr == S_FALSE);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return;

    hr = CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT,
                              RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);
    if (FAILED(hr) && hr != RPC_E_TOO_LATE) {
        if (com_inited) CoUninitialize();
        return;
    }

    IWbemLocator *pLoc = NULL;
    IWbemServices *pSvc = NULL;
    IEnumWbemClassObject *pEnum = NULL;

    hr = CoCreateInstance(&CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (LPVOID *)&pLoc);
    if (FAILED(hr) || !pLoc) goto done;

    BSTR ns = SysAllocString(L"ROOT\\SecurityCenter2");
    hr = pLoc->lpVtbl->ConnectServer(pLoc, ns, NULL, NULL, NULL, 0, NULL, NULL, &pSvc);
    SysFreeString(ns);
    if (FAILED(hr) || !pSvc) goto done;

    CoSetProxyBlanket((IUnknown *)pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL,
                      RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

    BSTR lang = SysAllocString(L"WQL");
    BSTR query = SysAllocString(L"SELECT displayName, productState FROM AntiVirusProduct");
    hr = pSvc->lpVtbl->ExecQuery(pSvc, lang, query,
                                 WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnum);
    SysFreeString(lang);
    SysFreeString(query);
    if (FAILED(hr) || !pEnum) goto done;

    IWbemClassObject *pObj = NULL;
    ULONG ret = 0;
    while (pEnum->lpVtbl->Next(pEnum, WBEM_INFINITE, 1, &pObj, &ret) == S_OK && ret > 0) {
        VARIANT vtName, vtState;
        VariantInit(&vtName);
        VariantInit(&vtState);

        HRESULT h1 = pObj->lpVtbl->Get(pObj, L"displayName", 0, &vtName, NULL, NULL);
        HRESULT h2 = pObj->lpVtbl->Get(pObj, L"productState", 0, &vtState, NULL, NULL);

        if (SUCCEEDED(h1) && vtName.vt == VT_BSTR && vtName.bstrVal) {
            DWORD state = (SUCCEEDED(h2) && (vtState.vt == VT_I4 || vtState.vt == VT_UI4))
                        ? (DWORD)vtState.ulVal : 0;
            bool enabled = ((state & 0xF000) == 0x1000);

            if (sys->av_names[0] != L'\0') {
                wcsncat(sys->av_names, L", ", 255 - wcslen(sys->av_names));
            }
            wchar_t item[128];
            _snwprintf(item, 127, L"%ls (%ls)", vtName.bstrVal, enabled ? L"Activo" : L"Inactivo");
            wcsncat(sys->av_names, item, 255 - wcslen(sys->av_names));
            sys->av_detected = true;

            if (enabled && (wcsstr(vtName.bstrVal, L"Defender") != NULL)) {
                sys->defender_active = true;
            }
        }
        VariantClear(&vtName);
        VariantClear(&vtState);
        pObj->lpVtbl->Release(pObj);
    }

done:
    if (pEnum) pEnum->lpVtbl->Release(pEnum);
    if (pSvc) pSvc->lpVtbl->Release(pSvc);
    if (pLoc) pLoc->lpVtbl->Release(pLoc);
    if (com_inited) CoUninitialize();
}

static void detect_network_interfaces(SystemInfo *sys) {
    sys->iface_count = 0;
    ULONG buflen = 16384;
    PIP_ADAPTER_ADDRESSES addrs = (PIP_ADAPTER_ADDRESSES)malloc(buflen);
    if (!addrs) return;

    DWORD rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                    NULL, addrs, &buflen);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        free(addrs);
        addrs = (PIP_ADAPTER_ADDRESSES)malloc(buflen);
        if (!addrs) return;
        rc = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                  NULL, addrs, &buflen);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return;
    }

    for (PIP_ADAPTER_ADDRESSES cur = addrs; cur && sys->iface_count < VIGIA_MAX_IFACES; cur = cur->Next) {
        if (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK || cur->IfType == IF_TYPE_TUNNEL) continue;
        if (cur->OperStatus != IfOperStatusUp) continue;

        NetIfaceInfo *ni = &sys->ifaces[sys->iface_count++];
        ZeroMemory(ni, sizeof(*ni));
        utf8_to_wide(cur->AdapterName, ni->adapter_guid, 64);
        if (cur->FriendlyName) {
            wcsncpy(ni->friendly_name, cur->FriendlyName, 127);
            ni->friendly_name[127] = L'\0';
        }
        ni->if_index = cur->IfIndex;
        ni->is_up = true;

        wchar_t reg_path[256];
        _snwprintf(reg_path, 255,
                   L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\%ls",
                   ni->adapter_guid);
        wchar_t static_dns[256] = {0}, dhcp_dns[256] = {0};
        if (reg_read_sz(HIVE_HKLM, reg_path, L"NameServer", static_dns, 256) && static_dns[0] != L'\0') {
            ni->ipv4_dhcp = false;
            wcsncpy(ni->ipv4_dns, static_dns, 255);
        } else {
            ni->ipv4_dhcp = true;
            if (reg_read_sz(HIVE_HKLM, reg_path, L"DhcpNameServer", dhcp_dns, 256)) {
                wcsncpy(ni->ipv4_dns, dhcp_dns, 255);
            }
        }

        _snwprintf(reg_path, 255,
                   L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\%ls",
                   ni->adapter_guid);
        reg_read_sz(HIVE_HKLM, reg_path, L"NameServer", ni->ipv6_dns, 256);
    }

    free(addrs);
}

static void detect_local_password_status(SystemInfo *sys) {
    DWORD ulen = 128;
    if (!GetUserNameW(sys->username, &ulen)) {
        wcscpy(sys->username, L"Usuario");
    }

    DWORD limit_blank = 1;
    if (reg_read_dword(HIVE_HKLM, L"SYSTEM\\CurrentControlSet\\Control\\Lsa",
                       L"LimitBlankPasswordUse", &limit_blank)) {
        sys->limit_blank_pwd = (limit_blank != 0);
    } else {
        sys->limit_blank_pwd = true;
    }

    sys->has_local_password = true;
    sys->passwd_notreqd_flag = false;
    LPBYTE buf = NULL;
    if (NetUserGetInfo(NULL, sys->username, 2, &buf) == NERR_Success && buf) {
        PUSER_INFO_2 u2 = (PUSER_INFO_2)buf;
        if (u2->usri2_password_age == 0) {
            sys->has_local_password = false;
        }
        if ((u2->usri2_flags & UF_PASSWD_NOTREQD) != 0) {
            sys->passwd_notreqd_flag = true;
        }
        NetApiBufferFree(buf);
    }
}

void detect_system_info(SystemInfo *sys) {
    ZeroMemory(sys, sizeof(*sys));

    const wchar_t *nt_key = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    reg_read_sz(HIVE_HKLM, nt_key, L"ProductName", sys->os_name, 128);
    reg_read_sz(HIVE_HKLM, nt_key, L"EditionID", sys->edition_id, 64);
    if (!reg_read_sz(HIVE_HKLM, nt_key, L"DisplayVersion", sys->display_version, 64)) {
        reg_read_sz(HIVE_HKLM, nt_key, L"ReleaseId", sys->display_version, 64);
    }

    wchar_t build_sz[32] = {0};
    if (reg_read_sz(HIVE_HKLM, nt_key, L"CurrentBuildNumber", build_sz, 32)) {
        sys->build_number = (DWORD)_wtoi(build_sz);
    }

    sys->is_win11 = (sys->build_number >= 22000);
    sys->is_win10 = (sys->build_number >= 10240 && sys->build_number < 22000);
    sys->is_win81 = (sys->build_number >= 9600 && sys->build_number < 10240);
    sys->is_win7  = (sys->build_number > 0 && sys->build_number < 9200);

    if (sys->is_win11) {
        wchar_t *p10 = wcsstr(sys->os_name, L"Windows 10");
        if (p10) {
            /* Windows 11 conserva "Windows 10" en ProductName del Registro */
            p10[9] = L'1';
        }
    }

    sys->is_home = (_wcsnicmp(sys->edition_id, L"Core", 4) == 0 ||
                    wcsstr(sys->os_name, L"Home") != NULL);
    sys->is_ltsc = (wcsstr(sys->edition_id, L"LTS") != NULL ||
                    wcsstr(sys->os_name, L"LTSC") != NULL ||
                    wcsstr(sys->os_name, L"LTSB") != NULL);

    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    sys->is_64bit = (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64);

    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        sys->ram_mb = (uint64_t)(ms.ullTotalPhys / (1024ULL * 1024ULL));
    }

    sys->is_admin = check_is_admin();
    detect_antivirus_wmi(sys);
    detect_local_password_status(sys);
    detect_network_interfaces(sys);
}

/* --- Auditoría Read-Only (Módulos 1 a 6) --- */

static bool is_known_private_dns(const wchar_t *dns) {
    if (!dns || !*dns) return false;
    static const wchar_t *known[] = {
        L"9.9.9.9", L"149.112.112.112",
        L"94.140.14.14", L"94.140.15.15",
        L"1.1.1.1", L"1.0.0.1", L"1.1.1.2", L"1.0.0.2",
        L"45.90.28.", L"45.90.30.",
        L"194.242.2.2", L"194.242.2.3"
    };
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
        if (wcsstr(dns, known[i]) != NULL) return true;
    }
    return false;
}

static bool query_service_start_type(const wchar_t *svc_name, DWORD *out_start, bool *out_running) {
    SC_HANDLE hScm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hScm) return false;
    SC_HANDLE hSvc = OpenServiceW(hScm, svc_name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    if (!hSvc) {
        CloseServiceHandle(hScm);
        return false;
    }

    bool ok = false;
    DWORD needed = 0;
    QueryServiceConfigW(hSvc, NULL, 0, &needed);
    if (needed > 0) {
        LPQUERY_SERVICE_CONFIGW cfg = (LPQUERY_SERVICE_CONFIGW)malloc(needed);
        if (cfg && QueryServiceConfigW(hSvc, cfg, needed, &needed)) {
            if (out_start) *out_start = cfg->dwStartType;
            ok = true;
        }
        free(cfg);
    }

    if (out_running) {
        SERVICE_STATUS_PROCESS ssp;
        DWORD cb = 0;
        if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(ssp), &cb)) {
            *out_running = (ssp.dwCurrentState == SERVICE_RUNNING);
        } else {
            *out_running = false;
        }
    }

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    return ok;
}

static void check_dword_control(AuditState *st, RegHive hive, const wchar_t *subkey, const wchar_t *val,
                                DWORD expected, int weight, Severity sev, int mod_id,
                                const wchar_t *ok_msg, const wchar_t *fail_msg,
                                const wchar_t *detail, const wchar_t *action) {
    DWORD cur = 0;
    if (reg_read_dword(hive, subkey, val, &cur) && cur == expected) {
        ui_log(st, LOG_OK, L"%ls", ok_msg);
        audit_add_score(st, weight, weight);
    } else {
        ui_log(st, (sev >= SEV_ALTO) ? LOG_RIESGO : LOG_AVISO, L"%ls", fail_msg);
        audit_add_score(st, weight, 0);
        audit_add_finding(st, weight, sev, mod_id, fail_msg, detail, action);
    }
}

static void audit_module_1_network(const SystemInfo *sys, AuditState *st) {
    ui_section(1, 6, L"Red Local, DNS y Micro-segmentación");

    /* DNS privado en interfaces activas */
    if (sys->iface_count == 0) {
        ui_log(st, LOG_OMITIDO, L"No se detectaron interfaces de red activas.");
    } else {
        bool any_private = false;
        for (int i = 0; i < sys->iface_count; i++) {
            const NetIfaceInfo *ni = &sys->ifaces[i];
            if (is_known_private_dns(ni->ipv4_dns)) {
                any_private = true;
                ui_log(st, LOG_OK, L"Interfaz '%ls' usa DNS privado/filtrado (%ls).",
                       ni->friendly_name, ni->ipv4_dns);
            } else {
                ui_log(st, LOG_INFO, L"Interfaz '%ls' usa DNS %ls (%ls).",
                       ni->friendly_name,
                       ni->ipv4_dhcp ? L"DHCP/ISP" : L"estático",
                       ni->ipv4_dns[0] ? ni->ipv4_dns : L"sin asignar");
            }
        }
        if (any_private) {
            audit_add_score(st, 4, 4);
        } else {
            audit_add_score(st, 4, 1);
            audit_add_finding(st, 4, SEV_BAJO, 1, L"DNS por defecto del router/ISP",
                              L"Los DNS del ISP suelen carecer de filtrado de malware y privacidad.",
                              L"vigia-windows.exe --apply --dns quad9");
        }
    }

    if (sys->is_win11) {
        DWORD doh = 0;
        if (reg_read_dword(HIVE_HKLM, L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                           L"EnableAutoDoh", &doh) && doh == 2) {
            ui_log(st, LOG_OK, L"DNS-over-HTTPS (DoH) nativo activado en Windows 11.");
            audit_add_score(st, 3, 3);
        } else {
            ui_log(st, LOG_AVISO, L"DoH nativo de Windows 11 no forzado (EnableAutoDoh != 2).");
            audit_add_score(st, 3, 0);
        }
    }

    /* Windows Firewall (3 perfiles) */
    const wchar_t *fw_profiles[] = { L"DomainProfile", L"StandardProfile", L"PublicProfile" };
    int fw_ok = 0;
    for (int i = 0; i < 3; i++) {
        wchar_t path[256];
        _snwprintf(path, 255,
                   L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\%ls",
                   fw_profiles[i]);
        DWORD en = 1;
        /* En Windows Firewall el valor por defecto cuando no existe la clave de directiva suele ser activo */
        if (!reg_read_dword(HIVE_HKLM, path, L"EnableFirewall", &en) || en != 0) {
            fw_ok++;
        }
    }
    if (fw_ok == 3) {
        ui_log(st, LOG_OK, L"Windows Firewall activo en los 3 perfiles (Domain/Private/Public).");
        audit_add_score(st, 10, 10);
    } else {
        ui_log(st, LOG_RIESGO, L"Windows Firewall desactivado en %d de 3 perfiles.", 3 - fw_ok);
        audit_add_score(st, 10, fw_ok * 2);
        audit_add_finding(st, 10, SEV_CRITICO, 1, L"Perfiles de Windows Firewall desactivados",
                          L"Deja puertos y servicios locales expuestos en red.",
                          L"netsh advfirewall set allprofiles state on");
    }

    /* LLMNR, WPAD, SMBv1, SMB Signing */
    check_dword_control(st, HIVE_HKLM,
                        L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient", L"EnableMulticast", 0,
                        7, SEV_ALTO, 1,
                        L"LLMNR deshabilitado (EnableMulticast = 0).",
                        L"LLMNR activo (riesgo de envenenamiento Responder en LAN).",
                        L"LLMNR permite responder consultas multicast en LAN para robar hashes NTLMv2.",
                        L"vigia-windows.exe --apply --profile basic");

    check_dword_control(st, HIVE_HKLM,
                        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Wpad", L"DisableWpad", 1,
                        5, SEV_MEDIO, 1,
                        L"WPAD deshabilitado (DisableWpad = 1).",
                        L"WPAD habilitado (posible secuestro de proxy en redes locales).",
                        L"WPAD puede ser abusado mediante LLMNR/NBT-NS para inyectar un proxy malicioso.",
                        L"vigia-windows.exe --apply --profile basic");

    /* NetBT (NBT-NS) */
    HKEY hNetbt = NULL;
    int nb_total = 0, nb_bad = 0;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces",
                      0, KEY_READ | KEY_WOW64_64KEY, &hNetbt) == ERROR_SUCCESS) {
        wchar_t sub[256];
        DWORD idx = 0;
        while (1) {
            DWORD cch = 255;
            if (RegEnumKeyExW(hNetbt, idx++, sub, &cch, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
            if (wcsncmp(sub, L"Tcpip_", 6) != 0) continue;
            nb_total++;
            wchar_t full[512];
            _snwprintf(full, 511, L"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\%ls", sub);
            DWORD opt_nb = 0;
            if (!reg_read_dword(HIVE_HKLM, full, L"NetbiosOptions", &opt_nb) || opt_nb != 2) nb_bad++;
        }
        RegCloseKey(hNetbt);
    }
    if (nb_total > 0 && nb_bad == 0) {
        ui_log(st, LOG_OK, L"NetBIOS sobre TCP/IP (NBT-NS) deshabilitado en %d interfaces.", nb_total);
        audit_add_score(st, 6, 6);
    } else {
        ui_log(st, LOG_AVISO, L"NetBIOS sobre TCP/IP activo en %d de %d interfaces.", nb_bad, nb_total);
        audit_add_score(st, 6, 0);
        audit_add_finding(st, 6, SEV_ALTO, 1, L"NetBIOS sobre TCP/IP (NBT-NS) habilitado",
                          L"Expone el puerto UDP 137 a envenenamiento en redes locales.",
                          L"vigia-windows.exe --apply --profile basic");
    }

    DWORD smb1_val = 99;
    bool has_smb1_key = reg_read_dword(HIVE_HKLM,
                                       L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
                                       L"SMB1", &smb1_val);
    DWORD mrx_start = 0;
    bool mrx_run = false;
    bool mrx_exists = query_service_start_type(L"mrxsmb10", &mrx_start, &mrx_run);

    if (has_smb1_key && smb1_val == 0) {
        ui_log(st, LOG_OK, L"SMBv1 deshabilitado en servidor (SMB1 = 0).");
        audit_add_score(st, 8, 8);
    } else if (sys->build_number >= 16299 && !mrx_exists && (!has_smb1_key || smb1_val != 1)) {
        ui_log(st, LOG_OK, L"SMBv1 no instalado en el sistema (mrxsmb10 ausente; --apply añade SMB1=0 de refuerzo).");
        audit_add_score(st, 8, 8);
    } else {
        ui_log(st, LOG_RIESGO, L"SMBv1 activo o sin bloquear explícitamente en LanmanServer.");
        audit_add_score(st, 8, 0);
        audit_add_finding(st, 8, SEV_CRITICO, 1, L"SMBv1 no bloqueado en LanmanServer",
                          L"SMBv1 es un protocolo obsoleto vector de gusanos como EternalBlue.",
                          L"vigia-windows.exe --apply --profile basic");
    }

    check_dword_control(st, HIVE_HKLM,
                        L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", L"RequireSecuritySignature", 1,
                        5, SEV_MEDIO, 1,
                        L"Firma SMB requerida en cliente (RequireSecuritySignature = 1).",
                        L"Firma SMB en cliente no exigida (posible SMB relay).",
                        L"Exigir firma SMB previene ataques de retransmisión de credenciales.",
                        L"vigia-windows.exe --apply --profile basic");
}

static void audit_module_2_identity(const SystemInfo *sys, AuditState *st) {
    ui_section(2, 6, L"Identidad, Credenciales y Privilegios");

    DWORD lua = 0, prompt = 0, desktop = 0;
    bool uac_ok = reg_read_dword(HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"EnableLUA", &lua) && lua == 1 &&
                  reg_read_dword(HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"PromptOnSecureDesktop", &desktop) && desktop == 1 &&
                  reg_read_dword(HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"ConsentPromptBehaviorAdmin", &prompt) &&
                  (prompt == 1 || prompt == 2);

    if (uac_ok) {
        ui_log(st, LOG_OK, L"UAC endurecido (EnableLUA=1, SecureDesktop=1, ConsentPrompt=%lu).", prompt);
        audit_add_score(st, 8, 8);
    } else {
        ui_log(st, LOG_RIESGO, L"UAC permisivo o sin Secure Desktop.");
        audit_add_score(st, 8, 2);
        audit_add_finding(st, 8, SEV_ALTO, 2, L"Configuración UAC débil",
                          L"Permite elevación silenciosa o fuera de Escritorio Seguro.",
                          L"vigia-windows.exe --apply --profile basic");
    }

    DWORD wdigest_val = 99;
    if (reg_read_dword(HIVE_HKLM, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
                       L"UseLogonCredential", &wdigest_val) && wdigest_val == 0) {
        ui_log(st, LOG_OK, L"WDigest desactivado explícitamente (UseLogonCredential = 0).");
        audit_add_score(st, 8, 8);
    } else if (sys->build_number >= 9600 && wdigest_val != 1) {
        ui_log(st, LOG_AVISO, L"WDigest desactivado por defecto en W8.1+, sin bloqueo explícito UseLogonCredential=0.");
        audit_add_score(st, 8, 5);
        audit_add_finding(st, 3, SEV_BAJO, 2, L"Falta refuerzo explícito de WDigest (UseLogonCredential=0)",
                          L"Aunque está desactivado por defecto en W8.1/10/11, fijarlo a 0 evita reactivaciones.",
                          L"vigia-windows.exe --apply --profile basic");
    } else {
        ui_log(st, LOG_RIESGO, L"WDigest activo o vulnerable a captura en texto plano en LSASS.");
        audit_add_score(st, 8, 0);
        audit_add_finding(st, 8, SEV_CRITICO, 2, L"WDigest habilitado en LSASS",
                          L"WDigest puede cachear contraseñas en texto plano en memoria LSASS.",
                          L"vigia-windows.exe --apply --profile basic");
    }

    if (sys->build_number >= 9600) {
        DWORD ppl = 0;
        if (reg_read_dword(HIVE_HKLM, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"RunAsPPL", &ppl) && ppl >= 1) {
            ui_log(st, LOG_OK, L"LSA Protection (RunAsPPL = %lu) activa.", ppl);
            audit_add_score(st, 6, 6);
        } else {
            ui_log(st, LOG_AVISO, L"LSA Protection (RunAsPPL) no habilitada (disponible en Perfil Intermedio).");
            audit_add_score(st, 6, 0);
            audit_add_finding(st, 6, SEV_MEDIO, 2, L"LSASS sin protección PPL (RunAsPPL)",
                              L"Activar RunAsPPL dificulta el volcado de memoria de LSASS por procesos administradores.",
                              L"vigia-windows.exe --apply --profile intermediate");
        }
    } else {
        ui_log(st, LOG_OMITIDO, L"LSA Protection (RunAsPPL) requiere Windows 8.1 o superior.");
    }

    check_dword_control(st, HIVE_HKLM,
                        L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LmCompatibilityLevel", 5,
                        6, SEV_ALTO, 2,
                        L"NTLM restringido a NTLMv2 únicamente (LmCompatibilityLevel = 5).",
                        L"LmCompatibilityLevel inferior a 5 (permite LM/NTLMv1 legado).",
                        L"LM y NTLMv1 son vulnerables a descifrado rápido offline.",
                        L"vigia-windows.exe --apply --profile basic");

    check_dword_control(st, HIVE_HKLM,
                        L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"RestrictAnonymous", 1,
                        5, SEV_MEDIO, 2,
                        L"Acceso anónimo restringido (RestrictAnonymous = 1).",
                        L"Enumeración anónima no restringida (RestrictAnonymous != 1).",
                        L"Facilita enumeración remota de cuentas y recursos compartidos.",
                        L"vigia-windows.exe --apply --profile basic");

    wchar_t cached[32] = {0};
    if (reg_read_sz(HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
                    L"CachedLogonsCount", cached, 32) && _wtoi(cached) <= 2) {
        ui_log(st, LOG_OK, L"Caché de credenciales reducida (CachedLogonsCount = %ls).", cached);
        audit_add_score(st, 3, 3);
    } else {
        ui_log(st, LOG_AVISO, L"CachedLogonsCount por defecto (%ls).", cached[0] ? cached : L"10");
        audit_add_score(st, 3, 1);
    }

    if (!sys->has_local_password) {
        ui_log(st, LOG_RIESGO, L"La cuenta '%ls' no tiene contraseña configurada.", sys->username);
        audit_add_finding(st, 9, SEV_CRITICO, 2, L"Cuenta local sin contraseña configurada",
                          L"Una cuenta sin contraseña debilita el inicio de sesión físico y UAC con credencial.",
                          L"Configura una contraseña robusta >= 12 caracteres (KeePassXC)");
    } else if (sys->passwd_notreqd_flag) {
        ui_log(st, LOG_INFO, L"La cuenta '%ls' tiene contraseña, pero conserva el flag legado UF_PASSWD_NOTREQD (opcional: net user \"%ls\" /PasswordReq:Yes).",
               sys->username, sys->username);
    } else {
        ui_log(st, LOG_OK, L"La cuenta '%ls' tiene contraseña local y PasswordRequired activo.", sys->username);
    }
}

static void audit_module_3_execution(const SystemInfo *sys, AuditState *st) {
    ui_section(3, 6, L"Control de Ejecución, Medios Extraíbles y MotW");

    check_dword_control(st, HIVE_HKCU,
                        L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced", L"HideFileExt", 0,
                        5, SEV_MEDIO, 3,
                        L"Extensiones de archivo visibles (HideFileExt = 0).",
                        L"Extensiones conocidas ocultas (riesgo de doble extensión .pdf.exe).",
                        L"Ocultar extensiones facilita ataques de ingeniería social con ejecutables disfrazados.",
                        L"vigia-windows.exe --apply --profile basic");

    check_dword_control(st, HIVE_HKLM,
                        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", L"NoDriveTypeAutoRun", 0xFF,
                        5, SEV_MEDIO, 3,
                        L"AutoRun deshabilitado en todas las unidades (0xFF).",
                        L"AutoRun no bloqueado completamente.",
                        L"Unidades extraíbles podrían disparar acciones automáticas al conectarse.",
                        L"vigia-windows.exe --apply --profile basic");

    check_dword_control(st, HIVE_HKLM,
                        L"SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}",
                        L"Deny_Execute", 1,
                        6, SEV_ALTO, 3,
                        L"Ejecución directa desde USB bloqueada (Deny_Execute = 1).",
                        L"Se permite ejecutar binarios directamente desde memorias USB.",
                        L"Bloquear ejecución en USB frena malware propagado por pendrives.",
                        L"vigia-windows.exe --apply --profile basic");

    check_dword_control(st, HIVE_HKLM,
                        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments", L"SaveZoneInformation", 2,
                        4, SEV_MEDIO, 3,
                        L"Mark-of-the-Web (MotW) preservado (SaveZoneInformation = 2).",
                        L"SaveZoneInformation != 2 (MotW podría omitirse).",
                        L"MotW permite que SmartScreen y Office identifiquen archivos descargados de Internet.",
                        L"vigia-windows.exe --apply --profile basic");

    DWORD wsh = 1;
    if (reg_read_dword(HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows Script Host\\Settings", L"Enabled", &wsh) && wsh == 0) {
        ui_log(st, LOG_OK, L"Windows Script Host (WSH) deshabilitado.");
        audit_add_score(st, 7, 7);
    } else {
        ui_log(st, LOG_AVISO, L"Windows Script Host (WSH) activo (ejecuta .vbs/.js).");
        audit_add_score(st, 7, 0);
        audit_add_finding(st, 7, SEV_ALTO, 3, L"Windows Script Host (WSH) habilitado",
                          L"Scripts .vbs, .js y .wsf son un vector frecuente de infección inicial.",
                          L"vigia-windows.exe --apply --profile intermediate");
    }

    if (sys->is_home) {
        wchar_t dbg[128] = {0};
        if (reg_read_sz(HIVE_HKLM,
                        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\mshta.exe",
                        L"Debugger", dbg, 128) && dbg[0] != L'\0') {
            ui_log(st, LOG_OK, L"Edición Home: bloqueo IFEO activo sobre mshta.exe.");
            audit_add_score(st, 5, 5);
        } else {
            ui_log(st, LOG_AVISO, L"Edición Home sin bloqueo IFEO sobre mshta.exe/wscript.exe.");
            audit_add_score(st, 5, 0);
        }
    } else {
        DWORD srp_def = 0;
        bool has_srp_paths = false;
        HKEY hSrpPaths = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                          L"SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers\\0\\Paths",
                          0, KEY_READ | KEY_WOW64_64KEY, &hSrpPaths) == ERROR_SUCCESS) {
            wchar_t child[128];
            DWORD cch = 127;
            if (RegEnumKeyExW(hSrpPaths, 0, child, &cch, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
                has_srp_paths = true;
            }
            RegCloseKey(hSrpPaths);
        }
        if (reg_read_dword(HIVE_HKLM, L"SOFTWARE\\Policies\\Microsoft\\Windows\\Safer\\CodeIdentifiers",
                           L"DefaultLevel", &srp_def) && srp_def > 0 && has_srp_paths) {
            ui_log(st, LOG_OK, L"Políticas SRP configuradas sobre rutas temporales.");
            audit_add_score(st, 5, 5);
        } else {
            ui_log(st, LOG_AVISO, L"Sin reglas SRP activas en carpetas temporales.");
            audit_add_score(st, 5, 0);
        }
    }
}

static void audit_module_4_memory(const SystemInfo *sys, AuditState *st) {
    ui_section(4, 6, L"Mitigaciones de Memoria y Exploits");

    check_dword_control(st, HIVE_HKLM,
                        L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel",
                        L"DisableExceptionChainValidation", 0,
                        4, SEV_MEDIO, 4,
                        L"SEHOP activo (DisableExceptionChainValidation = 0).",
                        L"SEHOP deshabilitado en el registro del kernel.",
                        L"SEHOP mitiga sobrescritura de manejadores de excepción SEH.",
                        L"vigia-windows.exe --apply --profile basic");

    char bcd_out[4096] = {0};
    DWORD ec = 1;
    if (run_cmd_capture(L"bcdedit /enum {current}", bcd_out, sizeof(bcd_out), &ec) && ec == 0) {
        if (strstr(bcd_out, "OptOut") != NULL || strstr(bcd_out, "AlwaysOn") != NULL) {
            ui_log(st, LOG_OK, L"DEP configurado en OptOut/AlwaysOn.");
            audit_add_score(st, 5, 5);
        } else {
            ui_log(st, LOG_AVISO, L"DEP en modo básico (OptIn); recomendado OptOut.");
            audit_add_score(st, 5, 2);
            audit_add_finding(st, 5, SEV_MEDIO, 4, L"DEP en modo OptIn",
                              L"OptOut extiende la prevención de ejecución de datos a la mayoría de procesos.",
                              L"bcdedit /set {current} nx OptOut");
        }
    } else {
        ui_log(st, LOG_OMITIDO, L"Lectura de DEP vía bcdedit omitida (requiere privilegios de Administrador).");
    }

    if (sys->build_number >= 9600) {
        wchar_t ss_val[64] = {0};
        DWORD en_ss = 0;
        bool ss_ok = (reg_read_sz(HIVE_HKLM, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer",
                                  L"SmartScreenEnabled", ss_val, 64) &&
                      (_wcsicmp(ss_val, L"RequireAdmin") == 0 || _wcsicmp(ss_val, L"Block") == 0)) ||
                     (reg_read_dword(HIVE_HKLM, L"SOFTWARE\\Policies\\Microsoft\\Windows\\System",
                                     L"EnableSmartScreen", &en_ss) && en_ss == 1);
        if (ss_ok) {
            ui_log(st, LOG_OK, L"SmartScreen configurado en modo estricto.");
            audit_add_score(st, 5, 5);
        } else {
            ui_log(st, LOG_AVISO, L"SmartScreen no endurecido en modo Block/RequireAdmin.");
            audit_add_score(st, 5, 2);
        }
    }

    check_dword_control(st, HIVE_HKLM,
                        L"SYSTEM\\CurrentControlSet\\Control\\Remote Assistance", L"fAllowToGetHelp", 0,
                        4, SEV_MEDIO, 4,
                        L"Asistencia Remota deshabilitada (fAllowToGetHelp = 0).",
                        L"Asistencia Remota habilitada.",
                        L"Reduce la superficie de acceso remoto no solicitado.",
                        L"vigia-windows.exe --apply --profile basic");

    if (!sys->av_detected) {
        DWORD wd_start = 0;
        bool wd_run = false;
        if (query_service_start_type(L"WinDefend", &wd_start, &wd_run)) {
            ui_log(st, LOG_AVISO, L"SecurityCenter2 vacío y servicio WinDefend %ls (StartType=%lu).",
                   wd_run ? L"activo" : L"detenido", wd_start);
        } else {
            ui_log(st, LOG_INFO, L"Sin motor AV en SecurityCenter2 ni servicio WinDefend (común en LTSC/ISOs ligeras sin Defender).");
        }
    }
    if (sys->build_number >= 16299 && sys->defender_active) {
        ui_log(st, LOG_INFO, L"Microsoft Defender activo en build >= 16299 (compatible con reglas ASR).");
    } else {
        ui_log(st, LOG_OMITIDO, L"Reglas ASR de Defender no aplican (AV externo, Defender ausente o build < 16299).");
    }
}

static void audit_module_5_services(AuditState *st) {
    ui_section(5, 6, L"Superficie de Servicios de Red");

    size_t count = 0;
    const ServiceSpec *svcs = vigia_get_service_specs(&count);
    for (size_t i = 0; i < count; i++) {
        DWORD start = 0;
        bool running = false;
        if (!query_service_start_type(svcs[i].name, &start, &running)) {
            ui_log(st, LOG_OMITIDO, L"Servicio %ls no presente en esta edición.", svcs[i].name);
            continue;
        }
        if (svcs[i].optional_spooler) {
            if (start == SERVICE_DISABLED) {
                ui_log(st, LOG_OK, L"%ls deshabilitado.", svcs[i].display);
            } else {
                ui_log(st, LOG_INFO, L"%ls activo (opcional con --disable-spooler; desactiva impresoras/PDF).", svcs[i].display);
            }
            continue;
        }
        if (start == SERVICE_DISABLED && !running) {
            ui_log(st, LOG_OK, L"%ls deshabilitado.", svcs[i].display);
            audit_add_score(st, 3, 3);
        } else {
            ui_log(st, LOG_AVISO, L"%ls habilitado (StartType=%lu, %ls).",
                   svcs[i].display, start, running ? L"en ejecución" : L"detenido");
            audit_add_score(st, 3, 0);
            wchar_t title[160];
            _snwprintf(title, 159, L"Servicio de red innecesario activo: %ls", svcs[i].name);
            audit_add_finding(st, 3, SEV_MEDIO, 5, title,
                              L"Deshabilitar servicios de red no usados reduce exposición lateral.",
                              L"vigia-windows.exe --apply --profile basic");
        }
    }
}

static void audit_module_6_logging(const SystemInfo *sys, AuditState *st) {
    ui_section(6, 6, L"PowerShell, Telemetría Forense y Auditoría");

    wchar_t ep[64] = {0};
    if (!reg_read_sz(HIVE_HKLM, L"SOFTWARE\\Microsoft\\PowerShell\\1\\ShellIds\\Microsoft.PowerShell",
                     L"ExecutionPolicy", ep, 64) || ep[0] == L'\0') {
        ui_log(st, LOG_OK, L"PowerShell ExecutionPolicy por defecto del sistema (Restricted en cliente).");
        audit_add_score(st, 3, 3);
    } else if (_wcsicmp(ep, L"Unrestricted") == 0 || _wcsicmp(ep, L"Bypass") == 0) {
        ui_log(st, LOG_AVISO, L"PowerShell ExecutionPolicy permisiva (%ls).", ep);
        audit_add_score(st, 3, 0);
        audit_add_finding(st, 3, SEV_MEDIO, 6, L"PowerShell ExecutionPolicy permisiva",
                          L"Permitir Bypass/Unrestricted facilita ejecutar scripts .ps1 sin firma.",
                          L"vigia-windows.exe --apply --profile basic");
    } else {
        ui_log(st, LOG_OK, L"PowerShell ExecutionPolicy = %ls.", ep);
        audit_add_score(st, 3, 3);
    }

    check_dword_control(st, HIVE_HKLM,
                        L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",
                        L"EnableScriptBlockLogging", 1,
                        5, SEV_MEDIO, 6,
                        L"PowerShell Script Block Logging activo.",
                        L"PowerShell Script Block Logging desactivado.",
                        L"Impide auditar scripts ofuscados ejecutados en memoria.",
                        L"vigia-windows.exe --apply --profile basic");

    check_dword_control(st, HIVE_HKLM,
                        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit",
                        L"ProcessCreationIncludeCmdLine_Enabled", 1,
                        5, SEV_MEDIO, 6,
                        L"Auditoría de línea de comandos en Event ID 4688 activa.",
                        L"Event ID 4688 no registra argumentos de línea de comandos.",
                        L"Sin argumentos de proceso se pierde visibilidad forense ante ataques LOLBins.",
                        L"vigia-windows.exe --apply --profile basic");

    char wbuf[2048] = {0};
    DWORD ec = 1;
    if (run_cmd_capture(L"wevtutil gl Security", wbuf, sizeof(wbuf), &ec) && ec == 0) {
        const char *p = strstr(wbuf, "maxSize:");
        if (p) {
            unsigned long long sz = _strtoui64(p + 8, NULL, 10);
            if (sz >= 67108864ULL) {
                ui_log(st, LOG_OK, L"Log Security con tamaño >= 64 MB (%llu MB).", sz / (1024ULL * 1024ULL));
                audit_add_score(st, 3, 3);
            } else {
                ui_log(st, LOG_AVISO, L"Log Security pequeño (%llu MB; recomendado 64 MB).", sz / (1024ULL * 1024ULL));
                audit_add_score(st, 3, 1);
            }
        }
    } else {
        ui_log(st, LOG_OMITIDO, L"Tamaño de log Security omitido (requiere elevación en algunos equipos).");
    }

    DWORD sys_start = 0;
    bool sys_run = false;
    if (query_service_start_type(L"Sysmon64", &sys_start, &sys_run) ||
        query_service_start_type(L"Sysmon", &sys_start, &sys_run)) {
        ui_log(st, LOG_OK, L"Sysmon detectado (%ls).", sys_run ? L"En ejecución" : L"Instalado");
    } else if (sys->build_number >= 10240) {
        ui_log(st, LOG_INFO, L"Sysmon no instalado (opcional con --sysmon para telemetría avanzada).");
    }
}

static int cmp_finding_desc(const void *a, const void *b) {
    const Finding *fa = (const Finding *)a;
    const Finding *fb = (const Finding *)b;
    return fb->weight - fa->weight;
}

static const wchar_t *sev_label(Severity s) {
    switch (s) {
        case SEV_CRITICO: return L"RIESGO CRÍTICO";
        case SEV_ALTO:    return L"ALTO";
        case SEV_MEDIO:   return L"MEDIO";
        default:          return L"BAJO";
    }
}

static void export_markdown_report(const SystemInfo *sys, const AuditState *st, int pct, double score5) {
    SYSTEMTIME lt;
    GetLocalTime(&lt);
    wchar_t fname[128];
    _snwprintf(fname, 127, L"auditoria_windows_%04d-%02d-%02d.md", lt.wYear, lt.wMonth, lt.wDay);

    FILE *f = _wfopen(fname, L"wb");
    if (!f) {
        ui_log(NULL, LOG_RIESGO, L"No se pudo guardar el reporte %ls.", fname);
        return;
    }

    char utf8[2048];
    fprintf(f, "# Auditoría de Seguridad - Vigía Windows v%s\n\n", VIGIA_VERSION_A);
    fprintf(f, "- **Autor:** Kenny Waddell (https://github.com/KennyWaddell/) · **Licencia:** GPLv3\n");
    fprintf(f, "- **Fecha:** %04d-%02d-%02d %02d:%02d\n", lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute);
    wide_to_utf8(sys->os_name, utf8, sizeof(utf8));
    fprintf(f, "- **Sistema:** %s (Build %lu · %s)\n", utf8, sys->build_number, sys->is_64bit ? "x64" : "x86");
    wide_to_utf8(sys->edition_id, utf8, sizeof(utf8));
    fprintf(f, "- **Edición:** %s · **RAM:** %llu MB · **Privilegios:** %s\n",
            utf8, (unsigned long long)sys->ram_mb, sys->is_admin ? "Administrador" : "Usuario estándar");
    wide_to_utf8(sys->av_detected ? sys->av_names : L"No detectado", utf8, sizeof(utf8));
    fprintf(f, "- **Antivirus (SecurityCenter2):** %s\n", utf8);
    fprintf(f, "- **Postura de Seguridad:** **%d/100 (%.1f/5.0)**\n", pct, score5);
    fprintf(f, "- **Resumen:** %d OK | %d Info | %d Avisos | %d Riesgos | %d Omitidos\n\n",
            st->cnt_ok, st->cnt_info, st->cnt_aviso, st->cnt_riesgo, st->cnt_omitido);

    fprintf(f, "## Detalle de comprobaciones\n\n");
    for (int i = 0; i < st->line_count; i++) {
        wide_to_utf8(st->lines[i].text, utf8, sizeof(utf8));
        switch (st->lines[i].level) {
            case LOG_OK:      fprintf(f, "- [x] **OK:** %s\n", utf8); break;
            case LOG_INFO:    fprintf(f, "- **INFO:** %s\n", utf8); break;
            case LOG_AVISO:   fprintf(f, "- [ ] **AVISO:** %s\n", utf8); break;
            case LOG_RIESGO:  fprintf(f, "- [ ] **RIESGO:** %s\n", utf8); break;
            case LOG_OMITIDO: fprintf(f, "- [ ] **OMITIDO:** %s\n", utf8); break;
        }
    }

    fprintf(f, "\n## Top mejoras recomendadas\n\n");
    if (st->finding_count == 0) {
        fprintf(f, "Sin mejoras prioritarias pendientes.\n");
    } else {
        int lim = (st->finding_count < 10) ? st->finding_count : 10;
        for (int i = 0; i < lim; i++) {
            char t[512], d[768], a[512], sv[64];
            wide_to_utf8(sev_label(st->findings[i].severity), sv, sizeof(sv));
            wide_to_utf8(st->findings[i].title, t, sizeof(t));
            wide_to_utf8(st->findings[i].detail, d, sizeof(d));
            wide_to_utf8(st->findings[i].action, a, sizeof(a));
            fprintf(f, "- [ ] **[%s · Peso %d]** %s\n  - Motivo: %s\n  - Acción: `%s`\n",
                    sv, st->findings[i].weight, t, d, a);
        }
    }

    fprintf(f, "\n---\n\n## Limitaciones técnicas\n\n");
    fprintf(f, "- `vigia-windows` reduce significativamente la superficie de ataque, pero **no sustituye** a un motor antimalware actualizado.\n");
    fprintf(f, "- No detiene a un usuario que ejecute binarios maliciosos manualmente otorgándoles privilegios de **Administrador**.\n");
    fprintf(f, "- No suple la ausencia de parches de seguridad del kernel en sistemas fuera de soporte oficial (Windows 7 / Windows 8.1).\n\n");

    fprintf(f, "## Guía de defensa en profundidad (OPSEC)\n\n");
    fprintf(f, "- **Firewall saliente ligero:** Considera combinar estas reglas con **simplewall** en modo lista blanca para bloquear conexiones salientes no autorizadas.\n");
    fprintf(f, "- **Contraseñas locales y gestor:** Utiliza contraseñas aleatorias de **>= 12 caracteres** gestionadas en **KeePassXC**.\n");
    fprintf(f, "- **Verificación previa:** Analiza ejecutables/archivos `.exe` y `.zip` en **VirusTotal** y verifica sus hashes **SHA-256** antes de abrirlos.\n");
    fprintf(f, "- **Higiene de software:** Evita activadores piratas (KMS, cracks, repacks), mantén el navegador actualizado y usa bloqueo de publicidad/scripts agresivo (p. ej. uBlock Origin).\n");

    fclose(f);
    ui_log(NULL, LOG_OK, L"Reporte guardado en %ls", fname);
}

int run_audit(const SystemInfo *sys, const RunOptions *opt, AuditState *st, bool generate_md) {
    (void)opt;
    ZeroMemory(st, sizeof(*st));

    ui_print_banner(sys, L"Fase 1 · Auditoría Read-Only del Sistema");
    ui_kv(L"Sistema", sys->os_name);
    wchar_t meta[128];
    _snwprintf(meta, 127, L"Edición %ls · Build %lu · %ls · RAM %llu MB",
               sys->edition_id[0] ? sys->edition_id : L"N/A",
               sys->build_number, sys->is_64bit ? L"64-bit" : L"32-bit",
               (unsigned long long)sys->ram_mb);
    ui_kv(L"Hardware/OS", meta);
    ui_kv(L"Permisos", sys->is_admin ? L"Administrador (auditoría completa)" : L"Usuario estándar (algunas consultas limitadas)");
    ui_kv(L"Antivirus", sys->av_detected ? sys->av_names : L"Sin AV reportado en SecurityCenter2");
    ui_hr(sys);

    audit_module_1_network(sys, st);
    audit_module_2_identity(sys, st);
    audit_module_3_execution(sys, st);
    audit_module_4_memory(sys, st);
    audit_module_5_services(st);
    audit_module_6_logging(sys, st);

    if (st->finding_count > 1) {
        qsort(st->findings, (size_t)st->finding_count, sizeof(Finding), cmp_finding_desc);
    }

    int pct = 0;
    double score5 = 0.0;
    compute_security_score(st, &pct, &score5);

    ui_wprintf(L"\n");
    ui_hr(sys);
    ui_progress_bar(sys, pct, score5);
    ui_wprintf(L"  Resumen: %d OK · %d Info · %d Avisos · %d Riesgos · %d Omitidos\n",
               st->cnt_ok, st->cnt_info, st->cnt_aviso, st->cnt_riesgo, st->cnt_omitido);
    ui_hr(sys);

    if (st->finding_count > 0) {
        ui_print_color(FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY,
                       "\x1b[1;36m", L"\n  TOP MEJORAS RECOMENDADAS (Por prioridad)\n");
        int lim = (st->finding_count < 10) ? st->finding_count : 10;
        for (int i = 0; i < lim; i++) {
            const Finding *f = &st->findings[i];
            ui_wprintf(L"\n  %d. [%ls · Peso %d] %ls\n", i + 1, sev_label(f->severity), f->weight, f->title);
            ui_wprintf(L"     Motivo : %ls\n", f->detail);
            ui_wprintf(L"     Acción : %ls\n", f->action);
        }
        ui_wprintf(L"\n");
    }

    if (generate_md) {
        export_markdown_report(sys, st, pct, score5);
    }
    return 0;
}
