#ifndef VIGIA_H
#define VIGIA_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shlobj.h>
#include <shellapi.h>
#include <iphlpapi.h>
#include <lm.h>
#include <bcrypt.h>
#include <wbemidl.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define VIGIA_VERSION L"0.1.0-beta"
#define VIGIA_VERSION_A "0.1.0-beta"
#define VIGIA_AUTHOR L"Kenny Waddell"
#define VIGIA_REPO L"https://github.com/KennyWaddell/"

#define VIGIA_MAX_FINDINGS 256
#define VIGIA_MAX_LINES    512
#define VIGIA_MAX_IFACES   32

typedef enum {
    LOG_OK = 0,
    LOG_INFO,
    LOG_AVISO,
    LOG_RIESGO,
    LOG_OMITIDO
} LogLevel;

typedef enum {
    SEV_BAJO = 1,
    SEV_MEDIO = 2,
    SEV_ALTO = 3,
    SEV_CRITICO = 4
} Severity;

typedef enum {
    PROFILE_NONE = 0,
    PROFILE_BASIC = 1,
    PROFILE_INTERMEDIATE = 2
} ProfileLevel;

typedef enum {
    DNS_NONE = 0,
    DNS_QUAD9,
    DNS_ADGUARD,
    DNS_NEXTDNS,
    DNS_CLOUDFLARE,
    DNS_MULLVAD
} DnsProvider;

typedef enum {
    MODE_INTERACTIVE = 0,
    MODE_REPORT,
    MODE_DRY_RUN,
    MODE_APPLY,
    MODE_VERIFY,
    MODE_EXPORT_BAT,
    MODE_HELP,
    MODE_VERSION
} CliMode;

typedef struct {
    CliMode mode;
    ProfileLevel profile;
    DnsProvider dns_provider;
    wchar_t nextdns_id[64];
    bool opt_spooler;
    bool opt_srp_appdata;
    bool opt_ps_transcript;
    bool opt_sysmon;
    bool no_color;
    bool plain_ascii;
    bool yes_confirm;
} RunOptions;

typedef struct {
    wchar_t adapter_guid[64];
    wchar_t friendly_name[128];
    ULONG if_index;
    bool is_up;
    bool ipv4_dhcp;
    wchar_t ipv4_dns[256];
    wchar_t ipv6_dns[256];
} NetIfaceInfo;

typedef struct {
    wchar_t os_name[128];
    wchar_t edition_id[64];
    wchar_t display_version[64];
    DWORD build_number;
    bool is_win11;
    bool is_win10;
    bool is_win81;
    bool is_win7;
    bool is_home;
    bool is_ltsc;
    bool is_64bit;
    uint64_t ram_mb;
    bool is_admin;
    wchar_t av_names[256];
    bool av_detected;
    bool defender_active;
    bool has_local_password;
    bool passwd_notreqd_flag;
    bool limit_blank_pwd;
    wchar_t username[128];
    NetIfaceInfo ifaces[VIGIA_MAX_IFACES];
    int iface_count;
    bool is_console;
    bool use_vt;
    bool use_unicode_box;
} SystemInfo;

typedef enum {
    HIVE_HKLM = 0,
    HIVE_HKCU
} RegHive;

typedef enum {
    RTYPE_DWORD = 0,
    RTYPE_SZ
} RegValType;

typedef struct {
    int module_id;
    const wchar_t *module_name;
    RegHive hive;
    const wchar_t *subkey;
    const wchar_t *value_name;
    RegValType val_type;
    DWORD dword_val;
    const wchar_t *str_val;
    ProfileLevel min_profile;
    DWORD min_build;
    bool require_non_home;
    bool require_home;
    bool opt_srp_appdata;
    bool opt_ps_transcript;
    bool require_local_pwd;
    bool delete_subkey_on_revert;
    const wchar_t *desc;
} RegChangeSpec;

typedef struct {
    const wchar_t *name;
    const wchar_t *display;
    ProfileLevel min_profile;
    bool optional_spooler;
    const wchar_t *warning;
} ServiceSpec;

typedef struct {
    int weight;
    Severity severity;
    int module_id;
    wchar_t title[160];
    wchar_t detail[320];
    wchar_t action[256];
} Finding;

typedef struct {
    LogLevel level;
    wchar_t text[512];
} AuditLine;

typedef struct {
    int cnt_ok;
    int cnt_info;
    int cnt_aviso;
    int cnt_riesgo;
    int cnt_omitido;
    int earned_weight;
    int max_weight;
    Finding findings[VIGIA_MAX_FINDINGS];
    int finding_count;
    AuditLine lines[VIGIA_MAX_LINES];
    int line_count;
} AuditState;

typedef struct {
    const wchar_t *name;
    const wchar_t *ipv4_1;
    const wchar_t *ipv4_2;
    const wchar_t *ipv6_1;
    const wchar_t *ipv6_2;
    const wchar_t *doh_template;
} DnsProfileInfo;

/* --- Consola / UI moderna y ligera --- */
void ui_init(SystemInfo *sys, const RunOptions *opt);
void ui_wprintf(const wchar_t *fmt, ...);
void ui_print_color(WORD win_attr, const char *ansi_code, const wchar_t *text);
void ui_print_banner(const SystemInfo *sys, const wchar_t *subtitle);
void ui_section(int idx, int total, const wchar_t *title);
void ui_kv(const wchar_t *key, const wchar_t *val);
void ui_log(AuditState *st, LogLevel lvl, const wchar_t *fmt, ...);
void ui_progress_bar(const SystemInfo *sys, int pct, double score5);
void ui_hr(const SystemInfo *sys);
bool ui_confirm_prompt(const wchar_t *question);

/* --- Utilidades Win32, Registro y Procesos --- */
bool reg_read_dword(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, DWORD *out);
bool reg_read_sz(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, wchar_t *out, DWORD cch);
bool reg_write_dword(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, DWORD data);
bool reg_write_sz(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, const wchar_t *data);
bool reg_value_exists(RegHive hive, const wchar_t *subkey, const wchar_t *val_name, DWORD *out_type);
bool reg_key_exists(RegHive hive, const wchar_t *subkey);
bool vigia_is_office_installed(const wchar_t *ver);
const wchar_t *reg_hive_str(RegHive hive);

bool run_cmd_capture(const wchar_t *cmdline, char *out_buf, size_t out_cap, DWORD *out_exit);
bool run_cmd_silent(const wchar_t *cmdline, DWORD *out_exit);
bool sha256_bytes_hex(const uint8_t *data, size_t len, char out_hex[65]);
void utf8_to_wide(const char *src, wchar_t *dst, size_t dst_cch);
void wide_to_utf8(const wchar_t *src, char *dst, size_t dst_cap);

/* --- Tablas declarativas compartidas --- */
const RegChangeSpec *vigia_get_reg_specs(size_t *out_count);
const ServiceSpec *vigia_get_service_specs(size_t *out_count);
bool vigia_spec_applies(const RegChangeSpec *spec, const SystemInfo *sys, const RunOptions *opt);
const DnsProfileInfo *vigia_get_dns_info(DnsProvider p);

/* --- Lógica de puntuación y CLI --- */
int parse_cli_args(int argc, wchar_t **argv, RunOptions *opt);
void compute_security_score(const AuditState *st, int *out_pct, double *out_5);
void audit_add_finding(AuditState *st, int weight, Severity sev, int mod_id,
                       const wchar_t *title, const wchar_t *detail, const wchar_t *action);
void audit_add_score(AuditState *st, int max_pts, int earned_pts);

/* --- Módulos de las 4 Fases --- */
void detect_system_info(SystemInfo *sys);
int run_audit(const SystemInfo *sys, const RunOptions *opt, AuditState *st, bool generate_md);
int run_dry_run(const SystemInfo *sys, const RunOptions *opt);
int create_backup_and_revert(const SystemInfo *sys, const RunOptions *opt, wchar_t *out_dir, size_t out_cch);
int apply_hardening(const SystemInfo *sys, const RunOptions *opt);
int run_verification(const SystemInfo *sys, const RunOptions *opt);
int export_apply_bat(const SystemInfo *sys, const RunOptions *opt, const wchar_t *filepath);

#endif /* VIGIA_H */
