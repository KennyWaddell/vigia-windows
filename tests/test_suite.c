#include "../src/vigia.h"
#include <assert.h>

static int g_passed = 0;

#define TEST_OK(name) do { printf("[PASS] %s\n", name); g_passed++; } while (0)

static void test_sha256_vectors(void) {
    char hex[65];

    assert(sha256_bytes_hex((const uint8_t *)"", 0, hex));
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    assert(sha256_bytes_hex((const uint8_t *)"abc", 3, hex));
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    TEST_OK("sha256_bytes_hex (CNG Win32)");
}

static void test_cli_parser(void) {
    RunOptions opt;
    wchar_t *argv1[] = { L"vigia-windows.exe", L"--dry-run", L"--profile", L"intermediate", L"--dns", L"quad9", L"--disable-spooler" };
    assert(parse_cli_args(7, argv1, &opt) == 0);
    assert(opt.mode == MODE_DRY_RUN);
    assert(opt.profile == PROFILE_INTERMEDIATE);
    assert(opt.dns_provider == DNS_QUAD9);
    assert(opt.opt_spooler == true);

    wchar_t *argv2[] = { L"vigia-windows.exe", L"--verificar", L"--no-color" };
    assert(parse_cli_args(3, argv2, &opt) == 0);
    assert(opt.mode == MODE_VERIFY);
    assert(opt.no_color == true);

    wchar_t *argv_bad[] = { L"vigia-windows.exe", L"--unknown-flag" };
    assert(parse_cli_args(2, argv_bad, &opt) == -1);

    wchar_t *argv_nid_ok[] = { L"vigia-windows.exe", L"--dns", L"nextdns", L"--nextdns-id", L"abc_123-XY" };
    assert(parse_cli_args(5, argv_nid_ok, &opt) == 0);
    assert(wcscmp(opt.nextdns_id, L"abc_123-XY") == 0);

    wchar_t *argv_nid_bad[] = { L"vigia-windows.exe", L"--dns", L"nextdns", L"--nextdns-id", L"abc&calc.exe" };
    assert(parse_cli_args(5, argv_nid_bad, &opt) == -1);

    TEST_OK("parse_cli_args");
}

static void test_scoring(void) {
    AuditState st;
    ZeroMemory(&st, sizeof(st));
    int pct = -1;
    double s5 = -1.0;

    compute_security_score(&st, &pct, &s5);
    assert(pct == 0 && s5 == 0.0);

    audit_add_score(&st, 10, 8);
    audit_add_score(&st, 10, 8);
    compute_security_score(&st, &pct, &s5);
    assert(pct == 80);
    assert(s5 > 3.99 && s5 < 4.01);

    TEST_OK("compute_security_score");
}

static void test_spec_filtering(void) {
    size_t count = 0;
    const RegChangeSpec *specs = vigia_get_reg_specs(&count);
    assert(count > 20);

    SystemInfo home_w7;
    ZeroMemory(&home_w7, sizeof(home_w7));
    home_w7.build_number = 7601;
    home_w7.is_home = true;
    home_w7.has_local_password = false;

    RunOptions opt;
    ZeroMemory(&opt, sizeof(opt));
    opt.profile = PROFILE_INTERMEDIATE;

    bool saw_ifeo = false;
    bool saw_win10_smartscreen = false;
    bool saw_runasppl_w7 = false;
    bool saw_uac_1 = false;
    bool saw_uac_2 = false;

    for (size_t i = 0; i < count; i++) {
        if (!vigia_spec_applies(&specs[i], &home_w7, &opt)) {
            if (wcscmp(specs[i].value_name, L"EnableSmartScreen") == 0) {
                saw_win10_smartscreen = false;
            }
            continue;
        }
        if (wcsstr(specs[i].subkey, L"Image File Execution Options")) saw_ifeo = true;
        if (wcscmp(specs[i].value_name, L"EnableSmartScreen") == 0) saw_win10_smartscreen = true;
        if (wcscmp(specs[i].value_name, L"RunAsPPL") == 0) saw_runasppl_w7 = true;
        if (wcscmp(specs[i].value_name, L"ConsentPromptBehaviorAdmin") == 0) {
            if (specs[i].dword_val == 1) saw_uac_1 = true;
            if (specs[i].dword_val == 2) saw_uac_2 = true;
        }
    }

    assert(saw_ifeo == true);
    assert(saw_win10_smartscreen == false);
    assert(saw_runasppl_w7 == false);
    assert(saw_uac_1 == false);
    assert(saw_uac_2 == true);

    home_w7.build_number = 9600;
    bool saw_runasppl_w81 = false;
    for (size_t i = 0; i < count; i++) {
        if (vigia_spec_applies(&specs[i], &home_w7, &opt) && wcscmp(specs[i].value_name, L"RunAsPPL") == 0) {
            saw_runasppl_w81 = true;
        }
    }
    assert(saw_runasppl_w81 == true);

    TEST_OK("vigia_spec_applies (Home/Win7/RunAsPPL/UAC guard)");
}

static void test_exporter_bat(void) {
    SystemInfo sys;
    ZeroMemory(&sys, sizeof(sys));
    sys.build_number = 17763;
    sys.is_64bit = true;
    sys.has_local_password = true;

    RunOptions opt;
    ZeroMemory(&opt, sizeof(opt));
    opt.profile = PROFILE_INTERMEDIATE;
    opt.no_color = true;

    const wchar_t *tmp = L"tests\\tmp_apply_test.bat";
    assert(export_apply_bat(&sys, &opt, tmp) == 0);

    FILE *f = _wfopen(tmp, L"rb");
    assert(f != NULL);
    char buf[16384] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    DeleteFileW(tmp);
    assert(n > 200);
    assert(strstr(buf, "chcp 65001") != NULL);
    assert(strstr(buf, "{0CCE9215-69AE-11D9-BED3-505054503030}") != NULL);
    assert(strstr(buf, "SysWOW64") != NULL);

    TEST_OK("export_apply_bat");
}

static void test_system_detection(void) {
    SystemInfo sys;
    detect_system_info(&sys);
    assert(sys.build_number >= 7600);
    assert(sys.ram_mb > 0);
    assert(sys.os_name[0] != L'\0');
    TEST_OK("detect_system_info (live host)");
}

int main(void) {
    test_sha256_vectors();
    test_cli_parser();
    test_scoring();
    test_spec_filtering();
    test_exporter_bat();
    test_system_detection();
    printf("\nTodas las pruebas unitarias pasaron (%d/6).\n", g_passed);
    return 0;
}
