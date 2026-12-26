#include <stdio.h>
#include <wchar.h>

#include "../src/paths.h"
#include "../src/rules.h"
#include "../src/status.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

#define SEC100NS 10000000ULL

static FILETIME ft(ULONGLONG v)
{
    FILETIME f;
    f.dwLowDateTime = (DWORD)(v & 0xFFFFFFFFULL);
    f.dwHighDateTime = (DWORD)(v >> 32);
    return f;
}

static const ULONGLONG BASE = 133000000000000000ULL;

static FILETIME before(ULONGLONG seconds)
{
    return ft(BASE - seconds * SEC100NS);
}

static void test_tray_state(void)
{
    CHECK(status_tray_state(0, FALSE) == TW_TRAY_NORMAL);
    CHECK(status_tray_state(0, TRUE) == TW_TRAY_KISITLI);
    CHECK(status_tray_state(2, FALSE) == TW_TRAY_UYARI);
    CHECK(status_tray_state(1, TRUE) == TW_TRAY_UYARI);
}

static void test_headline(void)
{
    wchar_t out[128];
    CHECK(status_headline(out, 128, FALSE, 2) && wcscmp(out, L"İzleme açık · 2 okunmamış uyarı") == 0);
    CHECK(status_headline(out, 128, FALSE, 0) && wcscmp(out, L"İzleme açık · okunmamış uyarı yok") == 0);
    CHECK(status_headline(out, 128, TRUE, 0) && wcscmp(out, L"İzleme kısıtlı · okunmamış uyarı yok") == 0);
    CHECK(status_headline(out, 128, TRUE, 1) && wcscmp(out, L"İzleme kısıtlı · 1 okunmamış uyarı") == 0);
    CHECK(!status_headline(out, 8, FALSE, 2));
    CHECK(!status_headline(out, 8, TRUE, 0));
}

static void test_ago(void)
{
    wchar_t out[64];
    FILETIME now = ft(BASE), then;

    then = before(30);
    CHECK(status_ago(out, 64, &now, &then) && wcscmp(out, L"az önce") == 0);
    then = before(5 * 60);
    CHECK(status_ago(out, 64, &now, &then) && wcscmp(out, L"5 dakika önce") == 0);
    then = before(59 * 60 + 59);
    CHECK(status_ago(out, 64, &now, &then) && wcscmp(out, L"59 dakika önce") == 0);
    then = before(2 * 3600);
    CHECK(status_ago(out, 64, &now, &then) && wcscmp(out, L"2 saat önce") == 0);
    then = before(3 * 86400);
    CHECK(status_ago(out, 64, &now, &then) && wcscmp(out, L"3 gün önce") == 0);
    then = ft(BASE + 100 * SEC100NS);
    CHECK(status_ago(out, 64, &now, &then) && wcscmp(out, L"az önce") == 0);
    CHECK(!status_ago(out, 3, &now, &then));
}

static void test_subline(void)
{
    wchar_t out[128];
    FILETIME now = ft(BASE), then = before(5 * 60);
    CHECK(status_subline(out, 128, 7, &now, &then) &&
          wcscmp(out, L"7 uygulama izleniyor · son olay 5 dakika önce") == 0);
    CHECK(status_subline(out, 128, 7, &now, NULL) && wcscmp(out, L"7 uygulama izleniyor") == 0);
    CHECK(!status_subline(out, 8, 7, &now, NULL));
}

static void test_english(void)
{
    wchar_t out[128];
    FILETIME now = ft(BASE), then = before(5 * 60);
    lang_set(LANG_EN);
    CHECK(status_headline(out, 128, FALSE, 2) && wcscmp(out, L"Monitoring on · unread alerts: 2") == 0);
    CHECK(status_headline(out, 128, TRUE, 0) && wcscmp(out, L"Monitoring limited · no unread alerts") == 0);
    CHECK(status_subline(out, 128, 7, &now, &then) &&
          wcscmp(out, L"Apps monitored: 7 · last event 5 min ago") == 0);
    lang_set(LANG_TR);
}

static void test_watched_count(void)
{
    wchar_t dir[MAX_PATH], ini[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf_s(ini, MAX_PATH, L"%lstw_status_test_%lu.ini", dir, GetCurrentProcessId());
    DeleteFileW(ini);
    rules_clear();
    rules_set_ini_path(ini);
    rules_add(L"a", L"C:\\U\\a", NULL, L"C:\\PF\\a");
    rules_add(L"b", L"C:\\U\\b", NULL, L"C:\\PF\\b");
    rules_add_decoy(L"C:\\U\\decoy.txt");
    CHECK(status_watched_count() == 2);
    CHECK(rules_set_enabled(L"b", FALSE) == ERROR_SUCCESS);
    CHECK(status_watched_count() == 1);
    DeleteFileW(ini);
}

int main(void)
{
    lang_set(LANG_TR);
    test_tray_state();
    test_headline();
    test_ago();
    test_subline();
    test_watched_count();
    test_english();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_status: all passed\n");
    return 0;
}
