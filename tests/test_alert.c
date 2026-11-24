#include <stdio.h>
#include <wchar.h>

#include "../src/alert.h"
#include "../src/rules.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

static void test_last_logged(void)
{
    FILETIME t, t2;
    wchar_t dir[MAX_PATH];
    decision d;
    static const wchar_t *const leaves[] = {L"x.txt", NULL};
    rules_clear();
    rules_add(L"test", L"C:\\x", leaves, L"");
    GetTempPathW(ARRAYSIZE(dir), dir);
    CHECK(alert_init_for_test(dir));
    CHECK(!alert_last_logged(&t));

    d.sev = SEV_ORTA;
    d.action = L"okudu";
    d.rule = rules_get(0);
    d.path = L"C:\\x\\y";
    alert_emit(&d, 1, L"C:\\a.exe");
    alert_drain();
    CHECK(alert_last_logged(&t));
    CHECK(t.dwLowDateTime || t.dwHighDateTime);

    alert_emit(&d, 1, L"C:\\a.exe");
    alert_drain();
    CHECK(alert_last_logged(&t2));
    CHECK(CompareFileTime(&t2, &t) >= 0);
    alert_shutdown();
    DeleteFileW(alert_jsonl_path());
}

int main(void)
{
    wchar_t out[256];

    CHECK(alert_escape_json(L"C:\\a\"b\n", out, ARRAYSIZE(out)));
    CHECK(wcscmp(out, L"C:\\\\a\\\"b\\u000a") == 0);
    CHECK(alert_escape_json(L"çğü", out, ARRAYSIZE(out)));
    CHECK(wcscmp(out, L"çğü") == 0);
    CHECK(!alert_escape_json(L"\\\\\\", out, 4));

    test_last_logged();

    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_alert: all passed\n");
    return 0;
}
