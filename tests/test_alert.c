#include <stdio.h>
#include <string.h>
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
    decision d = { SEV_NONE, NULL, NULL, NULL, NULL };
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

/* Last line of events.jsonl, UTF-8 as written. */
static void last_line(char *out, size_t cch)
{
    FILE *f;
    char line[4096];
    out[0] = '\0';
    if (_wfopen_s(&f, alert_jsonl_path(), L"rb") || !f)
        return;
    while (fgets(line, sizeof(line), f))
        strcpy_s(out, cch, line);
    fclose(f);
}

static void test_jsonl_sha256(void)
{
    wchar_t dir[MAX_PATH];
    char line[4096];
    decision d = { SEV_YUKSEK, L"şüpheli DLL yüklendi", NULL, L"C:\\App\\a.dll", NULL };
    static const wchar_t hex[] =
        L"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    rules_clear();
    rules_add(L"test", L"C:\\x", NULL, L"C:\\App");
    d.rule = rules_get(0);
    GetTempPathW(ARRAYSIZE(dir), dir);
    CHECK(alert_init_for_test(dir));

    d.sha256 = hex;
    alert_emit(&d, 7, L"C:\\App\\app.exe");
    alert_drain();
    last_line(line, sizeof(line));
    CHECK(strstr(line, "\"sha256\":\"0123456789abcdef0123456789abcdef"
                       "0123456789abcdef0123456789abcdef\"") != NULL);
    CHECK(alert_unread_count() > 0 && wcscmp(alert_unread_get(0)->sha256, hex) == 0);

    d.sha256 = NULL;
    alert_emit(&d, 7, L"C:\\App\\app.exe");
    alert_drain();
    last_line(line, sizeof(line));
    CHECK(line[0] && strstr(line, "sha256") == NULL);
    CHECK(strstr(line, "0x") == NULL); /* no access field without a process open */

    d.access = PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION;
    alert_emit(&d, 7, L"C:\\App\\app.exe");
    alert_drain();
    last_line(line, sizeof(line));
    CHECK(strstr(line, "\"eri\xc5\x9fim\":\"0x00001040\"}") != NULL);
    CHECK(strstr(line, "neden") == NULL);

    /* A name that grows too long when escaped is still logged. */
    {
        wchar_t odd[MAX_PATH * 2];
        wmemset(odd, 1, ARRAYSIZE(odd));
        wcscpy_s(odd + ARRAYSIZE(odd) - 12, 12, L"\\Login Data");
        d.path = odd;
        alert_emit(&d, 7, L"C:\\App\\app.exe");
        alert_drain();
        last_line(line, sizeof(line));
        CHECK(strstr(line, "\\\\Login Data\",\"pid\":7") != NULL);
        d.path = L"C:\\App\\a.dll";
    }

    d.access = 0;
    d.why = L"tutma: dosya \"x\"";
    alert_emit(&d, 7, L"C:\\App\\app.exe");
    alert_drain();
    last_line(line, sizeof(line));
    CHECK(strstr(line, ",\"neden\":\"tutma: dosya \\\"x\\\"\"}") != NULL);
    CHECK(alert_unread_count() > 0 && wcscmp(alert_unread_get(0)->why, L"tutma: dosya \"x\"") == 0);
    alert_shutdown();
    DeleteFileW(alert_jsonl_path());
}

/* A full queue keeps a YÜKSEK and drops an ORTA in its place. */
static void test_queue_full_keeps_high(void)
{
    wchar_t dir[MAX_PATH];
    decision d = { SEV_ORTA, L"açtı", NULL, L"C:\\x\\orta", NULL };
    int i, before, found = 0;
    rules_clear();
    rules_add(L"test", L"C:\\x", NULL, L"");
    d.rule = rules_get(0);
    GetTempPathW(ARRAYSIZE(dir), dir);
    CHECK(alert_init_for_test(dir));
    before = alert_unread_count();

    for (i = 0; i < 300; i++)
        alert_emit(&d, 1, L"C:\\a.exe");
    d.sev = SEV_YUKSEK;
    d.action = L"okudu";
    d.path = L"C:\\x\\yuksek";
    alert_emit(&d, 2, L"C:\\b.exe");
    d.path = L"C:\\x\\yuksek2";
    alert_emit(&d, 3, L"C:\\b.exe");
    alert_drain();
    for (i = 0; i < alert_unread_count(); i++)
        found += wcscmp(alert_unread_get(i)->file, L"C:\\x\\yuksek") == 0;
    CHECK(found == 1);
    CHECK(alert_unread_count() == before + 2);
    /* Still in time order: the second high is the newest. */
    CHECK(wcscmp(alert_unread_get(0)->file, L"C:\\x\\yuksek2") == 0);
    CHECK(wcscmp(alert_unread_get(1)->file, L"C:\\x\\yuksek") == 0);
    alert_shutdown();
    DeleteFileW(alert_jsonl_path());
}

static void test_emit_signed(void)
{
    wchar_t dir[MAX_PATH];
    char line[4096];
    decision d = { SEV_YUKSEK, L"okudu", NULL, L"C:\\x\\secret", NULL };
    static const wchar_t DN[] = L"C=US, O=Foo Inc., CN=Foo Inc.";

    rules_clear();
    rules_add(L"test", L"C:\\x", NULL, L"");
    d.rule = rules_get(0);
    GetTempPathW(ARRAYSIZE(dir), dir);
    CHECK(alert_init_for_test(dir));

    alert_emit_signed(&d, 7, L"C:\\App\\app.exe", DN);
    alert_drain();
    CHECK(alert_unread_count() > 0 && wcscmp(alert_unread_get(0)->signer, DN) == 0);
    last_line(line, sizeof(line));
    CHECK(line[0] && strstr(line, "Foo Inc.") == NULL); /* not written to events.jsonl */

    alert_emit(&d, 8, L"C:\\App\\app.exe");
    alert_drain();
    CHECK(alert_unread_count() > 0 && alert_unread_get(0)->signer[0] == L'\0');

    alert_emit_signed(&d, 9, L"C:\\App\\app.exe", NULL);
    alert_drain();
    CHECK(alert_unread_count() > 0 && alert_unread_get(0)->signer[0] == L'\0');

    alert_shutdown();
    DeleteFileW(alert_jsonl_path());
}

/* events.jsonl keeps its Turkish data tokens in English; only the action text follows. */
static void test_alert_jsonl_tokens_en(void)
{
    wchar_t dir[MAX_PATH];
    char line[4096];
    decision d = { SEV_YUKSEK, NULL, NULL, L"C:\\x\\seed.seco", NULL };

    lang_set(LANG_EN);
    rules_clear();
    rules_add_decoy(d.path);
    d.action = T(S_ACT_READ);
    d.rule = rules_match(d.path);
    CHECK(d.rule && d.rule->is_decoy);
    GetTempPathW(ARRAYSIZE(dir), dir);
    CHECK(alert_init_for_test(dir));
    alert_emit(&d, 7, NULL);
    alert_drain();
    last_line(line, sizeof(line));
    CHECK(strstr(line, "\"önem\":\"YÜKSEK\"") != NULL);
    CHECK(strstr(line, "\"kural\":\"tuzak\"") != NULL);
    CHECK(strstr(line, "\"eylem\":\"read\"") != NULL);
    CHECK(strstr(line, "\"exe\":\"<bilinmiyor>\"") != NULL);
    alert_shutdown();
    DeleteFileW(alert_jsonl_path());
    lang_set(LANG_TR);
}

int main(void)
{
    wchar_t out[256];
    lang_set(LANG_TR);

    CHECK(alert_escape_json(L"C:\\a\"b\n", out, ARRAYSIZE(out)));
    CHECK(wcscmp(out, L"C:\\\\a\\\"b\\u000a") == 0);
    CHECK(alert_escape_json(L"çğü", out, ARRAYSIZE(out)));
    CHECK(wcscmp(out, L"çğü") == 0);
    CHECK(!alert_escape_json(L"\\\\\\", out, 4));

    test_last_logged();
    test_jsonl_sha256();
    test_queue_full_keeps_high();
    test_emit_signed();
    test_alert_jsonl_tokens_en();

    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_alert: all passed\n");
    return 0;
}
