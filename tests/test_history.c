#include <stdio.h>
#include <wchar.h>

#include "../src/history.h"
#include "../src/detect.h"
#include "../src/lang.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

static const char *LINE_BASIC =
    "{\"zaman\":\"2026-11-22T19:39:53.784Z\",\"önem\":\"YÜKSEK\",\"eylem\":\"okudu\","
    "\"kural\":\"edge\",\"dosya\":\"C:\\\\U\\\\Cookies\",\"pid\":4120,"
    "\"exe\":\"C:\\\\Users\\\\a\\\\stealer.exe\"}";

static void test_parse_basic(void)
{
    history_entry e;
    SYSTEMTIME st;
    CHECK(history_parse_line(LINE_BASIC, &e));
    CHECK(wcscmp(e.sev, L"YÜKSEK") == 0);
    CHECK(wcscmp(e.action, L"okudu") == 0);
    CHECK(wcscmp(e.rule, L"edge") == 0);
    CHECK(wcscmp(e.file, L"C:\\U\\Cookies") == 0);
    CHECK(e.pid == 4120);
    CHECK(wcscmp(e.exe, L"C:\\Users\\a\\stealer.exe") == 0);
    CHECK(FileTimeToSystemTime(&e.when, &st));
    CHECK(st.wYear == 2026 && st.wMonth == 11 && st.wDay == 22);
    CHECK(st.wHour == 19 && st.wMinute == 39 && st.wSecond == 53 && st.wMilliseconds == 784);
}

static void test_parse_escapes(void)
{
    history_entry e;
    const char *line =
        "{\"zaman\":\"2026-11-22T19:39:53.784Z\",\"önem\":\"YÜKSEK\",\"eylem\":\"x\","
        "\"kural\":\"r\",\"dosya\":\"C:\\\\a\\\"b\\u000a\",\"pid\":1,\"exe\":\"e\"}";
    CHECK(history_parse_line(line, &e));
    CHECK(wcscmp(e.file, L"C:\\a\"b\n") == 0);
}

static void test_parse_turkish(void)
{
    history_entry e;
    const char *line =
        "{\"zaman\":\"2026-11-22T19:39:53.784Z\",\"önem\":\"ORTA\",\"eylem\":\"gölge kopyadan açtı\","
        "\"kural\":\"r\",\"dosya\":\"d\",\"pid\":1,\"exe\":\"e\"}";
    CHECK(history_parse_line(line, &e));
    CHECK(wcscmp(e.action, L"gölge kopyadan açtı") == 0);
}

static void test_parse_broken(void)
{
    history_entry e;
    char big[300];
    CHECK(!history_parse_line("{\"zaman\":\"2026-11-22T19:38", &e));
    CHECK(!history_parse_line("", &e));
    CHECK(!history_parse_line("not json", &e));
    /* bad timestamp */
    CHECK(!history_parse_line(
        "{\"zaman\":\"yesterday\",\"önem\":\"a\",\"eylem\":\"b\",\"kural\":\"c\","
        "\"dosya\":\"d\",\"pid\":1,\"exe\":\"e\"}", &e));
    /* a value longer than the field (sev is 16 wchar) must be rejected, not truncated */
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = 0;
    {
        char line[600];
        snprintf(line, sizeof(line),
                 "{\"zaman\":\"2026-11-22T19:39:53.784Z\",\"önem\":\"%s\",\"eylem\":\"b\","
                 "\"kural\":\"c\",\"dosya\":\"d\",\"pid\":1,\"exe\":\"e\"}", big);
        CHECK(!history_parse_line(line, &e));
    }
}

static void write_file(const wchar_t *path, const char *const *lines, int n)
{
    FILE *f = NULL;
    int i;
    if (_wfopen_s(&f, path, L"wb") != 0 || !f) return;
    for (i = 0; i < n; i++) {
        fputs(lines[i], f);
        fputs(i % 2 ? "\r\n" : "\n", f);
    }
    fclose(f);
}

#define LINE_N(pid) \
    "{\"zaman\":\"2026-11-22T19:39:53.784Z\",\"önem\":\"YÜKSEK\",\"eylem\":\"okudu\"," \
    "\"kural\":\"edge\",\"dosya\":\"d\",\"pid\":" #pid ",\"exe\":\"e\"}"
#define LINE_ORTA(pid) \
    "{\"zaman\":\"2026-11-22T19:39:53.784Z\",\"önem\":\"ORTA\",\"eylem\":\"açtı\"," \
    "\"kural\":\"edge\",\"dosya\":\"d\",\"pid\":" #pid ",\"exe\":\"e\"}"

static void test_load_order_and_limit(void)
{
    wchar_t tmp[MAX_PATH], path[MAX_PATH];
    history_entry out[3];
    const char *lines[5] = { LINE_N(1), LINE_N(2), "{\"zaman\":\"2026-11-22T19:38", LINE_N(4), LINE_N(5) };

    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%ls\\tw_history_test.jsonl", tmp);
    write_file(path, lines, 5);

    CHECK(history_load(path, out, 3, FALSE) == 3);
    CHECK(out[0].pid == 5);
    CHECK(out[1].pid == 4);
    CHECK(out[2].pid == 2);
    CHECK(history_load(path, out, 2, FALSE) == 2);
    CHECK(out[0].pid == 5);
    DeleteFileW(path);
}

/* Newer ORTA lines do not push a YÜKSEK out when only highs are asked for. */
static void test_load_high_only(void)
{
    wchar_t tmp[MAX_PATH], path[MAX_PATH];
    history_entry out[2];
    const char *lines[4] = { LINE_N(1), LINE_ORTA(2), LINE_ORTA(3), LINE_ORTA(4) };

    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%ls\\tw_history_high.jsonl", tmp);
    write_file(path, lines, 4);
    CHECK(history_load(path, out, 2, FALSE) == 2);
    CHECK(out[0].pid == 4 && out[1].pid == 3);
    CHECK(history_load(path, out, 2, TRUE) == 1);
    CHECK(out[0].pid == 1);
    DeleteFileW(path);
}

/* Stored Turkish tokens are filtered as written and shown in the current language. */
static void test_history_en_view(void)
{
    wchar_t tmp[MAX_PATH], path[MAX_PATH];
    history_entry out[2];
    const char *lines[2] = {
        "{\"zaman\":\"2026-11-22T19:39:53.784Z\",\"önem\":\"YÜKSEK\",\"eylem\":\"olayları kaçırdı\","
        "\"kural\":\"olay kaybı\",\"dosya\":\"\",\"pid\":1,\"exe\":\"<bilinmiyor>\"}",
        LINE_ORTA(2) };

    GetTempPathW(MAX_PATH, tmp);
    swprintf(path, MAX_PATH, L"%ls\\tw_history_en.jsonl", tmp);
    write_file(path, lines, 2);
    lang_set(LANG_EN);
    CHECK(history_load(path, out, 2, TRUE) == 1);
    CHECK(out[0].pid == 1);
    CHECK(wcscmp(severity_label(severity_parse(out[0].sev)), L"HIGH") == 0);
    CHECK(rules_display_name(out[0].rule) == T(S_RULE_EVENT_LOSS));
    CHECK(wcscmp(rules_display_name(out[0].rule), L"event loss") == 0);
    lang_set(LANG_TR);
    CHECK(wcscmp(rules_display_name(out[0].rule), out[0].rule) == 0);
    DeleteFileW(path);
}

static void test_load_missing(void)
{
    history_entry out[2];
    CHECK(history_load(L"C:\\definitely\\not\\here\\events.jsonl", out, 2, FALSE) == 0);
}

int main(void)
{
    lang_set(LANG_TR);
    test_parse_basic();
    test_parse_escapes();
    test_parse_turkish();
    test_parse_broken();
    test_load_order_and_limit();
    test_load_high_only();
    test_load_missing();
    test_history_en_view();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_history OK\n");
    return 0;
}
