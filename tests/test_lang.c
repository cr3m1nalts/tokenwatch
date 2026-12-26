#include <stdio.h>
#include <wchar.h>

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

static void test_lang_complete(void)
{
    int i;
    for (i = 0; i < S_COUNT; i++) {
        const wchar_t *tr = lang_text(LANG_TR, (str_id)i);
        const wchar_t *en = lang_text(LANG_EN, (str_id)i);
        CHECK(tr && tr[0]);
        CHECK(en && en[0]);
        if (i != S_LANG_PROMPT && wcspbrk(en, L"çğıöşüÇĞİÖŞÜ")) {
            printf("FAIL Turkish letter in the English text of id %d\n", i);
            g_failed++;
        }
    }
}

/* The printf conversions of s ("%-5ls" -> "-5ls;"), "%%" left out. */
static void specifiers(const wchar_t *s, wchar_t *out, size_t cch)
{
    size_t n = 0;
    while ((s = wcschr(s, L'%')) != NULL) {
        size_t len;
        if (s[1] == L'%') {
            s += 2;
            continue;
        }
        s++;
        len = wcsspn(s, L"-+ #0123456789.*");
        len += wcsspn(s + len, L"hlLwjztI");
        if (s[len])
            len++;
        if (n + len + 2 > cch)
            break;
        wmemcpy(out + n, s, len);
        n += len;
        out[n++] = L';';
        s += len;
    }
    out[n] = L'\0';
}

static void test_lang_specifiers(void)
{
    wchar_t tr[128], en[128];
    int i;

    specifiers(L"a %% %-5ls b %llu 0x%08lX", tr, ARRAYSIZE(tr));
    CHECK(wcscmp(tr, L"-5ls;llu;08lX;") == 0);
    for (i = 0; i < S_COUNT; i++) {
        specifiers(lang_text(LANG_TR, (str_id)i), tr, ARRAYSIZE(tr));
        specifiers(lang_text(LANG_EN, (str_id)i), en, ARRAYSIZE(en));
        if (wcscmp(tr, en) != 0) {
            printf("FAIL specifiers differ for id %d\n", i);
            g_failed++;
        }
    }
}

static void test_lang_lengths(void)
{
    int i;
    C_ASSERT(S_ACT_FIRST <= S_ACT_LAST && S_WHY_FIRST <= S_WHY_LAST);
    for (i = S_ACT_FIRST; i <= S_ACT_LAST; i++) {
        CHECK(wcslen(lang_text(LANG_TR, (str_id)i)) < 64);
        CHECK(wcslen(lang_text(LANG_EN, (str_id)i)) < 64);
    }
    for (i = S_WHY_FIRST; i <= S_WHY_LAST; i++) {
        size_t tr = wcslen(lang_text(LANG_TR, (str_id)i));
        size_t en = wcslen(lang_text(LANG_EN, (str_id)i));
        CHECK(en <= (tr > 16 ? tr : 16)); /* very short words may grow */
        CHECK(en < DECISION_WHY_CCH);
        CHECK(tr < DECISION_WHY_CCH);
    }
}

/* A DLL alert's reason is "stage: dllcheck detail" plus a note, cut at DECISION_WHY_CCH.
   32: room for the numbers and words the detail's conversions expand to. */
static void test_lang_dll_reason_fits(void)
{
    static const tw_lang LANGS[] = { LANG_TR, LANG_EN };
    static const str_id DETAILS[] = { S_DLL_OPENPROCESS, S_DLL_NT_PATH, S_DLL_EXITED,
                                      S_DLL_STATE, S_DLL_VQUERY, S_DLL_USN_NONE,
                                      S_DLL_USN_REASON, S_DLL_NO_JOURNAL, S_DLL_NO_LOAD_TIME,
                                      S_DLL_LEVEL_OPEN, S_DLL_SHARING, S_DLL_OPEN_FAILED,
                                      S_DLL_NAME_CHANGED, S_DLL_NAME_MISMATCH };
    size_t i, j;
    for (i = 0; i < 2; i++)
        for (j = 0; j < ARRAYSIZE(DETAILS); j++)
            CHECK(wcslen(lang_text(LANGS[i], S_WHY_HOLD)) + 2 +
                      wcslen(lang_text(LANGS[i], DETAILS[j])) + 32 +
                      wcslen(lang_text(LANGS[i], S_WHY_CLEANED_UP)) <
                  DECISION_WHY_CCH);
}

/* The UI decides by action (lang_is): no text may belong to two actions. */
static void test_lang_actions_distinct(void)
{
    int i, j;
    for (i = S_ACT_FIRST; i <= S_ACT_LAST; i++)
        for (j = S_ACT_FIRST; j <= S_ACT_LAST; j++)
            CHECK(i == j || (!lang_is(lang_text(LANG_TR, (str_id)i), (str_id)j) &&
                             !lang_is(lang_text(LANG_EN, (str_id)i), (str_id)j)));
}

/* Fixed NOTIFYICONDATAW fields: szInfoTitle[64] (wcscpy_s aborts), szTip[128], szInfo[256]. */
static void test_lang_tray_lengths(void)
{
    static const tw_lang LANGS[] = { LANG_TR, LANG_EN };
    int i;
    for (i = 0; i < 2; i++) {
        CHECK(wcslen(lang_text(LANGS[i], S_ALERT_NOTICE_TITLE)) < 64);
        CHECK(wcslen(lang_text(LANGS[i], S_ALERT_BALLOON_TITLE)) < 64);
        CHECK(wcslen(lang_text(LANGS[i], S_ALERT_TIP)) < 128);
        CHECK(wcslen(lang_text(LANGS[i], S_ALERT_TIP_UNREAD)) + 11 < 128);
        CHECK(wcslen(lang_text(LANGS[i], S_ALERT_NOTICE_TEXT)) + DECISION_WHY_CCH < 256);
        /* 40-character program, rule name[64], action[64] */
        CHECK(wcslen(lang_text(LANGS[i], S_ALERT_BALLOON_TEXT)) + 40 + 63 + 63 < 256);
    }
}

static void test_lang_parse(void)
{
    CHECK(lang_parse(L"EN") == LANG_EN);
    CHECK(lang_parse(L"tr") == LANG_TR);
    CHECK(lang_parse(L"") == LANG_UNSET);
    CHECK(lang_parse(L"de") == LANG_UNSET);
    CHECK(lang_parse(NULL) == LANG_UNSET);
    CHECK(wcscmp(lang_code(LANG_TR), L"tr") == 0);
    CHECK(wcscmp(lang_code(LANG_EN), L"en") == 0);
    CHECK(lang_from_ui(MAKELANGID(LANG_TURKISH, SUBLANG_DEFAULT)) == LANG_TR);
    CHECK(lang_from_ui(MAKELANGID(LANG_GERMAN, SUBLANG_DEFAULT)) == LANG_EN);
}

static void test_lang_switch(void)
{
    lang_set(LANG_EN);
    CHECK(lang_get() == LANG_EN);
    CHECK(wcscmp(T(S_SEV_HIGH), L"HIGH") == 0);
    lang_set(LANG_TR);
    CHECK(wcscmp(T(S_SEV_HIGH), L"YÜKSEK") == 0);
    lang_set(LANG_UNSET);
    CHECK(wcscmp(T(S_SEV_HIGH), L"YÜKSEK") == 0);
    CHECK(wcscmp(T((str_id)S_COUNT), L"?") == 0);
    CHECK(wcscmp(T((str_id)-1), L"?") == 0);
}

/* An alert keeps the text of the language it was raised in. */
static void test_lang_is(void)
{
    static const tw_lang LANGS[] = { LANG_TR, LANG_EN };
    int i;
    for (i = 0; i < 2; i++) {
        lang_set(LANGS[i]);
        CHECK(lang_is(L"YÜKSEK", S_SEV_HIGH));
        CHECK(lang_is(L"HIGH", S_SEV_HIGH));
        CHECK(!lang_is(L"MEDIUM", S_SEV_HIGH));
        CHECK(!lang_is(NULL, S_SEV_HIGH));
        CHECK(!lang_is(L"?", (str_id)S_COUNT));
    }
}

int main(void)
{
    test_lang_complete();
    test_lang_specifiers();
    test_lang_lengths();
    test_lang_dll_reason_fits();
    test_lang_actions_distinct();
    test_lang_tray_lengths();
    test_lang_parse();
    test_lang_switch();
    test_lang_is();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_lang: all passed\n");
    return 0;
}
