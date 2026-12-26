#ifndef TW_LANG_H
#define TW_LANG_H
/* UI strings in Turkish and English. Data tokens (jsonl, rules.ini, rule names) are not here. */

#include <windows.h>

typedef enum { LANG_UNSET = 0, LANG_TR, LANG_EN } tw_lang;

/* One row per string: X(id, Turkish, English). A new group goes into LANG_STRINGS and str_id. */

/* Severity labels */
#define LANG_SEVERITY(X) \
    X(S_SEV_HIGH, L"YÜKSEK", L"HIGH") \
    X(S_SEV_MEDIUM, L"ORTA", L"MEDIUM")

/* Alert actions: shorter than 64 characters in both languages (history action[64]). */
#define LANG_ACTIONS(X) \
    X(S_ACT_READ, L"okudu", L"read")

/* Alert reasons: English never longer than Turkish (DECISION_WHY_CCH). */
#define LANG_REASONS(X) \
    X(S_WHY_OTHER_OPENER, \
      L"açan başka süreç: %ls pid %lu, %llu ms önce; okuma bayrakları 0x%lX", \
      L"opened by another: %ls pid %lu, %llu ms ago; read flags 0x%lX")

/* Language choice */
#define LANG_UI(X) \
    X(S_UI_LANGUAGE, L"Dil", L"Language") \
    X(S_LANG_NAME, L"Türkçe", L"English") \
    X(S_LANG_PROMPT, L"Dil seçin / Choose a language", L"Dil seçin / Choose a language")

/* Later groups: one macro per source file. */

#define LANG_STRINGS(X) \
    LANG_SEVERITY(X)    \
    LANG_ACTIONS(X)     \
    LANG_REASONS(X)     \
    LANG_UI(X)

#define LANG_ID(id, tr, en) id,
typedef enum {
    LANG_SEVERITY(LANG_ID)

    S_ACT_FIRST,
    S_ACT_REWIND_ = S_ACT_FIRST - 1, /* the first row takes the value S_ACT_FIRST */
    LANG_ACTIONS(LANG_ID)
    S_ACT_END_,
    S_ACT_LAST = S_ACT_END_ - 1,

    S_WHY_FIRST,
    S_WHY_REWIND_ = S_WHY_FIRST - 1,
    LANG_REASONS(LANG_ID)
    S_WHY_END_,
    S_WHY_LAST = S_WHY_END_ - 1,

    LANG_UI(LANG_ID)
    S_COUNT
} str_id;
#undef LANG_ID

/* LANG_UNSET looks up as Turkish. Set from the UI thread only. */
void lang_set(tw_lang l);
tw_lang lang_get(void);
/* The string in the current language. Never NULL; L"?" for an id out of range. */
const wchar_t *T(str_id id);
/* TRUE if text is the Turkish or the English string of id (an alert keeps the language it was
   raised in). FALSE for NULL text or an id out of range. */
BOOL lang_is(const wchar_t *text, str_id id);
/* "tr" / "en" in any case, else LANG_UNSET. */
tw_lang lang_parse(const wchar_t *s);
const wchar_t *lang_code(tw_lang l);
/* The default for a Windows UI language. */
tw_lang lang_from_ui(LANGID id);
/* For tests. */
const wchar_t *lang_text(tw_lang l, str_id id);

#endif
