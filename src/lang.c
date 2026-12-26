#include "lang.h"

#include <wchar.h>

#define LANG_TR_ROW(id, tr, en) [id] = tr,
#define LANG_EN_ROW(id, tr, en) [id] = en,
static const wchar_t *const TR[S_COUNT] = { LANG_STRINGS(LANG_TR_ROW) };
static const wchar_t *const EN[S_COUNT] = { LANG_STRINGS(LANG_EN_ROW) };

/* Read on many threads, written from the UI thread only: an int-sized value cannot tear. */
static tw_lang g_lang;

void lang_set(tw_lang l) { g_lang = l; }

tw_lang lang_get(void) { return g_lang; }

const wchar_t *lang_text(tw_lang l, str_id id)
{
    if ((unsigned)id >= S_COUNT)
        return L"?";
    return l == LANG_EN ? EN[id] : TR[id];
}

const wchar_t *T(str_id id) { return lang_text(g_lang, id); }

BOOL lang_is(const wchar_t *text, str_id id)
{
    return text && (unsigned)id < S_COUNT &&
           (wcscmp(text, TR[id]) == 0 || wcscmp(text, EN[id]) == 0);
}

tw_lang lang_parse(const wchar_t *s)
{
    if (s && _wcsicmp(s, L"tr") == 0)
        return LANG_TR;
    if (s && _wcsicmp(s, L"en") == 0)
        return LANG_EN;
    return LANG_UNSET;
}

const wchar_t *lang_code(tw_lang l) { return l == LANG_EN ? L"en" : L"tr"; }

tw_lang lang_from_ui(LANGID id)
{
    return PRIMARYLANGID(id) == LANG_TURKISH ? LANG_TR : LANG_EN;
}
