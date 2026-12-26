#include "status.h"

#include "lang.h"
#include "paths.h"
#include "rules.h"

#define TICKS_PER_SEC 10000000ULL

int status_tray_state(int unread_high, BOOL restricted)
{
    if (unread_high > 0)
        return TW_TRAY_UYARI;
    return restricted ? TW_TRAY_KISITLI : TW_TRAY_NORMAL;
}

BOOL status_headline(wchar_t *out, size_t cch, BOOL restricted, int unread_high)
{
    const wchar_t *state = restricted ? T(S_STATUS_LIMITED) : T(S_STATUS_ON);
    if (unread_high > 0)
        return paths_format(out, cch, T(S_STATUS_UNREAD), state, unread_high);
    return paths_format(out, cch, T(S_STATUS_NO_UNREAD), state);
}

static ULONGLONG ticks(const FILETIME *f)
{
    return ((ULONGLONG)f->dwHighDateTime << 32) | f->dwLowDateTime;
}

BOOL status_ago(wchar_t *out, size_t cch, const FILETIME *now, const FILETIME *then)
{
    ULONGLONG n = ticks(now), t = ticks(then), secs;
    if (t >= n)
        return paths_copy(out, cch, T(S_STATUS_JUST_NOW));
    secs = (n - t) / TICKS_PER_SEC;
    if (secs < 60)
        return paths_copy(out, cch, T(S_STATUS_JUST_NOW));
    if (secs < 3600)
        return paths_format(out, cch, T(S_STATUS_MINUTES), secs / 60);
    if (secs < 86400)
        return paths_format(out, cch, T(S_STATUS_HOURS), secs / 3600);
    return paths_format(out, cch, T(S_STATUS_DAYS), secs / 86400);
}

int status_watched_count(void)
{
    int i, n = 0;
    for (i = 0; i < rules_count(); i++) {
        const rule *r = rules_get(i);
        if (r && !r->is_decoy && !r->disabled)
            n++;
    }
    return n;
}

BOOL status_subline(wchar_t *out, size_t cch, int watched, const FILETIME *now,
                    const FILETIME *last)
{
    wchar_t ago[64];
    if (!last)
        return paths_format(out, cch, T(S_STATUS_WATCHED), watched);
    if (!status_ago(ago, ARRAYSIZE(ago), now, last))
        return FALSE;
    return paths_format(out, cch, T(S_STATUS_WATCHED_LAST), watched, ago);
}
