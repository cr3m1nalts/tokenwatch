#include "ui_internal.h"

#include <wchar.h>

#include "autostart.h"
#include "decoy.h"
#include "etw.h"
#include "paths.h"
#include "rules.h"
#include "status.h"
#include "theme.h"
#include "ui_res.h"

/* ---- Status page: hero card, unread alert rows, monitoring rows ------------------------- */

#define STATUS_ROWS 5
#define STATUS_TIMER 1
#define STATUS_TIMER_MS 60000

/* Geometry in DIP. */
#define S_TOP 4
#define S_HERO_H 64
#define S_PAD 16       /* card inner margin */
#define S_EYE 40
#define S_NOTE_GAP 8   /* hero card to the restricted note */
#define S_SEC_ABOVE 12 /* section title line: 12 above, 20 text, 4 below */
#define S_SEC_TEXT 20
#define S_ROW_H 40     /* alert rows that do not fit go into "+N uyarı daha" */
#define S_GAP 4
/* The same on a page too short for the normal sizes (window near its minimum size). */
#define S_SEC_ABOVE_TIGHT 4
#define S_ROW_H_TIGHT 36
#define S_GAP_TIGHT 2
#define S_MORE_H 24
#define S_MORE_PAD 6
#define MON_ROWS 5
#define MON_DECOY 2
#define MON_AUTO 3
#define MON_LANG 4
#define S_DOT 10
#define S_BTN_W 60     /* "Gör" */
#define S_BTN_H 28

/* Copies taken in refresh_status: alert_unread_get pointers die at the next mark_read/drain. */
static alert_rec g_rows[STATUS_ROWS];
static wchar_t g_row_text[STATUS_ROWS][MAX_PATH + 256];
static wchar_t g_row_sub[STATUS_ROWS][64];
static int g_rows_n; /* rows copied (<= STATUS_ROWS) */
static int g_unread; /* all unread */
static wchar_t g_head[128], g_sub[160], g_lost[32], g_decoys[16];
static BOOL g_restricted, g_audit_on, g_auto;

/* Placement from layout_status, used by the paint code (page client pixels). */
static struct {
    RECT hero, note, sec_alerts, sec_mon, mon[MON_ROWS];
    int sec_above; /* space above a section title's text */
} g_lay;

/* Control id of a monitoring row's button; 0: none. */
static const int MON_BUTTON[MON_ROWS] = { [MON_DECOY] = IDC_STATUS_DECOY, [MON_AUTO] = IDC_STATUS_AUTOSTART,
                                          [MON_LANG] = IDC_STATUS_LANG };

static HICON g_eye;
static int g_eye_key = -1;

static int sdip(HWND d, int v)
{
    return MulDiv(v, (int)GetDpiForWindow(d), 96);
}

static BOOL restricted_now(void)
{
    return g_status_set && !g_status.audit_ok;
}

/* "<program>, <kural> verisini <eylem>" and "YÜKSEK · SS:DD". */
static void format_row(int i)
{
    const alert_rec *a = &g_rows[i];
    wchar_t prog[MAX_PATH], rule[128];
    FILETIME lt;
    SYSTEMTIME st;
    BOOL ok;

    if (a->exe[0])
        paths_display(prog, ARRAYSIZE(prog), base_name(a->exe));
    else
        paths_copy(prog, ARRAYSIZE(prog), T(S_ST_UNKNOWN_PROGRAM));
    if (a->rule) {
        paths_display(rule, ARRAYSIZE(rule), rules_display_name(a->rule->name));
        ok = paths_format(g_row_text[i], ARRAYSIZE(g_row_text[i]), T(S_ST_ROW), prog, rule,
                          a->action ? a->action : L"");
    } else {
        ok = paths_format(g_row_text[i], ARRAYSIZE(g_row_text[i]), L"%ls, %ls", prog,
                          a->action ? a->action : L"");
    }
    if (!ok)
        paths_copy(g_row_text[i], ARRAYSIZE(g_row_text[i]), prog);
    if (!FileTimeToLocalFileTime(&a->when, &lt) || !FileTimeToSystemTime(&lt, &st) ||
        !paths_format(g_row_sub[i], ARRAYSIZE(g_row_sub[i]), L"%ls · %02u:%02u", severity_label(a->sev),
                      st.wHour, st.wMinute))
        paths_copy(g_row_sub[i], ARRAYSIZE(g_row_sub[i]), severity_label(a->sev));
}

/* Height of the restricted note at width w (it wraps on narrow pages). */
static int note_height(HWND d, int w)
{
    HDC dc = GetDC(d);
    RECT r = { 0, 0, w, 0 };
    HGDIOBJ of;
    if (!dc)
        return sdip(d, 20);
    of = SelectObject(dc, theme_font(TW_FONT_BODY, GetDpiForWindow(d)));
    DrawTextW(dc, T(S_ST_RESTRICTED), -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, of);
    ReleaseDC(d, dc);
    return r.bottom;
}

void layout_status(HWND d)
{
    int w, h, m, cw, y, shown, k, row_h, gap, step, sec, need, tight;
    HWND c;

    if (!d || !page_size(d, &w, &h))
        return;
    m = dlu_x(d, 6); /* the page title's inset */
    cw = w - 2 * m;

    y = sdip(d, S_TOP);
    SetRect(&g_lay.hero, m, y, m + cw, y + sdip(d, S_HERO_H));
    y = g_lay.hero.bottom;
    SetRectEmpty(&g_lay.note);
    if (g_restricted) {
        y += sdip(d, S_NOTE_GAP);
        SetRect(&g_lay.note, m, y, m + cw, y + note_height(d, cw));
        y = g_lay.note.bottom;
    }

    /* Up to five rows; when the page is too short for all of them, fewer (at least one) and
       the rest go into "+N uyarı daha". Still too short: smaller rows, then no alert row, so the
       buttons of the monitoring rows stay on the page. Exact height: no gap after the last row
       of a block. */
    for (tight = 0;; tight++) {
        row_h = sdip(d, tight ? S_ROW_H_TIGHT : S_ROW_H);
        gap = sdip(d, tight ? S_GAP_TIGHT : S_GAP);
        g_lay.sec_above = sdip(d, tight ? S_SEC_ABOVE_TIGHT : S_SEC_ABOVE);
        step = row_h + gap;
        sec = g_lay.sec_above + sdip(d, S_SEC_TEXT + 4);
        shown = g_rows_n;
        for (;;) {
            need = y + (shown ? sec + shown * step - gap : 0) + sec + MON_ROWS * step - gap;
            if (shown <= 1 || need <= h)
                break;
            shown--;
        }
        if (need <= h || tight)
            break;
    }
    if (need > h)
        shown = 0;

    SetRectEmpty(&g_lay.sec_alerts);
    if (g_rows_n) {
        SetRect(&g_lay.sec_alerts, m, y, m + cw, y + sec);
        y = g_lay.sec_alerts.bottom;
    }
    for (k = 0; k < STATUS_ROWS; k++) {
        c = GetDlgItem(d, IDC_STATUS_ROW0 + k);
        if (!c)
            continue;
        if (k < shown) {
            SetWindowPos(c, NULL, m, y, cw, row_h, SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
            y += step;
        } else {
            ShowWindow(c, SW_HIDE);
        }
    }
    /* "+N uyarı daha" sits at the right end of the section title line. */
    c = GetDlgItem(d, IDC_STATUS_MORE);
    if (c) {
        if (g_rows_n && g_unread > shown) {
            wchar_t t[64];
            SIZE sz = { 0, 0 };
            HDC dc = GetDC(d);
            int bw, bh = sdip(d, S_MORE_H), ty = g_lay.sec_alerts.top + g_lay.sec_above;
            if (!paths_format(t, ARRAYSIZE(t), T(shown ? S_ST_MORE : S_ST_VIEW_N), g_unread - shown))
                t[0] = 0;
            SetWindowTextW(c, t);
            if (dc) {
                HGDIOBJ of = SelectObject(dc, theme_font(TW_FONT_BODY, GetDpiForWindow(d)));
                GetTextExtentPoint32W(dc, t, (int)wcslen(t), &sz);
                SelectObject(dc, of);
                ReleaseDC(d, dc);
            }
            bw = sz.cx + 2 * sdip(d, S_MORE_PAD);
            SetWindowPos(c, NULL, m + cw - bw, ty + (sdip(d, S_SEC_TEXT) - bh) / 2, bw, bh,
                         SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);
        } else {
            ShowWindow(c, SW_HIDE);
        }
    }
    if (shown)
        y -= gap;

    SetRect(&g_lay.sec_mon, m, y, m + cw, y + sec);
    y = g_lay.sec_mon.bottom;
    for (k = 0; k < MON_ROWS; k++) {
        SetRect(&g_lay.mon[k], m, y, m + cw, y + row_h);
        y += step;
    }
    /* "Kur" / "Kaldır", "Aç" / "Kapat" and the other language at the right end of their rows;
       the value is drawn left of the button. */
    for (k = 0; k < MON_ROWS; k++) {
        c = MON_BUTTON[k] ? GetDlgItem(d, MON_BUTTON[k]) : NULL;
        if (c) {
            int bw = button_width(c), bh = sdip(d, S_BTN_H);
            const RECT *r = &g_lay.mon[k];
            SetWindowPos(c, NULL, r->right - sdip(d, S_PAD) - bw, (r->top + r->bottom - bh) / 2, bw, bh,
                         SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }
}

/* A monitoring row's button: on the row card, so not draw_button (that one sits on the page).
   Primary while the feature is off. */
static void draw_row_button(const DRAWITEMSTRUCT *di, BOOL primary)
{
    UINT dpi = GetDpiForWindow(di->hwndItem);
    RECT r = di->rcItem;
    wchar_t text[32];
    if (!GetWindowTextW(di->hwndItem, text, ARRAYSIZE(text)))
        text[0] = 0;
    FillRect(di->hDC, &r, card_brush());
    draw_button_face(di->hDC, dpi, &r, theme_get()->card, text, TW_FONT_SMALL, primary,
                     !(di->itemState & ODS_DISABLED), (di->itemState & ODS_SELECTED) != 0);
    if ((di->itemState & ODS_FOCUS) && !(di->itemState & ODS_NOFOCUSRECT))
        theme_draw_focus(di->hDC, &r);
}

/* Installs or removes the decoys (files only for apps that are not installed; decoy.c),
   then loads the new list so detection follows at once. Details go to the log. */
static void toggle_decoys(void)
{
    BOOL had = rules_decoy_count() > 0;
    int rc = had ? decoy_remove() : decoy_install();
    wchar_t t[256];
    rules_reload_decoys();
    if (rc != 0)
        ui_message(g_main, T(S_ST_DECOYS), T(had ? S_ST_DECOYS_NOT_REMOVED : S_ST_DECOYS_NOT_INSTALLED), TRUE);
    else if (!had && paths_format(t, ARRAYSIZE(t), T(S_ST_DECOYS_INSTALLED), rules_decoy_count()))
        ui_message(g_main, T(S_ST_DECOYS), t, FALSE);
    refresh_status();
}

/* Creates or deletes the logon task; the folder check and errors are shown here. */
static void toggle_autostart(void)
{
    wchar_t exe[MAX_PATH], t[160];
    HRESULT hr;

    if (!autostart_self(exe, MAX_PATH))
        hr = HRESULT_FROM_WIN32(GetLastError());
    else
        hr = g_auto ? autostart_disable() : autostart_enable(exe);
    if (hr == AUTOSTART_E_UNSAFE)
        ui_message(g_main, AUTOSTART_TITLE, AUTOSTART_UNSAFE_TEXT, TRUE);
    else if (FAILED(hr) && paths_format(t, ARRAYSIZE(t), T(S_ST_TASK_FAILED),
                                        T(g_auto ? S_MAIN_NOT_DELETED : S_MAIN_NOT_CREATED), (unsigned long)hr))
        ui_message(g_main, AUTOSTART_TITLE, t, TRUE);
    refresh_status();
}

static tw_lang other_lang(void)
{
    return lang_get() == LANG_EN ? LANG_TR : LANG_EN;
}

/* Saves the other language, then switches the whole window; nothing changes if saving failed. */
static void toggle_lang(void)
{
    tw_lang l = other_lang();
    if (!rules_set_lang(l)) {
        ui_notice(T(S_ERR_NOT_SAVED), T(S_ERR_INI), TRUE);
        return;
    }
    lang_set(l);
    ui_relang();
}

/* If the focused control is about to be hidden, focus moves to the menu (ui.c does the same
   when a page is hidden). */
static void keep_focus(HWND d)
{
    HWND f = GetFocus();
    if (g_main && IsWindowVisible(d) && f && IsChild(d, f) && !(GetWindowLongW(f, GWL_STYLE) & WS_VISIBLE))
        SendMessageW(g_main, WM_NEXTDLGCTL, 0, FALSE);
}

void refresh_status(void)
{
    HWND d = g_child[TAB_STATUS];
    FILETIME now, last;
    ULONG events, buffers;
    int i;

    if (!d)
        return;
    g_unread = alert_unread_count();
    g_rows_n = g_unread < STATUS_ROWS ? g_unread : STATUS_ROWS;
    for (i = 0; i < g_rows_n; i++) {
        g_rows[i] = *alert_unread_get(i); /* copy before anything can drain or mark */
        format_row(i);
    }
    g_restricted = restricted_now();
    g_audit_on = g_status.audit_ok;
    if (!status_headline(g_head, ARRAYSIZE(g_head), g_restricted, g_unread))
        g_head[0] = 0;
    GetSystemTimeAsFileTime(&now);
    if (!status_subline(g_sub, ARRAYSIZE(g_sub), status_watched_count(), &now,
                        alert_last_logged(&last) ? &last : NULL))
        g_sub[0] = 0;
    if (!etw_lost(&events, &buffers) || !paths_format(g_lost, ARRAYSIZE(g_lost), L"%lu", events))
        paths_copy(g_lost, ARRAYSIZE(g_lost), T(S_UI_UNKNOWN));
    if (!paths_format(g_decoys, ARRAYSIZE(g_decoys), L"%d", rules_decoy_count()))
        g_decoys[0] = 0;
    SetDlgItemTextW(d, IDC_STATUS_DECOY, T(rules_decoy_count() ? S_UI_REMOVE : S_ST_INSTALL));
    InvalidateRect(GetDlgItem(d, IDC_STATUS_DECOY), NULL, FALSE);
    {
        wchar_t exe[MAX_PATH];
        /* The real task state: it can be changed outside the window (Task Scheduler, --autostart-*). */
        g_auto = FALSE;
        if (autostart_self(exe, MAX_PATH))
            autostart_query(exe, &g_auto); /* FALSE on failure */
    }
    SetDlgItemTextW(d, IDC_STATUS_AUTOSTART, T(g_auto ? S_ST_TURN_OFF : S_ST_TURN_ON));
    InvalidateRect(GetDlgItem(d, IDC_STATUS_AUTOSTART), NULL, FALSE);
    SetDlgItemTextW(d, IDC_STATUS_LANG, lang_text(other_lang(), S_LANG_NAME));
    InvalidateRect(GetDlgItem(d, IDC_STATUS_LANG), NULL, FALSE);

    for (i = 0; i < g_rows_n; i++) { /* the row text for screen readers */
        wchar_t t[MAX_PATH + 340], u[2 * (MAX_PATH + 340)];
        size_t k, n = 0;
        if (paths_format(t, ARRAYSIZE(t), T(S_ST_ROW_ACC), g_row_text[i], g_row_sub[i])) {
            for (k = 0; t[k] && n + 2 < ARRAYSIZE(u); k++) { /* '&' would become a mnemonic */
                u[n++] = t[k];
                if (t[k] == L'&')
                    u[n++] = L'&';
            }
            u[n] = 0;
            SetDlgItemTextW(d, IDC_STATUS_ROW0 + i, u);
        }
    }
    layout_status(d);
    keep_focus(d);
    InvalidateRect(d, NULL, FALSE); /* paint_status covers the whole page */
    for (i = 0; i < STATUS_ROWS; i++)
        InvalidateRect(GetDlgItem(d, IDC_STATUS_ROW0 + i), NULL, FALSE);
    InvalidateRect(GetDlgItem(d, IDC_STATUS_MORE), NULL, FALSE);
}

/* The 60 s refresh ("son olay X dakika önce") runs only while the page is on screen. */
void status_sync_timer(BOOL window_shown)
{
    HWND d = g_child[TAB_STATUS];
    if (!d)
        return;
    if (window_shown && g_page == TAB_STATUS)
        SetTimer(d, STATUS_TIMER, STATUS_TIMER_MS, NULL);
    else
        KillTimer(d, STATUS_TIMER);
}

/* ---- Painting -------------------------------------------------------------------------- */

static HICON eye_icon(HWND d)
{
    int dpi = (int)GetDpiForWindow(d), size = MulDiv(S_EYE, dpi, 96);
    BOOL dark = theme_get()->dark;
    int key = dpi * 4 + (dark ? 2 : 0) + (g_restricted ? 1 : 0);
    int id = g_restricted ? (dark ? IDI_TRAY_KISITLI_DARK : IDI_TRAY_KISITLI_LIGHT)
                          : (dark ? IDI_TRAY_NORMAL_DARK : IDI_TRAY_NORMAL_LIGHT);
    HICON h = NULL;

    if (g_eye && key == g_eye_key)
        return g_eye;
    /* The .ico tops out at 32 px; LoadImage scales it to 40 DIP. */
    h = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(id), IMAGE_ICON, size, size, LR_DEFAULTCOLOR);
    if (!h)
        return g_eye;
    if (g_eye)
        DestroyIcon(g_eye);
    g_eye = h;
    g_eye_key = key;
    return g_eye;
}

static void text_at(HDC dc, int font, UINT dpi, COLORREF color, const wchar_t *s, RECT *r, UINT flags)
{
    HGDIOBJ of = SelectObject(dc, theme_font(font, dpi));
    SetTextColor(dc, color);
    DrawTextW(dc, s, -1, r, flags | DT_NOPREFIX);
    SelectObject(dc, of);
}

#define ONE_LINE (DT_SINGLELINE | DT_END_ELLIPSIS)

/* Title on the first line, sub text under it, both vertically centered in r as a block. */
static void two_lines(HDC dc, UINT dpi, const RECT *r, int left, int right, int title_font,
                      const wchar_t *title, const wchar_t *sub)
{
    const theme_colors *c = theme_get();
    int th = MulDiv(title_font == TW_FONT_HERO ? 22 : 19, (int)dpi, 96), sh = MulDiv(16, (int)dpi, 96);
    int top = r->top + (r->bottom - r->top - th - sh) / 2;
    RECT t;
    SetRect(&t, left, top, right, top + th);
    text_at(dc, title_font, dpi, c->text, title, &t, ONE_LINE | DT_BOTTOM);
    SetRect(&t, left, top + th, right, top + th + sh);
    text_at(dc, TW_FONT_SMALL, dpi, c->text2, sub, &t, ONE_LINE | DT_TOP);
}

static void paint_status(HWND d, HDC dc)
{
    static const str_id mon_title[MON_ROWS] = { S_ST_PROCESS, S_ST_LOST, S_ST_DECOY, S_AUTOSTART_TITLE,
                                                S_UI_LANGUAGE };
    static const str_id mon_sub[MON_ROWS] = { S_ST_PROCESS_SUB, S_ST_LOST_SUB, S_ST_DECOY_SUB,
                                              S_ST_AUTOSTART_SUB, S_ST_LANG_SUB };
    const theme_colors *c = theme_get();
    UINT dpi = GetDpiForWindow(d);
    int pad = sdip(d, S_PAD), eye = sdip(d, S_EYE), k;
    RECT rc, t;
    HICON icon;

    GetClientRect(d, &rc);
    theme_paint_begin(dc, &rc);
    theme_fill_round(&rc, 0.0f, c->bg, CLR_INVALID);
    theme_fill_round(&g_lay.hero, 8.0f * (float)dpi / 96.0f, c->card, c->border);
    for (k = 0; k < MON_ROWS; k++)
        theme_fill_round(&g_lay.mon[k], 6.0f * (float)dpi / 96.0f, c->card, c->border);
    theme_paint_end();

    SetBkMode(dc, TRANSPARENT);
    icon = eye_icon(d);
    if (icon)
        DrawIconEx(dc, g_lay.hero.left + pad, (g_lay.hero.top + g_lay.hero.bottom - eye) / 2, icon, eye, eye, 0,
                   NULL, DI_NORMAL);
    two_lines(dc, dpi, &g_lay.hero, g_lay.hero.left + pad + eye + sdip(d, 14), g_lay.hero.right - pad,
              TW_FONT_HERO, g_head, g_sub);
    if (g_restricted) {
        t = g_lay.note;
        text_at(dc, TW_FONT_BODY, dpi, c->text2, T(S_ST_RESTRICTED), &t, DT_WORDBREAK);
    }
    if (g_rows_n) {
        t = g_lay.sec_alerts;
        t.top += g_lay.sec_above;
        t.bottom = t.top + sdip(d, S_SEC_TEXT);
        text_at(dc, TW_FONT_SECTION, dpi, c->text, T(S_ST_UNREAD), &t, ONE_LINE | DT_VCENTER);
    }
    t = g_lay.sec_mon;
    t.top += g_lay.sec_above;
    t.bottom = t.top + sdip(d, S_SEC_TEXT);
    text_at(dc, TW_FONT_SECTION, dpi, c->text, T(S_ST_MONITORING), &t, ONE_LINE | DT_VCENTER);

    for (k = 0; k < MON_ROWS; k++) {
        const wchar_t *value = k == 0 ? T(g_audit_on ? S_UI_ON : S_UI_OFF) : k == 1 ? g_lost
                               : k == MON_DECOY ? g_decoys
                               : k == MON_AUTO  ? T(g_auto ? S_UI_ON : S_UI_OFF)
                                                : T(S_LANG_NAME);
        SIZE sz = { 0, 0 };
        HGDIOBJ of = SelectObject(dc, theme_font(TW_FONT_BODY, dpi));
        GetTextExtentPoint32W(dc, value, (int)wcslen(value), &sz);
        SelectObject(dc, of);
        t = g_lay.mon[k];
        t.right -= pad;
        if (MON_BUTTON[k]) /* left of the row's button */
            t.right -= button_width(GetDlgItem(d, MON_BUTTON[k])) + sdip(d, 12);
        t.left = t.right - sz.cx;
        text_at(dc, TW_FONT_BODY, dpi, c->text2, value, &t, DT_SINGLELINE | DT_VCENTER | DT_RIGHT);
        two_lines(dc, dpi, &g_lay.mon[k], g_lay.mon[k].left + pad, t.left - pad, TW_FONT_BODY, T(mon_title[k]),
                  T(mon_sub[k]));
    }
}

/* Unread alert row: card, red dot, two lines, "Gör" in the primary button look. */
static void draw_row(const DRAWITEMSTRUCT *di)
{
    const theme_colors *c = theme_get();
    HWND d = GetParent(di->hwndItem);
    UINT dpi = GetDpiForWindow(di->hwndItem);
    int i = (int)di->CtlID - IDC_STATUS_ROW0, pad = sdip(d, S_PAD), dot = sdip(d, S_DOT);
    RECT r = di->rcItem, dr, btn;
    BOOL pressed = (di->itemState & ODS_SELECTED) != 0;
    HDC dc = di->hDC;

    if (i < 0 || i >= g_rows_n)
        return;
    SetRect(&dr, r.left + pad, (r.top + r.bottom - dot) / 2, r.left + pad + dot, (r.top + r.bottom + dot) / 2);
    SetRect(&btn, r.right - pad - sdip(d, S_BTN_W), (r.top + r.bottom - sdip(d, S_BTN_H)) / 2, r.right - pad,
            (r.top + r.bottom + sdip(d, S_BTN_H)) / 2);

    theme_paint_begin(dc, &r);
    theme_fill_round(&r, 0.0f, c->bg, CLR_INVALID);
    theme_fill_round(&r, 6.0f * (float)dpi / 96.0f, pressed ? c->sel : c->card, c->border);
    theme_fill_round(&dr, (float)dot / 2.0f, c->high, CLR_INVALID);
    theme_paint_end();
    draw_button_face(dc, dpi, &btn, pressed ? c->sel : c->card, T(S_ST_VIEW), TW_FONT_SMALL, TRUE, TRUE, FALSE);

    SetBkMode(dc, TRANSPARENT);
    two_lines(dc, dpi, &r, dr.right + sdip(d, 12), btn.left - sdip(d, 12), TW_FONT_BODY, g_row_text[i],
              g_row_sub[i]);
    if ((di->itemState & ODS_FOCUS) && !(di->itemState & ODS_NOFOCUSRECT))
        theme_draw_focus(dc, &r);
}

/* "+N uyarı daha": accent text like a link. */
static void draw_more(const DRAWITEMSTRUCT *di)
{
    const theme_colors *c = theme_get();
    UINT dpi = GetDpiForWindow(di->hwndItem);
    RECT r = di->rcItem, t;
    wchar_t s[64];
    HBRUSH bg = CreateSolidBrush(c->bg);

    if (bg) {
        FillRect(di->hDC, &r, bg);
        DeleteObject(bg);
    }
    if (!GetWindowTextW(di->hwndItem, s, ARRAYSIZE(s)))
        return;
    SetBkMode(di->hDC, TRANSPARENT);
    t = r;
    t.left += MulDiv(S_MORE_PAD, (int)dpi, 96);
    text_at(di->hDC, TW_FONT_BODY, dpi, c->accent, s, &t, DT_SINGLELINE | DT_VCENTER | DT_LEFT);
    if ((di->itemState & ODS_FOCUS) && !(di->itemState & ODS_NOFOCUSRECT))
        theme_draw_focus(di->hDC, &r);
}

/* "Gör": the Alerts page with that alert selected (the first one if it is gone meanwhile). */
static void open_row(int i)
{
    alert_rec a;
    HWND list;
    if (i < 0 || i >= g_rows_n)
        return;
    a = g_rows[i]; /* refresh_alerts rebuilds g_rows through refresh_status */
    ui_select_page(TAB_ALERTS);
    refresh_alerts(&a);
    list = g_child[TAB_ALERTS] ? GetDlgItem(g_child[TAB_ALERTS], IDC_ALERT_LIST) : NULL;
    if (list && g_main)
        SendMessageW(g_main, WM_NEXTDLGCTL, (WPARAM)list, TRUE);
}

INT_PTR CALLBACK status_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_SIZE:
        layout_status(dlg);
        InvalidateRect(dlg, NULL, FALSE);
        return TRUE;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(dlg, &ps);
        if (dc) {
            paint_status(dlg, dc);
            EndPaint(dlg, &ps);
        }
        return TRUE;
    }
    case WM_DRAWITEM: {
        const DRAWITEMSTRUCT *di = (const DRAWITEMSTRUCT *)lp;
        if (di->CtlID >= IDC_STATUS_ROW0 && di->CtlID < IDC_STATUS_ROW0 + STATUS_ROWS)
            draw_row(di);
        else if (di->CtlID == IDC_STATUS_MORE)
            draw_more(di);
        else if (di->CtlID == IDC_STATUS_DECOY)
            draw_row_button(di, rules_decoy_count() == 0);
        else if (di->CtlID == IDC_STATUS_AUTOSTART)
            draw_row_button(di, !g_auto);
        else if (di->CtlID == IDC_STATUS_LANG)
            draw_row_button(di, FALSE);
        else
            return FALSE;
        return TRUE;
    }
    case WM_TIMER:
        if (wp == STATUS_TIMER) {
            if (IsWindowVisible(dlg))
                refresh_status();
            else
                KillTimer(dlg, STATUS_TIMER);
            return TRUE;
        }
        break;
    case WM_COMMAND:
        if (HIWORD(wp) == BN_CLICKED && LOWORD(wp) >= IDC_STATUS_ROW0 &&
            LOWORD(wp) < IDC_STATUS_ROW0 + STATUS_ROWS) {
            open_row(LOWORD(wp) - IDC_STATUS_ROW0);
            return TRUE;
        }
        if (HIWORD(wp) == BN_CLICKED && LOWORD(wp) == IDC_STATUS_MORE) {
            ui_select_page(TAB_ALERTS);
            return TRUE;
        }
        if (HIWORD(wp) == BN_CLICKED && LOWORD(wp) == IDC_STATUS_DECOY) {
            toggle_decoys();
            return TRUE;
        }
        if (HIWORD(wp) == BN_CLICKED && LOWORD(wp) == IDC_STATUS_AUTOSTART) {
            toggle_autostart();
            return TRUE;
        }
        if (HIWORD(wp) == BN_CLICKED && LOWORD(wp) == IDC_STATUS_LANG) {
            toggle_lang();
            return TRUE;
        }
        break;
    case WM_DESTROY:
        KillTimer(dlg, STATUS_TIMER);
        if (g_eye)
            DestroyIcon(g_eye);
        g_eye = NULL;
        g_eye_key = -1;
        break;
    }
    return child_proc(dlg, msg, wp, lp);
}
