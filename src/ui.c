#include "ui.h"

#include <commctrl.h>
#include <objbase.h>
#include <wchar.h>

#include "alert.h"
#include "paths.h"
#include "theme.h"
#include "ui_internal.h"
#include "ui_res.h"

static const int g_tab_ids[TAB_COUNT] = { IDD_TAB_STATUS, IDD_TAB_ALERTS, IDD_TAB_HISTORY, IDD_TAB_RULES,
                                          IDD_TAB_ABOUT };
static const str_id g_tab_names[TAB_COUNT] = { S_TAB_STATUS, S_TAB_ALERTS, S_TAB_HISTORY, S_TAB_RULES,
                                               S_TAB_ABOUT };
/* Segoe Fluent Icons; Segoe MDL2 Assets (the fallback) has the same code points. */
static const wchar_t *const g_tab_icons[TAB_COUNT] = { L"\xE9D9", L"\xE7BA", L"\xE81C", L"\xE8D7", L"\xE946" };

#define NAV_W_DIP 180   /* menu width */
#define NAV_ITEM_DIP 36 /* menu item height */
#define WM_TW_RELAYOUT (WM_APP + 3) /* main window: lay out again after a DPI change settled */

HWND g_main;
static HWND g_nav;
HWND g_child[TAB_COUNT];
int g_page = TAB_STATUS;
static RECT g_title_rc; /* page title, main window client coordinates */
static HBRUSH g_bg;     /* theme bg: window, pages and their static controls */
static HBRUSH g_card;   /* theme card: cards, list headers, the alert detail */
static HICON g_icon_big, g_icon_small, g_tray_icons[3];
static HANDLE g_stop;
ui_status g_status;
BOOL g_status_set;
BOOL g_com_ok;
BOOL g_refreshing; /* list rebuild in progress: ignore selection notifications */

static void layout_page(HWND d);

static int dip(int v)
{
    return MulDiv(v, (int)GetDpiForWindow(g_main), 96);
}

/* The Uyarılar menu item carries the unread count. */
void update_nav_badge(void)
{
    RECT r;
    if (g_nav && SendMessageW(g_nav, LB_GETITEMRECT, TAB_ALERTS, (LPARAM)&r) != LB_ERR)
        InvalidateRect(g_nav, &r, FALSE);
}

static void show_tab(int i)
{
    int k;
    for (k = 0; k < TAB_COUNT; k++)
        if (g_child[k])
            ShowWindow(g_child[k], k == i ? SW_SHOW : SW_HIDE);
    status_sync_timer(g_main && IsWindowVisible(g_main));
    if (i == TAB_STATUS)
        refresh_status();
    else if (i == TAB_ABOUT)
        update_about();
    else if (i == TAB_HISTORY)
        refresh_history(TRUE);
    else if (i == TAB_RULES)
        refresh_rules();
}

/* Menu on the left, page title to its right, the page below the title. */
static void layout(void)
{
    RECT rc, old = g_title_rc;
    int k, x, top, inset;
    if (!g_nav || IsIconic(g_main))
        return;
    GetClientRect(g_main, &rc);
    SetWindowPos(g_nav, NULL, dip(4), dip(8), dip(NAV_W_DIP), rc.bottom - dip(16),
                 SWP_NOZORDER | SWP_NOACTIVATE);
    x = dip(4 + NAV_W_DIP + 8);
    /* The title starts where the page content does (the pages' 6 DLU margin). */
    inset = g_child[TAB_ALERTS] ? dlu_x(g_child[TAB_ALERTS], 6) : dip(10);
    SetRect(&g_title_rc, x + inset, dip(8), rc.right - dip(16), dip(8 + 44));
    top = g_title_rc.bottom + dip(4);
    for (k = 0; k < TAB_COUNT; k++)
        if (g_child[k])
            /* HWND_TOP: pages stay above anything they overlap. */
            SetWindowPos(g_child[k], HWND_TOP, x, top, rc.right - dip(12) - x, rc.bottom - dip(12) - top,
                         SWP_NOACTIVATE);
    /* The menu overlaps no page; on top it comes first in the Tab order. */
    SetWindowPos(g_nav, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    if (!EqualRect(&old, &g_title_rc)) {
        InvalidateRect(g_main, &old, TRUE);
        InvalidateRect(g_main, &g_title_rc, TRUE);
    }
}

/* ---- Page layout: .rc margins converted from dialog units, anchors only ------------------- */

int dlu_x(HWND d, int v)
{
    RECT r = { 0, 0, v, 0 };
    MapDialogRect(d, &r);
    return r.right;
}

int dlu_y(HWND d, int v)
{
    RECT r = { 0, 0, 0, v };
    MapDialogRect(d, &r);
    return r.bottom;
}

void put(HWND d, int id, int x, int y, int w, int h)
{
    HWND c = GetDlgItem(d, id);
    if (c)
        SetWindowPos(c, NULL, x, y, w > 0 ? w : 0, h > 0 ? h : 0, SWP_NOZORDER | SWP_NOACTIVATE);
}

void fit_last_column(HWND list)
{
    int n = Header_GetItemCount(ListView_GetHeader(list));
    if (n > 0)
        ListView_SetColumnWidth(list, n - 1, LVSCW_AUTOSIZE_USEHEADER);
}

/* Fills out *w/*h with the page's client size; FALSE while minimized or degenerate. */
BOOL page_size(HWND d, int *w, int *h)
{
    RECT rc;
    GetClientRect(d, &rc);
    *w = rc.right;
    *h = rc.bottom;
    return *w > 0 && *h > 0;
}

static void layout_page(HWND d)
{
    if (!d)
        return;
    if (d == g_child[TAB_STATUS])
        layout_status(d);
    else if (d == g_child[TAB_ALERTS])
        layout_alerts(d);
    else if (d == g_child[TAB_HISTORY])
        layout_history(d);
    else if (d == g_child[TAB_RULES])
        layout_rules(d);
    else if (d == g_child[TAB_ABOUT])
        layout_about(d);
}

/* ---- Theme: background and text of the window, the pages and their static controls ---- */

static INT_PTR ctl_color(HDC dc)
{
    const theme_colors *c = theme_get();
    SetTextColor(dc, c->text);
    SetBkColor(dc, c->bg);
    return (INT_PTR)g_bg;
}

/* Colors and erasing shared by the main window and the pages. TRUE: handled, *res set. */
BOOL theme_message(HWND dlg, UINT msg, WPARAM wp, INT_PTR *res)
{
    switch (msg) {
    case WM_CTLCOLORDLG:
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN:
    case WM_CTLCOLORLISTBOX:
        *res = ctl_color((HDC)wp);
        return TRUE;
    case WM_ERASEBKGND: {
        RECT rc;
        GetClientRect(dlg, &rc);
        FillRect((HDC)wp, &rc, g_bg);
        SetWindowLongPtrW(dlg, DWLP_MSGRESULT, 1);
        *res = TRUE;
        return TRUE;
    }
    }
    return FALSE;
}

INT_PTR CALLBACK child_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    INT_PTR res;
    (void)lp;
    if (theme_message(dlg, msg, wp, &res))
        return res;
    if (msg == WM_SIZE) { /* the pages without a proc of their own */
        layout_page(dlg);
        return TRUE;
    }
    /* The dialog manager rescales this page's font after the main window's WM_DPICHANGED;
       lay out again once that has settled. */
    if (msg == WM_DPICHANGED_AFTERPARENT) {
        if (g_main)
            PostMessageW(g_main, WM_TW_RELAYOUT, 0, 0);
        return FALSE;
    }
    /* Esc inside a tab page closes the window like the X button. */
    if (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL) {
        ShowWindow(g_main, SW_HIDE);
        return TRUE;
    }
    return FALSE;
}

/* ---- Helpers shared by the pages ---------------------------------------------------- */

const wchar_t *base_name(const wchar_t *path)
{
    const wchar_t *p = wcsrchr(path, L'\\');
    return p ? p + 1 : path;
}

/* Exe, file and folder names are chosen by whoever made them (possibly the stealer), as is
   everything read back from events.jsonl: every such text goes through paths_display
   before it reaches the screen. The original stays as it is for comparing and storing. */
void set_cell(HWND list, int row, int col, const wchar_t *text)
{
    wchar_t d[MAX_PATH * 2];
    paths_display(d, ARRAYSIZE(d), text);
    ListView_SetItemText(list, row, col, d);
}

/* Program cell: file name of exe, "bilinmiyor" when the program is unknown (empty). */
void set_program_cell(HWND list, int row, int col, const wchar_t *exe)
{
    set_cell(list, row, col, exe[0] ? base_name(exe) : T(S_UI_UNKNOWN));
}

void set_columns(HWND list, const str_id *ids, int n)
{
    LVCOLUMNW col;
    int k;
    ZeroMemory(&col, sizeof(col));
    col.mask = LVCF_TEXT;
    for (k = 0; k < n; k++) {
        col.pszText = (LPWSTR)T(ids[k]);
        SendMessageW(list, LVM_SETCOLUMNW, (WPARAM)k, (LPARAM)&col);
    }
}

/* Appends s to buf (capacity cap), turning lone \n into \r\n. Truncates silently. */
void append_text(wchar_t *buf, size_t cap, const wchar_t *s)
{
    size_t n = wcslen(buf);
    for (; *s && n + 3 < cap; s++) {
        if (*s == L'\n' && (n == 0 || buf[n - 1] != L'\r'))
            buf[n++] = L'\r';
        buf[n++] = *s;
    }
    buf[n] = 0;
}

void error_box(HWND owner, const wchar_t *title, DWORD err)
{
    wchar_t m[256];
    const wchar_t *text = m;

    if (err == ERROR_NO_UNICODE_TRANSLATION)
        text = T(S_ERR_INI_ANSI);
    else if (err == ERROR_NOT_FOUND)
        text = T(S_ERR_NO_RULE);
    else if (err == ERROR_INSUFFICIENT_BUFFER)
        text = T(S_ERR_ALLOW_FULL);
    else if (err == ERROR_BUFFER_OVERFLOW)
        text = T(S_ERR_LIST_LONG);
    else if (err == ERROR_INVALID_PARAMETER)
        text = T(S_ERR_BAD_PATH);
    else if (!paths_format(m, ARRAYSIZE(m), T(S_ERR_INI_CODE), (unsigned long)err))
        text = T(S_ERR_INI);
    ui_message(owner, title, text, TRUE);
}

/* ---- Message box in the theme: selectable read-only text, "Tamam" ------------------------ */

typedef struct {
    const wchar_t *title, *text;
} message_args;

static INT_PTR CALLBACK message_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    INT_PTR res;
    if (theme_message(dlg, msg, wp, &res))
        return res;
    switch (msg) {
    case WM_INITDIALOG: {
        const message_args *m = (const message_args *)lp;
        HWND edit = GetDlgItem(dlg, IDC_MSG_TEXT);
        theme_apply_window(dlg);
        theme_apply_control(edit);
        SetWindowTextW(dlg, m->title);
        SetWindowTextW(edit, m->text);
        SetDlgItemTextW(dlg, IDOK, T(S_UI_OK));
        SendMessageW(dlg, DM_SETDEFID, IDOK, 0);
        SetFocus(GetDlgItem(dlg, IDOK));
        return FALSE;
    }
    case WM_DRAWITEM:
        draw_button((const DRAWITEMSTRUCT *)lp, TRUE);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL) {
            EndDialog(dlg, IDOK);
            return TRUE;
        }
        break;
    }
    return FALSE;
}

/* A modal dialog loop dispatches posted messages, so WM_TW_DRAIN reaches the tray window
   and alerts keep flowing (same as the confirm dialog). error picks only the title text
   style: both kinds look the same, so the sound tells them apart. */
void ui_message(HWND owner, const wchar_t *title, const wchar_t *text, BOOL error)
{
    message_args m;
    m.title = title;
    m.text = text;
    MessageBeep(error ? MB_ICONERROR : MB_ICONINFORMATION);
    if (DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_MESSAGE), owner, message_proc,
                        (LPARAM)&m) == -1)
        MessageBoxW(owner, text, title, MB_OK | (error ? MB_ICONERROR : MB_ICONINFORMATION));
}

/* ---- First start: Turkish or English --------------------------------------------------- */

#define LANG_TIMER 1
#define LANG_TIMER_MS 250

static HANDLE g_lang_ended; /* ui_ask_language's ended */

static INT_PTR CALLBACK lang_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    INT_PTR res;
    if (theme_message(dlg, msg, wp, &res))
        return res;
    switch (msg) {
    case WM_INITDIALOG: {
        HWND suggested = GetDlgItem(dlg, lp == LANG_EN ? IDC_LANG_EN : IDC_LANG_TR);
        SetWindowLongPtrW(dlg, DWLP_USER, (LONG_PTR)GetDlgCtrlID(suggested));
        theme_apply_window(dlg);
        SendMessageW(dlg, WM_SETICON, ICON_BIG, (LPARAM)LoadIconW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_APP)));
        SetDlgItemTextW(dlg, IDC_LANG_TEXT, T(S_LANG_PROMPT));
        SetDlgItemTextW(dlg, IDC_LANG_TR, lang_text(LANG_TR, S_LANG_NAME));
        SetDlgItemTextW(dlg, IDC_LANG_EN, lang_text(LANG_EN, S_LANG_NAME));
        /* As in the allow dialog: a private default id, so Enter acts on the focused button. */
        SendMessageW(dlg, DM_SETDEFID, IDC_CONFIRM_ENTER, 0);
        SetFocus(suggested);
        SetTimer(dlg, LANG_TIMER, LANG_TIMER_MS, NULL);
        return FALSE;
    }
    case WM_TIMER: /* main_loop, which waits for these, does not run meanwhile */
        if (WaitForSingleObject(g_stop, 0) == WAIT_OBJECT_0 ||
            WaitForSingleObject(g_lang_ended, 0) == WAIT_OBJECT_0)
            EndDialog(dlg, LANG_UNSET);
        return TRUE;
    case WM_DRAWITEM:
        draw_button((const DRAWITEMSTRUCT *)lp, wp == (WPARAM)GetWindowLongPtrW(dlg, DWLP_USER));
        return TRUE;
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (id == IDC_CONFIRM_ENTER) {
            HWND f = GetFocus();
            id = f && GetParent(f) == dlg ? GetDlgCtrlID(f) : (int)GetWindowLongPtrW(dlg, DWLP_USER);
        }
        if (id == IDC_LANG_TR || id == IDC_LANG_EN || id == IDCANCEL) {
            EndDialog(dlg, id == IDC_LANG_TR ? LANG_TR : id == IDC_LANG_EN ? LANG_EN : LANG_UNSET);
            return TRUE;
        }
        break;
    }
    }
    return FALSE;
}

/* Owned by the main window (hidden or not), which stays disabled and below the question. */
tw_lang ui_ask_language(tw_lang suggested, HANDLE ended)
{
    INT_PTR r;
    g_lang_ended = ended;
    r = DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_LANG), g_main, lang_proc, (LPARAM)suggested);
    return r == LANG_TR || r == LANG_EN ? (tw_lang)r : LANG_UNSET; /* -1: could not open */
}

void ui_notice(const wchar_t *title, const wchar_t *text, BOOL error)
{
    ui_message(g_main, title, text, error);
}

/* ---- Shared drawing: buttons, severity tags, report lists, cards ------------------------ */

#define BTN_RING_DIP 3  /* the focus ring sits around the face */
#define BTN_PAD_DIP 14  /* face text padding */
#define CELL_PAD_DIP 8  /* list cell text padding */
#define ROW_DIP 32      /* list row height */

int dpx(HWND w, int v)
{
    return MulDiv(v, (int)GetDpiForWindow(w), 96);
}

HBRUSH card_brush(void)
{
    return g_card;
}

void draw_text(HDC dc, int font, UINT dpi, COLORREF color, const wchar_t *s, RECT *r, UINT flags)
{
    HGDIOBJ of = SelectObject(dc, theme_font(font, dpi));
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    DrawTextW(dc, s, -1, r, flags | DT_NOPREFIX);
    SelectObject(dc, of);
}

/* pct % of a over b. */
static COLORREF mix(COLORREF a, COLORREF b, int pct)
{
    return RGB((GetRValue(a) * pct + GetRValue(b) * (100 - pct)) / 100,
               (GetGValue(a) * pct + GetGValue(b) * (100 - pct)) / 100,
               (GetBValue(a) * pct + GetBValue(b) * (100 - pct)) / 100);
}

void draw_button_face(HDC dc, UINT dpi, const RECT *r, COLORREF backdrop, const wchar_t *text, int font,
                      BOOL primary, BOOL enabled, BOOL pressed)
{
    const theme_colors *c = theme_get();
    COLORREF fill, edge, fg;
    RECT t = *r;

    if (c->high_contrast) { /* system colors only */
        fill = primary && enabled ? c->accent : c->bg;
        edge = primary && enabled ? CLR_INVALID : (enabled ? c->text : c->text2);
        fg = !enabled ? c->text2 : primary ? c->bg : c->text;
    } else {
        if (primary) {
            /* Text on the accent: white in light mode, black in dark (as the mockup). */
            fill = pressed ? mix(c->accent, backdrop, 80) : c->accent;
            edge = CLR_INVALID;
            fg = c->dark ? RGB(0, 0, 0) : RGB(0xFF, 0xFF, 0xFF);
        } else {
            fill = pressed ? c->card : c->sel;
            edge = c->border;
            fg = pressed ? c->text2 : c->text;
        }
        if (!enabled) { /* 40 % opacity */
            fill = mix(fill, backdrop, 40);
            if (edge != CLR_INVALID)
                edge = mix(edge, backdrop, 40);
            fg = mix(fg, backdrop, 40);
        }
    }
    theme_paint_begin(dc, r);
    theme_fill_round(r, 0.0f, backdrop, CLR_INVALID);
    theme_fill_round(r, 4.0f * (float)dpi / 96.0f, fill, edge);
    theme_paint_end();
    t.left += MulDiv(4, (int)dpi, 96);
    t.right -= MulDiv(4, (int)dpi, 96);
    draw_text(dc, font, dpi, fg, text, &t, DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_END_ELLIPSIS);
}

void draw_button(const DRAWITEMSTRUCT *di, BOOL primary)
{
    UINT dpi = GetDpiForWindow(di->hwndItem);
    int ring = MulDiv(BTN_RING_DIP, (int)dpi, 96);
    RECT r = di->rcItem, face = r;
    wchar_t text[128];

    if (!GetWindowTextW(di->hwndItem, text, ARRAYSIZE(text)))
        text[0] = 0;
    FillRect(di->hDC, &r, g_bg); /* buttons sit on the page background */
    InflateRect(&face, -ring, -ring);
    draw_button_face(di->hDC, dpi, &face, theme_get()->bg, text, TW_FONT_BODY, primary,
                     !(di->itemState & ODS_DISABLED), (di->itemState & ODS_SELECTED) != 0);
    if ((di->itemState & ODS_FOCUS) && !(di->itemState & ODS_NOFOCUSRECT))
        theme_draw_focus(di->hDC, &r);
}

int button_width(HWND btn)
{
    wchar_t text[128];
    SIZE sz = { 0, 0 };
    HDC dc = GetDC(btn);
    int w;

    if (!GetWindowTextW(btn, text, ARRAYSIZE(text)))
        text[0] = 0;
    if (dc) {
        HGDIOBJ of = SelectObject(dc, theme_font(TW_FONT_BODY, GetDpiForWindow(btn)));
        GetTextExtentPoint32W(dc, text, (int)wcslen(text), &sz);
        SelectObject(dc, of);
        ReleaseDC(btn, dc);
    }
    w = sz.cx + 2 * dpx(btn, BTN_PAD_DIP + BTN_RING_DIP);
    return w < dpx(btn, 80) ? dpx(btn, 80) : w;
}

void draw_sev_tag(HDC dc, UINT dpi, const RECT *cell, severity sev, COLORREF backdrop)
{
    const theme_colors *c = theme_get();
    const wchar_t *name = severity_label(sev);
    BOOL high = sev == SEV_YUKSEK;
    COLORREF fill = high ? c->high_bg : c->sel, fg = high ? c->high : c->text2, edge = CLR_INVALID;
    int h = MulDiv(20, (int)dpi, 96), pad = MulDiv(6, (int)dpi, 96);
    SIZE sz = { 0, 0 };
    HGDIOBJ of;
    RECT r;

    if (c->high_contrast) { /* outlined, in the window text color */
        fill = c->bg;
        edge = c->text;
        fg = c->text;
    }
    of = SelectObject(dc, theme_font(TW_FONT_SMALL, dpi));
    GetTextExtentPoint32W(dc, name, (int)wcslen(name), &sz);
    SelectObject(dc, of);
    r.left = cell->left + MulDiv(CELL_PAD_DIP, (int)dpi, 96);
    r.right = r.left + sz.cx + 2 * pad;
    if (r.right > cell->right - 2)
        r.right = cell->right - 2;
    r.top = (cell->top + cell->bottom - h) / 2;
    r.bottom = r.top + h;
    if (r.right <= r.left)
        return;
    theme_paint_begin(dc, &r);
    theme_fill_round(&r, 0.0f, backdrop, CLR_INVALID);
    theme_fill_round(&r, 4.0f * (float)dpi / 96.0f, fill, edge);
    theme_paint_end();
    draw_text(dc, TW_FONT_SMALL, dpi, fg, name, &r, DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_END_ELLIPSIS);
}

void draw_list_row(const DRAWITEMSTRUCT *di, int sev_col, severity sev)
{
    const theme_colors *c = theme_get();
    HWND list = di->hwndItem, header = ListView_GetHeader(list);
    UINT dpi = GetDpiForWindow(list);
    BOOL selected = (di->itemState & ODS_SELECTED) != 0;
    COLORREF back = selected ? c->sel : c->card;
    COLORREF fg = c->high_contrast && selected ? GetSysColor(COLOR_HIGHLIGHTTEXT) : c->text;
    int k, n = header ? Header_GetItemCount(header) : 0, pad = MulDiv(CELL_PAD_DIP, (int)dpi, 96);
    RECT r = di->rcItem, sel = r;
    wchar_t text[MAX_PATH * 2];

    InflateRect(&sel, -MulDiv(2, (int)dpi, 96), -1);
    theme_paint_begin(di->hDC, &r);
    theme_fill_round(&r, 0.0f, c->card, CLR_INVALID);
    if (selected)
        theme_fill_round(&sel, 4.0f * (float)dpi / 96.0f, c->sel, CLR_INVALID);
    theme_paint_end();

    for (k = 0; k < n; k++) {
        RECT hr, cell;
        if (!Header_GetItemRect(header, k, &hr))
            continue;
        SetRect(&cell, r.left + hr.left, r.top, r.left + hr.right, r.bottom);
        if (k == sev_col && sev != SEV_NONE) {
            draw_sev_tag(di->hDC, dpi, &cell, sev, back);
            continue;
        }
        ListView_GetItemText(list, (int)di->itemID, k, text, ARRAYSIZE(text));
        cell.left += pad;
        cell.right -= pad / 2;
        if (cell.right > cell.left)
            draw_text(di->hDC, TW_FONT_BODY, dpi, fg, text, &cell,
                      DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS);
    }
    /* Focus ring on the focused row while the list has the focus and cues are shown. */
    if ((di->itemState & ODS_FOCUS) && GetFocus() == list &&
        !(SendMessageW(list, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS))
        theme_draw_row_focus(di->hDC, &sel);
}

void measure_list_row(HWND dlg, MEASUREITEMSTRUCT *mi)
{
    mi->itemHeight = (UINT)dpx(dlg, ROW_DIP);
}

static LRESULT header_custom_draw(const NMHDR *h)
{
    const NMCUSTOMDRAW *cd = (const NMCUSTOMDRAW *)h;
    const theme_colors *c = theme_get();
    UINT dpi = GetDpiForWindow(h->hwndFrom);
    RECT r = cd->rc, line;

    if (cd->dwDrawStage == CDDS_PREPAINT)
        return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT;
    if (cd->dwDrawStage == CDDS_POSTPAINT) {
        /* The strip right of the last column. */
        int n = Header_GetItemCount(h->hwndFrom);
        RECT last;
        GetClientRect(h->hwndFrom, &r);
        if (n > 0 && Header_GetItemRect(h->hwndFrom, n - 1, &last))
            r.left = last.right;
    } else if (cd->dwDrawStage != CDDS_ITEMPREPAINT) {
        return CDRF_DODEFAULT;
    }
    if (r.right <= r.left)
        return CDRF_SKIPDEFAULT;
    FillRect(cd->hdc, &r, g_card);
    line = r;
    line.top = line.bottom - 1;
    SetDCBrushColor(cd->hdc, c->border);
    FillRect(cd->hdc, &line, (HBRUSH)GetStockObject(DC_BRUSH));
    if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
        wchar_t text[64];
        HDITEMW it;
        ZeroMemory(&it, sizeof(it));
        it.mask = HDI_TEXT;
        it.pszText = text;
        it.cchTextMax = ARRAYSIZE(text);
        text[0] = 0;
        SendMessageW(h->hwndFrom, HDM_GETITEMW, (WPARAM)cd->dwItemSpec, (LPARAM)&it);
        r.left += MulDiv(CELL_PAD_DIP, (int)dpi, 96);
        r.right -= MulDiv(CELL_PAD_DIP, (int)dpi, 96) / 2;
        if (r.right > r.left)
            draw_text(cd->hdc, TW_FONT_BODY, dpi, c->high_contrast ? c->text : c->text2, text, &r,
                      DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS);
    }
    return CDRF_SKIPDEFAULT;
}

static LRESULT CALLBACK list_subclass(HWND w, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data)
{
    (void)data;
    if (msg == WM_NOTIFY) {
        const NMHDR *h = (const NMHDR *)lp;
        if (h->code == NM_CUSTOMDRAW && h->hwndFrom == ListView_GetHeader(w))
            return header_custom_draw(h);
    } else if (msg == WM_PAINT) {
        /* The list draws column lines in the empty area below the rows: cover them. */
        LRESULT res = DefSubclassProc(w, msg, wp, lp);
        HWND hdr = ListView_GetHeader(w);
        HDC dc = GetDC(w);
        if (dc) {
            RECT cl, hr, last;
            int n = ListView_GetItemCount(w);
            GetClientRect(w, &cl);
            cl.top = 0;
            if (hdr && GetWindowRect(hdr, &hr))
                cl.top = hr.bottom - hr.top;
            if (n > 0 && ListView_GetItemRect(w, n - 1, &last, LVIR_BOUNDS) && last.bottom > cl.top)
                cl.top = last.bottom;
            if (cl.bottom > cl.top)
                FillRect(dc, &cl, g_card);
            ReleaseDC(w, dc);
        }
        return res;
    } else if (msg == WM_NCDESTROY) {
        RemoveWindowSubclass(w, list_subclass, id);
    }
    return DefSubclassProc(w, msg, wp, lp);
}

void theme_list_header(HWND list)
{
    if (list)
        SetWindowSubclass(list, list_subclass, 1, 0);
}

void fill_card(HWND d, const RECT *r)
{
    const theme_colors *c = theme_get();
    theme_fill_round(r, 8.0f * (float)GetDpiForWindow(d) / 96.0f, c->card, c->border);
}

/* ---- Shell: menu, page title, theme, DPI ------------------------------------------------ */

void ui_select_page(int page)
{
    HWND focus = GetFocus();
    int old = g_page;

    if (page < 0 || page >= TAB_COUNT)
        return;
    g_page = page;
    if (g_nav && (int)SendMessageW(g_nav, LB_GETCURSEL, 0, 0) != page)
        SendMessageW(g_nav, LB_SETCURSEL, (WPARAM)page, 0); /* sends no LBN_SELCHANGE */
    show_tab(page);
    /* Focus on a control of the page just hidden would leave the keyboard nowhere. */
    if (old != page && g_child[old] && focus && IsChild(g_child[old], focus))
        SendMessageW(g_main, WM_NEXTDLGCTL, (WPARAM)g_nav, TRUE);
    if (g_main)
        InvalidateRect(g_main, &g_title_rc, TRUE);
}

static void draw_nav_item(const DRAWITEMSTRUCT *di)
{
    const theme_colors *c = theme_get();
    int dpi = (int)GetDpiForWindow(di->hwndItem);
    int i = (int)di->itemID, unread = 0, bar_h;
    BOOL selected = (di->itemState & ODS_SELECTED) != 0;
    RECT r = di->rcItem, sel, bar, badge, tr;
    HDC dc = di->hDC;
    wchar_t num[16];
    COLORREF fg;
    HGDIOBJ of;

    if (i < 0 || i >= TAB_COUNT)
        return;
    sel = r;
    InflateRect(&sel, 0, -MulDiv(2, dpi, 96));
    bar_h = MulDiv(NAV_ITEM_DIP - 18, dpi, 96);
    SetRect(&bar, sel.left, r.top + (r.bottom - r.top - bar_h) / 2, sel.left + MulDiv(3, dpi, 96),
            r.top + (r.bottom - r.top - bar_h) / 2 + bar_h);
    SetRectEmpty(&badge);
    if (i == TAB_ALERTS)
        unread = alert_unread_count();
    if (unread > 0 && paths_format(num, ARRAYSIZE(num), L"%d", unread)) {
        SIZE sz;
        int bh = MulDiv(18, dpi, 96), bw;
        of = SelectObject(dc, theme_font(TW_FONT_SMALL, (UINT)dpi));
        if (!GetTextExtentPoint32W(dc, num, (int)wcslen(num), &sz))
            sz.cx = 0;
        SelectObject(dc, of);
        bw = sz.cx + MulDiv(14, dpi, 96);
        if (bw < bh)
            bw = bh;
        badge.right = sel.right - MulDiv(10, dpi, 96);
        badge.left = badge.right - bw;
        badge.top = r.top + (r.bottom - r.top - bh) / 2;
        badge.bottom = badge.top + bh;
    } else {
        unread = 0;
    }

    /* Shapes: the whole item is covered, so nothing from the previous state shows. */
    theme_paint_begin(dc, &r);
    theme_fill_round(&r, 0.0f, c->bg, CLR_INVALID);
    if (selected) {
        theme_fill_round(&sel, 4.0f * (float)dpi / 96.0f, c->sel, CLR_INVALID);
        theme_fill_round(&bar, 1.5f * (float)dpi / 96.0f, c->accent, CLR_INVALID);
    }
    if (unread)
        theme_fill_round(&badge, (float)(badge.bottom - badge.top) / 2.0f, c->high, CLR_INVALID);
    theme_paint_end();

    /* Text with GDI. */
    SetBkMode(dc, TRANSPARENT);
    fg = c->high_contrast && selected ? GetSysColor(COLOR_HIGHLIGHTTEXT) : c->text;
    SetTextColor(dc, fg);
    of = SelectObject(dc, theme_font(TW_FONT_ICON, (UINT)dpi));
    SetRect(&tr, r.left + MulDiv(14, dpi, 96), r.top, r.left + MulDiv(34, dpi, 96), r.bottom);
    DrawTextW(dc, g_tab_icons[i], -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(dc, theme_font(TW_FONT_BODY, (UINT)dpi));
    SetRect(&tr, r.left + MulDiv(46, dpi, 96), r.top,
            unread ? badge.left - MulDiv(6, dpi, 96) : r.right - MulDiv(8, dpi, 96), r.bottom);
    DrawTextW(dc, T(g_tab_names[i]), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    if (unread) {
        /* High contrast: high is the window text color, so the window color reads on it. */
        SetTextColor(dc, c->high_contrast ? c->bg : (c->dark ? RGB(0, 0, 0) : RGB(0xFF, 0xFF, 0xFF)));
        SelectObject(dc, theme_font(TW_FONT_SMALL, (UINT)dpi));
        DrawTextW(dc, num, -1, &badge, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
    SelectObject(dc, of);
    if ((di->itemState & ODS_FOCUS) && !(di->itemState & ODS_NOFOCUSRECT))
        theme_draw_focus(dc, &sel);
}

static void paint_title(HDC dc)
{
    HGDIOBJ of = SelectObject(dc, theme_font(TW_FONT_TITLE, GetDpiForWindow(g_main)));
    RECT r = g_title_rc;
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, theme_get()->text);
    DrawTextW(dc, T(g_tab_names[g_page]), -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
    SelectObject(dc, of);
}

/* WM_SETFONT on every control. The pages keep their template font: it sets their dialog
   units. Must run right after theme_fonts_reset, before anything repaints. */
static BOOL CALLBACK font_child(HWND h, LPARAM dpi)
{
    wchar_t cls[32];
    if (GetClassNameW(h, cls, ARRAYSIZE(cls)) && wcscmp(cls, L"#32770") != 0)
        SendMessageW(h, WM_SETFONT, (WPARAM)theme_font(TW_FONT_BODY, (UINT)dpi), FALSE);
    return TRUE;
}

static BOOL CALLBACK theme_child(HWND h, LPARAM dpi)
{
    const theme_colors *c = theme_get();
    wchar_t cls[32];
    if (!GetClassNameW(h, cls, ARRAYSIZE(cls)) || wcscmp(cls, L"#32770") == 0)
        return TRUE;
    theme_apply_control(h);
    if (wcscmp(cls, WC_LISTVIEWW) == 0) {
        ListView_SetBkColor(h, c->card);
        ListView_SetTextBkColor(h, c->card);
        ListView_SetTextColor(h, c->text);
    }
    return font_child(h, dpi);
}

static void apply_fonts(UINT dpi)
{
    EnumChildWindows(g_main, font_child, (LPARAM)dpi);
    SendMessageW(g_nav, LB_SETITEMHEIGHT, 0, MulDiv(NAV_ITEM_DIP, (int)dpi, 96));
}

static HICON load_icon(int id, int cx)
{
    HICON h = NULL;
    if (FAILED(LoadIconWithScaleDown(GetModuleHandleW(NULL), MAKEINTRESOURCEW(id), cx, cx, &h)))
        return NULL;
    return h;
}

/* Window icons for the window's DPI; tray icons for the taskbar theme at the system DPI
   (the notification area is drawn at the system DPI). Old handles go after the swap. */
static void apply_icons(UINT dpi)
{
    static const int light[3] = { IDI_TRAY_NORMAL_LIGHT, IDI_TRAY_UYARI_LIGHT, IDI_TRAY_KISITLI_LIGHT };
    static const int dark[3] = { IDI_TRAY_NORMAL_DARK, IDI_TRAY_UYARI_DARK, IDI_TRAY_KISITLI_DARK };
    const int *ids = theme_taskbar_dark() ? dark : light;
    int k, cx = GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForSystem());
    HICON big = load_icon(IDI_APP, GetSystemMetricsForDpi(SM_CXICON, dpi));
    HICON little = load_icon(IDI_APP, GetSystemMetricsForDpi(SM_CXSMICON, dpi));
    HICON tray[3], old[5];

    for (k = 0; k < 3; k++)
        tray[k] = load_icon(ids[k], cx);
    SendMessageW(g_main, WM_SETICON, ICON_BIG, (LPARAM)big);
    SendMessageW(g_main, WM_SETICON, ICON_SMALL, (LPARAM)little);
    alert_set_tray_icons(tray[0], tray[1], tray[2]);

    old[0] = g_icon_big;
    old[1] = g_icon_small;
    for (k = 0; k < 3; k++) {
        old[2 + k] = g_tray_icons[k];
        g_tray_icons[k] = tray[k];
    }
    g_icon_big = big;
    g_icon_small = little;
    for (k = 0; k < 5; k++)
        if (old[k])
            DestroyIcon(old[k]);
}

/* Whole window, pages, controls and tray icons; also while hidden. */
static void ui_apply_theme(void)
{
    UINT dpi;
    HBRUSH br;

    if (!g_main)
        return;
    dpi = GetDpiForWindow(g_main);
    theme_refresh();
    br = CreateSolidBrush(theme_get()->bg);
    if (br) {
        if (g_bg)
            DeleteObject(g_bg);
        g_bg = br;
    }
    br = CreateSolidBrush(theme_get()->card);
    if (br) {
        if (g_card)
            DeleteObject(g_card);
        g_card = br;
    }
    theme_apply_window(g_main);
    EnumChildWindows(g_main, theme_child, (LPARAM)dpi);
    SendMessageW(g_nav, LB_SETITEMHEIGHT, 0, MulDiv(NAV_ITEM_DIP, (int)dpi, 96));
    apply_icons(dpi);
    layout();
    RedrawWindow(g_main, NULL, NULL, RDW_ALLCHILDREN | RDW_INVALIDATE | RDW_ERASE | RDW_FRAME);
}

/* Windows 10 1703+: keep the dialog manager from rescaling our fonts and layout on a DPI
   change (we do both). Looked up at run time so older builds still start. */
#define TW_DCDC_DISABLE_FONT_UPDATE 0x0001
#define TW_DCDC_DISABLE_RELAYOUT    0x0002
#define TW_DDC_DISABLE_RESIZE       0x0002

static BOOL CALLBACK keep_control_dpi(HWND h, LPARAM fn)
{
    typedef BOOL(WINAPI * set_fn)(HWND, int, int);
    ((set_fn)fn)(h, TW_DCDC_DISABLE_FONT_UPDATE | TW_DCDC_DISABLE_RELAYOUT,
                 TW_DCDC_DISABLE_FONT_UPDATE | TW_DCDC_DISABLE_RELAYOUT);
    return TRUE;
}

static void keep_dpi_layout(void)
{
    typedef BOOL(WINAPI * set_dialog_fn)(HWND, int, int);
    HMODULE user = GetModuleHandleW(L"user32.dll");
    FARPROC ctl = user ? GetProcAddress(user, "SetDialogControlDpiChangeBehavior") : NULL;
    set_dialog_fn dlg = user ? (set_dialog_fn)(void (*)(void))GetProcAddress(user, "SetDialogDpiChangeBehavior")
                             : NULL;
    int k;
    for (k = 0; k < TAB_COUNT; k++) {
        if (!g_child[k])
            continue;
        if (dlg) /* layout() places the pages */
            dlg(g_child[k], TW_DDC_DISABLE_RESIZE, TW_DDC_DISABLE_RESIZE);
        if (ctl)
            EnumChildWindows(g_child[k], keep_control_dpi, (LPARAM)ctl);
    }
}

/* 860x620 DIP, centered on the work area of the window's monitor. */
static void initial_size(HWND dlg)
{
    MONITORINFO mi;
    int dpi = (int)GetDpiForWindow(dlg), w = MulDiv(860, dpi, 96), h = MulDiv(620, dpi, 96), aw, ah;

    mi.cbSize = sizeof(mi);
    if (!GetMonitorInfoW(MonitorFromWindow(dlg, MONITOR_DEFAULTTOPRIMARY), &mi))
        return;
    aw = mi.rcWork.right - mi.rcWork.left;
    ah = mi.rcWork.bottom - mi.rcWork.top;
    if (w > aw)
        w = aw;
    if (h > ah)
        h = ah;
    SetWindowPos(dlg, NULL, mi.rcWork.left + (aw - w) / 2, mi.rcWork.top + (ah - h) / 2, w, h,
                 SWP_NOZORDER | SWP_NOACTIVATE);
}

/* The menu's strings (it draws T() itself; these are for screen readers) and the selection. */
static void fill_nav(void)
{
    int k;
    SendMessageW(g_nav, LB_RESETCONTENT, 0, 0);
    for (k = 0; k < TAB_COUNT; k++)
        SendMessageW(g_nav, LB_ADDSTRING, 0, (LPARAM)T(g_tab_names[k]));
    SendMessageW(g_nav, LB_SETCURSEL, (WPARAM)g_page, 0);
}

void ui_relang(void)
{
    alert_rec keep;
    BOOL sel;

    alert_update_tip();
    if (!g_main)
        return;
    sel = selected_alert(&keep);
    fill_nav();
    alerts_relang(g_child[TAB_ALERTS]);
    history_relang(g_child[TAB_HISTORY]);
    about_relang(g_child[TAB_ABOUT]);
    layout_page(g_child[TAB_ALERTS]); /* sizes there follow the texts */
    layout_page(g_child[TAB_HISTORY]);
    layout_page(g_child[TAB_ABOUT]);
    refresh_alerts(sel ? &keep : NULL); /* the Status page too */
    refresh_history(FALSE);
    refresh_rules();
    update_about();
    RedrawWindow(g_main, NULL, NULL, RDW_ALLCHILDREN | RDW_INVALIDATE | RDW_ERASE);
}

static void init_shell(HWND dlg)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    int k;

    g_nav = GetDlgItem(dlg, IDC_NAV);
    fill_nav();
    for (k = 0; k < TAB_COUNT; k++) {
        g_child[k] = CreateDialogParamW(inst, MAKEINTRESOURCEW(g_tab_ids[k]), dlg,
                                        k == TAB_STATUS    ? status_proc
                                        : k == TAB_ALERTS  ? alerts_proc
                                        : k == TAB_HISTORY ? history_proc
                                        : k == TAB_RULES   ? rules_proc
                                                           : about_proc,
                                        0);
    }
    keep_dpi_layout();
    ui_apply_theme(); /* fonts before the first layout: the lists size their columns by them */
    initial_size(dlg);
    layout();
    for (k = 0; k < TAB_COUNT; k++)
        layout_page(g_child[k]);
    refresh_alerts(NULL);
    refresh_rules();
    ui_select_page(TAB_STATUS);
}

static void show_main(int page)
{
    /* An open modal dialog, else the window itself; asked before showing activates the window. */
    HWND top = GetLastActivePopup(g_main);

    if (page >= 0) {
        ui_select_page(page);
    } else if (g_page == TAB_ABOUT) {
        update_about();
    } else if (g_page == TAB_HISTORY) {
        refresh_history(TRUE);
    } else if (g_page == TAB_RULES) {
        refresh_rules();
    }
    refresh_alerts(NULL);
    ShowWindow(g_main, IsIconic(g_main) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(top);
}

static BOOL CALLBACK forward_syscolor(HWND h, LPARAM lp)
{
    (void)lp;
    SendMessageW(h, WM_SYSCOLORCHANGE, 0, 0);
    return TRUE;
}

static INT_PTR CALLBACK main_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    INT_PTR res;

    if (theme_message(dlg, msg, wp, &res))
        return res;
    switch (msg) {
    case WM_INITDIALOG:
        g_main = dlg; /* WM_INITDIALOG arrives before CreateDialogParamW returns */
        init_shell(dlg);
        SetFocus(g_nav);
        return FALSE; /* focus set */
    case WM_SIZE:
        layout();
        return TRUE;
    case WM_SHOWWINDOW: /* sent before the visibility changes */
        if (wp)
            theme_paint_retry();
        status_sync_timer((BOOL)wp);
        return FALSE;
    case WM_DISPLAYCHANGE: /* e.g. after a display driver reset: try Direct2D again */
        theme_paint_retry();
        RedrawWindow(dlg, NULL, NULL, RDW_ALLCHILDREN | RDW_INVALIDATE | RDW_ERASE);
        return FALSE;
    case WM_TW_RELAYOUT: {
        int k;
        layout();
        for (k = 0; k < TAB_COUNT; k++)
            layout_page(g_child[k]);
        return TRUE;
    }
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        int dpi = (int)GetDpiForWindow(dlg);
        mm->ptMinTrackSize.x = MulDiv(640, dpi, 96);
        mm->ptMinTrackSize.y = MulDiv(480, dpi, 96);
        return TRUE;
    }
    case WM_DPICHANGED: {
        const RECT *r = (const RECT *)lp;
        theme_fonts_reset();
        apply_fonts(HIWORD(wp)); /* the old fonts are deleted: re-assign before any repaint */
        SetWindowPos(dlg, NULL, r->left, r->top, r->right - r->left, r->bottom - r->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        ui_apply_theme();
        return TRUE;
    }
    case WM_SETTINGCHANGE:
        if (wp == SPI_SETHIGHCONTRAST ||
            (lp && CompareStringOrdinal((LPCWSTR)lp, -1, L"ImmersiveColorSet", -1, TRUE) == CSTR_EQUAL))
            ui_apply_theme();
        return FALSE;
    case WM_SYSCOLORCHANGE:
        /* Common controls need it forwarded by their top-level window. */
        EnumChildWindows(dlg, forward_syscolor, 0);
        ui_apply_theme();
        return TRUE;
    case WM_MEASUREITEM:
        if (wp == IDC_NAV) {
            ((MEASUREITEMSTRUCT *)lp)->itemHeight = (UINT)MulDiv(NAV_ITEM_DIP, (int)GetDpiForWindow(dlg), 96);
            return TRUE;
        }
        return FALSE;
    case WM_DRAWITEM:
        if (wp == IDC_NAV) {
            draw_nav_item((const DRAWITEMSTRUCT *)lp);
            return TRUE;
        }
        return FALSE;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(dlg, &ps);
        if (dc) {
            paint_title(dc);
            EndPaint(dlg, &ps);
        }
        return TRUE;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_NAV && HIWORD(wp) == LBN_SELCHANGE) {
            int sel = (int)SendMessageW(g_nav, LB_GETCURSEL, 0, 0);
            if (sel != LB_ERR)
                ui_select_page(sel);
        } else if (LOWORD(wp) == IDCANCEL) {
            ShowWindow(dlg, SW_HIDE);
        }
        return TRUE;
    case WM_CLOSE:
        ShowWindow(dlg, SW_HIDE);
        return TRUE;
    }
    return FALSE;
}

static void on_tray(int event)
{
    switch (event) {
    case ALERT_TRAY_OPEN:
        show_main(-1);
        break;
    case ALERT_TRAY_OPEN_ALERTS:
        show_main(TAB_ALERTS);
        break;
    case ALERT_TRAY_OPEN_HISTORY:
        show_main(TAB_HISTORY);
        break;
    case ALERT_TRAY_EXIT:
        SetEvent(g_stop);
        break;
    case ALERT_LOGGED:
        if (history_visible())
            refresh_history(TRUE);
        /* "son olay"; a hidden window or other page refreshes on show (show_main -> refresh_alerts) */
        if (g_main && IsWindowVisible(g_main) && g_page == TAB_STATUS)
            refresh_status();
        break;
    case ALERT_NEW_HIGH: {
        alert_rec keep;
        /* Not the selected row: the new alert has already shifted what the rows stand for. */
        refresh_alerts(shown_alert(&keep) ? &keep : NULL);
        break;
    }
    }
}

BOOL ui_init(HANDLE stop_event)
{
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icc);
    g_com_ok = SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));

    g_stop = stop_event;
    theme_refresh();
    g_bg = CreateSolidBrush(theme_get()->bg); /* before the first WM_CTLCOLOR* */
    g_card = CreateSolidBrush(theme_get()->card);
    if (!CreateDialogParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_MAIN), NULL, main_proc, 0))
        return FALSE;
    alert_set_tray_callback(on_tray);
    return TRUE;
}

BOOL ui_is_dialog_message(MSG *msg)
{
    /* The main dialog's IsDialogMessage also walks the pages (DS_CONTROL). */
    if (!g_main || (msg->hwnd != g_main && !IsChild(g_main, msg->hwnd)))
        return FALSE;
    /* Ctrl+Tab / Ctrl+Shift+Tab: next / previous page, before IsDialogMessage sees the Tab. */
    if (msg->message == WM_KEYDOWN && msg->wParam == VK_TAB && GetKeyState(VK_CONTROL) < 0) {
        ui_select_page((g_page + (GetKeyState(VK_SHIFT) < 0 ? TAB_COUNT - 1 : 1)) % TAB_COUNT);
        return TRUE;
    }
    /* Enter on an owner-drawn button clicks it (the dialog manager would send IDOK instead). */
    if (msg->message == WM_KEYDOWN && msg->wParam == VK_RETURN && GetFocus() == msg->hwnd &&
        (GetWindowLongW(msg->hwnd, GWL_STYLE) & BS_TYPEMASK) == BS_OWNERDRAW) {
        wchar_t cls[16];
        if (GetClassNameW(msg->hwnd, cls, ARRAYSIZE(cls)) && _wcsicmp(cls, L"Button") == 0) {
            SendMessageW(msg->hwnd, BM_CLICK, 0, 0);
            return TRUE;
        }
    }
    return IsDialogMessageW(g_main, msg);
}

void ui_set_status(const ui_status *s)
{
    g_status = *s;
    g_status_set = TRUE;
    alert_set_restricted(!s->audit_ok);
    refresh_status();
}

void ui_shutdown(void)
{
    alert_set_tray_callback(NULL);
    if (g_main) {
        DestroyWindow(g_main); /* destroys the pages with it */
        g_main = NULL;
    }
    g_nav = NULL;
    ZeroMemory(g_child, sizeof(g_child));
    if (g_icon_big)
        DestroyIcon(g_icon_big);
    if (g_icon_small)
        DestroyIcon(g_icon_small);
    g_icon_big = g_icon_small = NULL;
    /* g_tray_icons stay: the tray shows them until alert_shutdown removes it, and process
       exit frees them. Handing alert a fallback first would flash a generic icon. */
    if (g_bg) {
        DeleteObject(g_bg);
        g_bg = NULL;
    }
    if (g_card) {
        DeleteObject(g_card);
        g_card = NULL;
    }
    theme_shutdown();
    if (g_com_ok) {
        CoUninitialize();
        g_com_ok = FALSE;
    }
}
