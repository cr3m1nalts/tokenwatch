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
static const wchar_t *const g_tab_names[TAB_COUNT] = { L"Durum", L"Uyarılar", L"Güvenlik Geçmişi",
                                                       L"İzin ve Filtreler", L"Hakkında" };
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
static BOOL theme_message(HWND dlg, UINT msg, WPARAM wp, INT_PTR *res)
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
        text = L"rules.ini eski biçimde (ANSI). Türkçe karakterli yol yazılamıyor; dosyayı UTF-16 olarak kaydedin.";
    else if (err == ERROR_NOT_FOUND)
        text = L"Kural bulunamadı.";
    else if (err == ERROR_INSUFFICIENT_BUFFER)
        text = L"Bu kural için izin listesi dolu.";
    else if (err == ERROR_BUFFER_OVERFLOW)
        text = L"rules.ini'deki liste çok uzun; dosyayı elle düzenleyin.";
    else if (err == ERROR_INVALID_PARAMETER)
        text = L"Geçersiz yol: tam bir dosya yolu olmalı ve % işareti içermemeli.";
    else if (!paths_format(m, ARRAYSIZE(m), L"rules.ini yazılamadı (hata %lu).", (unsigned long)err))
        text = L"rules.ini yazılamadı.";
    MessageBoxW(owner, text, title, MB_OK | MB_ICONERROR);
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
    DrawTextW(dc, g_tab_names[i], -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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
    DrawTextW(dc, g_tab_names[g_page], -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX);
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

static void init_shell(HWND dlg)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    int k;

    g_nav = GetDlgItem(dlg, IDC_NAV);
    for (k = 0; k < TAB_COUNT; k++) {
        SendMessageW(g_nav, LB_ADDSTRING, 0, (LPARAM)g_tab_names[k]);
        g_child[k] = CreateDialogParamW(inst, MAKEINTRESOURCEW(g_tab_ids[k]), dlg,
                                        k == TAB_STATUS    ? status_proc
                                        : k == TAB_ALERTS  ? alerts_proc
                                        : k == TAB_HISTORY ? history_proc
                                        : k == TAB_RULES   ? rules_proc
                                                           : child_proc,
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
    SetForegroundWindow(g_main);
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
    case ALERT_TRAY_EXIT:
        SetEvent(g_stop);
        break;
    case ALERT_LOGGED:
        if (history_visible())
            refresh_history(TRUE);
        refresh_status(); /* "son olay" */
        break;
    case ALERT_NEW_HIGH: {
        alert_rec keep;
        refresh_alerts(selected_alert(&keep) ? &keep : NULL);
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
    theme_shutdown();
    if (g_com_ok) {
        CoUninitialize();
        g_com_ok = FALSE;
    }
}
