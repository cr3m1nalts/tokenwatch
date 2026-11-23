#include "ui.h"

#include <commctrl.h>
#include <shlobj.h>
#include <wchar.h>

#include "alert.h"
#include "etw.h"
#include "history.h"
#include "paths.h"
#include "proc.h"
#include "rules.h"
#include "theme.h"
#include "ui_res.h"

#define TW_SOURCE_URL L"(henüz yayınlanmadı)"

enum { TAB_STATUS, TAB_ALERTS, TAB_HISTORY, TAB_RULES, TAB_ABOUT, TAB_COUNT };

static const int g_tab_ids[TAB_COUNT] = { IDD_TAB_STATUS, IDD_TAB_ALERTS, IDD_TAB_HISTORY, IDD_TAB_RULES,
                                          IDD_TAB_ABOUT };
static const wchar_t *const g_tab_names[TAB_COUNT] = { L"Durum", L"Uyarılar", L"Güvenlik Geçmişi",
                                                       L"İzin ve Filtreler", L"Hakkında" };
/* Segoe Fluent Icons; Segoe MDL2 Assets (the fallback) has the same code points. */
static const wchar_t *const g_tab_icons[TAB_COUNT] = { L"\xE9D9", L"\xE7BA", L"\xE81C", L"\xE8D7", L"\xE946" };

#define NAV_W_DIP 180   /* menu width */
#define NAV_ITEM_DIP 36 /* menu item height */
#define WM_TW_RELAYOUT (WM_APP + 3) /* main window: lay out again after a DPI change settled */

static HWND g_main, g_nav;
static HWND g_child[TAB_COUNT];
static int g_page = TAB_STATUS;
static RECT g_title_rc; /* page title, main window client coordinates */
static HBRUSH g_bg;     /* theme bg: window, pages and their static controls */
static HICON g_icon_big, g_icon_small, g_tray_icons[3];
static HANDLE g_stop;
static ui_status g_status;
static BOOL g_status_set;
static BOOL g_com_ok;
static BOOL g_refreshing; /* list rebuild in progress: ignore selection notifications */

static void refresh_history(BOOL reload);
static void refresh_rules(void);
static int dlu_x(HWND d, int v);
static void layout_page(HWND d);

static int dip(int v)
{
    return MulDiv(v, (int)GetDpiForWindow(g_main), 96);
}

/* The Uyarılar menu item carries the unread count. */
static void update_nav_badge(void)
{
    RECT r;
    if (g_nav && SendMessageW(g_nav, LB_GETITEMRECT, TAB_ALERTS, (LPARAM)&r) != LB_ERR)
        InvalidateRect(g_nav, &r, FALSE);
}

static void update_about(void)
{
    HWND d = g_child[TAB_ABOUT];
    wchar_t buf[512], lost[64];
    ULONG events, buffers;

    if (!d)
        return;
    if (paths_format(buf, ARRAYSIZE(buf), L"Sürüm %ls", TW_VERSION))
        SetDlgItemTextW(d, IDC_ABOUT_VERSION, buf);

    if (etw_lost(&events, &buffers))
        paths_format(lost, ARRAYSIZE(lost), L"%lu olay, %lu tampon", events, buffers);
    else
        paths_copy(lost, ARRAYSIZE(lost), L"bilinmiyor");
    if (paths_format(buf, ARRAYSIZE(buf),
                     L"İzleme: %ls\nSüreç erişimi izleme: %ls\nKaybolan olay: %ls\nTuzak dosyası: %d",
                     g_status_set ? L"açık" : L"kapalı", g_status.audit_ok ? L"açık" : L"kapalı",
                     lost, rules_decoy_count()))
        SetDlgItemTextW(d, IDC_ABOUT_STATUS, buf);

    SetDlgItemTextW(d, IDC_ABOUT_SOURCE, L"Kaynak: " TW_SOURCE_URL L"\r\nLisans: MIT");
}

static void show_tab(int i)
{
    int k;
    for (k = 0; k < TAB_COUNT; k++)
        if (g_child[k])
            ShowWindow(g_child[k], k == i ? SW_SHOW : SW_HIDE);
    if (i == TAB_ABOUT)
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

static int dlu_x(HWND d, int v)
{
    RECT r = { 0, 0, v, 0 };
    MapDialogRect(d, &r);
    return r.right;
}

static int dlu_y(HWND d, int v)
{
    RECT r = { 0, 0, 0, v };
    MapDialogRect(d, &r);
    return r.bottom;
}

static void put(HWND d, int id, int x, int y, int w, int h)
{
    HWND c = GetDlgItem(d, id);
    if (c)
        SetWindowPos(c, NULL, x, y, w > 0 ? w : 0, h > 0 ? h : 0, SWP_NOZORDER | SWP_NOACTIVATE);
}

static void fit_last_column(HWND list)
{
    int n = Header_GetItemCount(ListView_GetHeader(list));
    if (n > 0)
        ListView_SetColumnWidth(list, n - 1, LVSCW_AUTOSIZE_USEHEADER);
}

/* Fills out *w/*h with the page's client size; FALSE while minimized or degenerate. */
static BOOL page_size(HWND d, int *w, int *h)
{
    RECT rc;
    GetClientRect(d, &rc);
    *w = rc.right;
    *h = rc.bottom;
    return *w > 0 && *h > 0;
}

static void layout_alerts(HWND d)
{
    int w, h, m = dlu_x(d, 6), gap = dlu_y(d, 4), bh = dlu_y(d, 14), lh, by;
    if (!page_size(d, &w, &h))
        return;
    by = h - dlu_y(d, 6) - bh;
    lh = (by - dlu_y(d, 6) - 2 * gap) / 2;
    put(d, IDC_ALERT_LIST, m, dlu_y(d, 6), w - 2 * m, lh);
    put(d, IDC_ALERT_DETAIL, m, dlu_y(d, 6) + lh + gap, w - 2 * m, lh);
    put(d, IDC_ALERT_OPEN, m, by, dlu_x(d, 80), bh);
    put(d, IDC_ALERT_ALLOW, m + dlu_x(d, 86), by, dlu_x(d, 90), bh);
    put(d, IDC_ALERT_READ, w - m - dlu_x(d, 50), by, dlu_x(d, 50), bh);
    fit_last_column(GetDlgItem(d, IDC_ALERT_LIST));
}

static void layout_history(HWND d)
{
    int w, h, m = dlu_x(d, 6), top = dlu_y(d, 24);
    if (!page_size(d, &w, &h))
        return;
    put(d, IDC_HIST_LIST, m, top, w - 2 * m, h - dlu_y(d, 6) - top);
    fit_last_column(GetDlgItem(d, IDC_HIST_LIST));
}

static void layout_rules(HWND d)
{
    int w, h, m = dlu_x(d, 6), bh = dlu_y(d, 14), cbh = dlu_y(d, 12), lt = dlu_y(d, 15);
    int cb, avail, ah, ry, pt;
    if (!page_size(d, &w, &h))
        return;
    cb = h - dlu_y(d, 6) - cbh;
    /* lt..cb-6 holds: allow list, 3 + remove row (14) + 2, protected list */
    avail = cb - dlu_y(d, 6) - lt - dlu_y(d, 3 + 14 + 2);
    ah = avail * 2 / 5;
    ry = lt + ah + dlu_y(d, 3);
    pt = ry + bh + dlu_y(d, 2);
    put(d, IDC_RULES_ALLOW_LABEL, m, dlu_y(d, 4), w - 2 * m, dlu_y(d, 10));
    put(d, IDC_RULES_ALLOW_LIST, m, lt, w - 2 * m, ah);
    put(d, IDC_RULES_REMOVE, w - m - dlu_x(d, 50), ry, dlu_x(d, 50), bh);
    put(d, IDC_RULES_PROT_LABEL, m, ry + dlu_y(d, 2), w - 2 * m - dlu_x(d, 56), dlu_y(d, 10));
    put(d, IDC_RULES_LIST, m, pt, w - 2 * m, cb - dlu_y(d, 6) - pt);
    put(d, IDC_RULES_RAWDISK, m, cb, w - 2 * m, cbh);
    fit_last_column(GetDlgItem(d, IDC_RULES_ALLOW_LIST));
    fit_last_column(GetDlgItem(d, IDC_RULES_LIST));
}

static void layout_about(HWND d)
{
    /* id, y, height in dialog units (as in ui.rc) */
    static const int rows[][3] = { { IDC_ABOUT_VERSION, 8, 10 }, { IDC_ABOUT_DESC, 22, 22 },
                                   { IDC_ABOUT_PRIVACY, 48, 22 }, { IDC_ABOUT_STATUS, 76, 44 },
                                   { IDC_ABOUT_SOURCE, 126, 34 } };
    int w, h, x = dlu_x(d, 8), k;
    if (!page_size(d, &w, &h))
        return;
    for (k = 0; k < (int)ARRAYSIZE(rows); k++)
        put(d, rows[k][0], x, dlu_y(d, rows[k][1]), w - 2 * x, dlu_y(d, rows[k][2]));
}

static void layout_page(HWND d)
{
    if (!d)
        return;
    if (d == g_child[TAB_ALERTS])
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

static INT_PTR CALLBACK child_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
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

/* ---- Alerts tab ---------------------------------------------------------------------- */

typedef struct {
    const wchar_t *exe;
    const wchar_t *rule;
} confirm_args;

static HWND alerts_item(int id)
{
    return g_child[TAB_ALERTS] ? GetDlgItem(g_child[TAB_ALERTS], id) : NULL;
}

static const wchar_t *base_name(const wchar_t *path)
{
    const wchar_t *p = wcsrchr(path, L'\\');
    return p ? p + 1 : path;
}

/* Exe, file and folder names are chosen by whoever made them (possibly the stealer), as is
   everything read back from events.jsonl: every such text goes through paths_display
   before it reaches the screen. The original stays as it is for comparing and storing. */
static void set_cell(HWND list, int row, int col, const wchar_t *text)
{
    wchar_t d[MAX_PATH * 2];
    paths_display(d, ARRAYSIZE(d), text);
    ListView_SetItemText(list, row, col, d);
}

/* Appends s to buf (capacity cap), turning lone \n into \r\n. Truncates silently. */
static void append_text(wchar_t *buf, size_t cap, const wchar_t *s)
{
    size_t n = wcslen(buf);
    for (; *s && n + 3 < cap; s++) {
        if (*s == L'\n' && (n == 0 || buf[n - 1] != L'\r'))
            buf[n++] = L'\r';
        buf[n++] = *s;
    }
    buf[n] = 0;
}

static BOOL same_alert(const alert_rec *a, const alert_rec *k)
{
    return CompareFileTime(&a->when, &k->when) == 0 && a->pid == k->pid && a->action == k->action &&
           wcscmp(a->exe, k->exe) == 0 && wcscmp(a->file, k->file) == 0;
}

/* Index of the unread alert equal to k, or -1. */
static int find_unread(const alert_rec *k)
{
    int i, n = alert_unread_count();
    for (i = 0; i < n; i++)
        if (same_alert(alert_unread_get(i), k))
            return i;
    return -1;
}

/* Copies the selected alert (a copy: the list pointer dies at the next mark_read/drain). */
static BOOL selected_alert(alert_rec *out)
{
    HWND list = alerts_item(IDC_ALERT_LIST);
    int i = list ? ListView_GetNextItem(list, -1, LVNI_SELECTED) : -1;
    if (i < 0 || i >= alert_unread_count())
        return FALSE;
    *out = *alert_unread_get(i);
    return TRUE;
}

/* Signature of the last exe asked for. Selection changes and list rebuilds ask again for
   the same exe; WinVerifyTrust hashes the whole file, so it runs once per new exe. */
static wchar_t g_sig_exe[MAX_PATH];
static BOOL g_sig_ok;

static BOOL exe_signed(const wchar_t *exe)
{
    if (!g_sig_exe[0] || wcscmp(g_sig_exe, exe) != 0) {
        g_sig_ok = proc_signature_ok(exe);
        if (!paths_copy(g_sig_exe, ARRAYSIZE(g_sig_exe), exe))
            g_sig_exe[0] = 0;
    }
    return g_sig_ok;
}

static BOOL allow_blocked(const alert_rec *a)
{
    if (!a->exe[0] || !a->rule || a->rule->is_decoy || a->rule == rules_raw_disk())
        return TRUE;
    if (a->action && (wcscmp(a->action, L"hata ayıklama portuyla başlattı") == 0 ||
                      wcscmp(a->action, L"gölge kopyadan açtı") == 0))
        return TRUE;
    return !exe_signed(a->exe);
}

/* Program / PID / signature / target lines shared by the alert pane and the history popup.
   text must be initialized. Returns TRUE when the program is unsigned. */
static BOOL append_detail(wchar_t *text, size_t cap, const wchar_t *exe, DWORD pid, const wchar_t *file,
                          BOOL check_sig)
{
    wchar_t line[MAX_PATH * 3], exe_d[MAX_PATH], file_d[MAX_PATH * 2];
    BOOL unsigned_exe = FALSE;

    paths_display(exe_d, ARRAYSIZE(exe_d), exe);
    paths_display(file_d, ARRAYSIZE(file_d), file);
    if (!exe[0]) {
        append_text(text, cap, L"Program: bilinmiyor\r\n");
    } else {
        unsigned_exe = check_sig && !exe_signed(exe);
        if (check_sig) {
            if (paths_format(line, ARRAYSIZE(line), L"Program: %ls\r\nPID: %lu\r\nİmza: %ls\r\n", exe_d,
                             (unsigned long)pid, unsigned_exe ? L"imzasız" : L"imza geçerli"))
                append_text(text, cap, line);
        } else if (paths_format(line, ARRAYSIZE(line), L"Program: %ls\r\nPID: %lu\r\n", exe_d,
                                (unsigned long)pid)) {
            append_text(text, cap, line);
        }
    }
    if (file[0] && paths_format(line, ARRAYSIZE(line), L"Dosya/hedef: %ls\r\n", file_d))
        append_text(text, cap, line);
    return unsigned_exe;
}

/* What the detail pane shows, so an unchanged selection is not rebuilt (list rebuilds and
   selection notifications come often). */
static alert_rec g_shown;
static BOOL g_shown_valid, g_shown_sel;

static void update_alert_detail(void)
{
    static wchar_t text[8192];
    alert_rec a;
    HWND d = g_child[TAB_ALERTS];
    wchar_t line[MAX_PATH * 3];
    BOOL unsigned_exe = FALSE, sel;

    if (!d)
        return;
    sel = selected_alert(&a);
    if (g_shown_valid && sel == g_shown_sel && (!sel || same_alert(&a, &g_shown)))
        return;
    g_shown_valid = TRUE;
    g_shown_sel = sel;
    if (sel)
        g_shown = a;
    text[0] = 0;
    if (sel) {
        const rule_guide *gl[16];
        int n = 0, k;

        unsigned_exe = append_detail(text, ARRAYSIZE(text), a.exe, a.pid, a.file, TRUE);
        append_text(text, ARRAYSIZE(text),
                    L"\r\nBu adımları mümkünse telefondan yapın: zararlı hâlâ çalışıyor olabilir.\r\n");
        if (a.rule && rules_guide(a.rule))
            gl[n++] = rules_guide(a.rule);
        else if (a.rule && a.rule->is_decoy)
            n = rules_all_guides(gl, ARRAYSIZE(gl));
        for (k = 0; k < n; k++)
            if (paths_format(line, ARRAYSIZE(line), L"\r\n%ls\r\n%ls\r\n", gl[k]->title, gl[k]->text))
                append_text(text, ARRAYSIZE(text), line);
        if (unsigned_exe)
            append_text(text, ARRAYSIZE(text),
                        L"\r\nİmzasız program: pencereden izin verilemez. Gerçekten gerekiyorsa "
                        L"rules.ini'yi elle düzenleyin.\r\n");
    }
    SetDlgItemTextW(d, IDC_ALERT_DETAIL, text);
    EnableWindow(GetDlgItem(d, IDC_ALERT_OPEN), sel && a.exe[0]);
    EnableWindow(GetDlgItem(d, IDC_ALERT_READ), sel);
    EnableWindow(GetDlgItem(d, IDC_ALERT_ALLOW), sel && !allow_blocked(&a));
}

/* Rebuilds the list from the unread alerts; keeps the selection on keep (if still unread). */
static void refresh_alerts(const alert_rec *keep)
{
    HWND list = alerts_item(IDC_ALERT_LIST);
    int i, n = alert_unread_count(), sel;

    update_nav_badge();
    if (!list)
        return;
    g_refreshing = TRUE;
    SendMessageW(list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(list);
    for (i = 0; i < n; i++) {
        const alert_rec *a = alert_unread_get(i);
        FILETIME lt;
        SYSTEMTIME st;
        wchar_t t[16], what[256];
        LVITEMW it;

        FileTimeToLocalFileTime(&a->when, &lt);
        FileTimeToSystemTime(&lt, &st);
        if (!paths_format(t, ARRAYSIZE(t), L"%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond))
            t[0] = 0;
        if (!paths_format(what, ARRAYSIZE(what), L"%ls: %ls", a->rule ? a->rule->name : L"",
                          a->action ? a->action : L""))
            what[0] = 0;
        ZeroMemory(&it, sizeof(it));
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = i;
        it.pszText = t;
        it.lParam = (LPARAM)a->sev;
        SendMessageW(list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        ListView_SetItemText(list, i, 1, (LPWSTR)severity_name(a->sev));
        ListView_SetItemText(list, i, 2, what);
        set_cell(list, i, 3, base_name(a->exe));
    }
    SendMessageW(list, WM_SETREDRAW, TRUE, 0);
    g_refreshing = FALSE;

    sel = keep ? find_unread(keep) : -1;
    if (sel < 0 && n > 0)
        sel = 0;
    if (sel >= 0)
        ListView_SetItemState(list, sel, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
    update_alert_detail();
}

static void open_location(const alert_rec *a)
{
    PIDLIST_ABSOLUTE pidl = NULL;

    if (!g_com_ok || !a->exe[0])
        return;
    if (SUCCEEDED(SHParseDisplayName(a->exe, NULL, &pidl, 0, NULL))) {
        SHOpenFolderAndSelectItems(pidl, 0, NULL, 0);
        ILFree(pidl);
    }
}

static INT_PTR CALLBACK confirm_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_INITDIALOG: {
        const confirm_args *c = (const confirm_args *)lp;
        wchar_t t[512], exe_d[MAX_PATH];
        /* The full path in a wrapping, scrollable box: a long path must never be cut off. */
        paths_display(exe_d, ARRAYSIZE(exe_d), c->exe);
        SetDlgItemTextW(dlg, IDC_CONFIRM_EXE, exe_d);
        /* Only signed exes get here (allow_blocked), so the signature is valid. */
        if (paths_format(t, ARRAYSIZE(t),
                         L"İmza: geçerli\n\nBu program sadece %ls dosyalarına ve süreçlerine "
                         L"erişebilecek. Diğer uygulamalara dokunursa yine uyarı gelir.\n\nBu "
                         L"programı tanımıyorsanız izin vermeyin.",
                         c->rule))
            SetDlgItemTextW(dlg, IDC_CONFIRM_TEXT, t);
        SendMessageW(dlg, DM_SETDEFID, IDCANCEL, 0);
        SetFocus(GetDlgItem(dlg, IDCANCEL));
        return FALSE;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL) {
            EndDialog(dlg, LOWORD(wp));
            return TRUE;
        }
        break;
    }
    return FALSE;
}

static void error_box(HWND owner, const wchar_t *title, DWORD err)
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

static void on_allow(void)
{
    alert_rec a; /* a copy: new alerts may arrive while the dialog is open */
    confirm_args c;
    INT_PTR r;
    DWORD err;
    int i;

    if (!selected_alert(&a) || allow_blocked(&a))
        return;
    c.exe = a.exe;
    c.rule = a.rule->name;
    r = DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_ALLOW_CONFIRM), g_main,
                        confirm_proc, (LPARAM)&c);
    if (r == IDOK) {
        err = rules_allow_app(a.rule->name, a.exe);
        if (err != ERROR_SUCCESS) {
            error_box(g_main, L"İzin verilemedi", err);
        } else {
            i = find_unread(&a); /* indices shift if alerts arrived meanwhile */
            if (i >= 0)
                alert_mark_read(i);
        }
    }
    refresh_alerts(NULL); /* also shows alerts that queued while the dialog was open */
}

static INT_PTR CALLBACK alerts_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    alert_rec a;
    int i;

    switch (msg) {
    case WM_SIZE:
        layout_alerts(dlg);
        return TRUE;
    case WM_INITDIALOG: {
        HWND list = GetDlgItem(dlg, IDC_ALERT_LIST);
        static const wchar_t *const cols[4] = { L"Zaman", L"Önem", L"Ne oldu", L"Program" };
        static const int widths[4] = { 70, 64, 230, 120 };
        int k, dpi = (int)GetDpiForWindow(dlg);

        ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT);
        for (k = 0; k < 4; k++) {
            LVCOLUMNW col;
            ZeroMemory(&col, sizeof(col));
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = (LPWSTR)cols[k];
            col.cx = MulDiv(widths[k], dpi, 96);
            SendMessageW(list, LVM_INSERTCOLUMNW, (WPARAM)k, (LPARAM)&col);
        }
        return TRUE;
    }
    case WM_NOTIFY: {
        const NMHDR *h = (const NMHDR *)lp;
        if (h->idFrom != IDC_ALERT_LIST)
            return FALSE;
        if (h->code == LVN_ITEMCHANGED && !g_refreshing) {
            if (((const NMLISTVIEW *)lp)->uChanged & LVIF_STATE)
                update_alert_detail();
        } else if (h->code == NM_CUSTOMDRAW) {
            NMLVCUSTOMDRAW *cd = (NMLVCUSTOMDRAW *)lp;
            LRESULT res = CDRF_DODEFAULT;
            if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) {
                res = CDRF_NOTIFYITEMDRAW;
            } else if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                if ((severity)cd->nmcd.lItemlParam == SEV_YUKSEK)
                    cd->clrText = theme_get()->high;
                res = CDRF_NEWFONT;
            }
            SetWindowLongPtrW(dlg, DWLP_MSGRESULT, res);
            return TRUE;
        }
        return FALSE;
    }
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDC_ALERT_OPEN:
            if (selected_alert(&a))
                open_location(&a);
            return TRUE;
        case IDC_ALERT_ALLOW:
            on_allow();
            return TRUE;
        case IDC_ALERT_READ:
            if (selected_alert(&a)) {
                i = find_unread(&a);
                if (i >= 0)
                    alert_mark_read(i);
            }
            refresh_alerts(NULL);
            return TRUE;
        }
        break;
    }
    return child_proc(dlg, msg, wp, lp);
}

/* ---- Allow and filter tab ------------------------------------------------------------ */

#define WM_RULES_REFRESH (WM_APP + 1)
#define RULES_ALLOW_MAX 64

static rules_user_allow g_allow[RULES_ALLOW_MAX]; /* main thread only */
static int g_allow_n;

static HWND rules_item(int id)
{
    return g_child[TAB_RULES] ? GetDlgItem(g_child[TAB_RULES], id) : NULL;
}

static void update_remove_button(void)
{
    HWND list = rules_item(IDC_RULES_ALLOW_LIST);
    EnableWindow(rules_item(IDC_RULES_REMOVE),
                 list && ListView_GetNextItem(list, -1, LVNI_SELECTED) >= 0);
}

static void add_rule_row(HWND list, int row, const wchar_t *name, BOOL installed, BOOL checked)
{
    LVITEMW it;
    ZeroMemory(&it, sizeof(it));
    it.mask = LVIF_TEXT | LVIF_PARAM;
    it.iItem = row;
    it.pszText = (LPWSTR)name;
    it.lParam = installed ? 0 : 1; /* 1: not installed, greyed and not toggleable */
    SendMessageW(list, LVM_INSERTITEMW, 0, (LPARAM)&it);
    if (!installed)
        ListView_SetItemText(list, row, 1, L"kurulu değil");
    ListView_SetCheckState(list, row, checked);
}

static const rule *find_loaded_rule(const wchar_t *name)
{
    int i;
    for (i = 0; i < rules_count(); i++)
        if (_wcsicmp(rules_get(i)->name, name) == 0)
            return rules_get(i);
    return NULL;
}

/* Rebuilds both lists and the raw disk box from the real rule state. */
static void refresh_rules(void)
{
    HWND al = rules_item(IDC_RULES_ALLOW_LIST), rl = rules_item(IDC_RULES_LIST);
    int i, row = 0;

    if (!al || !rl)
        return;
    g_refreshing = TRUE;
    SendMessageW(al, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(al);
    g_allow_n = rules_user_allows(g_allow, RULES_ALLOW_MAX);
    for (i = 0; i < g_allow_n; i++) {
        LVITEMW it;
        wchar_t path_d[MAX_PATH];
        paths_display(path_d, ARRAYSIZE(path_d), g_allow[i].path); /* g_allow keeps the original */
        ZeroMemory(&it, sizeof(it));
        it.mask = LVIF_TEXT;
        it.iItem = i;
        it.pszText = path_d;
        SendMessageW(al, LVM_INSERTITEMW, 0, (LPARAM)&it);
        set_cell(al, i, 1, g_allow[i].rule[0] ? g_allow[i].rule : L"tümü");
    }
    SendMessageW(al, WM_SETREDRAW, TRUE, 0);

    SendMessageW(rl, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(rl);
    for (i = 0; i < rules_builtin_count(); i++) {
        const wchar_t *name = rules_builtin_name(i);
        const rule *r = find_loaded_rule(name);
        add_rule_row(rl, row++, name, r != NULL, r && !r->disabled);
    }
    for (i = 0; i < rules_count(); i++) { /* custom rules from rules.ini */
        const rule *r = rules_get(i);
        int k;
        BOOL builtin = FALSE;
        for (k = 0; k < rules_builtin_count(); k++)
            builtin = builtin || _wcsicmp(r->name, rules_builtin_name(k)) == 0;
        if (!builtin)
            add_rule_row(rl, row++, r->name, TRUE, !r->disabled);
    }
    SendMessageW(rl, WM_SETREDRAW, TRUE, 0);
    g_refreshing = FALSE;

    CheckDlgButton(g_child[TAB_RULES], IDC_RULES_RAWDISK,
                   rules_raw_disk_enabled() ? BST_CHECKED : BST_UNCHECKED);
    update_remove_button();
}

static void on_remove_allow(void)
{
    HWND list = rules_item(IDC_RULES_ALLOW_LIST);
    int i = list ? ListView_GetNextItem(list, -1, LVNI_SELECTED) : -1;
    DWORD err;

    if (i < 0 || i >= g_allow_n)
        return;
    err = rules_unallow(g_allow[i].rule[0] ? g_allow[i].rule : NULL, g_allow[i].path);
    if (err != ERROR_SUCCESS)
        error_box(g_main, L"İzin kaldırılamadı", err);
    refresh_rules();
}

static void on_rule_toggled(HWND list, const NMLISTVIEW *nm)
{
    UINT oldi = (nm->uOldState & LVIS_STATEIMAGEMASK) >> 12;
    UINT newi = (nm->uNewState & LVIS_STATEIMAGEMASK) >> 12;
    wchar_t name[64];
    DWORD err;

    if (!(nm->uChanged & LVIF_STATE) || oldi == newi || oldi == 0 || newi == 0)
        return; /* not a checkbox change (selection, insertion) */
    if (nm->lParam == 1) { /* not installed: put the box back */
        g_refreshing = TRUE;
        ListView_SetCheckState(list, nm->iItem, FALSE);
        g_refreshing = FALSE;
        return;
    }
    ListView_GetItemText(list, nm->iItem, 0, name, ARRAYSIZE(name));
    err = rules_set_enabled(name, newi == 2);
    if (err != ERROR_SUCCESS) {
        error_box(g_main, L"Ayar kaydedilemedi", err);
        PostMessageW(g_child[TAB_RULES], WM_RULES_REFRESH, 0, 0); /* not inside the notification */
    }
}

static INT_PTR CALLBACK rules_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_SIZE:
        layout_rules(dlg);
        return TRUE;
    case WM_INITDIALOG: {
        HWND al = GetDlgItem(dlg, IDC_RULES_ALLOW_LIST), rl = GetDlgItem(dlg, IDC_RULES_LIST);
        static const wchar_t *const acols[2] = { L"Program yolu", L"Uygulama" };
        static const int awidths[2] = { 200, 80 };
        static const wchar_t *const rcols[2] = { L"Uygulama", L"Durum" };
        static const int rwidths[2] = { 180, 100 };
        int k, dpi = (int)GetDpiForWindow(dlg);

        ListView_SetExtendedListViewStyle(al, LVS_EX_FULLROWSELECT);
        ListView_SetExtendedListViewStyle(rl, LVS_EX_FULLROWSELECT | LVS_EX_CHECKBOXES);
        for (k = 0; k < 2; k++) {
            LVCOLUMNW col;
            ZeroMemory(&col, sizeof(col));
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = (LPWSTR)acols[k];
            col.cx = MulDiv(awidths[k], dpi, 96);
            SendMessageW(al, LVM_INSERTCOLUMNW, (WPARAM)k, (LPARAM)&col);
            col.pszText = (LPWSTR)rcols[k];
            col.cx = MulDiv(rwidths[k], dpi, 96);
            SendMessageW(rl, LVM_INSERTCOLUMNW, (WPARAM)k, (LPARAM)&col);
        }
        return TRUE;
    }
    case WM_RULES_REFRESH:
        refresh_rules();
        return TRUE;
    case WM_NOTIFY: {
        const NMHDR *h = (const NMHDR *)lp;
        if (h->idFrom == IDC_RULES_ALLOW_LIST) {
            if (h->code == LVN_ITEMCHANGED && !g_refreshing)
                update_remove_button();
            return FALSE;
        }
        if (h->idFrom != IDC_RULES_LIST)
            return FALSE;
        if (h->code == LVN_ITEMCHANGED && !g_refreshing) {
            on_rule_toggled(h->hwndFrom, (const NMLISTVIEW *)lp);
        } else if (h->code == NM_CUSTOMDRAW) {
            NMLVCUSTOMDRAW *cd = (NMLVCUSTOMDRAW *)lp;
            LRESULT res = CDRF_DODEFAULT;
            if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) {
                res = CDRF_NOTIFYITEMDRAW;
            } else if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                if (cd->nmcd.lItemlParam == 1)
                    cd->clrText = theme_get()->text2;
                res = CDRF_NEWFONT;
            }
            SetWindowLongPtrW(dlg, DWLP_MSGRESULT, res);
            return TRUE;
        }
        return FALSE;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_RULES_REMOVE) {
            on_remove_allow();
            return TRUE;
        }
        if (LOWORD(wp) == IDC_RULES_RAWDISK && HIWORD(wp) == BN_CLICKED) {
            DWORD err = rules_set_raw_disk(IsDlgButtonChecked(dlg, IDC_RULES_RAWDISK) == BST_CHECKED);
            if (err != ERROR_SUCCESS) {
                error_box(g_main, L"Ayar kaydedilemedi", err);
                refresh_rules();
            }
            return TRUE;
        }
        break;
    }
    return child_proc(dlg, msg, wp, lp);
}

/* ---- History tab --------------------------------------------------------------------- */

#define HIST_MAX 1000
#define HIST_WEEK_100NS (7ULL * 24 * 3600 * 10000000ULL)

static history_entry g_hist[HIST_MAX]; /* main thread only */
static int g_hist_n;

static HWND hist_item(int id)
{
    return g_child[TAB_HISTORY] ? GetDlgItem(g_child[TAB_HISTORY], id) : NULL;
}

static BOOL history_visible(void)
{
    return g_main && IsWindowVisible(g_main) && g_page == TAB_HISTORY;
}

/* Rebuilds the list from g_hist with the current filters; reload re-reads events.jsonl first. */
static void refresh_history(BOOL reload)
{
    HWND list = hist_item(IDC_HIST_LIST);
    HWND d = g_child[TAB_HISTORY];
    BOOL only_high, week;
    ULARGE_INTEGER now, when;
    FILETIME ft;
    int i, row = 0;

    if (!list)
        return;
    if (reload) {
        g_hist_n = history_load(alert_jsonl_path(), g_hist, HIST_MAX);
        for (i = 0; i < g_hist_n; i++) /* alert.c writes "<bilinmiyor>" for an unknown program */
            if (wcscmp(g_hist[i].exe, L"<bilinmiyor>") == 0)
                g_hist[i].exe[0] = 0;
    }
    only_high = SendDlgItemMessageW(d, IDC_HIST_FILTER, CB_GETCURSEL, 0, 0) == 1;
    week = IsDlgButtonChecked(d, IDC_HIST_WEEK) == BST_CHECKED;
    GetSystemTimeAsFileTime(&ft);
    now.LowPart = ft.dwLowDateTime;
    now.HighPart = ft.dwHighDateTime;

    SendMessageW(list, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(list);
    for (i = 0; i < g_hist_n; i++) {
        const history_entry *e = &g_hist[i];
        FILETIME lt;
        SYSTEMTIME st;
        wchar_t t[16];
        LVITEMW it;

        if (only_high && wcscmp(e->sev, severity_name(SEV_YUKSEK)) != 0)
            continue;
        when.LowPart = e->when.dwLowDateTime;
        when.HighPart = e->when.dwHighDateTime;
        if (week && now.QuadPart > HIST_WEEK_100NS && when.QuadPart < now.QuadPart - HIST_WEEK_100NS)
            continue;
        FileTimeToLocalFileTime(&e->when, &lt);
        if (!FileTimeToSystemTime(&lt, &st) ||
            !paths_format(t, ARRAYSIZE(t), L"%02u.%02u %02u:%02u", st.wDay, st.wMonth, st.wHour,
                          st.wMinute))
            t[0] = 0;
        ZeroMemory(&it, sizeof(it));
        it.mask = LVIF_TEXT | LVIF_PARAM;
        it.iItem = row;
        it.pszText = t;
        it.lParam = (LPARAM)i;
        SendMessageW(list, LVM_INSERTITEMW, 0, (LPARAM)&it);
        set_cell(list, row, 1, e->sev);
        set_cell(list, row, 2, e->action);
        set_cell(list, row, 3, base_name(e->exe));
        set_cell(list, row, 4, e->rule);
        set_cell(list, row, 5, e->file);
        row++;
    }
    SendMessageW(list, WM_SETREDRAW, TRUE, 0);
}

static void show_history_detail(void)
{
    static wchar_t text[4096];
    HWND list = hist_item(IDC_HIST_LIST);
    int row = list ? ListView_GetNextItem(list, -1, LVNI_SELECTED) : -1;
    LVITEMW it;
    const history_entry *e;
    wchar_t line[MAX_PATH * 3], sev[16], action[64], rule[64];

    if (row < 0)
        return;
    ZeroMemory(&it, sizeof(it));
    it.mask = LVIF_PARAM;
    it.iItem = row;
    if (!SendMessageW(list, LVM_GETITEMW, 0, (LPARAM)&it) || it.lParam < 0 || it.lParam >= g_hist_n)
        return;
    e = &g_hist[it.lParam];
    paths_display(sev, ARRAYSIZE(sev), e->sev);
    paths_display(action, ARRAYSIZE(action), e->action);
    paths_display(rule, ARRAYSIZE(rule), e->rule);
    text[0] = 0;
    if (paths_format(line, ARRAYSIZE(line), L"%ls: %ls\r\nKural: %ls\r\n", sev, action, rule))
        append_text(text, ARRAYSIZE(text), line);
    append_detail(text, ARRAYSIZE(text), e->exe, e->pid, e->file, FALSE); /* past event: no signature of today's binary */
    MessageBoxW(g_main, text, L"Olay ayrıntısı", MB_OK | MB_ICONINFORMATION);
}

static INT_PTR CALLBACK history_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_SIZE:
        layout_history(dlg);
        return TRUE;
    case WM_INITDIALOG: {
        HWND list = GetDlgItem(dlg, IDC_HIST_LIST);
        static const wchar_t *const cols[6] = { L"Zaman", L"Önem", L"Eylem", L"Program", L"Kural",
                                                L"Dosya" };
        static const int widths[6] = { 90, 64, 130, 110, 90, 200 };
        int k, dpi = (int)GetDpiForWindow(dlg);

        ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT);
        for (k = 0; k < 6; k++) {
            LVCOLUMNW col;
            ZeroMemory(&col, sizeof(col));
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = (LPWSTR)cols[k];
            col.cx = MulDiv(widths[k], dpi, 96);
            SendMessageW(list, LVM_INSERTCOLUMNW, (WPARAM)k, (LPARAM)&col);
        }
        SendDlgItemMessageW(dlg, IDC_HIST_FILTER, CB_ADDSTRING, 0, (LPARAM)L"Tümü");
        SendDlgItemMessageW(dlg, IDC_HIST_FILTER, CB_ADDSTRING, 0, (LPARAM)L"Sadece YÜKSEK");
        SendDlgItemMessageW(dlg, IDC_HIST_FILTER, CB_SETCURSEL, 0, 0);
        return TRUE;
    }
    case WM_NOTIFY: {
        const NMHDR *h = (const NMHDR *)lp;
        if (h->idFrom == IDC_HIST_LIST && h->code == NM_DBLCLK) {
            show_history_detail();
            return TRUE;
        }
        return FALSE;
    }
    case WM_COMMAND:
        if ((LOWORD(wp) == IDC_HIST_FILTER && HIWORD(wp) == CBN_SELCHANGE) ||
            (LOWORD(wp) == IDC_HIST_WEEK && HIWORD(wp) == BN_CLICKED)) {
            refresh_history(FALSE);
            return TRUE;
        }
        break;
    }
    return child_proc(dlg, msg, wp, lp);
}

/* ---- Shell: menu, page title, theme, DPI ------------------------------------------------ */

static void ui_select_page(int page)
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
                                        k == TAB_ALERTS    ? alerts_proc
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
    return IsDialogMessageW(g_main, msg);
}

void ui_set_status(const ui_status *s)
{
    g_status = *s;
    g_status_set = TRUE;
    alert_set_restricted(!s->audit_ok);
    if (g_main && IsWindowVisible(g_main) && g_page == TAB_ABOUT)
        update_about();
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
