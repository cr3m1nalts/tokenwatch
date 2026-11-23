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
#include "ui_res.h"

#define TW_SOURCE_URL L"(henüz yayınlanmadı)"

enum { TAB_RULES, TAB_HISTORY, TAB_ALERTS, TAB_ABOUT, TAB_COUNT };

static const int g_tab_ids[TAB_COUNT] = { IDD_TAB_RULES, IDD_TAB_HISTORY, IDD_TAB_ALERTS,
                                          IDD_TAB_ABOUT };
/* The alerts title carries the unread count and is set by update_alerts_title. */
static const wchar_t *const g_tab_names[TAB_COUNT] = { L"İzin ve Filtreler", L"Güvenlik Geçmişi",
                                                       L"Uyarılar", L"Hakkında" };

static HWND g_main, g_tabs;
static HWND g_child[TAB_COUNT];
static HANDLE g_stop;
static ui_status g_status;
static BOOL g_status_set;
static BOOL g_com_ok;
static BOOL g_refreshing; /* list rebuild in progress: ignore selection notifications */

static void refresh_history(BOOL reload);
static void refresh_rules(void);

static void set_tab_text(int i, const wchar_t *text)
{
    TCITEMW item;
    ZeroMemory(&item, sizeof(item));
    item.mask = TCIF_TEXT;
    item.pszText = (LPWSTR)text;
    SendMessageW(g_tabs, TCM_SETITEMW, (WPARAM)i, (LPARAM)&item);
}

static void update_alerts_title(void)
{
    wchar_t t[64];
    if (g_tabs && paths_format(t, ARRAYSIZE(t), L"Uyarılar (%d)", alert_unread_count()))
        set_tab_text(TAB_ALERTS, t);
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

static void layout(void)
{
    RECT rc;
    int m, k;
    if (!g_tabs)
        return;
    if (IsIconic(g_main))
        return;
    GetClientRect(g_main, &rc);
    m = MulDiv(7, (int)GetDpiForWindow(g_main), 96);
    InflateRect(&rc, -m, -m);
    MoveWindow(g_tabs, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, TRUE);
    /* rc is the tab control's rectangle in the parent's client coordinates;
       adjusting it yields the display area below the tab strip. */
    TabCtrl_AdjustRect(g_tabs, FALSE, &rc);
    for (k = 0; k < TAB_COUNT; k++)
        if (g_child[k])
            /* HWND_TOP: the pages must stay above the tab control, or its repaint covers them. */
            SetWindowPos(g_child[k], HWND_TOP, rc.left, rc.top, rc.right - rc.left,
                         rc.bottom - rc.top, SWP_NOACTIVATE);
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
    static const int ids[] = { IDC_ABOUT_VERSION, IDC_ABOUT_DESC, IDC_ABOUT_PRIVACY,
                               IDC_ABOUT_STATUS, IDC_ABOUT_SOURCE };
    int w, h, x = dlu_x(d, 8), k;
    if (!page_size(d, &w, &h))
        return;
    for (k = 0; k < (int)ARRAYSIZE(ids); k++) {
        HWND c = GetDlgItem(d, ids[k]);
        RECT r;
        POINT p;
        if (!c)
            continue;
        GetWindowRect(c, &r);
        p.x = r.left;
        p.y = r.top;
        ScreenToClient(d, &p);
        put(d, ids[k], x, p.y, w - 2 * x, r.bottom - r.top);
    }
}

static INT_PTR CALLBACK child_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_SIZE && dlg == g_child[TAB_ABOUT]) {
        layout_about(dlg);
        return TRUE;
    }
    /* Esc inside a tab page closes the window like the X button. */
    if (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL) {
        ShowWindow(g_main, SW_HIDE);
        return TRUE;
    }
    return FALSE;
}

/* ---- Alerts tab ---------------------------------------------------------------------- */

#define TW_RED RGB(196, 43, 28)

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

    update_alerts_title();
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
        static const int widths[4] = { 62, 52, 230, 120 };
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
                    cd->clrText = TW_RED;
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
                    cd->clrText = GetSysColor(COLOR_GRAYTEXT);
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
    return g_main && IsWindowVisible(g_main) && TabCtrl_GetCurSel(g_tabs) == TAB_HISTORY;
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
        static const int widths[6] = { 70, 56, 130, 100, 90, 200 };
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

static void init_tabs(HWND dlg)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    int k;

    g_tabs = GetDlgItem(dlg, IDC_TABS);
    for (k = 0; k < TAB_COUNT; k++) {
        TCITEMW item;
        ZeroMemory(&item, sizeof(item));
        item.mask = TCIF_TEXT;
        item.pszText = (LPWSTR)g_tab_names[k];
        SendMessageW(g_tabs, TCM_INSERTITEMW, (WPARAM)k, (LPARAM)&item);
        g_child[k] = CreateDialogParamW(inst, MAKEINTRESOURCEW(g_tab_ids[k]), dlg,
                                        k == TAB_ALERTS    ? alerts_proc
                                        : k == TAB_HISTORY ? history_proc
                                        : k == TAB_RULES   ? rules_proc
                                                           : child_proc,
                                        0);
    }
    refresh_alerts(NULL);
    refresh_rules();
    layout();
    TabCtrl_SetCurSel(g_tabs, TAB_RULES);
    show_tab(TAB_RULES);
}

static void show_main(int tab)
{
    if (tab >= 0) {
        TabCtrl_SetCurSel(g_tabs, tab);
        show_tab(tab);
    } else if (TabCtrl_GetCurSel(g_tabs) == TAB_ABOUT) {
        update_about();
    } else if (TabCtrl_GetCurSel(g_tabs) == TAB_HISTORY) {
        refresh_history(TRUE);
    } else if (TabCtrl_GetCurSel(g_tabs) == TAB_RULES) {
        refresh_rules();
    }
    refresh_alerts(NULL);
    ShowWindow(g_main, IsIconic(g_main) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(g_main);
}

static INT_PTR CALLBACK main_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_INITDIALOG:
        g_main = dlg; /* WM_INITDIALOG arrives before CreateDialogParamW returns */
        init_tabs(dlg);
        return TRUE;
    case WM_SIZE:
        layout();
        return TRUE;
    case WM_DPICHANGED: {
        const RECT *r = (const RECT *)lp;
        SetWindowPos(dlg, NULL, r->left, r->top, r->right - r->left, r->bottom - r->top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        return TRUE;
    }
    case WM_NOTIFY:
        if (((const NMHDR *)lp)->idFrom == IDC_TABS && ((const NMHDR *)lp)->code == TCN_SELCHANGE)
            show_tab(TabCtrl_GetCurSel(g_tabs));
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == IDCANCEL)
            ShowWindow(dlg, SW_HIDE);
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
    icc.dwICC = ICC_TAB_CLASSES | ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icc);
    g_com_ok = SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED));

    g_stop = stop_event;
    if (!CreateDialogParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_MAIN), NULL, main_proc, 0))
        return FALSE;
    alert_set_tray_callback(on_tray);
    return TRUE;
}

BOOL ui_is_dialog_message(MSG *msg)
{
    /* The main dialog's IsDialogMessage also walks the tab pages (DS_CONTROL). */
    if (!g_main || (msg->hwnd != g_main && !IsChild(g_main, msg->hwnd)))
        return FALSE;
    return IsDialogMessageW(g_main, msg);
}

void ui_set_status(const ui_status *s)
{
    g_status = *s;
    g_status_set = TRUE;
    if (g_main && IsWindowVisible(g_main) && TabCtrl_GetCurSel(g_tabs) == TAB_ABOUT)
        update_about();
}

void ui_shutdown(void)
{
    alert_set_tray_callback(NULL);
    if (g_main) {
        DestroyWindow(g_main); /* destroys the tab pages with it */
        g_main = NULL;
    }
    g_tabs = NULL;
    ZeroMemory(g_child, sizeof(g_child));
    if (g_com_ok) {
        CoUninitialize();
        g_com_ok = FALSE;
    }
}
