#include "ui_internal.h"

#include <commctrl.h>
#include <shlobj.h>
#include <wchar.h>

#include "dllcheck.h"
#include "paths.h"
#include "proc.h"
#include "rules.h"
#include "theme.h"
#include "ui_res.h"

/* ---- Alerts tab ---------------------------------------------------------------------- */

/* Geometry in DIP. Buttons are 32 high plus a 3 DIP focus ring margin on every side. */
#define A_TOP 4
#define A_LIST_PAD 4  /* table inside its card */
#define A_SEC_ABOVE 12 /* "Ayrıntı": 12 above, 20 text, 4 below */
#define A_SEC_TEXT 20
#define A_SEC_H (A_SEC_ABOVE + A_SEC_TEXT + 4)
#define A_DET_PADX 12 /* detail text inside its card */
#define A_DET_PADY 8
#define A_BTN_H 38
#define A_BTN_RING 3
#define A_BTN_GAP 8   /* between button faces */
#define A_BAR_GAP 12  /* detail card to the buttons */

/* Placement from layout_alerts, used by paint_alerts (page client pixels). */
static RECT g_list_card, g_sec, g_det_card;

void layout_alerts(HWND d)
{
    int w, h, m = dlu_x(d, 6), ring = dpx(d, A_BTN_RING), bh = dpx(d, A_BTN_H), y, by, avail, lc, x, bw, aw, rw, over;
    RECT r;
    if (!page_size(d, &w, &h))
        return;
    y = dpx(d, A_TOP);
    by = h - bh;
    avail = by - dpx(d, A_BAR_GAP) - y - dpx(d, A_SEC_H);
    lc = avail / 2;
    SetRect(&g_list_card, m, y, w - m, y + lc);
    SetRect(&g_sec, m, g_list_card.bottom, w - m, g_list_card.bottom + dpx(d, A_SEC_H));
    SetRect(&g_det_card, m, g_sec.bottom, w - m, by - dpx(d, A_BAR_GAP));
    r = g_list_card;
    InflateRect(&r, -dpx(d, A_LIST_PAD), -dpx(d, A_LIST_PAD));
    put(d, IDC_ALERT_LIST, r.left, r.top, r.right - r.left, r.bottom - r.top);
    r = g_det_card;
    InflateRect(&r, -dpx(d, A_DET_PADX), -dpx(d, A_DET_PADY));
    put(d, IDC_ALERT_DETAIL, r.left, r.top, r.right - r.left, r.bottom - r.top);
    /* Button faces line up with the cards' edges. */
    x = m - ring;
    bw = button_width(GetDlgItem(d, IDC_ALERT_OPEN));
    aw = button_width(GetDlgItem(d, IDC_ALERT_ALLOW));
    rw = button_width(GetDlgItem(d, IDC_ALERT_READ));
    /* At a narrow window the read button would reach the allow button: the two left buttons
       give way (their faces ellipsize), not below a usable width. */
    over = x + bw - 2 * ring + dpx(d, A_BTN_GAP) + aw + dpx(d, A_BTN_GAP) - (w - m + ring - rw);
    if (over > 0) {
        int minw = 2 * ring + dpx(d, 40), cut = (over + 1) / 2;
        bw = bw - cut > minw ? bw - cut : minw;
        aw = aw - cut > minw ? aw - cut : minw;
    }
    put(d, IDC_ALERT_OPEN, x, by, bw, bh);
    x += bw - 2 * ring + dpx(d, A_BTN_GAP);
    put(d, IDC_ALERT_ALLOW, x, by, aw, bh);
    put(d, IDC_ALERT_READ, w - m + ring - rw, by, rw, bh);
    fit_last_column(GetDlgItem(d, IDC_ALERT_LIST));
    InvalidateRect(d, NULL, FALSE);
}

static void paint_alerts(HWND d, HDC dc)
{
    const theme_colors *c = theme_get();
    RECT rc, t;
    GetClientRect(d, &rc);
    theme_paint_begin(dc, &rc);
    theme_fill_round(&rc, 0.0f, c->bg, CLR_INVALID);
    fill_card(d, &g_list_card);
    fill_card(d, &g_det_card);
    theme_paint_end();
    t = g_sec;
    t.top += dpx(d, A_SEC_ABOVE);
    t.bottom = t.top + dpx(d, A_SEC_TEXT);
    draw_text(dc, TW_FONT_SECTION, GetDpiForWindow(d), c->text, L"Ayrıntı", &t,
              DT_SINGLELINE | DT_VCENTER | DT_LEFT);
}

typedef struct {
    const wchar_t *exe;
    const wchar_t *rule;
    const wchar_t *sha256;      /* DLL alert; NULL = the exe text */
    const wchar_t *signer_text;
} confirm_args;

static HWND alerts_item(int id)
{
    return g_child[TAB_ALERTS] ? GetDlgItem(g_child[TAB_ALERTS], id) : NULL;
}

static BOOL same_alert(const alert_rec *a, const alert_rec *k)
{
    return CompareFileTime(&a->when, &k->when) == 0 && a->pid == k->pid && a->action == k->action &&
           wcscmp(a->exe, k->exe) == 0 && wcscmp(a->file, k->file) == 0;
}

/* Index of the unread alert equal to k, or -1. */
int find_unread(const alert_rec *k)
{
    int i, n = alert_unread_count();
    for (i = 0; i < n; i++)
        if (same_alert(alert_unread_get(i), k))
            return i;
    return -1;
}

/* Copies the selected alert (a copy: the list pointer dies at the next mark_read/drain). */
BOOL selected_alert(alert_rec *out)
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

static BOOL is_dll_alert(const alert_rec *a)
{
    return a->action &&
           (wcscmp(a->action, DLLGUARD_SUSPECT) == 0 || wcscmp(a->action, DLLGUARD_UNVERIFIED) == 0);
}

/* "imzasız", "imzacı <name>" or "doğrulanamadı" for a DLL (file I/O + WinVerifyTrust: call
   on selection or approval only). */
static void dll_signer_text(const wchar_t *path, wchar_t *out, size_t cch)
{
    wchar_t signer[DLLGUARD_SIGNER_CCH], signer_d[DLLGUARD_SIGNER_CCH];
    BOOL is_signed, microsoft;

    if (!dllcheck_signer(path, NULL, &is_signed, &microsoft, signer, ARRAYSIZE(signer))) {
        paths_copy(out, cch, L"doğrulanamadı");
    } else if (!is_signed) {
        paths_copy(out, cch, L"imzasız");
    } else {
        paths_display(signer_d, ARRAYSIZE(signer_d), signer);
        if (!paths_format(out, cch, L"imzacı %ls", signer_d[0] ? signer_d : L"bilinmiyor"))
            paths_copy(out, cch, L"imzacı bilinmiyor");
    }
}

static BOOL allow_blocked(const alert_rec *a)
{
    if (!a->exe[0] || !a->rule || a->rule->is_decoy || a->rule == rules_raw_disk())
        return TRUE;
    /* A DLL is approved by its digest, so the exe signature does not matter here. */
    if (is_dll_alert(a))
        return wcscmp(a->action, DLLGUARD_UNVERIFIED) == 0 || !a->sha256[0];
    if (a->action && (wcscmp(a->action, L"hata ayıklama portuyla başlattı") == 0 ||
                      wcscmp(a->action, L"gölge kopyadan açtı") == 0))
        return TRUE;
    return !exe_signed(a->exe);
}

/* Program / PID / signature / target lines shared by the alert pane and the history popup.
   text must be initialized. Returns TRUE when the program is unsigned. */
BOOL append_detail(wchar_t *text, size_t cap, const wchar_t *exe, DWORD pid, const wchar_t *file,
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
        if (is_dll_alert(&a)) {
            wchar_t st[DLLGUARD_SIGNER_CCH + 16];
            unsigned_exe = FALSE; /* the exe-only hint below does not apply to a DLL */
            dll_signer_text(a.file, st, ARRAYSIZE(st));
            if (paths_format(line, ARRAYSIZE(line), L"DLL imzası: %ls\r\n", st))
                append_text(text, ARRAYSIZE(text), line);
            if (a.sha256[0] && paths_format(line, ARRAYSIZE(line), L"SHA-256: %ls\r\n", a.sha256))
                append_text(text, ARRAYSIZE(text), line);
        }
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
    {
        const wchar_t *want = sel && is_dll_alert(&a) ? L"Bu DLL'e izin ver…" : L"Bu programa izin ver…";
        wchar_t cur[64];
        if (!GetDlgItemTextW(d, IDC_ALERT_ALLOW, cur, ARRAYSIZE(cur)) || wcscmp(cur, want) != 0) {
            SetDlgItemTextW(d, IDC_ALERT_ALLOW, want);
            layout_alerts(d); /* the button width follows its text */
        }
    }
}

/* Rebuilds the list from the unread alerts; keeps the selection on keep (if still unread). */
void refresh_alerts(const alert_rec *keep)
{
    HWND list = alerts_item(IDC_ALERT_LIST);
    int i, n = alert_unread_count(), sel;

    update_nav_badge();
    refresh_status(); /* the Status page lists the newest unread alerts too */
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
        set_program_cell(list, i, 3, a->exe);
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
    INT_PTR res;
    if (theme_message(dlg, msg, wp, &res))
        return res;
    switch (msg) {
    case WM_INITDIALOG: {
        const confirm_args *c = (const confirm_args *)lp;
        wchar_t t[1024], exe_d[MAX_PATH * 2];
        /* The full path in a wrapping, scrollable box: a long path must never be cut off. */
        paths_display(exe_d, ARRAYSIZE(exe_d), c->exe);
        SetDlgItemTextW(dlg, IDC_CONFIRM_EXE, exe_d);
        if (c->sha256) {
            SetDlgItemTextW(dlg, IDC_CONFIRM_LABEL, L"İzin verilecek DLL:");
            if (paths_format(t, ARRAYSIZE(t),
                             L"İmza: %ls\nSHA-256: %ls\n\nBu DLL yalnızca bu içerikle %ls için "
                             L"sessize alınır. Dosya değişirse yine uyarı gelir.\n\nBu dosyayı "
                             L"tanımıyorsanız izin vermeyin.",
                             c->signer_text, c->sha256, c->rule))
                SetDlgItemTextW(dlg, IDC_CONFIRM_TEXT, t);
        } else if (paths_format(t, ARRAYSIZE(t), /* only signed exes get here (allow_blocked) */
                                L"İmza: geçerli\n\nBu program sadece %ls dosyalarına ve süreçlerine "
                                L"erişebilecek. Diğer uygulamalara dokunursa yine uyarı gelir.\n\nBu "
                                L"programı tanımıyorsanız izin vermeyin.",
                                c->rule)) {
            SetDlgItemTextW(dlg, IDC_CONFIRM_TEXT, t);
        }
        theme_apply_window(dlg);
        theme_apply_control(GetDlgItem(dlg, IDC_CONFIRM_EXE));
        /* Owner-draw buttons do not take Enter themselves: a private default id lets
           WM_COMMAND below act on the focused button. Vazgeç has the focus first. */
        SendMessageW(dlg, DM_SETDEFID, IDC_CONFIRM_ENTER, 0);
        SetFocus(GetDlgItem(dlg, IDCANCEL));
        return FALSE;
    }
    case WM_DRAWITEM:
        draw_button((const DRAWITEMSTRUCT *)lp, GetDlgCtrlID(((const DRAWITEMSTRUCT *)lp)->hwndItem) == IDCANCEL);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_CONFIRM_ENTER) {
            HWND f = GetFocus();
            /* Enter: the focused button; anywhere else (the text box) means Vazgeç. */
            EndDialog(dlg, f && GetDlgCtrlID(f) == IDOK && GetParent(f) == dlg ? IDOK : IDCANCEL);
            return TRUE;
        }
        if (LOWORD(wp) == IDOK || LOWORD(wp) == IDCANCEL) {
            EndDialog(dlg, LOWORD(wp));
            return TRUE;
        }
        break;
    }
    return FALSE;
}

static void on_allow(void)
{
    alert_rec a; /* a copy: new alerts may arrive while the dialog is open */
    confirm_args c;
    wchar_t signer_text[DLLGUARD_SIGNER_CCH + 16], hex[RULE_SHA256_CCH];
    BOOL dll;
    INT_PTR r;
    DWORD err;
    int i;

    if (!selected_alert(&a) || allow_blocked(&a))
        return;
    dll = is_dll_alert(&a);
    c.exe = dll ? a.file : a.exe;
    c.rule = a.rule->name;
    c.sha256 = NULL;
    c.signer_text = NULL;
    if (dll) {
        dll_signer_text(a.file, signer_text, ARRAYSIZE(signer_text));
        c.sha256 = a.sha256;
        c.signer_text = signer_text;
    }
    r = DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_ALLOW_CONFIRM), g_main,
                        confirm_proc, (LPARAM)&c);
    if (r == IDOK && dll &&
        (!dllcheck_sha256(a.file, NULL, hex, ARRAYSIZE(hex)) || wcscmp(hex, a.sha256) != 0)) {
        /* Approve only the content the user was shown, never what the path holds now. */
        ui_message(g_main, L"İzin verilemedi",
                   L"Dosya uyarıdan sonra değişti ya da okunamadı; izin verilmedi.", TRUE);
    } else if (r == IDOK) {
        err = dll ? rules_allow_dll(a.rule->name, a.sha256) : rules_allow_app(a.rule->name, a.exe);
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

INT_PTR CALLBACK alerts_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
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
        theme_list_header(list);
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
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(dlg, &ps);
        if (dc) {
            paint_alerts(dlg, dc);
            EndPaint(dlg, &ps);
        }
        return TRUE;
    }
    case WM_CTLCOLORSTATIC: /* the read-only detail edit sits on its card */
        if ((HWND)lp == GetDlgItem(dlg, IDC_ALERT_DETAIL)) {
            SetTextColor((HDC)wp, theme_get()->text);
            SetBkColor((HDC)wp, theme_get()->card);
            return (INT_PTR)card_brush();
        }
        break;
    case WM_MEASUREITEM:
        if (((MEASUREITEMSTRUCT *)lp)->CtlType == ODT_LISTVIEW) {
            measure_list_row(dlg, (MEASUREITEMSTRUCT *)lp);
            return TRUE;
        }
        break;
    case WM_DRAWITEM: {
        const DRAWITEMSTRUCT *di = (const DRAWITEMSTRUCT *)lp;
        if (di->CtlType == ODT_LISTVIEW)
            draw_list_row(di, 1, (severity)di->itemData); /* item lParam: the severity */
        else if (di->CtlType == ODT_BUTTON)
            draw_button(di, di->CtlID == IDC_ALERT_ALLOW);
        else
            break;
        return TRUE;
    }
    case WM_NOTIFY: {
        const NMHDR *h = (const NMHDR *)lp;
        if (h->idFrom != IDC_ALERT_LIST)
            return FALSE;
        if (h->code == LVN_ITEMCHANGED && !g_refreshing) {
            if (((const NMLISTVIEW *)lp)->uChanged & LVIF_STATE)
                update_alert_detail();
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
