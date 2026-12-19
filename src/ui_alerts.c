#include "ui_internal.h"

#include <commctrl.h>
#include <shlobj.h>
#include <wchar.h>

#include "dllcheck.h"
#include "paths.h"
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
    const wchar_t *exe;         /* program, or the DLL path(s), one per line */
    const wchar_t *rule;
    const wchar_t *sha256;      /* DLL alert; NULL = the exe text */
    const wchar_t *signer_text;
    int count;                  /* DLLs approved together (same program) */
    const wchar_t *signer_name; /* offer "trust this signer"; NULL = do not */
    BOOL trust_signer;          /* out: the box was ticked */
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

/* Display text for a recorded alert signer DN (empty = not verified at alert time). */
static void alert_signer_text(const wchar_t *signer, wchar_t *out, size_t cch)
{
    wchar_t signer_d[DLLGUARD_SIGNER_CCH];
    if (!signer || !signer[0]) {
        paths_copy(out, cch, L"doğrulanamadı");
        return;
    }
    paths_display(signer_d, ARRAYSIZE(signer_d), signer);
    if (!paths_format(out, cch, L"imzacı %ls", signer_d[0] ? signer_d : L"bilinmiyor"))
        paths_copy(out, cch, L"imzacı bilinmiyor");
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
    return !a->signer[0];
}

/* Program / PID / signature / target lines shared by the alert pane and the history popup.
   text must be initialized. Returns TRUE when the program's signature was not verified. */
static BOOL append_detail_signer(wchar_t *text, size_t cap, const wchar_t *exe, DWORD pid,
                                 const wchar_t *file, BOOL show_sig, const wchar_t *signer)
{
    wchar_t line[MAX_PATH * 3], exe_d[MAX_PATH], file_d[MAX_PATH * 2];
    BOOL unsigned_exe = FALSE;

    paths_display(exe_d, ARRAYSIZE(exe_d), exe);
    paths_display(file_d, ARRAYSIZE(file_d), file);
    if (!exe[0]) {
        append_text(text, cap, L"Program: bilinmiyor\r\n");
    } else if (show_sig) {
        wchar_t st[DLLGUARD_SIGNER_CCH + 16];
        unsigned_exe = !signer || !signer[0];
        alert_signer_text(signer, st, ARRAYSIZE(st));
        if (paths_format(line, ARRAYSIZE(line), L"Program: %ls\r\nPID: %lu\r\nİmza: %ls\r\n", exe_d,
                         (unsigned long)pid, st))
            append_text(text, cap, line);
    } else if (paths_format(line, ARRAYSIZE(line), L"Program: %ls\r\nPID: %lu\r\n", exe_d,
                            (unsigned long)pid)) {
        append_text(text, cap, line);
    }
    if (file[0] && paths_format(line, ARRAYSIZE(line), L"Dosya/hedef: %ls\r\n", file_d))
        append_text(text, cap, line);
    return unsigned_exe;
}

BOOL append_detail(wchar_t *text, size_t cap, const wchar_t *exe, DWORD pid, const wchar_t *file,
                   BOOL check_sig)
{
    return append_detail_signer(text, cap, exe, pid, file, check_sig, NULL);
}

/* What the detail pane shows, so an unchanged selection is not rebuilt (list rebuilds and
   selection notifications come often). */
static alert_rec g_shown;
static BOOL g_shown_valid, g_shown_sel;

BOOL shown_alert(alert_rec *out)
{
    if (!g_shown_valid || !g_shown_sel)
        return FALSE;
    *out = g_shown;
    return TRUE;
}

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
    if (sel && a.rule == rules_etw_lost()) { /* TokenWatch's own notice: no program, nothing stolen */
        if (!paths_format(text, ARRAYSIZE(text), L"TokenWatch'ın kendi uyarısı: %ls\r\n\r\nNeden: %ls\r\n",
                          a.action, a.why))
            text[0] = 0;
    } else if (sel) {
        const rule_guide *gl[16];
        int n = 0, k;

        unsigned_exe = append_detail_signer(text, ARRAYSIZE(text), a.exe, a.pid, a.file,
                                            !is_dll_alert(&a), a.signer);
        if (is_dll_alert(&a)) {
            wchar_t st[DLLGUARD_SIGNER_CCH + 16];
            unsigned_exe = FALSE; /* the exe-only hint below does not apply to a DLL */
            dll_signer_text(a.file, st, ARRAYSIZE(st));
            if (paths_format(line, ARRAYSIZE(line), L"DLL imzası: %ls\r\n", st))
                append_text(text, ARRAYSIZE(text), line);
            if (a.sha256[0] && paths_format(line, ARRAYSIZE(line), L"SHA-256: %ls\r\n", a.sha256))
                append_text(text, ARRAYSIZE(text), line);
            if (a.why[0] && paths_format(line, ARRAYSIZE(line), L"Neden: %ls\r\n", a.why))
                append_text(text, ARRAYSIZE(text), line);
        }
        append_text(text, ARRAYSIZE(text),
                    L"\r\nBu adımları mümkünse telefondan yapın: zararlı hâlâ çalışıyor olabilir.\r\n");
        if (a.sev == SEV_YUKSEK)
            gl[n++] = rules_general_guide();
        if (a.rule && rules_guide(a.rule))
            gl[n++] = rules_guide(a.rule);
        else if (a.rule && a.rule->is_decoy)
            n += rules_all_guides(gl + n, ARRAYSIZE(gl) - n);
        for (k = 0; k < n; k++)
            if (paths_format(line, ARRAYSIZE(line), L"\r\n%ls\r\n%ls\r\n", gl[k]->title, gl[k]->text))
                append_text(text, ARRAYSIZE(text), line);
        if (unsigned_exe)
            append_text(text, ARRAYSIZE(text),
                        L"\r\nİmzasız program: pencereden izin verilemez. Gerçekten gerekiyorsa "
                        L"rules.ini'yi yönetici olarak elle düzenleyin.\r\n");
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

/* Explorer opens the folder with the desktop shell's own token: a folder someone else chose
   must not be parsed by this elevated process (shell extensions, desktop.ini). */
static BOOL open_location(const alert_rec *a)
{
    wchar_t win[MAX_PATH], explorer[MAX_PATH], cmd[MAX_PATH * 2 + 32];
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    DWORD pid = 0;
    UINT n = GetSystemWindowsDirectoryW(win, MAX_PATH);
    HANDLE proc, tok = NULL, dup = NULL;
    BOOL ok = FALSE;

    if (!a->exe[0] || wcschr(a->exe, L'"') || n == 0 || n >= MAX_PATH ||
        !paths_format(explorer, MAX_PATH, L"%ls\\explorer.exe", win) ||
        !paths_format(cmd, ARRAYSIZE(cmd), L"explorer.exe /select,\"%ls\"", a->exe)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    GetWindowThreadProcessId(GetShellWindow(), &pid);
    proc = pid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : NULL;
    if (proc && OpenProcessToken(proc, TOKEN_DUPLICATE, &tok) &&
        DuplicateTokenEx(tok, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY |
                                  TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                         NULL, SecurityImpersonation, TokenPrimary, &dup))
        ok = CreateProcessWithTokenW(dup, 0, explorer, cmd, 0, NULL, win, &si, &pi);
    n = GetLastError();
    if (ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (dup)
        CloseHandle(dup);
    if (tok)
        CloseHandle(tok);
    if (proc)
        CloseHandle(proc);
    SetLastError(n);
    return ok;
}

static INT_PTR CALLBACK confirm_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    INT_PTR res;
    if (theme_message(dlg, msg, wp, &res))
        return res;
    switch (msg) {
    case WM_INITDIALOG: {
        confirm_args *c = (confirm_args *)lp;
        wchar_t t[1024];
        SetWindowLongPtrW(dlg, DWLP_USER, (LONG_PTR)c);
        /* The full path(s) in a wrapping, scrollable box: a long path must never be cut off.
           The caller already made them displayable. */
        SetDlgItemTextW(dlg, IDC_CONFIRM_EXE, c->exe);
        if (c->sha256 && c->count > 1) {
            if (paths_format(t, ARRAYSIZE(t), L"İzin verilecek DLL'ler (%d, aynı programdan):",
                             c->count))
                SetDlgItemTextW(dlg, IDC_CONFIRM_LABEL, t);
            if (paths_format(t, ARRAYSIZE(t),
                             L"Seçili DLL'in imzası: %ls\n\nBu DLL'ler yalnızca şu anki içerikleriyle "
                             L"%ls için sessize alınır. Biri değişirse yine uyarı gelir.\n\nBu "
                             L"dosyaları tanımıyorsanız izin vermeyin.",
                             c->signer_text, c->rule))
                SetDlgItemTextW(dlg, IDC_CONFIRM_TEXT, t);
        } else if (c->sha256) {
            SetDlgItemTextW(dlg, IDC_CONFIRM_LABEL, L"İzin verilecek DLL:");
            if (paths_format(t, ARRAYSIZE(t),
                             L"İmza: %ls\nSHA-256: %ls\n\nBu DLL yalnızca bu içerikle %ls için "
                             L"sessize alınır. Dosya değişirse yine uyarı gelir.\n\nBu dosyayı "
                             L"tanımıyorsanız izin vermeyin.",
                             c->signer_text, c->sha256, c->rule))
                SetDlgItemTextW(dlg, IDC_CONFIRM_TEXT, t);
        } else if (paths_format(t, ARRAYSIZE(t), /* only signed exes get here (allow_blocked) */
                                L"İmza: %ls\n\nBu program sadece %ls dosyalarına ve süreçlerine "
                                L"erişebilecek. Diğer uygulamalara dokunursa yine uyarı gelir.\n\nBu "
                                L"programı ya da imzalayanı tanımıyorsanız izin vermeyin.",
                                c->signer_text, c->rule)) {
            SetDlgItemTextW(dlg, IDC_CONFIRM_TEXT, t);
        }
        /* Off by default: a signer covers every DLL that firm signs, now and after updates. */
        if (c->signer_name &&
            paths_format(t, ARRAYSIZE(t), L"Ayrıca bu imzalayana güven: %ls (imzaladığı her DLL "
                         L"%ls için sessize alınır, güncellemeler dahil)", c->signer_name, c->rule)) {
            SetDlgItemTextW(dlg, IDC_CONFIRM_SIGNER, t);
            ShowWindow(GetDlgItem(dlg, IDC_CONFIRM_SIGNER), SW_SHOW);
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
    case WM_COMMAND: {
        confirm_args *c = (confirm_args *)GetWindowLongPtrW(dlg, DWLP_USER);
        int id = LOWORD(wp);
        if (id == IDC_CONFIRM_ENTER) {
            HWND f = GetFocus();
            /* Enter: the focused button; anywhere else (the text box) means Vazgeç. */
            id = f && GetDlgCtrlID(f) == IDOK && GetParent(f) == dlg ? IDOK : IDCANCEL;
        }
        if (id == IDOK || id == IDCANCEL) {
            if (c)
                c->trust_signer = id == IDOK && c->signer_name &&
                                  IsDlgButtonChecked(dlg, IDC_CONFIRM_SIGNER) == BST_CHECKED;
            EndDialog(dlg, id);
            return TRUE;
        }
        break;
    }
    }
    return FALSE;
}

/* The CN= value of a subject DN, for display ("WeMod LLC"); the whole DN if it has none. */
static void signer_short_name(const wchar_t *dn, wchar_t *out, size_t cch)
{
    const wchar_t *p = wcsstr(dn, L"CN="), *end;
    wchar_t raw[DLLGUARD_SIGNER_CCH];
    size_t n;
    if (!p) {
        paths_display(out, cch, dn);
        return;
    }
    p += 3;
    end = wcschr(p, L',');
    n = end ? (size_t)(end - p) : wcslen(p);
    if (n >= ARRAYSIZE(raw))
        n = ARRAYSIZE(raw) - 1;
    wmemcpy(raw, p, n);
    raw[n] = L'\0';
    paths_display(out, cch, raw);
}

/* TRUE if path is validly signed, not by Microsoft, and dn receives its subject DN. */
static BOOL dll_signer_dn(const wchar_t *path, wchar_t *dn, size_t cch)
{
    BOOL is_signed = FALSE, microsoft = FALSE;
    return dllcheck_signer(path, NULL, &is_signed, &microsoft, dn, cch) && is_signed &&
           !microsoft && dn[0] && !wcspbrk(dn, L";\r\n"); /* rules_allow_signer refuses them */
}

/* Approving one DLL approves every unread suspect DLL of the same program and rule
   (a PyInstaller app unpacks several at once) whose file is still the one that alerted
   and comes from the same signer as the selected one. */
#define GROUP_MAX RULE_MAX_DLL
static alert_rec g_group[GROUP_MAX];

static BOOL group_candidate(const alert_rec *a, const alert_rec *k)
{
    return k->rule == a->rule && is_dll_alert(k) && wcscmp(k->action, DLLGUARD_SUSPECT) == 0 &&
           k->sha256[0] && paths_equal(k->exe, a->exe);
}

/* TRUE if k's file now still hashes to k->sha256 and is signed by dn (L"" = unsigned). */
static BOOL still_same_dll(const alert_rec *k, const wchar_t *dn)
{
    wchar_t hex[RULE_SHA256_CCH], now_dn[DLLGUARD_SIGNER_CCH];
    BOOL readable = dllcheck_sha256(k->file, NULL, hex, ARRAYSIZE(hex));
    if (!readable || !dll_signer_dn(k->file, now_dn, ARRAYSIZE(now_dn)))
        now_dn[0] = L'\0';
    return dllguard_same_dll(k->sha256, readable ? hex : NULL, dn, now_dn);
}

/* g_group[0] is a. first_ok: a's file is still what alerted; only then can its signer
   vouch for the others, so a changed or deleted a is approved alone. */
static int collect_group(const alert_rec *a, const wchar_t *dn, BOOL *first_ok)
{
    int i, j, n = alert_unread_count(), ng = 0;
    g_group[ng++] = *a;
    *first_ok = still_same_dll(a, dn);
    for (i = 0; i < n && ng < GROUP_MAX && *first_ok; i++) {
        const alert_rec *k = alert_unread_get(i);
        BOOL dup = FALSE;
        if (!group_candidate(a, k))
            continue;
        for (j = 0; j < ng && !dup; j++)
            dup = wcscmp(g_group[j].sha256, k->sha256) == 0;
        if (!dup && still_same_dll(k, dn))
            g_group[ng++] = *k;
    }
    return ng;
}

/* After an approval: every unread DLL alert of the rule that would now pass is read. a's
   group candidates were judged by collect_group already: not hashed again. */
static void mark_approved_read(const alert_rec *a, BOOL by_signer, const wchar_t *dn)
{
    int i;
    for (i = alert_unread_count() - 1; i >= 0; i--) {
        const alert_rec *k = alert_unread_get(i);
        if (k->rule != a->rule || !is_dll_alert(k) || !k->sha256[0])
            continue;
        if (rules_dll_allowed(a->rule, k->sha256) ||
            (by_signer && !group_candidate(a, k) && still_same_dll(k, dn)))
            alert_mark_read(i);
    }
}

/* The DLL half of on_allow: the whole group of a, and optionally its signer. */
static void allow_dlls(const alert_rec *a)
{
    static wchar_t list[GROUP_MAX * (MAX_PATH + 2)];
    confirm_args c;
    wchar_t signer_text[DLLGUARD_SIGNER_CCH + 16], dn[DLLGUARD_SIGNER_CCH] = L"";
    wchar_t name[DLLGUARD_SIGNER_CCH], hex[RULE_SHA256_CCH], shown[MAX_PATH];
    BOOL has_dn = dll_signer_dn(a->file, dn, ARRAYSIZE(dn)), first_ok;
    int i, ng, changed = 0;
    DWORD err = ERROR_SUCCESS;

    if (!has_dn)
        dn[0] = L'\0';
    ng = collect_group(a, dn, &first_ok);
    list[0] = L'\0';
    for (i = 0; i < ng; i++) {
        paths_display(shown, ARRAYSIZE(shown), g_group[i].file); /* attacker-chosen names */
        if (i)
            append_text(list, ARRAYSIZE(list), L"\r\n");
        append_text(list, ARRAYSIZE(list), shown);
    }
    dll_signer_text(a->file, signer_text, ARRAYSIZE(signer_text));
    ZeroMemory(&c, sizeof(c));
    c.exe = list;
    c.rule = a->rule->name;
    c.sha256 = a->sha256;
    c.signer_text = signer_text;
    c.count = ng;
    /* A changed file's signer says nothing about the bytes the user was shown. */
    if (has_dn && first_ok) {
        signer_short_name(dn, name, ARRAYSIZE(name));
        c.signer_name = name;
    }
    if (DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_ALLOW_CONFIRM), g_main,
                        confirm_proc, (LPARAM)&c) != IDOK)
        return;
    for (i = 0; i < ng && err == ERROR_SUCCESS; i++) {
        /* Approve only the content the user was shown (the digest taken from the held file
           at the load), never other bytes now at the path. A file already deleted (a
           PyInstaller app removes its %TEMP%\_MEI folder on exit) leaves only that digest.
           Members and a verified a were checked by collect_group; the digest is what is
           approved, so a change during the dialog cannot approve other bytes. */
        if (i == 0 && !first_ok &&
            (dllcheck_sha256(g_group[i].file, NULL, hex, ARRAYSIZE(hex))
                 ? wcscmp(hex, g_group[i].sha256) != 0
                 : GetFileAttributesW(g_group[i].file) != INVALID_FILE_ATTRIBUTES ||
                       (GetLastError() != ERROR_FILE_NOT_FOUND &&
                        GetLastError() != ERROR_PATH_NOT_FOUND))) {
            changed++;
            continue;
        }
        err = rules_allow_dll(a->rule->name, g_group[i].sha256);
    }
    if (err == ERROR_SUCCESS && c.trust_signer)
        err = rules_allow_signer(a->rule->name, dn);
    if (err != ERROR_SUCCESS)
        error_box(g_main, L"İzin verilemedi", err);
    else if (changed)
        ui_message(g_main, L"Bazılarına izin verilmedi",
                   L"Bir ya da daha fazla dosya uyarıdan sonra değişti ya da okunamadı; onlara "
                   L"izin verilmedi.", TRUE);
    mark_approved_read(a, err == ERROR_SUCCESS && c.trust_signer, dn);
}

static void on_allow(void)
{
    alert_rec a; /* a copy: new alerts may arrive while the dialog is open */
    confirm_args c;
    wchar_t exe_d[MAX_PATH * 2], signer_text[DLLGUARD_SIGNER_CCH + 16];
    DWORD err;
    int i;

    if (!selected_alert(&a) || allow_blocked(&a))
        return;
    if (is_dll_alert(&a)) {
        allow_dlls(&a);
        refresh_alerts(NULL);
        return;
    }
    paths_display(exe_d, ARRAYSIZE(exe_d), a.exe);
    /* Use the signer recorded at alert time, never re-check whatever file is at the path now. */
    alert_signer_text(a.signer, signer_text, ARRAYSIZE(signer_text));
    ZeroMemory(&c, sizeof(c));
    c.exe = exe_d;
    c.signer_text = signer_text;
    c.rule = a.rule->name;
    if (DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_ALLOW_CONFIRM), g_main,
                        confirm_proc, (LPARAM)&c) == IDOK) {
        BOOL writable = TRUE, admin_only = dllcheck_writable_fresh(a.exe, &writable) && !writable;
        err = rules_allow_app(a.rule->name, a.exe, a.signer[0] ? a.signer : NULL, admin_only);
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
                if (!open_location(&a))
                    error_box(g_main, L"Dosya konumu açılamadı", GetLastError());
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
