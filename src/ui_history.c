#include "ui_internal.h"

#include <commctrl.h>
#include <wchar.h>

#include "history.h"
#include "paths.h"
#include "theme.h"
#include "ui_res.h"

/* ---- History tab --------------------------------------------------------------------- */

/* Geometry in DIP. */
#define H_TOP 4
#define H_COMBO_W 150
#define H_CHECK_GAP 16 /* combo box to the check box */
#define H_CARD_GAP 10  /* filter row to the card */
#define H_LIST_PAD 4
#define H_NOTE_GAP 8
#define H_NOTE_H 20

static const wchar_t *const HIST_NOTE = L"Ayrıntı için satıra çift tıklayın.";

/* Placement from layout_history, used by paint_history (page client pixels). */
static RECT g_hist_card, g_note;

void layout_history(HWND d)
{
    int w, h, m = dlu_x(d, 6), y = dpx(d, H_TOP), ch, cw;
    HWND combo = GetDlgItem(d, IDC_HIST_FILTER), check = GetDlgItem(d, IDC_HIST_WEEK);
    RECT r;
    if (!page_size(d, &w, &h))
        return;
    /* A drop-down list's height includes the list; its window rect is the closed box. */
    put(d, IDC_HIST_FILTER, m, y, dpx(d, H_COMBO_W), dpx(d, 200));
    if (combo && GetWindowRect(combo, &r))
        ch = r.bottom - r.top;
    else
        ch = dpx(d, 30);
    cw = button_width(check) + dpx(d, 12); /* box and gap besides the text */
    put(d, IDC_HIST_WEEK, m + dpx(d, H_COMBO_W + H_CHECK_GAP), y, cw, ch);
    SetRect(&g_note, m, h - dpx(d, H_NOTE_H), w - m, h);
    SetRect(&g_hist_card, m, y + ch + dpx(d, H_CARD_GAP), w - m, g_note.top - dpx(d, H_NOTE_GAP));
    r = g_hist_card;
    InflateRect(&r, -dpx(d, H_LIST_PAD), -dpx(d, H_LIST_PAD));
    put(d, IDC_HIST_LIST, r.left, r.top, r.right - r.left, r.bottom - r.top);
    fit_last_column(GetDlgItem(d, IDC_HIST_LIST));
    InvalidateRect(d, NULL, FALSE);
}

static void paint_history(HWND d, HDC dc)
{
    const theme_colors *c = theme_get();
    RECT rc, t = g_note;
    GetClientRect(d, &rc);
    theme_paint_begin(dc, &rc);
    theme_fill_round(&rc, 0.0f, c->bg, CLR_INVALID);
    fill_card(d, &g_hist_card);
    theme_paint_end();
    draw_text(dc, TW_FONT_SMALL, GetDpiForWindow(d), c->text2, HIST_NOTE, &t,
              DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS);
}

#define HIST_MAX 1000
#define HIST_WEEK_100NS (7ULL * 24 * 3600 * 10000000ULL)

static history_entry g_hist[HIST_MAX]; /* main thread only */
static int g_hist_n;
static BOOL g_hist_high; /* g_hist holds only YÜKSEK lines */

static HWND hist_item(int id)
{
    return g_child[TAB_HISTORY] ? GetDlgItem(g_child[TAB_HISTORY], id) : NULL;
}

BOOL history_visible(void)
{
    return g_main && IsWindowVisible(g_main) && g_page == TAB_HISTORY;
}

/* Rebuilds the list from g_hist with the current filters; reload re-reads events.jsonl first. */
void refresh_history(BOOL reload)
{
    HWND list = hist_item(IDC_HIST_LIST);
    HWND d = g_child[TAB_HISTORY];
    BOOL only_high, week;
    ULARGE_INTEGER now, when;
    FILETIME ft;
    int i, row = 0;

    if (!list)
        return;
    only_high = SendDlgItemMessageW(d, IDC_HIST_FILTER, CB_GETCURSEL, 0, 0) == 1;
    /* "Only high" loads only high lines: filtering the last HIST_MAX lines would let a
       flood of ORTA lines hide them. */
    if (reload || only_high != g_hist_high) {
        g_hist_high = only_high;
        g_hist_n = history_load(alert_jsonl_path(), g_hist, HIST_MAX, only_high);
        for (i = 0; i < g_hist_n; i++) /* alert.c writes "<bilinmiyor>" for an unknown program */
            if (wcscmp(g_hist[i].exe, L"<bilinmiyor>") == 0)
                g_hist[i].exe[0] = 0;
    }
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
        set_program_cell(list, row, 3, e->exe);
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
    ui_message(g_main, L"Olay ayrıntısı", text, FALSE);
}

/* Severity of a list row (item lParam: index into g_hist); SEV_NONE for an unknown text,
   which the cell then shows as it is. */
static severity row_severity(LPARAM i)
{
    if (i < 0 || i >= g_hist_n)
        return SEV_NONE;
    if (wcscmp(g_hist[i].sev, severity_name(SEV_YUKSEK)) == 0)
        return SEV_YUKSEK;
    if (wcscmp(g_hist[i].sev, severity_name(SEV_ORTA)) == 0)
        return SEV_ORTA;
    return SEV_NONE;
}

INT_PTR CALLBACK history_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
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
        theme_list_header(list);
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
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(dlg, &ps);
        if (dc) {
            paint_history(dlg, dc);
            EndPaint(dlg, &ps);
        }
        return TRUE;
    }
    case WM_MEASUREITEM:
        if (((MEASUREITEMSTRUCT *)lp)->CtlType == ODT_LISTVIEW) {
            measure_list_row(dlg, (MEASUREITEMSTRUCT *)lp);
            return TRUE;
        }
        break;
    case WM_DRAWITEM: {
        const DRAWITEMSTRUCT *di = (const DRAWITEMSTRUCT *)lp;
        if (di->CtlType != ODT_LISTVIEW)
            break;
        draw_list_row(di, 1, row_severity((LPARAM)di->itemData));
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
