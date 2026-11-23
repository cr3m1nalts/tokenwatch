#include "ui_internal.h"

#include <commctrl.h>
#include <wchar.h>

#include "history.h"
#include "paths.h"
#include "ui_res.h"

/* ---- History tab --------------------------------------------------------------------- */

void layout_history(HWND d)
{
    int w, h, m = dlu_x(d, 6), top = dlu_y(d, 24);
    if (!page_size(d, &w, &h))
        return;
    put(d, IDC_HIST_LIST, m, top, w - 2 * m, h - dlu_y(d, 6) - top);
    fit_last_column(GetDlgItem(d, IDC_HIST_LIST));
}

#define HIST_MAX 1000
#define HIST_WEEK_100NS (7ULL * 24 * 3600 * 10000000ULL)

static history_entry g_hist[HIST_MAX]; /* main thread only */
static int g_hist_n;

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
