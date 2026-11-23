#include "ui_internal.h"

#include <commctrl.h>
#include <wchar.h>

#include "paths.h"
#include "rules.h"
#include "theme.h"
#include "ui_res.h"

/* ---- Allow and filter tab ------------------------------------------------------------ */

void layout_rules(HWND d)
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
void refresh_rules(void)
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

INT_PTR CALLBACK rules_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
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
