#include "ui_internal.h"

#include <commctrl.h>
#include <wchar.h>

#include "paths.h"
#include "rules.h"
#include "theme.h"
#include "ui_res.h"

/* ---- Allow and filter tab ------------------------------------------------------------ */

/* Geometry in DIP. */
#define R_SEC_H 36     /* section title: 12 above, 20 text, 4 below */
#define R_SEC_ABOVE 12
#define R_SEC_TEXT 20
#define R_LIST_PAD 4   /* list inside its card */
#define R_MIN_CARD 60
#define R_ALLOW_ROW 52 /* two-line row */
#define R_PROT_ROW 44
#define R_RAW_H 52
#define R_PAD 12       /* row text inset */
#define R_BTN_W 72
#define R_BTN_H 28
#define R_TG_W 40
#define R_TG_H 20
#define R_TG_PAD 16
#define R_TG_LABEL_W 48

#define WM_RULES_REFRESH (WM_APP + 1)
#define WM_RULES_REMOVE (WM_APP + 2)
#define RULES_ALLOW_MAX 64
#define RULES_PROT_MAX 64

static const wchar_t *const SEC_NAMES[3] = { L"İzin verdiğiniz programlar", L"Korunan uygulamalar",
                                              L"Gelişmiş" };

/* Placement from layout_rules, used by paint_rules (page client pixels). */
static RECT g_sec[3], g_rcard[2];

static rules_user_allow g_allow[RULES_ALLOW_MAX]; /* main thread only */
static int g_allow_n;
static BOOL g_prot_on[RULES_PROT_MAX]; /* rule enabled, by protected list row */
static wchar_t g_prot_name[RULES_PROT_MAX][64]; /* original rule name, by protected list row */
static int g_prot_n;
static BOOL g_raw;

void layout_rules(HWND d)
{
    int w, h, m = dlu_x(d, 6), y, avail, ah, ph, pad = dpx(d, R_LIST_PAD), sec = dpx(d, R_SEC_H),
        raw = dpx(d, R_RAW_H), min = dpx(d, R_MIN_CARD), k;
    RECT r;
    if (!page_size(d, &w, &h))
        return;
    y = -dpx(d, 8); /* the first title sits right under the page title */
    SetRect(&g_sec[0], m, y, w - m, y + sec);
    y += sec;
    avail = h - y - 2 * sec - raw - dpx(d, 4);
    ah = avail * 2 / 5;
    if (ah < min)
        ah = min;
    ph = avail - ah;
    if (ph < min)
        ph = min;
    SetRect(&g_rcard[0], m, y, w - m, y + ah);
    y += ah;
    SetRect(&g_sec[1], m, y, w - m, y + sec);
    y += sec;
    SetRect(&g_rcard[1], m, y, w - m, y + ph);
    y += ph;
    SetRect(&g_sec[2], m, y, w - m, y + sec);
    y += sec;
    put(d, IDC_RULES_RAWDISK, m, y, w - 2 * m, raw);
    for (k = 0; k < 2; k++) {
        HWND list = GetDlgItem(d, k ? IDC_RULES_LIST : IDC_RULES_ALLOW_LIST);
        RECT cl;
        r = g_rcard[k];
        InflateRect(&r, -pad, -pad);
        put(d, k ? IDC_RULES_LIST : IDC_RULES_ALLOW_LIST, r.left, r.top, r.right - r.left, r.bottom - r.top);
        /* One column as wide as the rows, less the scroll bar: no horizontal scroll bar. */
        if (list && GetClientRect(list, &cl) &&
            cl.right > GetSystemMetricsForDpi(SM_CXVSCROLL, GetDpiForWindow(list)))
            ListView_SetColumnWidth(list, 0, cl.right - GetSystemMetricsForDpi(SM_CXVSCROLL, GetDpiForWindow(list)));
    }
    InvalidateRect(d, NULL, FALSE);
}

static void paint_rules(HWND d, HDC dc)
{
    const theme_colors *c = theme_get();
    RECT rc, t;
    int k;
    GetClientRect(d, &rc);
    theme_paint_begin(dc, &rc);
    theme_fill_round(&rc, 0.0f, c->bg, CLR_INVALID);
    fill_card(d, &g_rcard[0]);
    fill_card(d, &g_rcard[1]);
    theme_paint_end();
    for (k = 0; k < 3; k++) {
        t = g_sec[k];
        t.top += dpx(d, R_SEC_ABOVE);
        t.bottom = t.top + dpx(d, R_SEC_TEXT);
        draw_text(dc, TW_FONT_SECTION, GetDpiForWindow(d), c->text, SEC_NAMES[k], &t,
                  DT_SINGLELINE | DT_VCENTER | DT_LEFT);
    }
}

static HWND rules_item(int id)
{
    return g_child[TAB_RULES] ? GetDlgItem(g_child[TAB_RULES], id) : NULL;
}

/* Item text for screen readers (the state is drawn, not text): "Ad, Açık" / "Ad, Kurulu değil". */
static void set_prot_text(HWND list, int row, BOOL installed)
{
    wchar_t name_d[128], t[192];
    paths_display(name_d, ARRAYSIZE(name_d), g_prot_name[row]);
    if (!paths_format(t, ARRAYSIZE(t), L"%ls, %ls", name_d,
                      !installed ? L"Kurulu değil" : g_prot_on[row] ? L"Açık" : L"Kapalı"))
        paths_copy(t, ARRAYSIZE(t), name_d);
    ListView_SetItemText(list, row, 0, t);
}

static void add_rule_row(HWND list, int row, const wchar_t *name, BOOL installed, BOOL enabled)
{
    LVITEMW it;
    if (row >= RULES_PROT_MAX)
        return;
    paths_copy(g_prot_name[row], ARRAYSIZE(g_prot_name[row]), name);
    g_prot_on[row] = enabled;
    g_prot_n = row + 1;
    ZeroMemory(&it, sizeof(it));
    it.mask = LVIF_TEXT | LVIF_PARAM;
    it.iItem = row;
    it.pszText = g_prot_name[row];
    it.lParam = installed ? 0 : 1; /* 1: not installed, greyed and not toggleable */
    SendMessageW(list, LVM_INSERTITEMW, 0, (LPARAM)&it);
    set_prot_text(list, row, installed);
}

static const rule *find_loaded_rule(const wchar_t *name)
{
    int i;
    for (i = 0; i < rules_count(); i++)
        if (_wcsicmp(rules_get(i)->name, name) == 0)
            return rules_get(i);
    return NULL;
}

/* The raw disk row's text for screen readers, and a repaint. */
static void sync_raw(void)
{
    HWND raw = rules_item(IDC_RULES_RAWDISK);
    wchar_t acc[96];
    if (raw && paths_format(acc, ARRAYSIZE(acc), L"Ham disk erişimini kaydet, %ls", g_raw ? L"Açık" : L"Kapalı"))
        SetWindowTextW(raw, acc);
    if (raw)
        InvalidateRect(raw, NULL, FALSE);
}

/* Rebuilds both lists and the raw disk row from the real rule state. */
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
        wchar_t path_d[MAX_PATH], app_d[64], t[MAX_PATH + 96];
        paths_display(path_d, ARRAYSIZE(path_d), g_allow[i].path); /* g_allow keeps the original */
        paths_display(app_d, ARRAYSIZE(app_d), g_allow[i].rule[0] ? g_allow[i].rule : L"tümü");
        if (!paths_format(t, ARRAYSIZE(t), L"%ls, Uygulama: %ls", path_d, app_d)) /* for screen readers */
            paths_copy(t, ARRAYSIZE(t), path_d);
        ZeroMemory(&it, sizeof(it));
        it.mask = LVIF_TEXT;
        it.iItem = i;
        it.pszText = t;
        SendMessageW(al, LVM_INSERTITEMW, 0, (LPARAM)&it);
    }
    SendMessageW(al, WM_SETREDRAW, TRUE, 0);

    SendMessageW(rl, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(rl);
    g_prot_n = 0;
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

    g_raw = rules_raw_disk_enabled();
    sync_raw();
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

/* Row i of the protected list: switches the rule (nothing for one that is not installed). */
static void toggle_rule(HWND list, int i)
{
    LVITEMW it;
    BOOL on;
    DWORD err;

    if (i < 0 || i >= g_prot_n)
        return;
    ZeroMemory(&it, sizeof(it));
    it.mask = LVIF_PARAM;
    it.iItem = i;
    if (!SendMessageW(list, LVM_GETITEMW, 0, (LPARAM)&it) || it.lParam == 1)
        return;
    on = !g_prot_on[i];
    err = rules_set_enabled(g_prot_name[i], on);
    if (err != ERROR_SUCCESS) {
        error_box(g_main, L"Ayar kaydedilemedi", err);
        PostMessageW(g_child[TAB_RULES], WM_RULES_REFRESH, 0, 0); /* back to the real state */
        return;
    }
    g_prot_on[i] = on;
    set_prot_text(list, i, TRUE);
    ListView_RedrawItems(list, i, i);
}

static void on_raw_disk(void)
{
    BOOL on = !g_raw;
    DWORD err = rules_set_raw_disk(on);
    if (err != ERROR_SUCCESS) {
        error_box(g_main, L"Ayar kaydedilemedi", err);
        refresh_rules();
        return;
    }
    g_raw = on;
    sync_raw();
}

/* ---- Row drawing ------------------------------------------------------------------------ */

/* Row rectangle in list client coordinates, as wide as the column. */
static void row_rect(HWND list, int i, RECT *r)
{
    if (!ListView_GetItemRect(list, i, r, LVIR_BOUNDS))
        SetRectEmpty(r);
    /* The single column is narrower than the client (scroll bar width): hit tests only
       succeed inside it, so drawn controls must end there. */
    r->right = ListView_GetColumnWidth(list, 0);
}

static void allow_btn_rect(HWND list, const RECT *r, RECT *btn)
{
    int h = dpx(list, R_BTN_H);
    btn->right = r->right - dpx(list, R_PAD);
    btn->left = btn->right - dpx(list, R_BTN_W);
    btn->top = (r->top + r->bottom - h) / 2;
    btn->bottom = btn->top + h;
}

/* tg: the switch; area: switch and its "Açık"/"Kapalı" label (the click target). */
static void toggle_rects(HWND w, const RECT *r, RECT *tg, RECT *area)
{
    int h = dpx(w, R_TG_H);
    tg->right = r->right - dpx(w, R_TG_PAD);
    tg->left = tg->right - dpx(w, R_TG_W);
    tg->top = (r->top + r->bottom - h) / 2;
    tg->bottom = tg->top + h;
    *area = *r;
    area->left = tg->left - dpx(w, 8 + R_TG_LABEL_W);
}

/* Title and, when sub is set, a smaller line under it, centered in r as a block. */
static void row_text(HDC dc, UINT dpi, const RECT *r, int left, int right, const wchar_t *title,
                     const wchar_t *sub, COLORREF fg, COLORREF fg2)
{
    int th = MulDiv(19, (int)dpi, 96), sh = MulDiv(16, (int)dpi, 96);
    RECT t;
    int top;
    if (right <= left)
        return;
    if (!sub) {
        SetRect(&t, left, r->top, right, r->bottom);
        draw_text(dc, TW_FONT_BODY, dpi, fg, title, &t, DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS);
        return;
    }
    top = r->top + (r->bottom - r->top - th - sh) / 2;
    SetRect(&t, left, top, right, top + th);
    draw_text(dc, TW_FONT_BODY, dpi, fg, title, &t, DT_SINGLELINE | DT_BOTTOM | DT_LEFT | DT_END_ELLIPSIS);
    SetRect(&t, left, t.bottom, right, t.bottom + sh);
    draw_text(dc, TW_FONT_SMALL, dpi, fg2, sub, &t, DT_SINGLELINE | DT_TOP | DT_LEFT | DT_END_ELLIPSIS);
}

static void draw_focus_row(const DRAWITEMSTRUCT *di, const RECT *sel)
{
    HWND list = di->hwndItem;
    if ((di->itemState & ODS_FOCUS) && GetFocus() == list &&
        !(SendMessageW(list, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS))
        theme_draw_row_focus(di->hDC, sel);
}

/* Row background: card, with the selection fill. Returns the selection rectangle. */
static void row_back(const RECT *r, BOOL selected, UINT dpi, RECT *sel)
{
    const theme_colors *c = theme_get();
    *sel = *r;
    InflateRect(sel, -MulDiv(2, (int)dpi, 96), -1);
    theme_fill_round(r, 0.0f, c->card, CLR_INVALID);
    if (selected)
        theme_fill_round(sel, 4.0f * (float)dpi / 96.0f, c->sel, CLR_INVALID);
}

static void draw_allow_row(const DRAWITEMSTRUCT *di)
{
    const theme_colors *c = theme_get();
    HWND list = di->hwndItem;
    UINT dpi = GetDpiForWindow(list);
    BOOL selected = (di->itemState & ODS_SELECTED) != 0;
    BOOL hc_sel = c->high_contrast && selected;
    COLORREF fg = hc_sel ? GetSysColor(COLOR_HIGHLIGHTTEXT) : c->text;
    COLORREF fg2 = hc_sel ? fg : c->text2;
    int i = (int)di->itemID;
    RECT r, sel, btn;
    wchar_t path_d[MAX_PATH], app_d[64], sub[96];

    if (i < 0 || i >= g_allow_n)
        return;
    row_rect(list, i, &r);
    allow_btn_rect(list, &r, &btn);
    theme_paint_begin(di->hDC, &r);
    row_back(&r, selected, dpi, &sel);
    theme_paint_end();
    draw_button_face(di->hDC, dpi, &btn, selected ? c->sel : c->card, L"Kaldır", TW_FONT_SMALL, FALSE, TRUE,
                     FALSE);

    paths_display(path_d, ARRAYSIZE(path_d), g_allow[i].path);
    paths_display(app_d, ARRAYSIZE(app_d), g_allow[i].rule[0] ? g_allow[i].rule : L"tümü");
    if (!paths_format(sub, ARRAYSIZE(sub), L"Uygulama: %ls", app_d))
        sub[0] = 0;
    row_text(di->hDC, dpi, &r, r.left + dpx(list, R_PAD), btn.left - dpx(list, R_PAD), path_d, sub, fg, fg2);
    draw_focus_row(di, &sel);
}

static void draw_toggle_label(HDC dc, UINT dpi, const RECT *tg, BOOL on, COLORREF fg2, const RECT *r)
{
    RECT t;
    int w = MulDiv(R_TG_LABEL_W, (int)dpi, 96);
    t.right = tg->left - MulDiv(8, (int)dpi, 96);
    t.left = t.right - w;
    t.top = r->top;
    t.bottom = r->bottom;
    draw_text(dc, TW_FONT_BODY, dpi, fg2, on ? L"Açık" : L"Kapalı", &t, DT_SINGLELINE | DT_VCENTER | DT_RIGHT);
}

static void draw_prot_row(const DRAWITEMSTRUCT *di)
{
    const theme_colors *c = theme_get();
    HWND list = di->hwndItem;
    UINT dpi = GetDpiForWindow(list);
    BOOL selected = (di->itemState & ODS_SELECTED) != 0;
    BOOL hc_sel = c->high_contrast && selected;
    int i = (int)di->itemID;
    BOOL installed = di->itemData == 0;
    BOOL on = installed && i >= 0 && i < g_prot_n && g_prot_on[i];
    COLORREF fg = hc_sel ? GetSysColor(COLOR_HIGHLIGHTTEXT) : (installed ? c->text : c->text2);
    COLORREF fg2 = hc_sel ? fg : c->text2;
    RECT r, sel, tg, area;
    wchar_t name_d[128];

    if (i < 0 || i >= g_prot_n)
        return;
    row_rect(list, i, &r);
    toggle_rects(list, &r, &tg, &area);
    theme_paint_begin(di->hDC, &r);
    row_back(&r, selected, dpi, &sel);
    theme_draw_toggle(&tg, on, installed);
    theme_paint_end();
    draw_toggle_label(di->hDC, dpi, &tg, on, fg2, &r);

    paths_display(name_d, ARRAYSIZE(name_d), g_prot_name[i]);
    row_text(di->hDC, dpi, &r, r.left + dpx(list, R_PAD), area.left - dpx(list, R_PAD), name_d,
             installed ? NULL : L"Kurulu değil", fg, fg2);
    draw_focus_row(di, &sel);
}

/* The "Ham disk erişimini kaydet" row: a card that is one button. */
static void draw_raw_row(const DRAWITEMSTRUCT *di)
{
    const theme_colors *c = theme_get();
    HWND b = di->hwndItem;
    UINT dpi = GetDpiForWindow(b);
    BOOL pressed = (di->itemState & ODS_SELECTED) != 0;
    RECT r = di->rcItem, tg, area;
    HDC dc = di->hDC;

    toggle_rects(b, &r, &tg, &area);
    theme_paint_begin(dc, &r);
    theme_fill_round(&r, 0.0f, c->bg, CLR_INVALID);
    theme_fill_round(&r, 6.0f * (float)dpi / 96.0f, pressed ? c->sel : c->card, c->border);
    theme_draw_toggle(&tg, g_raw, TRUE);
    theme_paint_end();
    draw_toggle_label(dc, dpi, &tg, g_raw, c->text2, &r);
    row_text(dc, dpi, &r, r.left + dpx(b, 16), area.left - dpx(b, R_PAD), L"Ham disk erişimini kaydet",
             L"Gürültülü: diski doğrudan okuyan her programı kaydeder", c->text, c->text2);
    if ((di->itemState & ODS_FOCUS) && !(di->itemState & ODS_NOFOCUSRECT))
        theme_draw_focus(dc, &r);
}

/* Left click on a list row: the "Kaldır" face or the switch acts, anything else only selects. */
static void on_list_click(HWND list, const NMITEMACTIVATE *ia, BOOL allow_list)
{
    LVHITTESTINFO hti;
    RECT r, a, area;
    int i;

    ZeroMemory(&hti, sizeof(hti));
    hti.pt = ia->ptAction;
    i = ListView_HitTest(list, &hti);
    if (i < 0)
        return;
    row_rect(list, i, &r);
    if (allow_list) {
        allow_btn_rect(list, &r, &a);
        if (PtInRect(&a, ia->ptAction)) {
            ListView_SetItemState(list, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            PostMessageW(g_child[TAB_RULES], WM_RULES_REMOVE, 0, 0); /* not inside the notification */
        }
    } else {
        toggle_rects(list, &r, &a, &area);
        if (PtInRect(&area, ia->ptAction)) {
            ListView_SetItemState(list, i, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
            toggle_rule(list, i);
        }
    }
}

INT_PTR CALLBACK rules_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_SIZE:
        layout_rules(dlg);
        return TRUE;
    case WM_INITDIALOG: {
        int k;
        for (k = 0; k < 2; k++) {
            HWND list = GetDlgItem(dlg, k ? IDC_RULES_LIST : IDC_RULES_ALLOW_LIST);
            LVCOLUMNW col;
            ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT);
            ZeroMemory(&col, sizeof(col));
            col.mask = LVCF_WIDTH;
            col.cx = 100; /* layout_rules sets the real width */
            SendMessageW(list, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        }
        return TRUE;
    }
    case WM_RULES_REFRESH:
        refresh_rules();
        return TRUE;
    case WM_RULES_REMOVE:
        on_remove_allow();
        return TRUE;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(dlg, &ps);
        if (dc) {
            paint_rules(dlg, dc);
            EndPaint(dlg, &ps);
        }
        return TRUE;
    }
    case WM_MEASUREITEM: {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        if (mi->CtlType != ODT_LISTVIEW)
            break;
        mi->itemHeight = (UINT)dpx(dlg, mi->CtlID == IDC_RULES_ALLOW_LIST ? R_ALLOW_ROW : R_PROT_ROW);
        return TRUE;
    }
    case WM_DRAWITEM: {
        const DRAWITEMSTRUCT *di = (const DRAWITEMSTRUCT *)lp;
        if (di->CtlType == ODT_LISTVIEW && di->CtlID == IDC_RULES_ALLOW_LIST)
            draw_allow_row(di);
        else if (di->CtlType == ODT_LISTVIEW && di->CtlID == IDC_RULES_LIST)
            draw_prot_row(di);
        else if (di->CtlType == ODT_BUTTON && di->CtlID == IDC_RULES_RAWDISK)
            draw_raw_row(di);
        else
            break;
        return TRUE;
    }
    case WM_NOTIFY: {
        const NMHDR *h = (const NMHDR *)lp;
        if (h->idFrom != IDC_RULES_ALLOW_LIST && h->idFrom != IDC_RULES_LIST)
            return FALSE;
        if (h->code == NM_CLICK && !g_refreshing) {
            on_list_click(h->hwndFrom, (const NMITEMACTIVATE *)lp, h->idFrom == IDC_RULES_ALLOW_LIST);
        } else if (h->code == LVN_KEYDOWN && !g_refreshing) {
            WORD key = ((const NMLVKEYDOWN *)lp)->wVKey;
            if (h->idFrom == IDC_RULES_ALLOW_LIST && key == VK_DELETE)
                PostMessageW(dlg, WM_RULES_REMOVE, 0, 0);
            else if (h->idFrom == IDC_RULES_LIST && key == VK_SPACE)
                toggle_rule(h->hwndFrom, ListView_GetNextItem(h->hwndFrom, -1, LVNI_FOCUSED));
        }
        return FALSE;
    }
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_RULES_RAWDISK && HIWORD(wp) == BN_CLICKED) {
            on_raw_disk();
            return TRUE;
        }
        break;
    }
    return child_proc(dlg, msg, wp, lp);
}
