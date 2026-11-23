#include "ui.h"

#include <commctrl.h>
#include <wchar.h>

#include "alert.h"
#include "etw.h"
#include "paths.h"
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
}

static void layout(void)
{
    RECT rc;
    int m, k;
    if (!g_tabs)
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
            MoveWindow(g_child[k], rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, TRUE);
}

static INT_PTR CALLBACK child_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)dlg;
    (void)lp;
    /* Esc inside a tab page closes the window like the X button. */
    if (msg == WM_COMMAND && LOWORD(wp) == IDCANCEL) {
        ShowWindow(g_main, SW_HIDE);
        return TRUE;
    }
    return FALSE;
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
        g_child[k] = CreateDialogParamW(inst, MAKEINTRESOURCEW(g_tab_ids[k]), dlg, child_proc, 0);
    }
    update_alerts_title();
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
    }
    update_alerts_title();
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
    case ALERT_NEW_HIGH:
        update_alerts_title();
        break;
    }
}

BOOL ui_init(HANDLE stop_event)
{
    INITCOMMONCONTROLSEX icc;
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_TAB_CLASSES;
    InitCommonControlsEx(&icc);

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
}
