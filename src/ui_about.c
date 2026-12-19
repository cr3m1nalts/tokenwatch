#include "ui_internal.h"

#include <string.h>
#include <wchar.h>

#include "paths.h"
#include "theme.h"
#include "ui_res.h"

/* ---- About page: cards ---------------------------------------------------------------- */

#define TW_SOURCE_URL L"https://github.com/cr3m1nalts/tokenwatch"

/* Geometry in DIP. */
#define B_TOP 4
#define B_GAP 8
#define B_PAD 16
#define B_ICON 40
#define B_TOP_H 72
#define B_SRC_H 64
#define B_EDIT_H 20
#define B_LOG_HEAD 44 /* "Tanılama kaydı" title row with the copy button */
#define B_BTN_H 32
#define LOG_TAIL_BYTES (32 * 1024)

static const wchar_t *const ABOUT_DESC =
    L"TokenWatch, tarayıcı ve uygulama kimlik bilgisi dosyalarına yetkisiz erişimi izleyen ve haber veren "
    L"yerel bir araçtır. Erişimi engellemez.";
static const wchar_t *const ABOUT_PRIVACY =
    L"Tamamen yerel çalışır: ağ kodu, sunucu ve telemetri yoktur. Kayıtlar yalnızca %ProgramData%\\TokenWatch "
    L"klasöründe tutulur.";

static RECT g_top, g_desc, g_priv, g_src, g_log; /* from layout_about (page client pixels) */
static wchar_t g_ver[64];
static HICON g_app;
static int g_app_dpi;

/* The last LOG_TAIL_BYTES of the UTF-8 log, from the first whole line, with CRLF line ends
   for the edit control. The log stays open for appending in this process: share it. */
static void load_log_tail(HWND edit)
{
    static char raw[LOG_TAIL_BYTES + 1];
    static wchar_t wide[LOG_TAIL_BYTES + 1], text[2 * LOG_TAIL_BYTES + 1];
    wchar_t path[MAX_PATH];
    LARGE_INTEGER size, at;
    HANDLE h;
    DWORD got = 0;
    const char *start = raw;
    int n, i, k = 0;

    text[0] = L'\0';
    if (paths_expand_vars(L"%ProgramData%\\TokenWatch\\" TW_LOG_NAME, path, MAX_PATH) &&
        (h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, 0, NULL)) != INVALID_HANDLE_VALUE) {
        if (GetFileSizeEx(h, &size)) {
            at.QuadPart = size.QuadPart > LOG_TAIL_BYTES ? size.QuadPart - LOG_TAIL_BYTES : 0;
            if (SetFilePointerEx(h, at, NULL, FILE_BEGIN) && ReadFile(h, raw, LOG_TAIL_BYTES, &got, NULL)) {
                raw[got] = '\0';
                if (at.QuadPart > 0 && (start = strchr(raw, '\n')) != NULL)
                    start++; /* cut mid-line */
                else if (at.QuadPart > 0)
                    start = raw + got;
            }
        }
        CloseHandle(h);
    }
    n = got ? MultiByteToWideChar(CP_UTF8, 0, start, (int)(raw + got - start), wide, LOG_TAIL_BYTES) : 0;
    for (i = 0; i < n; i++) {
        if (wide[i] == L'\n' && (i == 0 || wide[i - 1] != L'\r'))
            text[k++] = L'\r';
        text[k++] = wide[i];
    }
    text[k] = L'\0';
    SetWindowTextW(edit, k ? text : L"Henüz kayıt yok.");
    SendMessageW(edit, EM_SETSEL, (WPARAM)k, (LPARAM)k); /* newest at the bottom, in view */
    SendMessageW(edit, EM_SCROLLCARET, 0, 0);
}

void update_about(void)
{
    HWND d = g_child[TAB_ABOUT];

    if (!d)
        return;
    if (!paths_format(g_ver, ARRAYSIZE(g_ver), L"Sürüm %ls", TW_VERSION))
        g_ver[0] = 0;
    /* Selectable and copyable: read-only edits on the source card. */
    SetDlgItemTextW(d, IDC_ABOUT_SOURCE, TW_SOURCE_URL);
    SetDlgItemTextW(d, IDC_ABOUT_LICENSE, L"Lisans: MIT");
    load_log_tail(GetDlgItem(d, IDC_ABOUT_LOG));
    InvalidateRect(d, NULL, FALSE);
}

/* Height of s wrapped at width w in the body font. */
static int text_height(HWND d, const wchar_t *s, int w)
{
    HDC dc = GetDC(d);
    RECT r = { 0, 0, w > 0 ? w : 1, 0 };
    HGDIOBJ of;
    if (!dc)
        return dpx(d, 20);
    of = SelectObject(dc, theme_font(TW_FONT_BODY, GetDpiForWindow(d)));
    DrawTextW(dc, s, -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    SelectObject(dc, of);
    ReleaseDC(d, dc);
    return r.bottom;
}

void layout_about(HWND d)
{
    int w, h, m = dlu_x(d, 6), y = dpx(d, B_TOP), pad = dpx(d, B_PAD), gap = dpx(d, B_GAP), ew, eh = dpx(d, B_EDIT_H);
    if (!page_size(d, &w, &h))
        return;
    SetRect(&g_top, m, y, w - m, y + dpx(d, B_TOP_H));
    y = g_top.bottom + gap;
    SetRect(&g_desc, m, y, w - m, y + text_height(d, ABOUT_DESC, w - 2 * m - 2 * pad) + 2 * dpx(d, 14));
    y = g_desc.bottom + gap;
    SetRect(&g_priv, m, y, w - m, y + text_height(d, ABOUT_PRIVACY, w - 2 * m - 2 * pad) + 2 * dpx(d, 14));
    y = g_priv.bottom + gap;
    SetRect(&g_src, m, y, w - m, y + dpx(d, B_SRC_H));
    /* Title is drawn in the upper half; the URL edit sits in the lower half, the license edit at the right. */
    ew = dpx(d, 110);
    put(d, IDC_ABOUT_SOURCE, g_src.left + pad, g_src.top + dpx(d, B_SRC_H) / 2 + dpx(d, 1), g_src.right - g_src.left - 3 * pad - ew, eh);
    put(d, IDC_ABOUT_LICENSE, g_src.right - pad - ew, (g_src.top + g_src.bottom - eh) / 2, ew, eh);
    /* The diagnostics card takes the rest of the page: title row with the copy button, the
       log text below. */
    y = g_src.bottom + gap;
    SetRect(&g_log, m, y, w - m, h > y + dpx(d, 2 * B_LOG_HEAD) ? h - gap : y + dpx(d, 2 * B_LOG_HEAD));
    {
        int bw = button_width(GetDlgItem(d, IDC_ABOUT_COPY)), bh = dpx(d, B_BTN_H);
        put(d, IDC_ABOUT_COPY, g_log.right - pad / 2 - bw, g_log.top + (dpx(d, B_LOG_HEAD) - bh) / 2, bw, bh);
    }
    put(d, IDC_ABOUT_LOG, g_log.left + pad, g_log.top + dpx(d, B_LOG_HEAD), g_log.right - g_log.left - 2 * pad,
        g_log.bottom - g_log.top - dpx(d, B_LOG_HEAD) - pad / 2);
    InvalidateRect(d, NULL, FALSE);
}

static HICON app_icon(HWND d)
{
    int dpi = (int)GetDpiForWindow(d), size = MulDiv(B_ICON, dpi, 96);
    HICON h;
    if (g_app && g_app_dpi == dpi)
        return g_app;
    h = (HICON)LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON, size, size, LR_DEFAULTCOLOR);
    if (!h)
        return g_app;
    if (g_app)
        DestroyIcon(g_app);
    g_app = h;
    g_app_dpi = dpi;
    return g_app;
}

static void paint_about(HWND d, HDC dc)
{
    const theme_colors *c = theme_get();
    UINT dpi = GetDpiForWindow(d);
    int pad = dpx(d, B_PAD), icon = dpx(d, B_ICON), left;
    RECT rc, t;
    HICON ic;

    GetClientRect(d, &rc);
    theme_paint_begin(dc, &rc);
    theme_fill_round(&rc, 0.0f, c->bg, CLR_INVALID);
    fill_card(d, &g_top);
    fill_card(d, &g_desc);
    fill_card(d, &g_priv);
    fill_card(d, &g_src);
    fill_card(d, &g_log);
    theme_paint_end();

    SetBkMode(dc, TRANSPARENT);
    ic = app_icon(d);
    if (ic)
        DrawIconEx(dc, g_top.left + pad, (g_top.top + g_top.bottom - icon) / 2, ic, icon, icon, 0, NULL, DI_NORMAL);
    left = g_top.left + pad + icon + dpx(d, 14);
    SetRect(&t, left, g_top.top, g_top.right - pad, (g_top.top + g_top.bottom) / 2 + dpx(d, 2));
    draw_text(dc, TW_FONT_SECTION, dpi, c->text, L"TokenWatch", &t, DT_SINGLELINE | DT_BOTTOM | DT_LEFT | DT_END_ELLIPSIS);
    SetRect(&t, left, (g_top.top + g_top.bottom) / 2 + dpx(d, 2), g_top.right - pad, g_top.bottom);
    draw_text(dc, TW_FONT_SMALL, dpi, c->text2, g_ver, &t, DT_SINGLELINE | DT_TOP | DT_LEFT | DT_END_ELLIPSIS);

    t = g_desc;
    InflateRect(&t, -pad, -dpx(d, 14));
    draw_text(dc, TW_FONT_BODY, dpi, c->text, ABOUT_DESC, &t, DT_WORDBREAK);
    t = g_priv;
    InflateRect(&t, -pad, -dpx(d, 14));
    draw_text(dc, TW_FONT_BODY, dpi, c->text, ABOUT_PRIVACY, &t, DT_WORDBREAK);

    SetRect(&t, g_src.left + pad, g_src.top, g_src.right - pad, g_src.top + dpx(d, B_SRC_H) / 2 + dpx(d, 2));
    draw_text(dc, TW_FONT_BODY, dpi, c->text, L"Kaynak kod", &t, DT_SINGLELINE | DT_BOTTOM | DT_LEFT | DT_END_ELLIPSIS);

    SetRect(&t, g_log.left + pad, g_log.top, g_log.right - pad, g_log.top + dpx(d, B_LOG_HEAD));
    draw_text(dc, TW_FONT_BODY, dpi, c->text, L"Tanılama kaydı (hata bildirirken kopyalayın)", &t,
              DT_SINGLELINE | DT_VCENTER | DT_LEFT | DT_END_ELLIPSIS);
}

INT_PTR CALLBACK about_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_SIZE:
        layout_about(dlg);
        return TRUE;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(dlg, &ps);
        if (dc) {
            paint_about(dlg, dc);
            EndPaint(dlg, &ps);
        }
        return TRUE;
    }
    case WM_CTLCOLORSTATIC: /* the read-only edits sit on a card; the URL and log in the secondary color */
        if ((HWND)lp == GetDlgItem(dlg, IDC_ABOUT_SOURCE) || (HWND)lp == GetDlgItem(dlg, IDC_ABOUT_LICENSE) ||
            (HWND)lp == GetDlgItem(dlg, IDC_ABOUT_LOG)) {
            SetTextColor((HDC)wp, (HWND)lp == GetDlgItem(dlg, IDC_ABOUT_LICENSE) ? theme_get()->text
                                                                                   : theme_get()->text2);
            SetBkColor((HDC)wp, theme_get()->card);
            return (INT_PTR)card_brush();
        }
        break;
    case WM_DRAWITEM:
        if (((const DRAWITEMSTRUCT *)lp)->CtlID == IDC_ABOUT_COPY) {
            draw_button((const DRAWITEMSTRUCT *)lp, FALSE);
            return TRUE;
        }
        break;
    case WM_COMMAND:
        if (LOWORD(wp) == IDC_ABOUT_COPY) {
            HWND log = GetDlgItem(dlg, IDC_ABOUT_LOG);
            load_log_tail(log); /* the newest lines, not those of when the page opened */
            SendMessageW(log, EM_SETSEL, 0, -1);
            SendMessageW(log, WM_COPY, 0, 0);
            return TRUE;
        }
        break;
    case WM_DESTROY:
        if (g_app)
            DestroyIcon(g_app);
        g_app = NULL;
        g_app_dpi = 0;
        break;
    }
    return child_proc(dlg, msg, wp, lp);
}
