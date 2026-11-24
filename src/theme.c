#include "theme.h"

#include "d2d.h"
#include <dwmapi.h>
#include <uxtheme.h>

/* ---------- colors ---------- */

void theme_colors_for(BOOL dark, BOOL high_contrast, theme_colors *out)
{
    if (high_contrast) {
        out->bg = GetSysColor(COLOR_WINDOW);
        out->card = GetSysColor(COLOR_WINDOW);
        out->border = GetSysColor(COLOR_WINDOWTEXT);
        out->text = GetSysColor(COLOR_WINDOWTEXT);
        out->text2 = GetSysColor(COLOR_GRAYTEXT);
        out->sel = GetSysColor(COLOR_HIGHLIGHT);
        out->accent = GetSysColor(COLOR_HOTLIGHT);
        out->high = GetSysColor(COLOR_WINDOWTEXT);
        out->high_bg = GetSysColor(COLOR_WINDOW);
        out->toggle_off = GetSysColor(COLOR_GRAYTEXT);
        out->dark = FALSE; /* no custom dark theme in high contrast */
        out->high_contrast = TRUE;
        return;
    }
    if (dark) {
        out->bg = RGB(0x20, 0x20, 0x20);
        out->card = RGB(0x2B, 0x2B, 0x2B);
        out->border = RGB(0x1D, 0x1D, 0x1D);
        out->text = RGB(0xFF, 0xFF, 0xFF);
        out->text2 = RGB(0xC5, 0xC5, 0xC5);
        out->sel = RGB(0x2D, 0x2D, 0x2D);
        out->accent = RGB(0x4C, 0xC2, 0xFF);
        out->high = RGB(0xFF, 0x99, 0xA4);
        out->high_bg = RGB(0x44, 0x27, 0x26);
        out->toggle_off = RGB(0x9A, 0x9A, 0x9A);
    } else {
        out->bg = RGB(0xF3, 0xF3, 0xF3);
        out->card = RGB(0xFB, 0xFB, 0xFB);
        out->border = RGB(0xE5, 0xE5, 0xE5);
        out->text = RGB(0x1A, 0x1A, 0x1A);
        out->text2 = RGB(0x5F, 0x5F, 0x5F);
        out->sel = RGB(0xEA, 0xEA, 0xEA);
        out->accent = RGB(0x00, 0x67, 0xC0);
        out->high = RGB(0xC4, 0x2B, 0x1C);
        out->high_bg = RGB(0xFD, 0xE7, 0xE9);
        out->toggle_off = RGB(0x8A, 0x8A, 0x8A);
    }
    out->dark = dark ? TRUE : FALSE;
    out->high_contrast = FALSE;
}

BOOL theme_dark_controls_supported(DWORD build)
{
    return build >= 18362;
}

/* ---------- system state ---------- */

static theme_colors g_colors;
static BOOL g_have_colors;
static BOOL g_taskbar_dark;
/* Consecutive frames whose Direct2D target was lost. At TW_D2D_MAX_LOST the shapes use GDI
   until the next theme_refresh, so a GPU that stays removed cannot repaint forever. */
#define TW_D2D_MAX_LOST 3
static int g_d2d_lost;

static DWORD windows_build(void)
{
    static DWORD build;
    static BOOL done;
    if (!done) {
        typedef LONG(WINAPI * rtl_get_version_fn)(RTL_OSVERSIONINFOW *);
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        rtl_get_version_fn fn =
            ntdll ? (rtl_get_version_fn)(void (*)(void))GetProcAddress(ntdll, "RtlGetVersion") : NULL;
        RTL_OSVERSIONINFOW vi;
        ZeroMemory(&vi, sizeof(vi));
        vi.dwOSVersionInfoSize = sizeof(vi);
        if (fn && fn(&vi) == 0)
            build = vi.dwBuildNumber;
        done = TRUE;
    }
    return build;
}

/* Undocumented uxtheme exports, by ordinal; only from build 18362 on. */
typedef int(WINAPI *set_preferred_app_mode_fn)(int mode); /* 0 Default 1 AllowDark 2 ForceDark 3 ForceLight */
typedef BOOL(WINAPI *allow_dark_for_window_fn)(HWND hwnd, BOOL allow);
typedef void(WINAPI *flush_menu_themes_fn)(void);

static FARPROC uxtheme_ordinal(WORD ordinal)
{
    HMODULE ux;
    if (!theme_dark_controls_supported(windows_build()))
        return NULL;
    ux = GetModuleHandleW(L"uxtheme.dll");
    if (!ux)
        ux = LoadLibraryExW(L"uxtheme.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    return ux ? GetProcAddress(ux, MAKEINTRESOURCEA(ordinal)) : NULL;
}

static BOOL dark_controls(void)
{
    const theme_colors *c = theme_get();
    return c->dark && !c->high_contrast && theme_dark_controls_supported(windows_build());
}

/* Missing value means light. */
static BOOL reg_light(const wchar_t *name)
{
    DWORD v = 1, cb = sizeof(v);
    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                     name, RRF_RT_REG_DWORD, NULL, &v, &cb) != ERROR_SUCCESS)
        return TRUE;
    return v != 0;
}

void theme_refresh(void)
{
    HIGHCONTRASTW hc;
    BOOL high = FALSE;
    set_preferred_app_mode_fn set_mode;
    flush_menu_themes_fn flush;

    ZeroMemory(&hc, sizeof(hc));
    hc.cbSize = sizeof(hc);
    if (SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0))
        high = (hc.dwFlags & HCF_HIGHCONTRASTON) != 0;
    theme_colors_for(!reg_light(L"AppsUseLightTheme"), high, &g_colors);
    g_taskbar_dark = !reg_light(L"SystemUsesLightTheme");
    g_have_colors = TRUE;
    g_d2d_lost = 0; /* try Direct2D again */

    set_mode = (set_preferred_app_mode_fn)uxtheme_ordinal(135);
    flush = (flush_menu_themes_fn)uxtheme_ordinal(136);
    if (set_mode)
        set_mode(g_colors.dark ? 2 : 3);
    if (flush)
        flush();
}

const theme_colors *theme_get(void)
{
    if (!g_have_colors)
        theme_refresh();
    return &g_colors;
}

BOOL theme_taskbar_dark(void)
{
    if (!g_have_colors)
        theme_refresh();
    return g_taskbar_dark;
}

/* ---------- window and controls ---------- */

/* Defined locally so older SDK headers also build. */
#define TW_DWMWA_USE_IMMERSIVE_DARK_MODE 20
#define TW_DWMWA_WINDOW_CORNER_PREFERENCE 33
#define TW_DWMWA_SYSTEMBACKDROP_TYPE 38

void theme_apply_window(HWND top)
{
    const theme_colors *c = theme_get();
    BOOL dark = c->dark && !c->high_contrast;
    int backdrop = c->high_contrast ? 1 /* none */ : 2 /* Mica */;
    int corner = 2; /* round */
    allow_dark_for_window_fn allow = (allow_dark_for_window_fn)uxtheme_ordinal(133);

    if (allow)
        allow(top, dark);
    /* Failures (Windows 10, older builds) are ignored. */
    DwmSetWindowAttribute(top, TW_DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof(dark));
    DwmSetWindowAttribute(top, TW_DWMWA_SYSTEMBACKDROP_TYPE, &backdrop, sizeof(backdrop));
    DwmSetWindowAttribute(top, TW_DWMWA_WINDOW_CORNER_PREFERENCE, &corner, sizeof(corner));
}

void theme_apply_control(HWND ctl)
{
    wchar_t cls[32];
    BOOL dark = dark_controls();
    allow_dark_for_window_fn allow = (allow_dark_for_window_fn)uxtheme_ordinal(133);

    if (allow)
        allow(ctl, dark);
    if (!dark) {
        SetWindowTheme(ctl, L"Explorer", NULL);
        return;
    }
    if (!GetClassNameW(ctl, cls, ARRAYSIZE(cls)))
        cls[0] = 0;
    if (CompareStringOrdinal(cls, -1, L"ComboBox", -1, TRUE) == CSTR_EQUAL)
        SetWindowTheme(ctl, L"DarkMode_CFD", NULL);
    else if (CompareStringOrdinal(cls, -1, L"SysHeader32", -1, TRUE) == CSTR_EQUAL)
        SetWindowTheme(ctl, L"DarkMode_ItemsView", NULL); /* dark header with light text */
    else
        SetWindowTheme(ctl, L"DarkMode_Explorer", NULL);
}

/* ---------- fonts ---------- */

#define TW_FONT_DPIS 8

typedef struct {
    UINT dpi;
    HFONT font;
} font_slot;

static font_slot g_fonts[TW_FONT_COUNT][TW_FONT_DPIS];

static int CALLBACK font_found(const LOGFONTW *lf, const TEXTMETRICW *tm, DWORD type, LPARAM lp)
{
    (void)lf;
    (void)tm;
    (void)type;
    *(BOOL *)lp = TRUE;
    return 0;
}

static BOOL family_exists(const wchar_t *face)
{
    LOGFONTW lf;
    BOOL found = FALSE;
    HDC dc = GetDC(NULL);
    if (!dc)
        return FALSE;
    ZeroMemory(&lf, sizeof(lf));
    lf.lfCharSet = DEFAULT_CHARSET;
    lstrcpynW(lf.lfFaceName, face, LF_FACESIZE);
    EnumFontFamiliesExW(dc, &lf, font_found, (LPARAM)&found, 0);
    ReleaseDC(NULL, dc);
    return found;
}

/* First installed family of faces[0..n-1]; else Segoe UI. Names longer than 31 characters
   are matched as GDI lists them: truncated to LF_FACESIZE - 1 (family_exists truncates too). */
static const wchar_t *pick_face(const wchar_t *const *faces, int n)
{
    int i;
    for (i = 0; i < n; i++)
        if (family_exists(faces[i]))
            return faces[i];
    return L"Segoe UI";
}

static HFONT create_font(int role, UINT dpi)
{
    /* Semibold: the real semibold family first, then the regular family at weight 600. */
    static const wchar_t *const text[] = { L"Segoe UI Variable Text" };
    static const wchar_t *const title[] = { L"Segoe UI Variable Display Semibold", L"Segoe UI Variable Display",
                                            L"Segoe UI Semibold" };
    static const wchar_t *const section[] = { L"Segoe UI Variable Text Semibold", L"Segoe UI Variable Text",
                                              L"Segoe UI Semibold" };
    static const wchar_t *const icon[] = { L"Segoe Fluent Icons", L"Segoe MDL2 Assets" };
    LOGFONTW lf;
    const wchar_t *face;
    int px, weight = FW_NORMAL;
    switch (role) {
    case TW_FONT_BODY:
        face = pick_face(text, ARRAYSIZE(text));
        px = 14;
        break;
    case TW_FONT_SMALL:
        face = pick_face(text, ARRAYSIZE(text));
        px = 12;
        break;
    case TW_FONT_TITLE:
        face = pick_face(title, ARRAYSIZE(title));
        px = 28;
        weight = FW_SEMIBOLD;
        break;
    case TW_FONT_SECTION:
        face = pick_face(section, ARRAYSIZE(section));
        px = 14;
        weight = FW_SEMIBOLD;
        break;
    case TW_FONT_HERO:
        face = pick_face(section, ARRAYSIZE(section));
        px = 16;
        weight = FW_SEMIBOLD;
        break;
    case TW_FONT_ICON:
        face = pick_face(icon, ARRAYSIZE(icon));
        px = 16;
        break;
    default:
        return NULL;
    }
    ZeroMemory(&lf, sizeof(lf));
    lf.lfHeight = -MulDiv(px, (int)dpi, 96);
    lf.lfWeight = weight; /* the semibold families are registered at 600 too: no synthesis */
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    lf.lfPitchAndFamily = DEFAULT_PITCH | FF_DONTCARE;
    lstrcpynW(lf.lfFaceName, face, LF_FACESIZE);
    return CreateFontIndirectW(&lf);
}

HFONT theme_font(int role, UINT dpi)
{
    font_slot *slots;
    int i;
    if (role < 0 || role >= TW_FONT_COUNT)
        return NULL;
    if (dpi == 0)
        dpi = 96;
    slots = g_fonts[role];
    for (i = 0; i < TW_FONT_DPIS; i++) {
        if (slots[i].font && slots[i].dpi == dpi)
            return slots[i].font;
    }
    for (i = 0; i < TW_FONT_DPIS; i++) {
        if (!slots[i].font) {
            slots[i].font = create_font(role, dpi);
            slots[i].dpi = dpi;
            return slots[i].font;
        }
    }
    /* More than TW_FONT_DPIS distinct DPIs per role: create uncached would leak, so the
       last slot is replaced. Callers select fonts only for the duration of one paint. */
    DeleteObject(slots[TW_FONT_DPIS - 1].font);
    slots[TW_FONT_DPIS - 1].font = create_font(role, dpi);
    slots[TW_FONT_DPIS - 1].dpi = dpi;
    return slots[TW_FONT_DPIS - 1].font;
}

void theme_fonts_reset(void)
{
    int r, i;
    for (r = 0; r < TW_FONT_COUNT; r++) {
        for (i = 0; i < TW_FONT_DPIS; i++) {
            if (g_fonts[r][i].font)
                DeleteObject(g_fonts[r][i].font);
            g_fonts[r][i].font = NULL;
            g_fonts[r][i].dpi = 0;
        }
    }
}

/* ---------- painting: Direct2D (d2d.cpp) or GDI ---------- */

enum { PAINT_NONE, PAINT_D2D, PAINT_GDI };
static int g_mode;
static HDC g_dc;
static HWND g_paint_wnd; /* window of the painted DC (NULL for a memory DC) */

BOOL theme_paint_begin(HDC dc, const RECT *rc)
{
    g_dc = dc;
    g_paint_wnd = WindowFromDC(dc);
    g_mode = PAINT_GDI;
    if (g_d2d_lost < TW_D2D_MAX_LOST) {
        if (tw_d2d_begin(dc, rc))
            g_mode = PAINT_D2D;
        else
            g_d2d_lost++; /* a target that cannot be created counts like a lost frame */
    }
    return g_mode == PAINT_D2D;
}

void theme_paint_end(void)
{
    /* A lost target is recreated on the next begin; this frame's shapes are lost, so the
       window is painted again (with GDI once the limit is reached). */
    if (g_mode == PAINT_D2D) {
        if (!tw_d2d_end()) {
            g_d2d_lost = 0;
        } else {
            g_d2d_lost++;
            if (g_paint_wnd)
                InvalidateRect(g_paint_wnd, NULL, FALSE);
        }
    }
    g_mode = PAINT_NONE;
    g_dc = NULL;
    g_paint_wnd = NULL;
}

void theme_paint_retry(void)
{
    g_d2d_lost = 0;
}

void theme_shutdown(void)
{
    tw_d2d_shutdown();
    g_mode = PAINT_NONE;
    g_dc = NULL;
    theme_fonts_reset();
}

/* Rounded rectangle in DC pixel coordinates; border is a 1 px line inside the edge. */
static void prim_round(float l, float t, float r, float b, float radius, COLORREF fill, COLORREF border)
{
    if (g_mode == PAINT_D2D) {
        tw_d2d_round(l, t, r, b, radius, fill, border);
    } else if (g_mode == PAINT_GDI) {
        HBRUSH br = fill != CLR_INVALID ? CreateSolidBrush(fill) : NULL;
        HPEN pen = border != CLR_INVALID ? CreatePen(PS_SOLID, 1, border) : NULL;
        HGDIOBJ ob = SelectObject(g_dc, br ? (HGDIOBJ)br : GetStockObject(NULL_BRUSH));
        HGDIOBJ op = SelectObject(g_dc, pen ? (HGDIOBJ)pen : GetStockObject(NULL_PEN));
        int d = (int)(radius * 2.0f + 0.5f), extra = pen ? 0 : 1; /* NULL_PEN draws one pixel smaller */
        RoundRect(g_dc, (int)l, (int)t, (int)r + extra, (int)b + extra, d, d);
        SelectObject(g_dc, ob);
        SelectObject(g_dc, op);
        if (br)
            DeleteObject(br);
        if (pen)
            DeleteObject(pen);
    }
}

static void prim_ellipse(float cx, float cy, float rad, COLORREF fill)
{
    if (g_mode == PAINT_D2D)
        tw_d2d_ellipse(cx, cy, rad, fill);
    else
        prim_round(cx - rad, cy - rad, cx + rad, cy + rad, rad, fill, CLR_INVALID);
}

/* xy = x0, y0, x1, y1, x2, y2 */
static void prim_triangle(const float xy[6], COLORREF fill)
{
    if (g_mode == PAINT_D2D) {
        tw_d2d_triangle(xy, fill);
    } else if (g_mode == PAINT_GDI) {
        POINT gp[3];
        HBRUSH br = CreateSolidBrush(fill);
        HGDIOBJ ob = SelectObject(g_dc, br), op = SelectObject(g_dc, GetStockObject(NULL_PEN));
        int i;
        for (i = 0; i < 3; i++) {
            gp[i].x = (LONG)(xy[2 * i] + 0.5f);
            gp[i].y = (LONG)(xy[2 * i + 1] + 0.5f);
        }
        Polygon(g_dc, gp, 3);
        SelectObject(g_dc, ob);
        SelectObject(g_dc, op);
        DeleteObject(br);
    }
}

/* ---------- shapes ---------- */

void theme_fill_round(const RECT *r, float radius, COLORREF fill, COLORREF border)
{
    prim_round((float)r->left, (float)r->top, (float)r->right, (float)r->bottom, radius, fill, border);
}

/* Windows 11 toggle: pill track, round thumb (larger when on). */
void theme_draw_toggle(const RECT *r, BOOL on, BOOL enabled)
{
    const theme_colors *c = theme_get();
    float l = (float)r->left, t = (float)r->top, rt = (float)r->right, b = (float)r->bottom;
    float h = b - t, cy = (t + b) / 2.0f;
    if (on) {
        COLORREF track = enabled ? c->accent : c->toggle_off;
        COLORREF thumb = c->high_contrast ? GetSysColor(COLOR_HIGHLIGHTTEXT)
                                          : (c->dark ? RGB(0x00, 0x00, 0x00) : RGB(0xFF, 0xFF, 0xFF));
        prim_round(l, t, rt, b, h / 2.0f, track, CLR_INVALID);
        prim_ellipse(rt - h / 2.0f, cy, h * 0.35f, thumb);
    } else {
        prim_round(l, t, rt, b, h / 2.0f, c->card, c->toggle_off);
        prim_ellipse(l + h / 2.0f, cy, h * 0.3f, c->toggle_off);
    }
}

/* Alert badge: circle + white "!"; restricted (#FFB900): triangle + dark "!". */
void theme_draw_badge(const RECT *r, COLORREF fill)
{
    float l = (float)r->left, t = (float)r->top, rt = (float)r->right, b = (float)r->bottom;
    float w = rt - l, h = b - t, cx = (l + rt) / 2.0f;
    float bar = w * 0.12f, top, mid;
    COLORREF mark;
    if (fill == RGB(0xFF, 0xB9, 0x00)) {
        float xy[6];
        xy[0] = cx;
        xy[1] = t + 1.0f;
        xy[2] = rt - 1.0f;
        xy[3] = b - 1.0f;
        xy[4] = l + 1.0f;
        xy[5] = b - 1.0f;
        prim_triangle(xy, fill);
        mark = RGB(0x1A, 0x1A, 0x1A);
        top = t + h * 0.36f;
        mid = t + h * 0.68f;
    } else {
        prim_ellipse(cx, (t + b) / 2.0f, (w < h ? w : h) / 2.0f, fill);
        mark = RGB(0xFF, 0xFF, 0xFF);
        top = t + h * 0.22f;
        mid = t + h * 0.6f;
    }
    prim_round(cx - bar / 2.0f, top, cx + bar / 2.0f, mid, bar / 2.0f, mark, CLR_INVALID);
    prim_ellipse(cx, mid + bar * 1.4f, bar * 0.6f, mark);
}

void theme_draw_row_focus(HDC dc, const RECT *r)
{
    const theme_colors *c = theme_get();
    HPEN pen = CreatePen(PS_INSIDEFRAME, 1, c->high_contrast ? GetSysColor(COLOR_HIGHLIGHTTEXT) : c->accent);
    HGDIOBJ op, ob;
    if (!pen)
        return;
    op = SelectObject(dc, pen);
    ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
    RoundRect(dc, r->left, r->top, r->right, r->bottom, 6, 6);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(pen);
}

void theme_draw_focus(HDC dc, const RECT *r)
{
    HPEN pen = CreatePen(PS_INSIDEFRAME, 2, theme_get()->accent);
    HGDIOBJ op, ob;
    if (!pen)
        return;
    op = SelectObject(dc, pen);
    ob = SelectObject(dc, GetStockObject(NULL_BRUSH));
    RoundRect(dc, r->left, r->top, r->right, r->bottom, 8, 8);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(pen);
}
