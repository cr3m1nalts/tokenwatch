#include "theme.h"

#include <d2d1.h>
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
    if (GetClassNameW(ctl, cls, ARRAYSIZE(cls)) && CompareStringOrdinal(cls, -1, L"ComboBox", -1, TRUE) == CSTR_EQUAL)
        SetWindowTheme(ctl, L"DarkMode_CFD", NULL);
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

/* First installed family of a, b; else Segoe UI. */
static const wchar_t *pick_face(const wchar_t *a, const wchar_t *b)
{
    if (family_exists(a))
        return a;
    if (b && family_exists(b))
        return b;
    return L"Segoe UI";
}

static HFONT create_font(int role, UINT dpi)
{
    const wchar_t *face;
    int px, weight = FW_NORMAL;
    switch (role) {
    case TW_FONT_BODY:
        face = pick_face(L"Segoe UI Variable Text", NULL);
        px = 14;
        break;
    case TW_FONT_SMALL:
        face = pick_face(L"Segoe UI Variable Text", NULL);
        px = 12;
        break;
    case TW_FONT_TITLE:
        face = pick_face(L"Segoe UI Variable Display", NULL);
        px = 28;
        weight = FW_SEMIBOLD;
        break;
    case TW_FONT_SECTION:
        face = pick_face(L"Segoe UI Variable Text", NULL);
        px = 14;
        weight = FW_SEMIBOLD;
        break;
    case TW_FONT_ICON:
        face = pick_face(L"Segoe Fluent Icons", L"Segoe MDL2 Assets");
        px = 16;
        break;
    default:
        return NULL;
    }
    return CreateFontW(-MulDiv(px, (int)dpi, 96), 0, 0, 0, weight, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                       OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
                       face);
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

/* ---------- Direct2D through vtable slots ----------
   The SDK's d2d1.h declares the D2D interfaces for C++ only; in C it gives opaque types.
   Methods are therefore called by vtable slot, in the declaration order of d2d1.h
   (IUnknown 0-2, ID2D1Resource::GetFactory 3, ...). Only methods returning HRESULT,
   void or scalars are used (struct returns differ between the C and C++ ABIs). */

typedef void(STDMETHODCALLTYPE *vfn)(void);
#define VT(obj, slot) ((*(vfn **)(obj))[slot])

/* IUnknown */
#define SLOT_RELEASE 2
/* ID2D1Factory : IUnknown */
#define SLOT_FACTORY_CREATE_PATH_GEOMETRY 10
#define SLOT_FACTORY_CREATE_DC_RENDER_TARGET 16
/* ID2D1RenderTarget : ID2D1Resource */
#define SLOT_RT_CREATE_SOLID_COLOR_BRUSH 8
#define SLOT_RT_DRAW_ROUNDED_RECTANGLE 18
#define SLOT_RT_FILL_ROUNDED_RECTANGLE 19
#define SLOT_RT_FILL_ELLIPSE 21
#define SLOT_RT_FILL_GEOMETRY 23
#define SLOT_RT_SET_ANTIALIAS_MODE 32
#define SLOT_RT_BEGIN_DRAW 48
#define SLOT_RT_END_DRAW 49
/* ID2D1DCRenderTarget : ID2D1RenderTarget */
#define SLOT_DCRT_BIND_DC 57
/* ID2D1PathGeometry : ID2D1Geometry : ID2D1Resource */
#define SLOT_PATH_OPEN 17
/* ID2D1GeometrySink : ID2D1SimplifiedGeometrySink : IUnknown */
#define SLOT_SINK_BEGIN_FIGURE 5
#define SLOT_SINK_END_FIGURE 8
#define SLOT_SINK_CLOSE 9
#define SLOT_SINK_ADD_LINE 10

typedef ULONG(STDMETHODCALLTYPE *release_fn)(void *);
typedef HRESULT(STDMETHODCALLTYPE *create_path_geometry_fn)(void *, void **);
typedef HRESULT(STDMETHODCALLTYPE *create_dc_rt_fn)(void *, const D2D1_RENDER_TARGET_PROPERTIES *, void **);
typedef HRESULT(STDMETHODCALLTYPE *create_brush_fn)(void *, const D2D1_COLOR_F *, const D2D1_BRUSH_PROPERTIES *,
                                                    void **);
typedef void(STDMETHODCALLTYPE *draw_rrect_fn)(void *, const D2D1_ROUNDED_RECT *, void *, FLOAT, void *);
typedef void(STDMETHODCALLTYPE *fill_rrect_fn)(void *, const D2D1_ROUNDED_RECT *, void *);
typedef void(STDMETHODCALLTYPE *fill_ellipse_fn)(void *, const D2D1_ELLIPSE *, void *);
typedef void(STDMETHODCALLTYPE *fill_geometry_fn)(void *, void *, void *, void *);
typedef void(STDMETHODCALLTYPE *set_aa_fn)(void *, D2D1_ANTIALIAS_MODE);
typedef void(STDMETHODCALLTYPE *begin_draw_fn)(void *);
typedef HRESULT(STDMETHODCALLTYPE *end_draw_fn)(void *, D2D1_TAG *, D2D1_TAG *);
typedef HRESULT(STDMETHODCALLTYPE *bind_dc_fn)(void *, HDC, const RECT *);
typedef HRESULT(STDMETHODCALLTYPE *path_open_fn)(void *, void **);
typedef void(STDMETHODCALLTYPE *sink_begin_fn)(void *, D2D1_POINT_2F, D2D1_FIGURE_BEGIN);
typedef void(STDMETHODCALLTYPE *sink_end_fn)(void *, D2D1_FIGURE_END);
typedef HRESULT(STDMETHODCALLTYPE *sink_close_fn)(void *);
typedef void(STDMETHODCALLTYPE *sink_line_fn)(void *, D2D1_POINT_2F);

static const GUID TW_IID_ID2D1Factory = { 0x06152247, 0x6f50, 0x465a,
                                          { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };

static void com_release(void **p)
{
    if (*p) {
        ((release_fn)VT(*p, SLOT_RELEASE))(*p);
        *p = NULL;
    }
}

static void *g_factory;   /* ID2D1Factory */
static void *g_target;    /* ID2D1DCRenderTarget */
static BOOL g_d2d_failed; /* D2D1CreateFactory failed once: GDI from then on */

enum { PAINT_NONE, PAINT_D2D, PAINT_GDI };
static int g_mode;
static HDC g_dc;
static POINT g_origin;

static BOOL ensure_target(void)
{
    D2D1_RENDER_TARGET_PROPERTIES p;
    if (g_target)
        return TRUE;
    if (g_d2d_failed)
        return FALSE;
    if (!g_factory &&
        FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &TW_IID_ID2D1Factory, NULL, &g_factory))) {
        g_factory = NULL;
        g_d2d_failed = TRUE;
        return FALSE;
    }
    ZeroMemory(&p, sizeof(p));
    p.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    p.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    p.pixelFormat.alphaMode = D2D1_ALPHA_MODE_IGNORE;
    p.dpiX = 96.0f; /* one DIP = one pixel; callers pass pixel coordinates */
    p.dpiY = 96.0f;
    p.usage = D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE;
    p.minLevel = D2D1_FEATURE_LEVEL_DEFAULT;
    if (FAILED(((create_dc_rt_fn)VT(g_factory, SLOT_FACTORY_CREATE_DC_RENDER_TARGET))(g_factory, &p, &g_target))) {
        g_target = NULL;
        return FALSE;
    }
    ((set_aa_fn)VT(g_target, SLOT_RT_SET_ANTIALIAS_MODE))(g_target, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    return TRUE;
}

BOOL theme_paint_begin(HDC dc, const RECT *rc)
{
    g_dc = dc;
    g_origin.x = rc->left;
    g_origin.y = rc->top;
    g_mode = PAINT_GDI;
    if (!ensure_target())
        return FALSE;
    if (FAILED(((bind_dc_fn)VT(g_target, SLOT_DCRT_BIND_DC))(g_target, dc, rc)))
        return FALSE;
    ((begin_draw_fn)VT(g_target, SLOT_RT_BEGIN_DRAW))(g_target);
    g_mode = PAINT_D2D;
    return TRUE;
}

void theme_paint_end(void)
{
    if (g_mode == PAINT_D2D) {
        HRESULT hr = ((end_draw_fn)VT(g_target, SLOT_RT_END_DRAW))(g_target, NULL, NULL);
        if (FAILED(hr)) /* D2DERR_RECREATE_TARGET and the rest: a new target next paint */
            com_release(&g_target);
    }
    g_mode = PAINT_NONE;
    g_dc = NULL;
}

void theme_shutdown(void)
{
    com_release(&g_target);
    com_release(&g_factory);
    g_mode = PAINT_NONE;
    g_dc = NULL;
    theme_fonts_reset();
}

/* ---------- primitives (Direct2D or GDI) ---------- */

static D2D1_COLOR_F d2d_color(COLORREF c)
{
    D2D1_COLOR_F f;
    f.r = GetRValue(c) / 255.0f;
    f.g = GetGValue(c) / 255.0f;
    f.b = GetBValue(c) / 255.0f;
    f.a = 1.0f;
    return f;
}

static void *d2d_brush(COLORREF c)
{
    void *brush = NULL;
    D2D1_COLOR_F f = d2d_color(c);
    if (FAILED(((create_brush_fn)VT(g_target, SLOT_RT_CREATE_SOLID_COLOR_BRUSH))(g_target, &f, NULL, &brush)))
        return NULL;
    return brush;
}

/* Rounded rectangle in DC pixel coordinates; border is a 1 px line inside the edge. */
static void prim_round(float l, float t, float r, float b, float radius, COLORREF fill, COLORREF border)
{
    if (g_mode == PAINT_D2D) {
        D2D1_ROUNDED_RECT rr;
        void *brush;
        rr.rect.left = l - (float)g_origin.x;
        rr.rect.top = t - (float)g_origin.y;
        rr.rect.right = r - (float)g_origin.x;
        rr.rect.bottom = b - (float)g_origin.y;
        rr.radiusX = rr.radiusY = radius;
        if (fill != CLR_INVALID && (brush = d2d_brush(fill)) != NULL) {
            ((fill_rrect_fn)VT(g_target, SLOT_RT_FILL_ROUNDED_RECTANGLE))(g_target, &rr, brush);
            com_release(&brush);
        }
        if (border != CLR_INVALID && (brush = d2d_brush(border)) != NULL) {
            rr.rect.left += 0.5f;
            rr.rect.top += 0.5f;
            rr.rect.right -= 0.5f;
            rr.rect.bottom -= 0.5f;
            rr.radiusX = rr.radiusY = radius > 0.5f ? radius - 0.5f : 0.0f;
            ((draw_rrect_fn)VT(g_target, SLOT_RT_DRAW_ROUNDED_RECTANGLE))(g_target, &rr, brush, 1.0f, NULL);
            com_release(&brush);
        }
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
    if (g_mode == PAINT_D2D) {
        D2D1_ELLIPSE e;
        void *brush = d2d_brush(fill);
        if (!brush)
            return;
        e.point.x = cx - (float)g_origin.x;
        e.point.y = cy - (float)g_origin.y;
        e.radiusX = e.radiusY = rad;
        ((fill_ellipse_fn)VT(g_target, SLOT_RT_FILL_ELLIPSE))(g_target, &e, brush);
        com_release(&brush);
    } else {
        prim_round(cx - rad, cy - rad, cx + rad, cy + rad, rad, fill, CLR_INVALID);
    }
}

static void prim_triangle(const D2D1_POINT_2F pts[3], COLORREF fill)
{
    if (g_mode == PAINT_D2D) {
        void *path = NULL, *sink = NULL, *brush = NULL;
        D2D1_POINT_2F p;
        int i;
        if (FAILED(((create_path_geometry_fn)VT(g_factory, SLOT_FACTORY_CREATE_PATH_GEOMETRY))(g_factory, &path)))
            return;
        if (SUCCEEDED(((path_open_fn)VT(path, SLOT_PATH_OPEN))(path, &sink))) {
            p.x = pts[0].x - (float)g_origin.x;
            p.y = pts[0].y - (float)g_origin.y;
            ((sink_begin_fn)VT(sink, SLOT_SINK_BEGIN_FIGURE))(sink, p, D2D1_FIGURE_BEGIN_FILLED);
            for (i = 1; i < 3; i++) {
                p.x = pts[i].x - (float)g_origin.x;
                p.y = pts[i].y - (float)g_origin.y;
                ((sink_line_fn)VT(sink, SLOT_SINK_ADD_LINE))(sink, p);
            }
            ((sink_end_fn)VT(sink, SLOT_SINK_END_FIGURE))(sink, D2D1_FIGURE_END_CLOSED);
            if (SUCCEEDED(((sink_close_fn)VT(sink, SLOT_SINK_CLOSE))(sink)) && (brush = d2d_brush(fill)) != NULL)
                ((fill_geometry_fn)VT(g_target, SLOT_RT_FILL_GEOMETRY))(g_target, path, brush, NULL);
            com_release(&brush);
            com_release(&sink);
        }
        com_release(&path);
    } else if (g_mode == PAINT_GDI) {
        POINT gp[3];
        HBRUSH br = CreateSolidBrush(fill);
        HGDIOBJ ob = SelectObject(g_dc, br), op = SelectObject(g_dc, GetStockObject(NULL_PEN));
        int i;
        for (i = 0; i < 3; i++) {
            gp[i].x = (LONG)(pts[i].x + 0.5f);
            gp[i].y = (LONG)(pts[i].y + 0.5f);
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
        D2D1_POINT_2F pts[3];
        pts[0].x = cx;
        pts[0].y = t + 1.0f;
        pts[1].x = rt - 1.0f;
        pts[1].y = b - 1.0f;
        pts[2].x = l + 1.0f;
        pts[2].y = b - 1.0f;
        prim_triangle(pts, fill);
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
