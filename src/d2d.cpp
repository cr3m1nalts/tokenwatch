// Direct2D through its C++ interfaces. COM only: no exceptions, STL, new/delete or RTTI.

#include "d2d.h"

#include <d2d1.h>

static ID2D1Factory *g_factory;
static ID2D1DCRenderTarget *g_target;
static bool g_failed;  // D2D1CreateFactory failed once: callers use GDI from then on
static bool g_drawing; // between a successful begin and end
static float g_ox, g_oy;

template <class T> static void release(T **p)
{
    if (*p) {
        (*p)->Release();
        *p = nullptr;
    }
}

static D2D1_COLOR_F color(COLORREF c)
{
    return D2D1::ColorF(GetRValue(c) / 255.0f, GetGValue(c) / 255.0f, GetBValue(c) / 255.0f, 1.0f);
}

static ID2D1SolidColorBrush *brush(COLORREF c)
{
    ID2D1SolidColorBrush *b = nullptr;
    if (FAILED(g_target->CreateSolidColorBrush(color(c), &b)))
        return nullptr;
    return b;
}

static bool ensure_target()
{
    if (g_target)
        return true;
    if (g_failed)
        return false;
    if (!g_factory && FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &g_factory))) {
        g_factory = nullptr;
        g_failed = true;
        return false;
    }
    // 96 DPI: one DIP is one pixel, since callers pass pixel coordinates.
    D2D1_RENDER_TARGET_PROPERTIES p = D2D1::RenderTargetProperties(
        D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE),
        96.0f, 96.0f, D2D1_RENDER_TARGET_USAGE_GDI_COMPATIBLE, D2D1_FEATURE_LEVEL_DEFAULT);
    if (FAILED(g_factory->CreateDCRenderTarget(&p, &g_target))) {
        g_target = nullptr;
        return false;
    }
    g_target->SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    return true;
}

extern "C" BOOL tw_d2d_begin(HDC dc, const RECT *rc)
{
    g_drawing = false;
    if (!ensure_target())
        return FALSE;
    if (FAILED(g_target->BindDC(dc, rc)))
        return FALSE;
    g_ox = (float)rc->left;
    g_oy = (float)rc->top;
    g_target->BeginDraw();
    g_drawing = true;
    return TRUE;
}

extern "C" void tw_d2d_round(float l, float t, float r, float b, float radius, COLORREF fill, COLORREF border)
{
    if (!g_drawing)
        return;
    D2D1_ROUNDED_RECT rr = D2D1::RoundedRect(D2D1::RectF(l - g_ox, t - g_oy, r - g_ox, b - g_oy), radius, radius);
    if (fill != CLR_INVALID) {
        ID2D1SolidColorBrush *br = brush(fill);
        if (br) {
            g_target->FillRoundedRectangle(&rr, br);
            release(&br);
        }
    }
    if (border != CLR_INVALID) {
        ID2D1SolidColorBrush *br = brush(border);
        if (br) {
            rr.rect.left += 0.5f;
            rr.rect.top += 0.5f;
            rr.rect.right -= 0.5f;
            rr.rect.bottom -= 0.5f;
            rr.radiusX = rr.radiusY = radius > 0.5f ? radius - 0.5f : 0.0f;
            g_target->DrawRoundedRectangle(&rr, br, 1.0f, nullptr);
            release(&br);
        }
    }
}

extern "C" void tw_d2d_ellipse(float cx, float cy, float radius, COLORREF fill)
{
    if (!g_drawing)
        return;
    ID2D1SolidColorBrush *br = brush(fill);
    if (!br)
        return;
    D2D1_ELLIPSE e = D2D1::Ellipse(D2D1::Point2F(cx - g_ox, cy - g_oy), radius, radius);
    g_target->FillEllipse(&e, br);
    release(&br);
}

extern "C" void tw_d2d_triangle(const float xy[6], COLORREF fill)
{
    if (!g_drawing)
        return;
    ID2D1PathGeometry *path = nullptr;
    ID2D1GeometrySink *sink = nullptr;
    ID2D1SolidColorBrush *br = nullptr;
    if (FAILED(g_factory->CreatePathGeometry(&path)))
        return;
    if (SUCCEEDED(path->Open(&sink))) {
        sink->BeginFigure(D2D1::Point2F(xy[0] - g_ox, xy[1] - g_oy), D2D1_FIGURE_BEGIN_FILLED);
        sink->AddLine(D2D1::Point2F(xy[2] - g_ox, xy[3] - g_oy));
        sink->AddLine(D2D1::Point2F(xy[4] - g_ox, xy[5] - g_oy));
        sink->EndFigure(D2D1_FIGURE_END_CLOSED);
        if (SUCCEEDED(sink->Close()) && (br = brush(fill)) != nullptr)
            g_target->FillGeometry(path, br, nullptr);
        release(&br);
        release(&sink);
    }
    release(&path);
}

extern "C" BOOL tw_d2d_end(void)
{
    if (!g_drawing)
        return FALSE;
    g_drawing = false;
    if (FAILED(g_target->EndDraw())) { // D2DERR_RECREATE_TARGET and the rest
        release(&g_target);
        return TRUE;
    }
    return FALSE;
}

extern "C" void tw_d2d_shutdown(void)
{
    g_drawing = false;
    release(&g_target);
    release(&g_factory);
}
