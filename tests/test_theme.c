#include <stdio.h>

#include "../src/theme.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

static void test_colors(void)
{
    theme_colors c;
    theme_colors_for(FALSE, FALSE, &c);
    CHECK(c.bg == RGB(0xF3, 0xF3, 0xF3));
    CHECK(c.accent == RGB(0x00, 0x67, 0xC0));
    CHECK(c.high == RGB(0xC4, 0x2B, 0x1C));
    CHECK(!c.dark);
    CHECK(!c.high_contrast);

    theme_colors_for(TRUE, FALSE, &c);
    CHECK(c.bg == RGB(0x20, 0x20, 0x20));
    CHECK(c.accent == RGB(0x4C, 0xC2, 0xFF));
    CHECK(c.high == RGB(0xFF, 0x99, 0xA4));
    CHECK(c.dark);

    theme_colors_for(TRUE, TRUE, &c);
    CHECK(c.high_contrast);
    CHECK(c.text == GetSysColor(COLOR_WINDOWTEXT));
    CHECK(c.bg == GetSysColor(COLOR_WINDOW));
}

static void test_build_gate(void)
{
    CHECK(theme_dark_controls_supported(17763) == FALSE);
    CHECK(theme_dark_controls_supported(18362) == TRUE);
    CHECK(theme_dark_controls_supported(26100) == TRUE);
}

static void test_fonts(void)
{
    HFONT a = theme_font(TW_FONT_TITLE, 96);
    HFONT b = theme_font(TW_FONT_TITLE, 144);
    CHECK(a != NULL);
    CHECK(b != NULL);
    CHECK(a != b);
    CHECK(theme_font(TW_FONT_TITLE, 96) == a); /* cached */
    CHECK(theme_font(TW_FONT_ICON, 96) != NULL);
    CHECK(theme_font(TW_FONT_COUNT, 96) == NULL);
    theme_fonts_reset();
}

static void test_paint(void)
{
    BITMAPINFO bi;
    void *bits = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp, old;
    RECT rc = { 0, 0, 32, 32 }, shape = { 2, 2, 30, 30 };
    COLORREF fill = RGB(0x20, 0x80, 0x40);

    ZeroMemory(&bi, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = 32;
    bi.bmiHeader.biHeight = -32;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(dc != NULL && bmp != NULL);
    if (!dc || !bmp)
        return;
    old = (HBITMAP)SelectObject(dc, bmp);
    FillRect(dc, &rc, (HBRUSH)GetStockObject(WHITE_BRUSH));

    CHECK(theme_paint_begin(dc, &rc));
    theme_fill_round(&shape, 6.0f, fill, CLR_INVALID);
    theme_draw_toggle(&shape, TRUE, TRUE);
    theme_fill_round(&shape, 6.0f, fill, CLR_INVALID);
    theme_paint_end();
    GdiFlush();
    CHECK(GetPixel(dc, 12, 12) == fill);
    CHECK(GetPixel(dc, 0, 0) == RGB(0xFF, 0xFF, 0xFF));

    /* A second paint reuses the render target. */
    FillRect(dc, &rc, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(theme_paint_begin(dc, &rc));
    theme_draw_badge(&shape, RGB(0xC4, 0x2B, 0x1C));
    theme_paint_end();
    GdiFlush();
    CHECK(GetPixel(dc, 9, 16) == RGB(0xC4, 0x2B, 0x1C));
    CHECK(GetPixel(dc, 16, 16) == RGB(0xFF, 0xFF, 0xFF)); /* white exclamation bar */

    /* Restricted badge: amber triangle (path geometry). */
    FillRect(dc, &rc, (HBRUSH)GetStockObject(WHITE_BRUSH));
    CHECK(theme_paint_begin(dc, &rc));
    theme_draw_badge(&shape, RGB(0xFF, 0xB9, 0x00));
    theme_paint_end();
    GdiFlush();
    CHECK(GetPixel(dc, 8, 26) == RGB(0xFF, 0xB9, 0x00));
    CHECK(GetPixel(dc, 3, 4) == RGB(0xFF, 0xFF, 0xFF)); /* outside the triangle */

    /* Toggle on: accent track left of the thumb. */
    FillRect(dc, &rc, (HBRUSH)GetStockObject(WHITE_BRUSH));
    {
        RECT tg = { 0, 8, 32, 24 };
        CHECK(theme_paint_begin(dc, &rc));
        theme_draw_toggle(&tg, TRUE, TRUE);
        theme_paint_end();
        GdiFlush();
        CHECK(GetPixel(dc, 6, 16) == theme_get()->accent);
    }
    theme_draw_focus(dc, &shape);

    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
}

int main(void)
{
    test_colors();
    test_build_gate();
    test_fonts();
    test_paint();
    theme_refresh();
    CHECK(theme_get() != NULL);
    theme_shutdown();

    if (g_failed) {
        fprintf(stderr, "%d check(s) failed\n", g_failed);
        return 1;
    }
    fprintf(stderr, "test_theme: all passed\n");
    return 0;
}
