#ifndef TW_THEME_H
#define TW_THEME_H

/* Windows 11 look: light/dark colors, fonts per DPI, DWM attributes, dark control theming
   and anti-aliased shapes (Direct2D). Text stays GDI. UI thread only. */

#include <windows.h>

typedef struct {
    COLORREF bg, card, border, text, text2, sel, accent, high, high_bg, toggle_off;
    BOOL dark;
    BOOL high_contrast;
} theme_colors;

/* Color tokens; high contrast uses GetSysColor. */
void theme_colors_for(BOOL dark, BOOL high_contrast, theme_colors *out);

/* The undocumented dark control functions are used only from build 18362 on. */
BOOL theme_dark_controls_supported(DWORD build);

/* Re-reads AppsUseLightTheme / SystemUsesLightTheme and high contrast. */
void theme_refresh(void);
const theme_colors *theme_get(void);
BOOL theme_taskbar_dark(void);

/* Dark title bar, Mica and rounded corners. Failures (Windows 10) are ignored. */
void theme_apply_window(HWND top);
/* DarkMode_Explorer (DarkMode_CFD for a ComboBox, DarkMode_ItemsView for a header) when dark
   and supported, else Explorer. */
void theme_apply_control(HWND ctl);

/* HERO: 16 px semibold (Durum card headline). */
enum { TW_FONT_BODY, TW_FONT_SMALL, TW_FONT_TITLE, TW_FONT_SECTION, TW_FONT_ICON, TW_FONT_HERO, TW_FONT_COUNT };

/* Cached per (role, dpi); owned by the module. */
HFONT theme_font(int role, UINT dpi);
void theme_fonts_reset(void);

/* Shapes between begin and end; begin FALSE (no Direct2D) makes the shape calls use GDI.
   Draw text with GDI after theme_paint_end. */
BOOL theme_paint_begin(HDC dc, const RECT *rc);
void theme_fill_round(const RECT *r, float radius, COLORREF fill, COLORREF border /* CLR_INVALID = none */);
void theme_draw_toggle(const RECT *r, BOOL on, BOOL enabled);
void theme_draw_badge(const RECT *r, COLORREF fill);
void theme_paint_end(void);
/* Direct2D falls back to GDI after repeated target loss; this tries Direct2D again
   (display change, window shown again; theme_refresh does it too). */
void theme_paint_retry(void);

/* 2 px rounded frame in the accent color (GDI). */
void theme_draw_focus(HDC dc, const RECT *r);
/* Subtle 1 px keyboard cue for a list row (highlight-text color in high contrast). */
void theme_draw_row_focus(HDC dc, const RECT *r);

/* Releases Direct2D and deletes fonts. */
void theme_shutdown(void);

#endif
