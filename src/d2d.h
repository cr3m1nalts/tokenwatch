#ifndef TW_D2D_H
#define TW_D2D_H

/* Thin C wrapper over Direct2D (d2d1.h declares its interfaces for C++ only).
   One factory and one DC render target, UI thread only. Coordinates are DC pixels
   (the target uses 96 DPI); the origin of the rectangle passed to begin is subtracted. */

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Creates the factory/target on first use and binds dc. FALSE: Direct2D unavailable. */
BOOL tw_d2d_begin(HDC dc, const RECT *rc);
/* Rounded rectangle; border (CLR_INVALID = none) is a 1 px line inside the edge. */
void tw_d2d_round(float l, float t, float r, float b, float radius, COLORREF fill, COLORREF border);
void tw_d2d_ellipse(float cx, float cy, float radius, COLORREF fill);
/* xy = x0, y0, x1, y1, x2, y2. */
void tw_d2d_triangle(const float xy[6], COLORREF fill);
/* TRUE when EndDraw failed (e.g. D2DERR_RECREATE_TARGET): the target was released and
   is recreated on the next begin. */
BOOL tw_d2d_end(void);
void tw_d2d_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif
