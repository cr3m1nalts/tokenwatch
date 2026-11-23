#include "ui_internal.h"

#include "paths.h"
#include "ui_res.h"

/* ---- About tab ----------------------------------------------------------------------- */

#define TW_SOURCE_URL L"(henüz yayınlanmadı)"

void update_about(void)
{
    HWND d = g_child[TAB_ABOUT];
    wchar_t buf[512];

    if (!d)
        return;
    if (paths_format(buf, ARRAYSIZE(buf), L"Sürüm %ls", TW_VERSION))
        SetDlgItemTextW(d, IDC_ABOUT_VERSION, buf);

    SetDlgItemTextW(d, IDC_ABOUT_SOURCE, L"Kaynak: " TW_SOURCE_URL L"\r\nLisans: MIT");
}

void layout_about(HWND d)
{
    /* id, y, height in dialog units (as in ui.rc) */
    static const int rows[][3] = { { IDC_ABOUT_VERSION, 8, 10 }, { IDC_ABOUT_DESC, 22, 22 },
                                   { IDC_ABOUT_PRIVACY, 48, 22 }, { IDC_ABOUT_SOURCE, 76, 34 } };
    int w, h, x = dlu_x(d, 8), k;
    if (!page_size(d, &w, &h))
        return;
    for (k = 0; k < (int)ARRAYSIZE(rows); k++)
        put(d, rows[k][0], x, dlu_y(d, rows[k][1]), w - 2 * x, dlu_y(d, rows[k][2]));
}
