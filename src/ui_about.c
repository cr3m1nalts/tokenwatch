#include "ui_internal.h"

#include "etw.h"
#include "paths.h"
#include "rules.h"
#include "ui_res.h"

/* ---- About tab ----------------------------------------------------------------------- */

#define TW_SOURCE_URL L"(henüz yayınlanmadı)"

void update_about(void)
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

void layout_about(HWND d)
{
    /* id, y, height in dialog units (as in ui.rc) */
    static const int rows[][3] = { { IDC_ABOUT_VERSION, 8, 10 }, { IDC_ABOUT_DESC, 22, 22 },
                                   { IDC_ABOUT_PRIVACY, 48, 22 }, { IDC_ABOUT_STATUS, 76, 44 },
                                   { IDC_ABOUT_SOURCE, 126, 34 } };
    int w, h, x = dlu_x(d, 8), k;
    if (!page_size(d, &w, &h))
        return;
    for (k = 0; k < (int)ARRAYSIZE(rows); k++)
        put(d, rows[k][0], x, dlu_y(d, rows[k][1]), w - 2 * x, dlu_y(d, rows[k][2]));
}
