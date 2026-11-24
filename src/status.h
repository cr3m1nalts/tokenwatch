#ifndef TW_STATUS_H
#define TW_STATUS_H

/* Pure status texts and tray state for the window (no UI calls). */

#include <windows.h>

enum { TW_TRAY_NORMAL = 0, TW_TRAY_UYARI = 1, TW_TRAY_KISITLI = 2 };

/* Unread alerts win over restricted mode; then restricted; else normal. */
int status_tray_state(int unread_high, BOOL restricted);

/* "İzleme açık · 2 okunmamış uyarı" etc. FALSE if out is too small. */
BOOL status_headline(wchar_t *out, size_t cch, BOOL restricted, int unread_high);

/* "az önce", "5 dakika önce", "2 saat önce", "3 gün önce". then after now = "az önce". */
BOOL status_ago(wchar_t *out, size_t cch, const FILETIME *now, const FILETIME *then);

/* Rules that are neither decoy nor disabled. */
int status_watched_count(void);

/* "7 uygulama izleniyor · son olay 5 dakika önce"; last == NULL: no event part. */
BOOL status_subline(wchar_t *out, size_t cch, int watched, const FILETIME *now,
                    const FILETIME *last);

#endif
