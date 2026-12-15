#ifndef TW_UI_H
#define TW_UI_H

/* The native window: modeless dialog with a left menu and pages (Windows 11 Settings
   layout), hidden until the tray icon is clicked. */

#include <windows.h>

typedef struct {
    BOOL audit_ok; /* process-open monitoring (Audit-API provider) is running */
} ui_status;

/* Main thread. Creates the hidden main dialog and hooks the tray callback.
   stop_event is signaled by the tray menu's "Çıkış". */
BOOL ui_init(HANDLE stop_event);

/* Main thread, for every message in the pump. TRUE if the message was consumed. */
BOOL ui_is_dialog_message(MSG *msg);

/* Main thread, after etw_start: the session is running. */
void ui_set_status(const ui_status *s);

/* Main thread, after ui_init. Themed modal message (ui_message) over the hidden window. */
void ui_notice(const wchar_t *title, const wchar_t *text, BOOL error);

/* Main thread. Call before alert_shutdown. */
void ui_shutdown(void);

#endif
