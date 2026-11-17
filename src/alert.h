#ifndef TW_ALERT_H
#define TW_ALERT_H

/* JSONL log, console output, tray notification, response guide page. */

#include <windows.h>

#include "detect.h"

/* Main thread. Creates %ProgramData%\TokenWatch, the alert queue and the tray icon. */
BOOL alert_init(void);
void alert_shutdown(void);

/* Signaled when alerts are queued; the main thread then calls alert_drain. */
HANDLE alert_queue_event(void);

/* Any thread (the ETW callback). Copies the alert into the queue; never blocks on I/O. */
void alert_emit(const decision *d, DWORD pid, const wchar_t *exe);

/* Main thread. Console line, events.jsonl, and for high severity: balloon + guide page. */
void alert_drain(void);

/* Escaping helpers. FALSE if out is too small. */
BOOL alert_escape_html(const wchar_t *in, wchar_t *out, size_t cch);
BOOL alert_escape_json(const wchar_t *in, wchar_t *out, size_t cch);

#endif
