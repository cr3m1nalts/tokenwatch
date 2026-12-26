#ifndef TW_ALERT_H
#define TW_ALERT_H

/* JSONL log, console output, tray notification, unread-alert list for the window. */

#include <windows.h>

#include "detect.h"
#include "dllguard.h"

struct alert_rec {
    FILETIME when;
    severity sev;
    const wchar_t *action;
    const rule *rule;
    DWORD pid;
    wchar_t exe[MAX_PATH];
    wchar_t file[MAX_PATH * 2];
    wchar_t sha256[RULE_SHA256_CCH]; /* DLL alerts; empty otherwise */
    DWORD access; /* process-open alerts: desired access mask, else 0 */
    wchar_t why[DECISION_WHY_CCH]; /* unverified DLL alerts; empty otherwise */
    wchar_t signer[DLLGUARD_SIGNER_CCH]; /* verified signer DN at alert time; empty if unverified */
};
typedef struct alert_rec alert_rec;

/* Events delivered to the tray callback (main thread, from alert_drain or the tray window). */
enum {
    ALERT_TRAY_OPEN = 1,     /* tray icon clicked */
    ALERT_TRAY_OPEN_ALERTS,  /* balloon clicked */
    ALERT_TRAY_OPEN_HISTORY, /* balloon of a monitoring-gap notice (ORTA) clicked */
    ALERT_TRAY_EXIT,         /* "Çıkış" in the right-click menu */
    ALERT_NEW_HIGH,          /* a new high-severity alert joined the unread list */
    ALERT_LOGGED             /* alerts were written to events.jsonl (once per alert_drain) */
};
typedef void (*alert_tray_cb)(int event);

/* The hidden tray window's class; a second start posts the registered ALERT_SHOW_MESSAGE
   to it so the running instance opens its window (ALERT_TRAY_OPEN). */
#define ALERT_TRAY_CLASS L"TokenWatchTray"

/* Diagnostics log in %ProgramData%\TokenWatch (stderr of the window app); past TW_LOG_MAX
   bytes it is renamed to .old at the next start. */
#define TW_LOG_NAME L"tokenwatch.log"
#define TW_LOG_MAX (1024 * 1024)
#define ALERT_SHOW_MESSAGE L"TokenWatch-show"

/* Main thread. Creates %ProgramData%\TokenWatch, the alert queue and the tray icon. */
BOOL alert_init(void);
void alert_shutdown(void);
/* Tests: like alert_init but logs into dir (must exist), skips the private-folder reset
   (needs admin) and the tray. */
BOOL alert_init_for_test(const wchar_t *dir);

/* Main thread. With no callback set, tray events do nothing. */
void alert_set_tray_callback(alert_tray_cb cb);

/* Signaled when alerts are queued; the main thread then calls alert_drain. */
HANDLE alert_queue_event(void);

/* Any thread (the ETW callback). Copies the alert into the queue; never blocks on I/O. */
void alert_emit(const decision *d, DWORD pid, const wchar_t *exe);
/* Like alert_emit, plus the signer DN verified at alert time (NULL = not verified). */
void alert_emit_signed(const decision *d, DWORD pid, const wchar_t *exe, const wchar_t *signer);

/* Main thread. Console line, events.jsonl, and for high severity: unread list + balloon.
   Also runs from the tray window on a message alert_emit posts, so alerts keep flowing
   while a modal loop (MessageBox, dialog, tray menu) blocks main_loop. Not re-entrant:
   a nested call makes the running one loop again instead. */
void alert_drain(void);

/* Main thread. Unread high-severity alerts; index 0 is the newest. */
int alert_unread_count(void);
/* The pointer is valid only until the next alert_mark_read or alert_drain call. */
const alert_rec *alert_unread_get(int i);
void alert_mark_read(int i);

/* Main thread. Tray icons per state (TW_TRAY_*); the caller owns the handles. A NULL handle
   falls back to IDI_APPLICATION. Applies the current state's icon right away. */
void alert_set_tray_icons(HICON normal, HICON uyari, HICON kisitli);
/* Main thread. Writes the tray tip again, after a language switch. */
void alert_update_tip(void);
/* Main thread. Restricted mode switches the tray icon when nothing is unread. */
void alert_set_restricted(BOOL restricted);
/* Main thread. Time of the last alert written to events.jsonl; FALSE if none yet. */
BOOL alert_last_logged(FILETIME *out);

/* Path of events.jsonl (valid after alert_init). */
const wchar_t *alert_jsonl_path(void);

/* Escaping helper. FALSE if out is too small. */
BOOL alert_escape_json(const wchar_t *in, wchar_t *out, size_t cch);

#endif
