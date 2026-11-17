#ifndef TW_DETECT_H
#define TW_DETECT_H

/* FileObject table, decision logic, duplicate suppression. Must not depend on ETW. */

#include <windows.h>

#include "rules.h"

typedef enum { SEV_NONE = 0, SEV_ORTA, SEV_YUKSEK } severity;
typedef enum { EV_CREATE, EV_READ, EV_CLOSE } event_type;

#define DETECT_TABLE_MAX 4096
#define DETECT_AGE_MS (10ULL * 60 * 1000)
#define DETECT_SUPPRESS_MS (60ULL * 1000)

typedef struct {
    event_type type;
    DWORD pid;
    ULONG64 file_object;
    BOOL is_directory;
    const wchar_t *path; /* normalized DOS path; Create only */
    const wchar_t *exe;  /* resolved exe path or NULL */
    ULONG64 time_ms;     /* monotonic milliseconds */
} tw_event;

typedef struct {
    severity sev;
    const wchar_t *action; /* "açtı", "okudu" */
    const rule *rule;
    const wchar_t *path;   /* protected file the alert is about */
} decision;

/* Clears the FileObject table and the suppression history. */
void detect_reset(void);

/* TRUE if file_object belongs to a protected file. Lets callers skip parsing
   Read/Close events cheaply. */
BOOL detect_tracks(ULONG64 file_object);
int detect_tracked_count(void);

/* Create: a protected path is (re)entered in the table; any other path evicts a reused
   file_object. Read: alert if the reader is not allowed. Close: forget the file_object. */
decision detect_event(const tw_event *ev);

const wchar_t *severity_name(severity s);

#endif
