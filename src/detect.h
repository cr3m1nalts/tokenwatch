#ifndef TW_DETECT_H
#define TW_DETECT_H

/* FileObject table, decision logic, duplicate suppression. Must not depend on ETW. */

#include <windows.h>

#include "rules.h"

typedef enum { SEV_NONE = 0, SEV_ORTA, SEV_YUKSEK } severity;
typedef enum {
    EV_CREATE,
    EV_READ,
    EV_CLOSE,
    EV_SHADOW_OPEN, /* path: file inside a shadow copy, without the volume ("\Users\...") */
    EV_RAW_OPEN,    /* raw volume or disk opened; path: NT device name */
    EV_PROC_OPEN,   /* pid/exe opened target (path = target exe) with access */
    EV_PROC_START,  /* pid/exe (the parent) started path with cmdline */
    EV_LINK         /* pid/exe renamed (access == DETECT_LINK_RENAME) or hard-linked the
                       open file_object */
} event_type;

#define DETECT_LINK_RENAME 1

/* Process access rights (winnt.h) that matter for M7a. CREATE_PROCESS lets the caller fork the
   target (NtCreateProcessEx with it as parent) and read the copy's memory with no further open. */
#define DETECT_INJECT_ACCESS \
    (PROCESS_VM_WRITE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_CREATE_PROCESS)
/* Generic and MAXIMUM_ALLOWED requests carry none of those bits but are granted them. */
#define DETECT_GENERIC_ACCESS (MAXIMUM_ALLOWED | GENERIC_ALL | GENERIC_WRITE | GENERIC_READ)
/* Process-open events worth parsing further. */
#define DETECT_WATCHED_ACCESS \
    (DETECT_INJECT_ACCESS | PROCESS_DUP_HANDLE | PROCESS_VM_READ | DETECT_GENERIC_ACCESS)

#define DETECT_TABLE_MAX 4096
#define DETECT_AGE_MS (10ULL * 60 * 1000)
#define DETECT_SUPPRESS_MS (60ULL * 1000)

typedef struct {
    event_type type;
    DWORD pid;
    ULONG64 file_object;
    BOOL is_directory;   /* EV_CREATE: opened as a folder (FILE_DIRECTORY_FILE) */
    BOOL not_directory;  /* EV_CREATE: opened as a file only (FILE_NON_DIRECTORY_FILE) */
    const wchar_t *path; /* normalized DOS path for Create; see event_type for the others */
    const wchar_t *exe;  /* resolved exe path or NULL */
    DWORD access;        /* EV_PROC_OPEN: desired access mask */
    DWORD io_flags;      /* EV_READ: Kernel-File IOFlags (paging I/O etc.), diagnostics only */
    BOOL from_descendant; /* EV_PROC_OPEN: the target started the opener (or its starter...) */
    BOOL shares_starter;  /* EV_PROC_OPEN: the target descends from the opener's starter */
    const wchar_t *cmdline; /* EV_PROC_START: command line or NULL */
    ULONG64 time_ms;     /* monotonic milliseconds */
} tw_event;

typedef struct {
    severity sev;
    const wchar_t *action; /* "açtı", "okudu"; a T(S_ACT_*) string: compare with lang_is */
    const rule *rule;
    const wchar_t *path;   /* protected file the alert is about */
    const wchar_t *sha256; /* DLL alerts: hex or NULL */
    DWORD access;          /* process-open alerts: desired access mask, else 0 */
    const wchar_t *why;    /* unverified DLL alerts: which check failed and how, else NULL */
} decision;

#define DECISION_WHY_CCH 160

/* Clears the FileObject table and the suppression history. */
void detect_reset(void);

/* TRUE if file_object belongs to a protected file. Lets callers skip parsing
   Read/Close events cheaply. */
BOOL detect_tracks(ULONG64 file_object);
int detect_tracked_count(void);
/* Any thread. Tracked files dropped so far because the table was full: their later reads,
   renames and links go unseen. */
LONG detect_evicted(void);

/* Create: a protected path is (re)entered in the table; any other path evicts a reused
   file_object. Read: alert if the reader is not allowed. Close: forget the file_object. */
decision detect_event(const tw_event *ev);

/* TRUE if an alert with this action (raised in either language) can never be allowed from the
   window: a debugging port or a shadow copy open. */
BOOL detect_never_allowed(const wchar_t *action);

/* The token written to events.jsonl, never translated. */
const wchar_t *severity_name(severity s);
/* The same for display, in the current language. */
const wchar_t *severity_label(severity s);
/* A stored severity_name token; SEV_NONE for anything else. */
severity severity_parse(const wchar_t *stored);

#endif
