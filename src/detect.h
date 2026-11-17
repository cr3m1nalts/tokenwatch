#ifndef TW_DETECT_H
#define TW_DETECT_H

/* FileObject table, decision logic, duplicate suppression. Must not depend on ETW. */

#include <windows.h>

#include "rules.h"

typedef enum { SEV_NONE = 0, SEV_ORTA, SEV_YUKSEK } severity;
typedef enum { EV_CREATE, EV_READ, EV_CLOSE } event_type;

typedef struct {
    event_type type;
    DWORD pid;
    ULONG64 file_object;
    BOOL is_directory;
    const wchar_t *path; /* normalized DOS path; Create only */
    const wchar_t *exe;  /* resolved exe path or NULL */
} tw_event;

typedef struct {
    severity sev;
    const wchar_t *action; /* "açtı", "okudu" */
    const rule *rule;
} decision;

decision detect_event(const tw_event *ev);

const wchar_t *severity_name(severity s);

#endif
