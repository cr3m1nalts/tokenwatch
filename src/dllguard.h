#ifndef TW_DLLGUARD_H
#define TW_DLLGUARD_H

/* DLL sideloading (M7.5): decides whether an image load into a protected process alerts.
   Must not depend on ETW or the UI; the OS checks come in through dllguard_os.
   dllguard_check/forget are single-threaded: only the DLL worker calls them (the
   suppression table has no lock). The queue functions below are for the other threads. */

#include <windows.h>

#include "detect.h"

#define DLLGUARD_SIGNER_CCH 256
#define DLLGUARD_SUPPRESS_MAX 512
#define DLLGUARD_QUEUE_MAX 2048

#define DLLGUARD_MAP_OK 0
#define DLLGUARD_MAP_GONE 1   /* process exited or base freed: event path is used */
#define DLLGUARD_MAP_FAIL 2   /* process alive but mapping unreadable or not the loaded image */

typedef struct {
    /* FALSE: cannot tell (file gone, access denied). *out: file or an ancestor folder is
       writable by a non-admin. */
    BOOL (*writable)(const wchar_t *path, BOOL *out);
    /* FALSE: cannot open/verify. file: handle from hold, read instead of opening path
       (NULL: open path). is_signed: valid embedded or catalog signature.
       microsoft: chain ends in a Microsoft root. signer: leaf subject DN or "". */
    BOOL (*signer)(const wchar_t *path, HANDLE file, BOOL *is_signed, BOOL *microsoft,
                   wchar_t *signer, size_t cch);
    /* FALSE: cannot read. file: as for signer. hex: 64 lowercase hex chars + NUL. */
    BOOL (*sha256)(const wchar_t *path, HANDLE file, wchar_t *hex, size_t cch);
    /* DOS path of the file really mapped at base in pid (follows renames). size: image
       size from the event (0 = unknown); an image of another size at base is not the
       one loaded. Returns DLLGUARD_MAP_OK; DLLGUARD_MAP_GONE (process exited, or base is
       free memory: the image was unloaded; the event path is used then); DLLGUARD_MAP_FAIL
       (process alive and something at base, but not readable as the loaded image: the
       load alerts as unverified). NULL field with a known base counts as DLLGUARD_MAP_FAIL. */
    int (*mapped_path)(DWORD pid, ULONG64 base, ULONG64 size, wchar_t *path, size_t cch);
    /* Opens path so it cannot be renamed, deleted or written while *file is held, and
       accepts it only if it has not changed since loaded (FILETIME, 0 = unknown). base
       != 0: path came from mapped_path and must still be exactly the file mapped there;
       base 0: the event path of an exited process (never GONE then). Returns a
       DLLGUARD_MAP_* code; *file is set (non-NULL) only on DLLGUARD_MAP_OK. A NULL field
       counts as DLLGUARD_MAP_FAIL. */
    int (*hold)(DWORD pid, ULONG64 base, ULONG64 size, const wchar_t *path, ULONG64 loaded,
                HANDLE *file);
    void (*release)(HANDLE file); /* closes a handle from hold */
    /* Why the calling thread's last mapped_path or hold did not return OK (numbers and
       fixed words, no names). NULL field: no detail. */
    const wchar_t *(*why)(void);
    /* TRUE only if process pid has certainly exited (a reused pid is alive). NULL field or
       unsure: FALSE. */
    BOOL (*exited)(DWORD pid);
    /* TRUE only if path certainly does not exist (file or a folder above it not found).
       NULL field or unsure: FALSE. */
    BOOL (*missing)(const wchar_t *path);
} dllguard_os;

void dllguard_set_os(const dllguard_os *os);   /* copied; NULL fields = cannot tell */
void dllguard_reset(void);                      /* clears suppression state (tests) */

/* One image load. exe: process exe (DOS path); dll: path from the event; base: image
   base (0 = unknown); size: image size (0 = unknown); loaded: load time as FILETIME
   (0 = unknown: the file cannot be dated, so it is unverified). hash_out: RULE_SHA256_CCH buffer the returned decision's sha256
   points into; path_out: MAX_PATH buffer the decision's path points into. The decision's
   why points into a static buffer, valid until the next call. */
decision dllguard_check(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                        ULONG64 size, ULONG64 loaded, wchar_t *hash_out, wchar_t *path_out);

void dllguard_forget(DWORD pid);                /* process exited: drop its suppression */

/* Worker thread: the checks (ACL, signature, hash) run here, never in the ETW callback. */
typedef void (*dllguard_alert_fn)(const decision *d, DWORD pid, const wchar_t *exe);
BOOL dllguard_start(dllguard_alert_fn cb);  /* worker thread; FALSE on failure */
void dllguard_stop(void);                    /* drains nothing more, joins; safe twice */
/* Any thread; copies. FALSE when the queue is full (counted, see dllguard_dropped). */
BOOL dllguard_post_load(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                        ULONG64 size, ULONG64 loaded);
/* The startup scan only (its dll path comes from the process's own loader list, so a
   freed image there alerts as unverified instead of falling back to that path). Not for
   the ETW callback: blocks while the queue is full. FALSE once dllguard_stop has begun
   (until the next start). */
BOOL dllguard_post_load_wait(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                             ULONG64 size, ULONG64 loaded);
void dllguard_post_exit(DWORD pid);          /* queued behind earlier loads of pid */
void dllguard_flush(void);                   /* waits until the queue is empty and processed */
LONG dllguard_dropped(void);

/* TRUE if action (raised in either language) is that of a DLL alert, suspect or unverified. */
BOOL dllguard_is_dll_action(const wchar_t *action);

/* Batch approval: TRUE if a DLL alert still names the same file from the same signer.
   alert_sha: the digest that alerted; now_sha: the file's digest now, NULL when it cannot be
   read (deleted: nothing proves it is the same file); dn / now_dn: subject DNs, L"" = unsigned. */
BOOL dllguard_same_dll(const wchar_t *alert_sha, const wchar_t *now_sha, const wchar_t *dn,
                       const wchar_t *now_dn);

#endif
