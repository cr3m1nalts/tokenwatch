#ifndef TW_DLLCHECK_H
#define TW_DLLCHECK_H

/* Real OS checks behind dllguard_os: ACLs, Authenticode (embedded or catalog), SHA-256 and
   the file really mapped in a process. Callable from any thread. */

#include <windows.h>
#include <winioctl.h>

#include "dllguard.h"

#define DLLCHECK_CACHE_MAX 512

BOOL dllcheck_writable(const wchar_t *path, BOOL *out);
/* Same walk without the run-long folder cache: for a decision made once (autostart). */
BOOL dllcheck_writable_fresh(const wchar_t *path, BOOL *out);
BOOL dllcheck_signer(const wchar_t *path, HANDLE file, BOOL *is_signed, BOOL *microsoft,
                     wchar_t *signer, size_t cch);
BOOL dllcheck_sha256(const wchar_t *path, HANDLE file, wchar_t *hex, size_t cch);
int dllcheck_mapped_path(DWORD pid, ULONG64 base, ULONG64 size, wchar_t *path, size_t cch);
int dllcheck_hold(DWORD pid, ULONG64 base, ULONG64 size, const wchar_t *path, ULONG64 loaded,
                  HANDLE *file);
void dllcheck_release(HANDLE file);
/* TRUE if dllcheck_signer/dllcheck_sha256 would answer file (held) from the cache, without
   reading it. */
BOOL dllcheck_is_cached(const wchar_t *path, HANDLE file);
const wchar_t *dllcheck_why(void); /* see dllguard_os.why */
BOOL dllcheck_exited(DWORD pid);              /* see dllguard_os.exited */
BOOL dllcheck_missing(const wchar_t *path);  /* see dllguard_os.missing */

/* Internal, exposed for the tests. Time (and USN_REASON_* bits) of the first record at or
   after usn that h's volume journal jd still holds. When usn is not purged that record
   must be usn itself and belong to file id; when purged (or 0: unchanged since the journal
   began), the oldest kept record decides.
   The unprivileged read may skip records of files the caller cannot open, so a later one
   only ever makes the time later. */
BOOL dllcheck_usn_time(HANDLE h, const USN_JOURNAL_DATA_V0 *jd, USN usn, const FILE_ID_128 *id,
                       LONGLONG *ts, DWORD *reason);

/* Internal, exposed for the tests. TRUE if a WinVerifyTrust status (revocation checked from
   the cache only) counts as signed: success, or revocation unknown. A revoked certificate
   fails. */
BOOL dllcheck_trust_passes(LONG status);

const dllguard_os *dllcheck_os(void);

#endif
