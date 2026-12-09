#ifndef TW_PROC_H
#define TW_PROC_H

/* pid -> exe path cache. proc_add/remove/lookup: ETW callback thread only.
   proc_signature_ok: any thread (the ETW thread and the UI thread both call it). */

#include <windows.h>

/* Records a process start (exe as DOS path). Replaces any stale entry for pid. creator:
   the pid that started it (ETW header pid, not the spoofable ParentProcessID), 0 if unknown. */
void proc_add(DWORD pid, const wchar_t *exe, DWORD creator);

/* TRUE if ancestor started pid, or started its starter..., up to PROC_MAX_ANCESTORS
   levels, and is still the same process (not a reused pid). */
#define PROC_MAX_ANCESTORS 4
BOOL proc_descends_from(DWORD pid, DWORD ancestor);

/* On process exit: pid keeps its exe for PROC_STOP_GRACE_MS, because a killed process's
   last file reads are logged after its stop event; then it is forgotten, so a reused pid
   is not misattributed. A new start for the pid (proc_add) replaces it at once. */
#define PROC_STOP_GRACE_MS 2000
void proc_remove(DWORD pid);

/* Exe path for pid, or NULL. Falls back to QueryFullProcessImageNameW and caches it. */
const wchar_t *proc_lookup(DWORD pid);

/* TRUE if exe has a valid Authenticode signature. Cached per path. Offline only:
   no revocation check and no URL retrieval, so the tool never touches the network. */
BOOL proc_signature_ok(const wchar_t *exe);

/* TRUE if process pid (running exe) is signed. In a folder a non-admin can write, the file
   at exe could have been swapped after the process started (the running image can be
   renamed away and a signed copy put at its name), so the file is held and must be
   unchanged since the process was created; the verdict is kept for the life of the pid.
   Elsewhere, and for pid 0, it is proc_signature_ok(exe). ETW callback thread only. */
BOOL proc_process_signed(DWORD pid, const wchar_t *exe);

/* Test hook: entries in the signature cache (at most PROC_SIG_CACHE_MAX). */
#define PROC_SIG_CACHE_MAX 256
int proc_sig_cache_size(void);

#endif
