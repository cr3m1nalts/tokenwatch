#ifndef TW_PROC_H
#define TW_PROC_H

/* pid -> exe path cache. proc_add/remove/lookup: ETW callback thread only.
   proc_signature_ok: any thread (the ETW thread and the UI thread both call it). */

#include <windows.h>

/* Records a process start (exe as DOS path). Replaces any stale entry for pid. creator:
   the pid that started it (ETW header pid, not the spoofable ParentProcessID), 0 if unknown. */
void proc_add(DWORD pid, const wchar_t *exe, DWORD creator);

#define PROC_TABLE_MAX 4096
/* Any thread. Starts not recorded because the table stayed full after dropping stopped and
   vanished pids: those processes count as unknown (not allowed, no DLL check). */
LONG proc_table_lost(void);

/* TRUE if ancestor started pid, or started its starter..., up to PROC_MAX_ANCESTORS
   levels, and is still the same process (not a reused pid). */
#define PROC_MAX_ANCESTORS 4
BOOL proc_descends_from(DWORD pid, DWORD ancestor);

/* TRUE if target descends from the process that started opener (that same process, not a
   reused pid): a conhost and the console program that inherited its starter's console. */
BOOL proc_shares_starter(DWORD opener, DWORD target);

/* On process exit: pid keeps its exe for PROC_STOP_GRACE_MS, because a killed process's
   last file reads are logged after its stop event; then it is forgotten, so a reused pid
   is not misattributed. A new start for the pid (proc_add) replaces it at once. */
#define PROC_STOP_GRACE_MS 2000
void proc_remove(DWORD pid);
/* A new process got this pid but its exe is unknown: forget the old one now. */
void proc_evict(DWORD pid);

/* Exe path for pid, or NULL. Falls back to QueryFullProcessImageNameW and caches it. */
const wchar_t *proc_lookup(DWORD pid);

/* TRUE if exe has a valid Authenticode signature (embedded or catalog). Cached per path.
   Offline only: revocation is checked from the local cache only (unknown passes, revoked
   fails) and no URL is retrieved, so the tool never touches the network. */
BOOL proc_signature_ok(const wchar_t *exe);

/* TRUE if process pid (running exe) is signed. In a folder a non-admin can write, the file
   at exe could have been swapped after the process started (the running image can be
   renamed away and a signed copy put at its name), so the file is held and must be
   unchanged since the process was created; the verdict is kept for the life of the pid.
   Elsewhere, and for pid 0, it is proc_signature_ok(exe). ETW callback thread only.
   *dn: on TRUE in such a folder (any_folder: in any folder, pid 0 aside), the signer subject
   (dllcheck_signer format), valid for the program's life; otherwise NULL. Fits rules_sig_check. */
BOOL proc_process_signed(DWORD pid, const wchar_t *exe, BOOL any_folder, const wchar_t **dn);

/* Hashing for proc_process_signed stops the ETW thread (~1.7 ms per MB), and a fresh hard
   link before each start defeats the cache. So uncached hashing draws on a bucket of
   PROC_HASH_BUCKET_MB that refills PROC_HASH_REFILL_MB per second; when it is empty the
   process counts as unsigned (not remembered) and proc_hash_skipped grows. */
#define PROC_HASH_BUCKET_MB 1024
#define PROC_HASH_REFILL_MB 50
/* Takes bytes from the bucket at time now_ms; FALSE (nothing taken) if they are not there.
   ETW thread only; exposed for the tests. */
BOOL proc_hash_budget_take(ULONG64 bytes, ULONG64 now_ms);
/* Any thread. Signature checks refused for lack of budget so far. */
LONG proc_hash_skipped(void);

/* Distinct signer subjects kept (never freed: callers keep the pointers). Past that a
   signed process in a user-writable folder counts as unsigned; any thread may read the
   count of such verdicts. */
#define PROC_DN_TABLE_MAX 512
LONG proc_signer_table_lost(void);

/* Test hook: entries in the signature cache (at most PROC_SIG_CACHE_MAX). */
#define PROC_SIG_CACHE_MAX 256
int proc_sig_cache_size(void);

#endif
