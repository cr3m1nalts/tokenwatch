#ifndef TW_PROC_H
#define TW_PROC_H

/* pid -> exe path cache. Single-threaded: call only from the ETW callback thread. */

#include <windows.h>

/* Records a process start (exe as DOS path). Replaces any stale entry for pid. */
void proc_add(DWORD pid, const wchar_t *exe);

/* Forgets pid on process exit, so a reused pid is not misattributed. */
void proc_remove(DWORD pid);

/* Exe path for pid, or NULL. Falls back to QueryFullProcessImageNameW and caches it. */
const wchar_t *proc_lookup(DWORD pid);

/* TRUE if exe has a valid Authenticode signature. Cached per path. Offline only:
   no revocation check and no URL retrieval, so the tool never touches the network. */
BOOL proc_signature_ok(const wchar_t *exe);

#endif
