#ifndef TW_DLLCHECK_H
#define TW_DLLCHECK_H

/* Real OS checks behind dllguard_os: ACLs, Authenticode (embedded or catalog), SHA-256 and
   the file really mapped in a process. Callable from any thread. */

#include <windows.h>

#include "dllguard.h"

#define DLLCHECK_CACHE_MAX 512

BOOL dllcheck_writable(const wchar_t *path, BOOL *out);
BOOL dllcheck_signer(const wchar_t *path, HANDLE file, BOOL *is_signed, BOOL *microsoft,
                     wchar_t *signer, size_t cch);
BOOL dllcheck_sha256(const wchar_t *path, HANDLE file, wchar_t *hex, size_t cch);
int dllcheck_mapped_path(DWORD pid, ULONG64 base, ULONG64 size, wchar_t *path, size_t cch);
int dllcheck_hold(DWORD pid, ULONG64 base, ULONG64 size, const wchar_t *path, ULONG64 loaded,
                  HANDLE *file);
void dllcheck_release(HANDLE file);

const dllguard_os *dllcheck_os(void);

#endif
