#ifndef TW_DLLGUARD_H
#define TW_DLLGUARD_H

/* DLL sideloading (M7.5): decides whether an image load into a protected process alerts.
   Must not depend on ETW or the UI; the OS checks come in through dllguard_os.
   Single-threaded: only the DLL worker calls in (the suppression table has no lock). */

#include <windows.h>

#include "detect.h"

#define DLLGUARD_SUSPECT    L"şüpheli DLL yüklendi"
#define DLLGUARD_UNVERIFIED L"DLL doğrulanamadı"
#define DLLGUARD_SIGNER_CCH 256
#define DLLGUARD_SUPPRESS_MAX 512

typedef struct {
    /* FALSE: cannot tell (file gone, access denied). *out: file or an ancestor folder is
       writable by a non-admin. */
    BOOL (*writable)(const wchar_t *path, BOOL *out);
    /* FALSE: cannot open/verify. is_signed: valid embedded or catalog signature.
       microsoft: chain ends in a Microsoft root. signer: leaf subject DN or "". */
    BOOL (*signer)(const wchar_t *path, BOOL *is_signed, BOOL *microsoft,
                   wchar_t *signer, size_t cch);
    /* FALSE: cannot read. hex: 64 lowercase hex chars + NUL. */
    BOOL (*sha256)(const wchar_t *path, wchar_t *hex, size_t cch);
    /* DOS path of the file really mapped at base in pid (follows renames).
       FALSE: process gone or mapping gone; the event path is used then. */
    BOOL (*mapped_path)(DWORD pid, ULONG64 base, wchar_t *path, size_t cch);
} dllguard_os;

void dllguard_set_os(const dllguard_os *os);   /* copied; NULL fields = cannot tell */
void dllguard_reset(void);                      /* clears suppression state (tests) */

/* One image load. exe: process exe (DOS path); dll: path from the event; base: image
   base (0 = unknown). hash_out: RULE_SHA256_CCH buffer the returned decision's sha256
   points into; path_out: MAX_PATH buffer the decision's path points into. */
decision dllguard_check(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                        wchar_t *hash_out, wchar_t *path_out);

void dllguard_forget(DWORD pid);                /* process exited: drop its suppression */

#endif
