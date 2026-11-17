#ifndef TW_PATHS_H
#define TW_PATHS_H

/* NT device path to DOS path, normalization, prefix/leaf matching. */

#include <windows.h>

/* Builds the drive letter table with QueryDosDeviceW. Call once at startup. */
void paths_init(void);

/* \Device\HarddiskVolume3\Users\x -> C:\Users\x. FALSE if no drive matches or out is too small. */
BOOL paths_nt_to_dos(const wchar_t *nt, wchar_t *out, size_t cch);

/* Forward slashes to backslashes, trailing backslashes removed (except "C:\"). In place. */
void paths_normalize(wchar_t *path);

/* TRUE if path equals dir or lies under it. Case-insensitive; dir must be normalized. */
BOOL paths_under_dir(const wchar_t *path, const wchar_t *dir);

#endif
