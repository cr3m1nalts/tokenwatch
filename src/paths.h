#ifndef TW_PATHS_H
#define TW_PATHS_H

/* NT device path to DOS path, normalization, prefix/leaf matching. */

#include <windows.h>

/* Builds the drive letter table with QueryDosDeviceW. Call once at startup. */
void paths_init(void);

/* Adds one drive mapping ("C:", "\Device\HarddiskVolume3"). Used by paths_init and tests. */
void paths_add_drive(const wchar_t *letter, const wchar_t *device);

/* \Device\HarddiskVolume3\Users\x -> C:\Users\x. FALSE if no drive matches or out is too small. */
BOOL paths_nt_to_dos(const wchar_t *nt, wchar_t *out, size_t cch);

/* \Device\Mup\localhost\C$\Users\x -> C:\Users\x (admin share; the server is not checked).
   For names of opened files only, never for an exe's own path: a program run from another
   machine's C$ must not look like a local one. FALSE if nt is no such path. */
BOOL paths_admin_share_to_dos(const wchar_t *nt, wchar_t *out, size_t cch);

/* \Device\HarddiskVolumeShadowCopy3\Users\x -> pointer to "\Users\x" inside nt.
   NULL if nt is not a path inside a shadow copy. */
const wchar_t *paths_shadow_rest(const wchar_t *nt);

/* TRUE for a raw volume or disk open: \Device\HarddiskVolumeN or
   \Device\HarddiskVolumeShadowCopyN with nothing after it, or \Device\HarddiskN\DRn. */
BOOL paths_is_raw_device(const wchar_t *nt);

/* Removes NTFS stream suffixes from every path component, in place: "Login Data::$DATA"
   opens the same bytes as "Login Data", and "dir::$INDEX_ALLOCATION\x" walks the same
   folder. Only for NT paths ("\Device\..."), which have no drive-letter colon. */
void paths_strip_streams(wchar_t *nt);

/* Replaces 8.3 short components ("SEED~1.SEC") with the long names, in place, when path
   contains '~' and the file exists. FALSE only if a long path would not fit. */
BOOL paths_expand_short(wchar_t *path, size_t cch);

/* ETW thread only (not thread-safe). Like paths_expand_short, but cheap under a flood of
   '~' names: the folder part comes from a 2 s cache, the file name is expanded only when
   relevant(long folder) says a protected file could be there, and at most
   PATHS_SHORT_BUDGET file system lookups run per second. Otherwise path stays as opened. */
#define PATHS_SHORT_BUDGET 1000
void paths_expand_short_fast(wchar_t *path, size_t cch, ULONG64 now_ms,
                             BOOL (*relevant)(const wchar_t *dir));
/* Any thread. Expansions skipped so far because the budget was spent. */
LONG paths_short_skipped(void);

/* Forward slashes to backslashes, doubled ones to one (except a leading "\\"), trailing
   backslashes removed (except "C:\"). In place. */
void paths_normalize(wchar_t *path);

/* TRUE if path equals dir or lies under it. Case-insensitive; dir must be normalized. */
BOOL paths_under_dir(const wchar_t *path, const wchar_t *dir);

/* TRUE if path lies under dir (any depth, so profile folders like "Default" fit in between)
   and its file name is in leaves (NULL-terminated). leaves == NULL matches every file. */
BOOL paths_match(const wchar_t *path, const wchar_t *dir, const wchar_t *const *leaves);

/* Copies src into dst only if it fits; never truncates or triggers the CRT invalid
   parameter handler (which terminates the process). */
BOOL paths_copy(wchar_t *dst, size_t cch, const wchar_t *src);

/* swprintf that returns FALSE on overflow instead of invoking the CRT invalid parameter
   handler (which terminates the process). */
BOOL paths_format(wchar_t *out, size_t cch, const wchar_t *fmt, ...);

/* Expands %VAR% in tmpl from known folders (SHGetKnownFolderPath, GetSystemWindowsDirectory),
   never from the environment: ProgramData, ProgramFiles, ProgramW6432, ProgramFiles(x86),
   CommonProgramFiles, CommonProgramFiles(x86), APPDATA, LOCALAPPDATA, USERPROFILE,
   SystemRoot, windir (case-insensitive). FALSE for any other variable, an unclosed '%' or
   a result that does not fit cch. */
BOOL paths_expand_vars(const wchar_t *tmpl, wchar_t *out, size_t cch);

/* Same, but APPDATA and LOCALAPPDATA are always <profile>\AppData\Roaming and \Local. The known
   folders follow HKCU "User Shell Folders", which any program of the user can redirect. */
BOOL paths_expand_profile(const wchar_t *tmpl, wchar_t *out, size_t cch);

/* Local path (drive letter) that path really leads to, links resolved. flags: extra
   CreateFileW flags (FILE_FLAG_BACKUP_SEMANTICS for a folder). FALSE (last error set) if it
   cannot be opened or ends on a share. */
BOOL paths_final_path(const wchar_t *path, DWORD flags, wchar_t *out, size_t cch);

/* Creates (or re-secures) dir with a protected DACL: SYSTEM and Administrators full
   control, nothing for Users, owner Administrators. Stops non-admin malware from planting
   decoys.txt or rules.ini. An existing dir that is a reparse point, not a directory, or
   not already admin-only is moved aside (dir.guvenilmez-N) and made anew. */
BOOL paths_ensure_private_dir(const wchar_t *dir);

/* Rights through which a non-admin could replace or rewrite a file. */
#define PATHS_WRITE_MASK (FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER | DELETE | \
                          GENERIC_WRITE | GENERIC_ALL)

/* Rights that SIDs other than SYSTEM, Administrators and TrustedInstaller hold on path;
   all bits when the DACL is NULL or the owner is not one of them. FALSE if unreadable. */
BOOL paths_untrusted_rights(const wchar_t *path, DWORD *granted);

/* Same, from an open handle (READ_CONTROL). */
BOOL paths_untrusted_rights_handle(HANDLE h, DWORD *granted);

/* TRUE if h's final path (links resolved, long names) is path: no link on the way to it. */
BOOL paths_handle_at(HANDLE h, const wchar_t *path);

/* Opens path itself, never a link's target, with access (plus FILE_READ_ATTRIBUTES) and no
   delete sharing. INVALID_HANDLE_VALUE (ERROR_DIRECTORY) if it is a reparse point or not a
   directory. */
HANDLE paths_open_real_dir(const wchar_t *path, DWORD access);

/* Makes BUILTIN\Administrators the owner of path. Under the "object creator" owner policy an
   elevated admin's files belong to the user's own SID, which unelevated malware shares. */
BOOL paths_own_by_admins(const wchar_t *path);

/* Copy of src for showing on screen only (never for storing or comparing): control
   characters (< 0x20, 0x7F-0x9F), zero-width and direction marks (U+200B-U+200F, U+061C,
   U+FEFF), line/paragraph separators (U+2028, U+2029) and bidi embedding/override/isolate
   controls (U+202A-U+202E, U+2066-U+2069) become U+FFFD, so an attacker-chosen exe or
   folder name cannot fake extra lines or reverse text. Truncates to fit; dst is always
   terminated when cch > 0. */
void paths_display(wchar_t *dst, size_t cch, const wchar_t *src);

/* Case-insensitive full string equality. */
BOOL paths_equal(const wchar_t *a, const wchar_t *b);

#endif
