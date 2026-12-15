#ifndef TW_DECOY_H
#define TW_DECOY_H

/* Create/remove decoy files. */

#include <windows.h>

/* Creates decoys only for apps that are not installed (their root folder is missing),
   never overwrites anything, and lists every created file in decoys.txt.
   Returns a process exit code. */
int decoy_install(void);

/* Deletes only manifest entries that match a known decoy location, then the empty
   folders above them up to the app root, then the manifest. Returns an exit code. */
int decoy_remove(void);

/* TRUE if path is one this tool could have created as a decoy (testable). appdata and local
   are the expanded %APPDATA% and %LOCALAPPDATA%. */
BOOL decoy_is_known_path(const wchar_t *path, const wchar_t *appdata, const wchar_t *local);

/* Random, independent past times for one decoy: created 30 days to ~3 years ago,
   created <= written <= accessed <= now. FALSE if the CSPRNG fails. */
BOOL decoy_random_times(FILETIME *created, FILETIME *written, FILETIME *accessed);

/* Creates path (never overwrites) with random content and the given times (testable). */
BOOL decoy_write_file(const wchar_t *path, const FILETIME *created, const FILETIME *written,
                      const FILETIME *accessed);

/* Gives dir and its parents up to (not including) base random past times consistent with a
   file created at file_created inside dir: each folder created before its child, written when
   the child appeared. Only for folders install created itself. */
BOOL decoy_backdate_dirs(const wchar_t *dir, const wchar_t *base, const FILETIME *file_created);

#endif
