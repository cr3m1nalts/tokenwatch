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

#endif
