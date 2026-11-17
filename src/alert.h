#ifndef TW_ALERT_H
#define TW_ALERT_H

/* JSONL log, console output, tray notification. */

#include <windows.h>

#include "detect.h"

/* Console: [ORTA] açtı  C:\...\x.exe (pid 1234) -> chrome: C:\...\Cookies
   path is the protected file (for reads: the file the FileObject was opened as). */
void alert_emit(const decision *d, DWORD pid, const wchar_t *exe, const wchar_t *path);

#endif
