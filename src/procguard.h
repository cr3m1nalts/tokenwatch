#ifndef TW_PROCGUARD_H
#define TW_PROCGUARD_H

/* Foreign access to protected processes and suspicious launch arguments (M7). */

#include <windows.h>

/* Command line of pid via NtQueryInformationProcess(ProcessCommandLineInformation).
   Returns a pointer to a static buffer (callback thread only), or NULL. *gone: on NULL,
   TRUE when the process no longer runs (it exited before its start event was handled);
   any other failure is written to the log. */
const wchar_t *procguard_cmdline(DWORD pid, BOOL *gone);

#endif
