#ifndef TW_PROCGUARD_H
#define TW_PROCGUARD_H

/* Foreign access to protected processes and suspicious launch arguments (M7). */

#include <windows.h>

/* Command line of pid via NtQueryInformationProcess(ProcessCommandLineInformation).
   Returns a pointer to a static buffer (callback thread only), or NULL. */
const wchar_t *procguard_cmdline(DWORD pid);

#endif
