#ifndef TW_AUTOSTART_H
#define TW_AUTOSTART_H

/* Start at logon through a Task Scheduler task (\TokenWatch): logon of the current user,
   highest run level (a Run-key entry that needs elevation is skipped by Windows). Allowed
   only while the exe and every folder above it are admin-only: the task runs whatever file
   sits at that path as admin, without a UAC prompt. Callable from any thread (own COM init). */

#include <windows.h>

/* autostart_enable refused: the exe or a folder above it is writable by non-admins. */
#define AUTOSTART_E_UNSAFE MAKE_HRESULT(SEVERITY_ERROR, FACILITY_ITF, 0x201)

#define AUTOSTART_TITLE L"Windows açılınca başlat"
#define AUTOSTART_UNSAFE_TEXT                                                                       \
    L"TokenWatch yalnızca yöneticilerin yazabildiği bir klasördeyse Windows açılınca başlatılabilir, " \
    L"örneğin C:\\Program Files\\TokenWatch. Başka bir klasörde herhangi bir program exe'yi "          \
    L"değiştirip bir sonraki oturum açılışında yönetici yetkisi alabilir."

/* Final path of the running exe (autostart_final_path). FALSE (last error set) on failure. */
BOOL autostart_self(wchar_t *exe, size_t cch);
/* Final path of an existing file (links, SUBST drives and 8.3 names resolved), without the
   \\?\ prefix. FALSE unless it is on a drive letter (no share). */
BOOL autostart_final_path(const wchar_t *path, wchar_t *out, size_t cch);
/* TRUE if exe is already its own final path, has no '%', sits on a fixed drive, no part of it
   is a reparse point, and exe and every folder above it are admin-only (uncached walk). */
BOOL autostart_exe_safe(const wchar_t *exe);
/* *on: the task exists, is enabled and starts exe. */
HRESULT autostart_query(const wchar_t *exe, BOOL *on);
/* *exists: there is a \TokenWatch task; *safe: there is none, or its single exec action
   passes autostart_exe_safe (whatever exe runs now). */
HRESULT autostart_check_task(BOOL *exists, BOOL *safe);
/* Deletes any existing task, then creates one for exe with an admin-only security
   descriptor; AUTOSTART_E_UNSAFE without touching it. */
HRESULT autostart_enable(const wchar_t *exe);
/* Deletes the task; S_OK if there is none. */
HRESULT autostart_disable(void);

/* Internal, exposed for the tests. The gate: the writable check ran (checked) and found
   nothing a non-admin could swap. An unreadable ACL refuses. */
BOOL autostart_gate(BOOL checked, BOOL writable);
/* TRUE if a task's action path (quoted or not) names exe. */
BOOL autostart_same_path(const wchar_t *action, const wchar_t *exe);

#endif
