#ifndef TW_ETW_H
#define TW_ETW_H

/* ETW session open/close, provider enable, ProcessTrace thread. */

#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

/* Verified against `logman query providers` and the provider manifest
   (Get-WinEvent -ListProvider) on Windows 11, 2026-11-17. */
#define KF_EVENT_CREATE 12
#define KF_EVENT_CLOSE  14
#define KF_EVENT_READ   15
/* Rename / hard link on an open file; FileObject is the open file, FilePath the new name. */
#define KF_EVENT_RENAME_PATH  27
#define KF_EVENT_SETLINK_PATH 28

#define KF_KEYWORD_FILENAME 0x0000000000000010ULL
#define KF_KEYWORD_FILEIO   0x0000000000000020ULL
#define KF_KEYWORD_CREATE   0x0000000000000080ULL
#define KF_KEYWORD_READ     0x0000000000000100ULL
#define KF_KEYWORD_RENAME_SETLINK_PATH 0x0000000000000800ULL

#define KP_EVENT_PROCESS_START 1
#define KP_EVENT_PROCESS_STOP  2
#define KP_KEYWORD_PROCESS     0x0000000000000010ULL
/* ImageLoad (5) v0: ImageBase, ImageSize, ProcessID, ..., ImageName; keyword 0x40.
   Verified via wevtutil gp and Get-WinEvent -ListProvider, 2026-11-24. */
#define KP_KEYWORD_IMAGE       0x0000000000000040ULL
#define KP_EVENT_IMAGE_LOAD    5

/* Microsoft-Windows-Kernel-Audit-API-Calls: event 5 is a process open
   (TargetProcessId, DesiredAccess, ReturnCode); the caller is the event header pid.
   The provider defines no keywords. Verified via Get-WinEvent -ListProvider, 2026-11-22. */
#define KA_EVENT_OPEN_PROCESS 5

extern const GUID KERNEL_FILE_PROVIDER;
extern const GUID KERNEL_PROCESS_PROVIDER;
extern const GUID KERNEL_AUDIT_API_PROVIDER;

typedef void (*etw_callback)(PEVENT_RECORD rec, void *ctx);

/* Starts the real-time session and the ProcessTrace thread.
   Returns ERROR_SUCCESS or a Win32 error (ERROR_ACCESS_DENIED when not elevated). */
DWORD etw_start(etw_callback cb, void *ctx);

/* Test path (--no-audit): called before etw_start, the Audit-API provider is not enabled
   and etw_audit_enabled returns FALSE. */
void etw_disable_audit(void);

/* TRUE if the optional Audit-API provider (process open monitoring) was enabled. */
BOOL etw_audit_enabled(void);

/* Handle of the ProcessTrace thread; signaled when the session ends. */
HANDLE etw_thread(void);

/* Stops the session, closes the trace, waits for the thread. Safe to call twice. */
void etw_stop(void);

/* Events dropped by the session so far (EventsLost + RealTimeBuffersLost). */
BOOL etw_lost(ULONG *events, ULONG *buffers);

/* Reads a string property into buf (cch characters incl. NUL). Uses the cached offset
   when the string follows only fixed-size fields, TDH otherwise. name: string literal. */
BOOL etw_get_wstr(PEVENT_RECORD rec, const wchar_t *name, wchar_t *buf, size_t cch);

/* Reads a fixed-size field (pointer or integer, zero-extended) through a cached offset.
   name must be a string literal: the cache compares it by pointer. Callback thread only. */
BOOL etw_get_fixed(PEVENT_RECORD rec, const wchar_t *name, ULONG64 *out);

/* Reads a 32-bit integer property by name via TDH. */
BOOL etw_get_u32(PEVENT_RECORD rec, const wchar_t *name, DWORD *out);

#endif
