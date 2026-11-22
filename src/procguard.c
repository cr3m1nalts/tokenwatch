#include "procguard.h"

#include <winternl.h>

#define TW_PROCESS_COMMAND_LINE_INFORMATION 60 /* PROCESSINFOCLASS, Windows 8.1+ */
#define CMDLINE_BUF_BYTES (64 * 1024)

typedef NTSTATUS(NTAPI *query_info_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);

const wchar_t *procguard_cmdline(DWORD pid)
{
    /* UNICODE_STRING header followed by the string; static: callback thread only. */
    static ULONG64 buf[CMDLINE_BUF_BYTES / sizeof(ULONG64)];
    static query_info_fn query;
    UNICODE_STRING *us = (UNICODE_STRING *)buf;
    HANDLE h;
    NTSTATUS st;
    ULONG got = 0;
    size_t chars;

    if (!query)
        query = (query_info_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                      "NtQueryInformationProcess");
    if (!query)
        return NULL;
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return NULL;
    st = query(h, TW_PROCESS_COMMAND_LINE_INFORMATION, buf, sizeof(buf) - sizeof(wchar_t), &got);
    CloseHandle(h);
    if (st < 0 || !us->Buffer)
        return NULL;
    /* Buffer points inside buf; terminate it in place. */
    chars = us->Length / sizeof(wchar_t);
    us->Buffer[chars] = L'\0';
    return us->Buffer;
}
