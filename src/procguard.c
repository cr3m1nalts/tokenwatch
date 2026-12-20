#include "procguard.h"

#include <stdio.h>
#include <winternl.h>

#define TW_PROCESS_COMMAND_LINE_INFORMATION 60 /* PROCESSINFOCLASS, Windows 8.1+ */
/* Header + the longest string (UNICODE_STRING.Length is a USHORT) + our NUL: a 32767-char
   command line must fit, or padding alone would hide a switch. */
#define CMDLINE_BUF_BYTES (sizeof(UNICODE_STRING) + 0x10000 + sizeof(ULONG64))

typedef NTSTATUS(NTAPI *query_info_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);

const wchar_t *procguard_cmdline(DWORD pid, BOOL *gone)
{
    /* UNICODE_STRING header followed by the string; static: callback thread only. */
    static ULONG64 buf[CMDLINE_BUF_BYTES / sizeof(ULONG64)];
    static query_info_fn query;
    UNICODE_STRING *us = (UNICODE_STRING *)buf;
    HANDLE h;
    NTSTATUS st;
    ULONG got = 0;
    size_t chars;
    DWORD err, code;

    *gone = FALSE;
    if (!query)
        query = (query_info_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                      "NtQueryInformationProcess");
    if (!query)
        return NULL;
    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        err = GetLastError();
        *gone = err == ERROR_INVALID_PARAMETER; /* no such pid: exited and fully gone */
        if (!*gone)
            wprintf(L"not: komut satırı için süreç açılamadı (pid %lu, hata %lu)\n", pid, err);
        return NULL;
    }
    st = query(h, TW_PROCESS_COMMAND_LINE_INFORMATION, buf, sizeof(buf) - sizeof(wchar_t), &got);
    if (st < 0 || !us->Buffer) {
        /* An exit code of STILL_ACTIVE (259) on purpose only keeps the alert. */
        *gone = GetExitCodeProcess(h, &code) && code != STILL_ACTIVE;
        if (!*gone)
            wprintf(L"not: komut satırı okunamadı (pid %lu, durum 0x%08lx)\n", pid, (unsigned long)st);
        CloseHandle(h);
        return NULL;
    }
    CloseHandle(h);
    /* Buffer must point inside buf, after the header, with room for the NUL. */
    chars = us->Length / sizeof(wchar_t);
    if ((BYTE *)us->Buffer < (BYTE *)(us + 1) ||
        (BYTE *)(us->Buffer + chars + 1) > (BYTE *)buf + sizeof(buf))
        return NULL;
    us->Buffer[chars] = L'\0';
    return us->Buffer;
}
