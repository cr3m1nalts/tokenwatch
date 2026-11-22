/* Test tool: opens (and with --read, reads) the given file, then discards the data.
   Use only on decoy files. It never prints, stores or sends file contents. */

#include <stdio.h>
#include <wchar.h>
#include <windows.h>

int wmain(int argc, wchar_t **argv)
{
    BOOL do_read = FALSE;
    const wchar_t *path;
    HANDLE h;
    char buf[4096];
    DWORD got = 0;

    if (argc == 3 && wcscmp(argv[1], L"--open-process") == 0) {
        /* M7a check: open with write access, write nothing, close. */
        DWORD pid = wcstoul(argv[2], NULL, 10);
        h = OpenProcess(PROCESS_VM_WRITE, FALSE, pid);
        if (!h) {
            fwprintf(stderr, L"open process failed: %lu\n", GetLastError());
            return 1;
        }
        CloseHandle(h);
        wprintf(L"pid %lu opened process %lu with PROCESS_VM_WRITE\n", GetCurrentProcessId(), pid);
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--read") == 0) {
        do_read = TRUE;
        path = argv[2];
    } else if (argc == 2) {
        path = argv[1];
    } else {
        fwprintf(stderr, L"usage: fake_reader [--read] <decoy file> | --open-process <pid>\n");
        return 2;
    }

    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"open failed: %lu\n", GetLastError());
        return 1;
    }
    if (do_read && !ReadFile(h, buf, sizeof(buf), &got, NULL))
        fwprintf(stderr, L"read failed: %lu\n", GetLastError());
    SecureZeroMemory(buf, sizeof(buf));
    CloseHandle(h);
    wprintf(L"pid %lu %ls %lu bytes\n", GetCurrentProcessId(), do_read ? L"read" : L"opened", got);
    return 0;
}
