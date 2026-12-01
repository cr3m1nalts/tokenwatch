/* Test tool for M7.5: loads one DLL, optionally frees (and deletes) it at once, then waits.
   Usage: dll_loader <dll> [--seconds N] [--free | --free-delete]. No network, starts no process. */
#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <wchar.h>
#include <windows.h>

int wmain(int argc, wchar_t **argv)
{
    const wchar_t *dll = NULL;
    DWORD seconds = 30;
    BOOL free_delete = FALSE, free_only = FALSE;
    HMODULE m;
    int i;

    _setmode(_fileno(stdout), _O_U16TEXT); /* Turkish text on the console */
    for (i = 1; i < argc; i++) {
        if (wcscmp(argv[i], L"--seconds") == 0 && i + 1 < argc)
            seconds = wcstoul(argv[++i], NULL, 10);
        else if (wcscmp(argv[i], L"--free-delete") == 0)
            free_delete = TRUE;
        else if (wcscmp(argv[i], L"--free") == 0)
            free_only = TRUE;
        else if (!dll)
            dll = argv[i];
        else
            dll = NULL, i = argc; /* extra argument: fall through to usage */
    }
    if (!dll) {
        wprintf(L"kullanım: dll_loader <dll> [--seconds N] [--free | --free-delete]\n");
        return 2;
    }
    m = LoadLibraryW(dll);
    if (!m) {
        wprintf(L"yüklenemedi (hata %lu): %ls\n", GetLastError(), dll);
        return 1;
    }
    wprintf(L"yüklendi: %ls\n", dll);
    if (free_delete) {
        /* Gives the monitor a file that is gone by the time it looks at it. */
        FreeLibrary(m);
        wprintf(L"bırakıldı, silme %ls\n", DeleteFileW(dll) ? L"başarılı" : L"başarısız");
    } else if (free_only) {
        /* Unloaded while the process lives on: no mapping left at the base to look at. */
        FreeLibrary(m);
        wprintf(L"bırakıldı\n");
    }
    Sleep(seconds * 1000);
    return 0;
}
