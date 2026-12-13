/* Test tool (B3): floods the kernel file provider with harmless opens of its own temp files,
   and halfway through opens and reads one decoy file once. Measures whether TokenWatch still
   alerts on the decoy under load. Use only on decoy files; contents are discarded. */

#include <stdio.h>
#include <wchar.h>
#include <windows.h>

#define NFILES 64

static wchar_t g_dir[MAX_PATH];
static const wchar_t *g_fmt = L"%ls\\f%u.tmp"; /* "~" mode: f~%u.tmp */
static volatile LONG g_stop;
static volatile LONG64 g_opens, g_ok;

static DWORD WINAPI flood(LPVOID arg)
{
    wchar_t path[MAX_PATH];
    unsigned i = (unsigned)(ULONG_PTR)arg;
    LONG64 n = 0, ok = 0;
    while (!g_stop) {
        HANDLE h;
        swprintf_s(path, MAX_PATH, g_fmt, g_dir, i++ % NFILES);
        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
            ok++;
        }
        n++;
    }
    InterlockedAdd64(&g_opens, n);
    InterlockedAdd64(&g_ok, ok);
    return 0;
}

static BOOL read_decoy(const wchar_t *path)
{
    char buf[4096];
    DWORD got = 0;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"decoy open failed: %lu\n", GetLastError());
        return FALSE;
    }
    ReadFile(h, buf, sizeof(buf), &got, NULL);
    SecureZeroMemory(buf, sizeof(buf));
    CloseHandle(h);
    return TRUE;
}

int wmain(int argc, wchar_t **argv)
{
    HANDLE threads[64];
    DWORD secs, nthreads, i;
    ULONGLONG start, elapsed;
    wchar_t path[MAX_PATH];
    BOOL ok;

    /* "~": file names with '~'. Without a folder the files go into %TEMP%\flood_probe_<pid>. */
    if (argc < 4 || argc > 6 || (argc >= 5 && wcscmp(argv[4], L"~") != 0)) {
        fwprintf(stderr, L"usage: flood_probe <seconds> <threads 0-64> <decoy file> [~ [base folder]]\n");
        return 2;
    }
    if (argc >= 5)
        g_fmt = L"%ls\\f~%u.tmp";
    secs = wcstoul(argv[1], NULL, 10);
    nthreads = wcstoul(argv[2], NULL, 10);
    if (secs == 0 || nthreads > 64)
        return 2;

    if (argc == 6) {
        wcscpy_s(g_dir, MAX_PATH, argv[5]); /* files go straight into it, f~N.tmp */
    } else {
        GetTempPathW(MAX_PATH, g_dir);
        swprintf_s(path, MAX_PATH, L"%lsflood_probe_%lu", g_dir, GetCurrentProcessId());
        wcscpy_s(g_dir, MAX_PATH, path);
        CreateDirectoryW(g_dir, NULL);
    }
    for (i = 0; i < NFILES; i++) {
        HANDLE h;
        swprintf_s(path, MAX_PATH, g_fmt, g_dir, i);
        h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }

    start = GetTickCount64();
    for (i = 0; i < nthreads; i++)
        threads[i] = CreateThread(NULL, 0, flood, (LPVOID)(ULONG_PTR)(i * 7), 0, NULL);
    Sleep(secs * 500);
    ok = read_decoy(argv[3]);
    wprintf(L"decoy read at %llu ms: %ls\n", GetTickCount64() - start, ok ? L"ok" : L"FAILED");
    Sleep(secs * 500);
    g_stop = 1;
    if (nthreads)
        WaitForMultipleObjects(nthreads, threads, TRUE, INFINITE);
    elapsed = GetTickCount64() - start;
    wprintf(L"pid %lu threads %lu opens %lld (%lld succeeded) in %llu ms = %.0f opens/s\n",
            GetCurrentProcessId(), nthreads, g_opens, g_ok, elapsed, g_opens * 1000.0 / (double)elapsed);

    for (i = 0; i < NFILES; i++) {
        swprintf_s(path, MAX_PATH, g_fmt, g_dir, i);
        DeleteFileW(path);
    }
    if (argc != 6)
        RemoveDirectoryW(g_dir);
    return ok ? 0 : 1;
}
