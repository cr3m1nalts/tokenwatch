#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <wchar.h>

#include "alert.h"
#include "decoy.h"
#include "detect.h"
#include "etw.h"
#include "paths.h"
#include "proc.h"
#include "procguard.h"
#include "rules.h"

static HANDLE g_stop_event;
static wchar_t g_watch_dir[MAX_PATH];

static void print_usage(void)
{
    fwprintf(stderr, L"kullanım: tokenwatch [--version] [--watch-dir <yol>]\n");
}

static BOOL WINAPI on_ctrl(DWORD type)
{
    (void)type;
    SetEvent(g_stop_event);
    return TRUE;
}

/* Runs on the ProcessTrace thread. M1: print opens under the watch dir. */
static void on_event(PEVENT_RECORD rec, void *ctx)
{
    wchar_t nt[2048], dos[2048];
    (void)ctx;

    if (!IsEqualGUID(&rec->EventHeader.ProviderId, &KERNEL_FILE_PROVIDER) ||
        rec->EventHeader.EventDescriptor.Id != KF_EVENT_CREATE)
        return;
    if (!etw_get_wstr(rec, L"FileName", nt, ARRAYSIZE(nt)))
        return;
    if (!paths_nt_to_dos(nt, dos, ARRAYSIZE(dos)))
        return;
    if (!paths_under_dir(dos, g_watch_dir))
        return;
    wprintf(L"pid %lu  %ls\n", rec->EventHeader.ProcessId, dos);
    fflush(stdout);
}

static int run(void)
{
    DWORD rc;
    HANDLE waits[2];

    paths_init();

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event || !SetConsoleCtrlHandler(on_ctrl, TRUE)) {
        fwprintf(stderr, L"hata: başlatılamadı (%lu)\n", GetLastError());
        return 1;
    }

    rc = etw_start(on_event, NULL);
    if (rc == ERROR_ACCESS_DENIED) {
        fwprintf(stderr, L"hata: yönetici yetkisi gerekli. Terminali yönetici olarak açın.\n");
        return 1;
    }
    if (rc != ERROR_SUCCESS) {
        fwprintf(stderr, L"hata: ETW oturumu açılamadı (%lu)\n", rc);
        return 1;
    }
    wprintf(L"izleniyor: %ls (çıkmak için Ctrl+C)\n", g_watch_dir);

    waits[0] = g_stop_event;
    waits[1] = etw_thread();
    if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) == WAIT_OBJECT_0 + 1)
        fwprintf(stderr, L"uyarı: ETW oturumu beklenmedik şekilde kapandı\n");

    etw_stop();
    wprintf(L"oturum kapatıldı\n");
    return 0;
}

int wmain(int argc, wchar_t **argv)
{
    _setmode(_fileno(stdout), _O_U16TEXT);
    _setmode(_fileno(stderr), _O_U16TEXT);

    if (argc == 2 && wcscmp(argv[1], L"--version") == 0) {
        wprintf(L"tokenwatch %ls\n", TW_VERSION);
        return 0;
    }
    if (argc == 3 && wcscmp(argv[1], L"--watch-dir") == 0) {
        DWORD n = GetFullPathNameW(argv[2], MAX_PATH, g_watch_dir, NULL);
        if (n == 0 || n >= MAX_PATH) {
            fwprintf(stderr, L"hata: geçersiz yol: %ls\n", argv[2]);
            return 2;
        }
        paths_normalize(g_watch_dir);
        return run();
    }
    print_usage();
    return 2;
}
