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

#define TW_FILE_DIRECTORY_FILE 0x00000001 /* CreateOptions flag (ntifs.h) */

static HANDLE g_stop_event;

static void print_usage(void)
{
    fwprintf(stderr, L"kullanım: tokenwatch [--version]\n");
}

static BOOL WINAPI on_ctrl(DWORD type)
{
    (void)type;
    SetEvent(g_stop_event);
    return TRUE;
}

static void on_process_event(PEVENT_RECORD rec)
{
    DWORD pid;
    wchar_t nt[MAX_PATH * 2], dos[MAX_PATH * 2];
    USHORT id = rec->EventHeader.EventDescriptor.Id;

    if (!etw_get_u32(rec, L"ProcessID", &pid))
        return;
    if (id == KP_EVENT_PROCESS_START) {
        if (etw_get_wstr(rec, L"ImageName", nt, ARRAYSIZE(nt)) &&
            paths_nt_to_dos(nt, dos, ARRAYSIZE(dos)))
            proc_add(pid, dos);
    } else if (id == KP_EVENT_PROCESS_STOP) {
        proc_remove(pid);
    }
}

static void dispatch(tw_event *ev)
{
    decision d = detect_event(ev);
    if (d.sev != SEV_NONE)
        alert_emit(&d, ev->pid, ev->exe, d.path);
}

static void on_file_create(PEVENT_RECORD rec, tw_event *ev)
{
    wchar_t nt[2048], dos[2048];
    ULONG64 options = 0;
    BOOL protected_path;

    if (!etw_get_wstr(rec, L"FileName", nt, ARRAYSIZE(nt)) ||
        !paths_nt_to_dos(nt, dos, ARRAYSIZE(dos)))
        dos[0] = L'\0';
    protected_path = dos[0] && rules_match(dos);
    /* Unprotected opens matter only if they reuse a tracked file_object. */
    if (!protected_path && !detect_tracks(ev->file_object))
        return;
    etw_get_fixed(rec, L"CreateOptions", &options);
    ev->is_directory = (options & TW_FILE_DIRECTORY_FILE) != 0;
    ev->path = dos[0] ? dos : NULL;
    if (protected_path)
        ev->exe = proc_lookup(ev->pid);
    dispatch(ev);
}

static void on_file_event(PEVENT_RECORD rec)
{
    USHORT id = rec->EventHeader.EventDescriptor.Id;
    tw_event ev;

    ZeroMemory(&ev, sizeof(ev));
    ev.pid = rec->EventHeader.ProcessId;
    ev.time_ms = GetTickCount64();
    if (!etw_get_fixed(rec, L"FileObject", &ev.file_object))
        return;

    if (id == KF_EVENT_CREATE) {
        ev.type = EV_CREATE;
        on_file_create(rec, &ev);
    } else if (id == KF_EVENT_READ || id == KF_EVENT_CLOSE) {
        /* Hot path: most reads are of unrelated files. */
        if (!detect_tracks(ev.file_object))
            return;
        ev.type = id == KF_EVENT_READ ? EV_READ : EV_CLOSE;
        if (ev.type == EV_READ)
            ev.exe = proc_lookup(ev.pid);
        dispatch(&ev);
    }
}

/* Runs on the ProcessTrace thread. */
static void on_event(PEVENT_RECORD rec, void *ctx)
{
    const EVENT_HEADER *h = &rec->EventHeader;
    (void)ctx;

    if (IsEqualGUID(&h->ProviderId, &KERNEL_PROCESS_PROVIDER))
        on_process_event(rec);
    else if (IsEqualGUID(&h->ProviderId, &KERNEL_FILE_PROVIDER))
        on_file_event(rec);
}

static void print_rules(void)
{
    wchar_t profile[MAX_PATH];
    int i;

    if (GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH))
        wprintf(L"izlenen profil: %ls\n", profile);
    for (i = 0; i < rules_count(); i++)
        wprintf(L"  kural %-9ls %ls\n", rules_get(i)->name, rules_get(i)->prefix);
    wprintf(L"  tuzak dosyası: %d\n", rules_decoy_count());
}

static int run(void)
{
    DWORD rc;
    HANDLE waits[2];

    paths_init();
    rules_init();
    print_rules();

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
    wprintf(L"izleniyor (çıkmak için Ctrl+C)\n");
    fflush(stdout);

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
    if (argc == 1)
        return run();
    print_usage();
    return 2;
}
