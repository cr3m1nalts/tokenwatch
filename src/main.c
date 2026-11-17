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
    fwprintf(stderr, L"kullanım: tokenwatch [--version | --install-decoys | --remove-decoys]\n"
                     L"argümansız: izlemeyi başlatır (yönetici gerekir)\n");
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
        alert_emit(&d, ev->pid, ev->exe);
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

/* Main thread: waits for stop, unexpected session end, queued alerts and tray messages. */
#define LOST_CHECK_MS 10000

static void check_lost(void)
{
    static ULONG last_events, last_buffers;
    ULONG events, buffers;
    if (!etw_lost(&events, &buffers))
        return;
    if (events > last_events || buffers > last_buffers)
        fwprintf(stderr, L"uyarı: ETW olay kaybı: %lu olay, %lu tampon (toplam)\n", events, buffers);
    last_events = events;
    last_buffers = buffers;
}

static void main_loop(void)
{
    HANDLE waits[3];
    MSG msg;

    waits[0] = g_stop_event;
    waits[1] = etw_thread();
    waits[2] = alert_queue_event();
    for (;;) {
        DWORD r = MsgWaitForMultipleObjects(3, waits, FALSE, LOST_CHECK_MS, QS_ALLINPUT);
        if (r == WAIT_TIMEOUT) {
            check_lost();
            continue;
        }
        if (r == WAIT_OBJECT_0)
            break;
        if (r == WAIT_OBJECT_0 + 1) {
            fwprintf(stderr, L"uyarı: ETW oturumu beklenmedik şekilde kapandı\n");
            break;
        }
        if (r == WAIT_OBJECT_0 + 2)
            alert_drain();
        else if (r == WAIT_OBJECT_0 + 3) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        } else {
            fwprintf(stderr, L"hata: bekleme başarısız (%lu)\n", GetLastError());
            break;
        }
    }
}

static BOOL is_elevated(void)
{
    HANDLE tok;
    TOKEN_ELEVATION el;
    DWORD n = 0;
    BOOL ok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return FALSE;
    ok = GetTokenInformation(tok, TokenElevation, &el, sizeof(el), &n) && el.TokenIsElevated;
    CloseHandle(tok);
    return ok;
}

static int run(void)
{
    DWORD rc;

    /* Check first, so a non-elevated run creates nothing under %ProgramData%. */
    if (!is_elevated()) {
        fwprintf(stderr, L"hata: yönetici yetkisi gerekli. Terminali yönetici olarak açın.\n");
        return 1;
    }
    paths_init();
    rules_init();
    rules_set_signature_check(proc_signature_ok);
    print_rules();
    if (!alert_init()) {
        fwprintf(stderr, L"hata: %%ProgramData%%\\TokenWatch hazırlanamadı (%lu)\n", GetLastError());
        return 1;
    }

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    /* A parent that ignores Ctrl+C passes that flag on; restore it so Ctrl+C always
       reaches on_ctrl and the ETW session is closed cleanly. */
    SetConsoleCtrlHandler(NULL, FALSE);
    if (!g_stop_event || !SetConsoleCtrlHandler(on_ctrl, TRUE)) {
        fwprintf(stderr, L"hata: başlatılamadı (%lu)\n", GetLastError());
        return 1;
    }

    rc = etw_start(on_event, NULL);
    if (rc != ERROR_SUCCESS) {
        if (rc == ERROR_ACCESS_DENIED)
            fwprintf(stderr, L"hata: yönetici yetkisi gerekli. Terminali yönetici olarak açın.\n");
        else
            fwprintf(stderr, L"hata: ETW oturumu açılamadı (%lu)\n", rc);
        alert_shutdown();
        return 1;
    }
    wprintf(L"izleniyor (çıkmak için Ctrl+C)\n");
    fflush(stdout);

    main_loop();
    etw_stop();
    alert_drain();
    alert_shutdown();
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
    if (argc == 2 && (wcscmp(argv[1], L"--install-decoys") == 0 ||
                      wcscmp(argv[1], L"--remove-decoys") == 0)) {
        if (!is_elevated()) {
            fwprintf(stderr, L"hata: yönetici yetkisi gerekli. Terminali yönetici olarak açın.\n");
            return 1;
        }
        return argv[1][2] == L'i' ? decoy_install() : decoy_remove();
    }
    print_usage();
    return 2;
}
