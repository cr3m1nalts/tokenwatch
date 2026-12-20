#include <fcntl.h>
#include <io.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <wchar.h>

#include "alert.h"
#include "autostart.h"
#include "decoy.h"
#include "detect.h"
#include "dllcheck.h"
#include "dllguard.h"
#include "etw.h"
#include "paths.h"
#include "proc.h"
#include "procguard.h"
#include "rules.h"
#include "ui.h"

#include <tlhelp32.h> /* after windows.h */

#define TW_FILE_DIRECTORY_FILE 0x00000001     /* CreateOptions flags (ntifs.h) */
#define TW_FILE_NON_DIRECTORY_FILE 0x00000040

static HANDLE g_stop_event;

/* Global\ and created by an elevated process: only admins can open it to stop the monitor,
   and a second start finds it (the second start would stop the first one's ETW session). */
#define STOP_EVENT_NAME L"Global\\TokenWatch-stop"
/* Owner Administrators whatever the owner policy, so a second start can tell a real
   TokenWatch from a non-admin who made the name first (anyone can create Global events). */
#define STOP_EVENT_SDDL L"O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)"

/* TRUE if the object's owner is Administrators or SYSTEM. h needs READ_CONTROL. */
static BOOL admin_owned(HANDLE h)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    BOOL ok;
    if (GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL,
                        &sd) != ERROR_SUCCESS)
        return FALSE;
    ok = owner && (IsWellKnownSid(owner, WinBuiltinAdministratorsSid) ||
                   IsWellKnownSid(owner, WinLocalSystemSid));
    LocalFree(sd);
    return ok;
}

static void print_usage(void)
{
    fwprintf(stderr, L"kullanım: tokenwatch [--version | --install-decoys | --remove-decoys | "
                     L"--no-audit | --stop | --autostart-on | --autostart-off]\n"
                     L"argümansız: izlemeyi başlatır (yönetici gerekir)\n"
                     L"--no-audit: süreç erişimi izlemesi kapalı başlatır (test için)\n"
                     L"--stop: çalışan TokenWatch'u düzgünce kapatır\n"
                     L"--autostart-on / --autostart-off: Windows açılınca başlatmayı açar / kapatır\n");
}

static int stop_running(void)
{
    HANDLE e = OpenEventW(EVENT_MODIFY_STATE, FALSE, STOP_EVENT_NAME);
    BOOL ok = e && SetEvent(e);
    if (e)
        CloseHandle(e);
    if (!ok)
        fwprintf(stderr, L"çalışan TokenWatch bulunamadı (%lu)\n", GetLastError());
    return ok ? 0 : 1;
}

/* --autostart-on / --autostart-off. */
static int set_autostart(BOOL on)
{
    wchar_t exe[MAX_PATH];
    HRESULT hr;

    if (!autostart_self(exe, MAX_PATH)) {
        fwprintf(stderr, L"hata: exe yolu alınamadı (%lu)\n", GetLastError());
        return 1;
    }
    hr = on ? autostart_enable(exe) : autostart_disable();
    if (hr == AUTOSTART_E_UNSAFE)
        fwprintf(stderr, L"hata: %ls\n", AUTOSTART_UNSAFE_TEXT);
    else if (FAILED(hr))
        fwprintf(stderr, L"hata: Görev Zamanlayıcı görevi %ls (0x%08lX)\n",
                 on ? L"oluşturulamadı" : L"silinemedi", (unsigned long)hr);
    else
        wprintf(L"Windows açılınca başlatma %ls.\n", on ? L"açıldı" : L"kapatıldı");
    return FAILED(hr) ? 1 : 0;
}

/* The logon task runs its path as admin with no prompt. If that exe or a folder above it
   became writable by non-admins since it was set up (or the path is gone, or now goes
   through a link), turn the task off instead of keeping it. The task's own path is checked,
   whichever exe runs now. This catches an ACL that changed, not an exe already swapped (that
   one runs its own code). This run goes on: starting by hand from any folder is allowed. */
static void check_autostart(void)
{
    BOOL exists = FALSE, safe = TRUE;
    HRESULT hr;

    if (FAILED(autostart_check_task(&exists, &safe)) || safe)
        return;
    hr = autostart_disable();
    fwprintf(stderr, L"uyarı: başlatma görevinin exe'si güvenli bir yerde değil; Windows açılınca başlatma "
                     L"%ls (0x%08lX)\n", SUCCEEDED(hr) ? L"kapatıldı" : L"kapatılamadı", (unsigned long)hr);
    ui_notice(AUTOSTART_TITLE,
              SUCCEEDED(hr) ? L"Windows açılınca başlatma görevinin çalıştırdığı exe ya da üstündeki bir klasör "
                              L"artık yönetici olmayanlarca yazılabiliyor (ya da exe yerinde değil). Herhangi "
                              L"bir program exe'yi değiştirip bir sonraki oturum açılışında yönetici yetkisi "
                              L"alabileceği için Windows açılınca başlatma kapatıldı. Exe'yi C:\\Program Files\\TokenWatch "
                              L"gibi yalnızca yöneticilerin yazabildiği bir klasöre taşıyıp ayarı yeniden açın."
                            : L"Windows açılınca başlatma görevinin çalıştırdığı exe ya da üstündeki bir klasör "
                              L"artık yönetici olmayanlarca yazılabiliyor, ama Windows açılınca başlatma kapatılamadı. Görev "
                              L"Zamanlayıcı'dan TokenWatch görevini silin ya da exe'yi yalnızca yöneticilerin "
                              L"yazabildiği bir klasöre taşıyın.",
              TRUE);
}

static void dispatch(tw_event *ev)
{
    decision d = detect_event(ev);
    if (d.sev != SEV_NONE) {
        if (ev->pid != 0 && ev->exe != NULL) {
            const wchar_t *dn = NULL;
            if (!proc_process_signed(ev->pid, ev->exe, TRUE, &dn))
                dn = NULL;
            alert_emit_signed(&d, ev->pid, ev->exe, dn);
        } else {
            alert_emit(&d, ev->pid, ev->exe);
        }
    }
}

/* M7b: a protected process started; check its command line for a debugging port. */
static void check_start(DWORD pid, const wchar_t *exe, PEVENT_RECORD rec)
{
    tw_event ev;
    BOOL gone;

    if (!rules_owner(exe))
        return;
    ZeroMemory(&ev, sizeof(ev));
    ev.type = EV_PROC_START;
    ev.time_ms = GetTickCount64();
    ev.path = exe;
    /* A process that already exited holds no debugging port: nothing to judge. Short-lived
       helpers (Discord video-codec-probe, Steam gldriverquery, updaters) may end before the
       event arrives (~0.1 s); each used to give an ORTA "komut satırı okunamadı". */
    ev.cmdline = procguard_cmdline(pid, &gone);
    if (!ev.cmdline && gone)
        return;
    /* The alert names the creator: it chose the arguments. The header pid is the real
       creator; ParentProcessID can be spoofed (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS). */
    ev.pid = rec->EventHeader.ProcessId;
    ev.exe = proc_lookup(ev.pid);
    dispatch(&ev);
}

/* M7.5: hot path, every image load on the machine. Only cached-offset reads and the
   pid filter here; the ACL, signature and hash checks run on the DLL worker. */
static void on_image_load(PEVENT_RECORD rec)
{
    ULONG64 pid = 0, base = 0, size = 0;
    const wchar_t *exe;
    wchar_t nt[MAX_PATH * 2], dos[MAX_PATH * 2];

    if (!etw_get_fixed(rec, L"ProcessID", &pid))
        return;
    exe = proc_lookup((DWORD)pid);
    if (!rules_owner(exe))
        return;
    if (!etw_get_fixed(rec, L"ImageBase", &base))
        base = 0;
    if (!etw_get_fixed(rec, L"ImageSize", &size))
        size = 0;
    /* Unreadable name: an empty path still gets checked (mapped file or unverified). */
    if (!etw_get_wstr(rec, L"ImageName", nt, ARRAYSIZE(nt)) ||
        !paths_nt_to_dos(nt, dos, ARRAYSIZE(dos)))
        dos[0] = L'\0';
    /* Without PROCESS_TRACE_MODE_RAW_TIMESTAMP, ETW hands out TimeStamp as FILETIME
       system time whatever the session's ClockType. */
    dllguard_post_load((DWORD)pid, exe, dos, base, size,
                       (ULONG64)rec->EventHeader.TimeStamp.QuadPart);
}

static void on_process_event(PEVENT_RECORD rec)
{
    DWORD pid;
    wchar_t nt[MAX_PATH * 2], dos[MAX_PATH * 2];
    USHORT id = rec->EventHeader.EventDescriptor.Id;

    if (id == KP_EVENT_IMAGE_LOAD) {
        on_image_load(rec);
        return;
    }
    if (!etw_get_u32(rec, L"ProcessID", &pid))
        return;
    if (id == KP_EVENT_PROCESS_START) {
        if (etw_get_wstr(rec, L"ImageName", nt, ARRAYSIZE(nt)) &&
            paths_nt_to_dos(nt, dos, ARRAYSIZE(dos))) {
            /* A creator started before TokenWatch is not in the table yet: add it first. */
            proc_lookup(rec->EventHeader.ProcessId);
            proc_add(pid, dos, rec->EventHeader.ProcessId);
            /* The stored path: an 8.3 name in dos would not match the rule. */
            check_start(pid, proc_lookup(pid), rec);
        } else {
            proc_evict(pid);
        }
    } else if (id == KP_EVENT_PROCESS_STOP) {
        proc_remove(pid);
        dllguard_post_exit(pid);
    }
}

/* M7a: some process opened another; cheap mask check first, most opens are queries. */
static void on_audit_event(PEVENT_RECORD rec)
{
    tw_event ev;
    ULONG64 target = 0, access = 0, status = 0;

    if (rec->EventHeader.EventDescriptor.Id != KA_EVENT_OPEN_PROCESS ||
        !etw_get_fixed(rec, L"DesiredAccess", &access) ||
        !(access & DETECT_WATCHED_ACCESS) ||
        !etw_get_fixed(rec, L"TargetProcessId", &target))
        return;
    /* Denied opens give the caller nothing. */
    if (etw_get_fixed(rec, L"ReturnCode", &status) && status != 0)
        return;
    ZeroMemory(&ev, sizeof(ev));
    ev.type = EV_PROC_OPEN;
    ev.pid = rec->EventHeader.ProcessId;
    if (ev.pid == (DWORD)target)
        return;
    ev.time_ms = GetTickCount64();
    ev.access = (DWORD)access;
    ev.path = proc_lookup((DWORD)target);
    if (!rules_owner(ev.path))
        return;
    ev.exe = proc_lookup(ev.pid);
    ev.from_descendant = proc_descends_from(ev.pid, (DWORD)target);
    ev.shares_starter = proc_shares_starter(ev.pid, (DWORD)target);
    dispatch(&ev);
}

static void on_file_create(PEVENT_RECORD rec, tw_event *ev)
{
    wchar_t nt[2048], dos[2048];
    ULONG64 options = 0;
    BOOL protected_path;

    if (!etw_get_wstr(rec, L"FileName", nt, ARRAYSIZE(nt)))
        nt[0] = L'\0';
    /* The name is as opened: "x::$DATA" and 8.3 short names reach the same file. */
    paths_strip_streams(nt);
    /* M7c: shadow copy paths have no drive letter; raw devices have no file path. */
    if (paths_is_raw_device(nt) || paths_shadow_rest(nt)) {
        const wchar_t *rest = paths_shadow_rest(nt);
        if (rest ? !rules_match_shadow(rest) : !rules_raw_disk_enabled())
            return;
        ev->type = rest ? EV_SHADOW_OPEN : EV_RAW_OPEN;
        ev->path = rest ? rest : nt;
        ev->exe = proc_lookup(ev->pid);
        dispatch(ev);
        return;
    }
    /* Through \\localhost\C$ the volume path is opened by SYSTEM, which is always allowed;
       only this event names the program that asked. */
    if (!nt[0] || (!paths_nt_to_dos(nt, dos, ARRAYSIZE(dos)) &&
                   !paths_admin_share_to_dos(nt, dos, ARRAYSIZE(dos))))
        dos[0] = L'\0';
    paths_expand_short_fast(dos, ARRAYSIZE(dos), ev->time_ms, rules_dir_relevant);
    etw_get_fixed(rec, L"CreateOptions", &options);
    ev->is_directory = (options & TW_FILE_DIRECTORY_FILE) != 0;
    ev->not_directory = (options & TW_FILE_NON_DIRECTORY_FILE) != 0;
    /* Same choice as detect_event's EV_CREATE (see there). */
    protected_path = dos[0] && ((!ev->is_directory && rules_match(dos)) ||
                                (!ev->not_directory &&
                                 rules_match_dir(dos, ev->is_directory ? -1 : 2)));
    /* Unprotected opens matter only if they reuse a tracked file_object. */
    if (!protected_path && !detect_tracks(ev->file_object))
        return;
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
        if (ev.type == EV_READ) {
            ULONG64 flags = 0;
            ev.exe = proc_lookup(ev.pid);
            etw_get_fixed(rec, L"IOFlags", &flags);
            ev.io_flags = (DWORD)flags;
        }
        dispatch(&ev);
    } else if (id == KF_EVENT_RENAME_PATH || id == KF_EVENT_SETLINK_PATH) {
        if (!detect_tracks(ev.file_object))
            return;
        ev.type = EV_LINK;
        ev.access = id == KF_EVENT_RENAME_PATH ? DETECT_LINK_RENAME : 0;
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
    else if (IsEqualGUID(&h->ProviderId, &KERNEL_AUDIT_API_PROVIDER))
        on_audit_event(rec);
}

static void print_rules(void)
{
    wchar_t profile[MAX_PATH];
    int i;

    if (paths_expand_vars(L"%USERPROFILE%", profile, MAX_PATH))
        wprintf(L"izlenen profil: %ls\n", profile);
    for (i = 0; i < rules_count(); i++)
        wprintf(L"  kural %-9ls %ls\n", rules_get(i)->name, rules_get(i)->prefix);
    wprintf(L"  tuzak dosyası: %d\n", rules_decoy_count());
}

/* Main thread: waits for stop, unexpected session end, queued alerts and tray messages. */
#define LOST_CHECK_MS 10000

/* Normal use loses nothing; a flood of opens (B3, measured 2026-12-13) made the session drop
   events, decoy reads included. So any silent loss is itself an ORTA alert. */
static void emit_loss(const wchar_t *why)
{
    decision d = { SEV_ORTA, L"olayları kaçırdı", rules_etw_lost(), NULL, NULL, 0, why };
    fwprintf(stderr, L"uyarı: %ls\n", why);
    alert_emit(&d, 0, NULL);
}

static void check_lost(void)
{
    static ULONG last_events, last_buffers;
    static LONG last_dropped, last_evicted, last_short;
    wchar_t why[DECISION_WHY_CCH];
    ULONG events, buffers;
    LONG dropped = dllguard_dropped(), evicted = detect_evicted();
    LONG short_skip = paths_short_skipped(), hash_skip = proc_hash_skipped();
    static LONG last_hash;
    if (dropped > last_dropped &&
        paths_format(why, ARRAYSIZE(why), L"DLL denetim kuyruğu doldu: %ld yükleme denetlenmedi",
                     dropped - last_dropped))
        emit_loss(why);
    last_dropped = dropped;
    if (evicted > last_evicted &&
        paths_format(why, ARRAYSIZE(why),
                     L"izleme tablosu doldu: %ld açık dosya izlemeden çıktı; okumaları ve taşınmaları görülmeyecek",
                     evicted - last_evicted))
        emit_loss(why);
    last_evicted = evicted;
    if (short_skip > last_short &&
        paths_format(why, ARRAYSIZE(why),
                     L"kısa ad seli: %ld yol (~) çözülmeden geçti; bu yollardan okumalar görülmemiş olabilir",
                     short_skip - last_short))
        emit_loss(why);
    last_short = short_skip;
    if (hash_skip > last_hash &&
        paths_format(why, ARRAYSIZE(why),
                     L"imza denetimi seli: %ld süreç imzası denetlenmeden güvenilmez sayıldı",
                     hash_skip - last_hash))
        emit_loss(why);
    last_hash = hash_skip;
    {
        static LONG last_procs, last_dns;
        LONG procs = proc_table_lost(), dns = proc_signer_table_lost();
        if (procs > last_procs &&
            paths_format(why, ARRAYSIZE(why),
                         L"süreç tablosu doldu: %ld süreç kaydedilmedi; bunlar bilinmeyen sayıldı, DLL denetimleri atlandı",
                         procs - last_procs))
            emit_loss(why);
        last_procs = procs;
        if (dns > last_dns &&
            paths_format(why, ARRAYSIZE(why),
                         L"imzacı tablosu doldu: %ld imzalı süreç imzasız sayıldı", dns - last_dns))
            emit_loss(why);
        last_dns = dns;
    }
    if (!etw_lost(&events, &buffers))
        return;
    if ((events > last_events || buffers > last_buffers) &&
        paths_format(why, ARRAYSIZE(why),
                     L"ETW: son %d sn: %lu olay, %lu tampon kayboldu; bu sürede dosya okumaları görülmemiş olabilir",
                     LOST_CHECK_MS / 1000, events - last_events, buffers - last_buffers))
        emit_loss(why);
    last_events = events;
    last_buffers = buffers;
}

static VOID CALLBACK lost_timer(HWND hwnd, UINT msg, UINT_PTR id, DWORD time)
{
    (void)hwnd;
    (void)msg;
    (void)id;
    (void)time;
    check_lost();
}

/* TRUE if it ended because the ETW session did, not on a stop request. */
static BOOL main_loop(void)
{
    HANDLE waits[3];
    MSG msg;
    BOOL etw_ended = FALSE;
    /* A thread timer, not the wait's timeout: that one restarted on every wake, so a steady
       alert stream starved the check, and modal loops (dialogs, tray menu) dispatch it too. */
    UINT_PTR timer = SetTimer(NULL, 0, LOST_CHECK_MS, lost_timer);

    if (!timer)
        fwprintf(stderr, L"uyarı: kayıp denetimi zamanlayıcısı kurulamadı (%lu)\n", GetLastError());
    waits[0] = g_stop_event;
    waits[1] = etw_thread();
    waits[2] = alert_queue_event();
    for (;;) {
        DWORD r = MsgWaitForMultipleObjectsEx(3, waits, timer ? INFINITE : LOST_CHECK_MS, QS_ALLINPUT,
                                              MWMO_INPUTAVAILABLE);
        if (r == WAIT_TIMEOUT) {
            check_lost();
            continue;
        }
        if (r == WAIT_OBJECT_0)
            break;
        if (r == WAIT_OBJECT_0 + 1) {
            fwprintf(stderr, L"uyarı: ETW oturumu beklenmedik şekilde kapandı\n");
            etw_ended = TRUE;
            break;
        }
        if (r == WAIT_OBJECT_0 + 2) {
            alert_drain();
        } else if (r != WAIT_OBJECT_0 + 3) {
            fwprintf(stderr, L"hata: bekleme başarısız (%lu)\n", GetLastError());
            break;
        }
        /* After every wake: a steady alert stream (lowest index wins) must not starve them. */
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (!ui_is_dialog_message(&msg)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    if (timer)
        KillTimer(NULL, timer);
    return etw_ended;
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

/* csrss and other boot-time processes deny even PROCESS_QUERY_LIMITED_INFORMATION
   to Administrators; SeDebugPrivilege lets proc_lookup read their real image path. */
static BOOL enable_debug_privilege(void)
{
    HANDLE tok;
    TOKEN_PRIVILEGES tp;
    BOOL ok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok))
        return FALSE;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    ok = LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &tp.Privileges[0].Luid)
         && AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL)
         && GetLastError() != ERROR_NOT_ALL_ASSIGNED;
    CloseHandle(tok);
    return ok;
}

/* Fails with ERROR_BAD_LENGTH while the process is loading modules: try again. */
static HANDLE snapshot_modules(DWORD pid)
{
    HANDLE h;
    int tries = 0;
    while ((h = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)) ==
               INVALID_HANDLE_VALUE &&
           GetLastError() == ERROR_BAD_LENGTH && ++tries < 5)
        Sleep(20);
    return h;
}

/* M7.5: DLLs already loaded before the session started. Own thread, so no proc_lookup
   (ETW thread only); loads ETW also reports are deduplicated by the suppression table.
   Waits for queue space instead of dropping; ends once dllguard_stop has begun. */
static DWORD WINAPI scan_running(LPVOID arg)
{
    HANDLE procs = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    BOOL more, stopped = FALSE;
    FILETIME ft;
    ULONG64 start;

    (void)arg;
    /* Every module listed below was loaded before now: a file changed later is not it. */
    GetSystemTimePreciseAsFileTime(&ft);
    start = ((ULONG64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    if (procs == INVALID_HANDLE_VALUE)
        return 0;
    pe.dwSize = sizeof(pe);
    for (more = Process32FirstW(procs, &pe); more && !stopped;
         more = Process32NextW(procs, &pe)) {
        wchar_t exe[MAX_PATH];
        DWORD n = MAX_PATH;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
        HANDLE mods;
        MODULEENTRY32W me;
        BOOL m;

        if (!h)
            continue;
        if (!QueryFullProcessImageNameW(h, 0, exe, &n))
            n = 0;
        CloseHandle(h);
        if (n == 0 || !rules_owner(exe))
            continue;
        mods = snapshot_modules(pe.th32ProcessID);
        if (mods == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            wchar_t shown[MAX_PATH];
            if (err != ERROR_ACCESS_DENIED) {
                paths_display(shown, ARRAYSIZE(shown), exe);
                fwprintf(stderr, L"uyarı: %lu (%ls) modülleri okunamadı (%lu); DLL'leri denetlenmedi\n",
                         pe.th32ProcessID, shown, err);
            }
            continue;
        }
        me.dwSize = sizeof(me);
        for (m = Module32FirstW(mods, &me); m && !stopped; m = Module32NextW(mods, &me))
            stopped = !dllguard_post_load_wait(pe.th32ProcessID, exe, me.szExePath,
                                               (ULONG64)(ULONG_PTR)me.modBaseAddr,
                                               me.modBaseSize, start);
        CloseHandle(mods);
    }
    CloseHandle(procs);
    return 0;
}

static BOOL g_windowed; /* started without a console: errors need a box */

/* "hata: ..." on stderr, and on screen when nobody reads that: a start that fails without a
   word looks like a TokenWatch that runs. */
static void fail(const wchar_t *fmt, ...)
{
    wchar_t text[512];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(text, ARRAYSIZE(text), _TRUNCATE, fmt, ap);
    va_end(ap);
    fwprintf(stderr, L"hata: %ls\n", text);
    if (g_windowed)
        MessageBoxW(NULL, text, L"TokenWatch", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
}

static int run(void)
{
    DWORD rc;
    HANDLE scan = NULL;
    BOOL dll_ok, stop_squatted = FALSE, etw_ended;
    wchar_t twdir[MAX_PATH];

    /* Check first, so a non-elevated run creates nothing under %ProgramData%. */
    if (!is_elevated()) {
        fail(L"yönetici yetkisi gerekli. Terminali yönetici olarak açın.");
        return 1;
    }
    {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
        DWORD err;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(STOP_EVENT_SDDL, SDDL_REVISION_1,
                                                                  &sa.lpSecurityDescriptor, NULL)) {
            fail(L"başlatılamadı (%lu)", GetLastError());
            return 1;
        }
        g_stop_event = CreateEventW(&sa, TRUE, FALSE, STOP_EVENT_NAME);
        err = GetLastError();
        LocalFree(sa.lpSecurityDescriptor);
        if (g_stop_event && err == ERROR_ALREADY_EXISTS && admin_owned(g_stop_event)) {
            /* Already running: show that one instead of starting a second monitor. */
            HWND tray = FindWindowW(ALERT_TRAY_CLASS, NULL);
            if (tray)
                PostMessageW(tray, RegisterWindowMessageW(ALERT_SHOW_MESSAGE), 0, 0);
            else
                fail(L"TokenWatch zaten çalışıyor, ama penceresi bu oturumda değil (başka bir kullanıcı "
                     L"başlatmış olabilir). Bu hesabın dosyaları şu anda izlenmiyor.");
            CloseHandle(g_stop_event);
            return 0;
        }
        /* A non-admin made the name first (theirs, or locked us out): monitor anyway with a
           private event, so tray Çıkış still works; only --stop cannot reach this run. */
        if ((g_stop_event && err == ERROR_ALREADY_EXISTS) || (!g_stop_event && err == ERROR_ACCESS_DENIED)) {
            if (g_stop_event)
                CloseHandle(g_stop_event);
            g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
            stop_squatted = TRUE;
        } else {
            SetLastError(err);
        }
    }
    if (!g_stop_event) {
        fail(L"başlatılamadı (%lu)", GetLastError());
        return 1;
    }
    /* Fail closed: without it, unreadable callers keep exe=NULL and still alert. */
    if (!enable_debug_privilege())
        fwprintf(stderr, L"uyarı: SeDebugPrivilege açılamadı (%lu); bazı sistem süreçleri 'bilinmiyor' görünebilir\n",
                 GetLastError());
    paths_init();
    /* Before rules_init: config_trusted relies on the folder being admin-only. */
    if (!paths_expand_vars(L"%ProgramData%\\TokenWatch", twdir, MAX_PATH) ||
        !paths_ensure_private_dir(twdir)) {
        fail(L"%%ProgramData%%\\TokenWatch hazırlanamadı (%lu)", GetLastError());
        return 1;
    }
    rules_init();
    rules_set_signature_check(proc_process_signed);
    print_rules();
    if (!alert_init()) {
        fail(L"%%ProgramData%%\\TokenWatch hazırlanamadı (%lu)", GetLastError());
        return 1;
    }

    if (!ui_init(g_stop_event))
        fwprintf(stderr, L"uyarı: pencere oluşturulamadı (%lu); tepsi simgesi pencere açmayacak\n",
                 GetLastError());

    dllguard_set_os(dllcheck_os());
    dll_ok = dllguard_start(alert_emit);
    if (!dll_ok)
        fwprintf(stderr, L"uyarı: DLL denetimi başlatılamadı (%lu); DLL yüklemeleri denetlenmeyecek\n",
                 GetLastError());

    rc = etw_start(on_event, NULL);
    if (rc != ERROR_SUCCESS) {
        dllguard_stop();
        ui_shutdown(); /* no icon that says "izliyor" behind the box */
        alert_shutdown();
        if (rc == ERROR_ACCESS_DENIED)
            fail(L"yönetici yetkisi gerekli. Terminali yönetici olarak açın.");
        else
            fail(L"ETW oturumu açılamadı (%lu)", rc);
        return 1;
    }
    {
        ui_status st;
        st.audit_ok = etw_audit_enabled();
        ui_set_status(&st);
    }
    check_autostart();
    if (rules_appdata_redirected()) {
        decision d = { SEV_ORTA, L"AppData klasörü yönlendirilmiş", rules_etw_lost(), NULL, NULL, 0,
                       L"AppData bu hesapta başka bir klasöre yönlendirilmiş; iki konum da izleniyor. "
                       L"Bunu siz yapmadıysanız bir program izlemeyi atlatmaya çalışmış olabilir" };
        fwprintf(stderr, L"uyarı: %ls\n", d.why);
        alert_emit(&d, 0, NULL);
    }
    if (stop_squatted) {
        decision d = { SEV_YUKSEK, L"durdurma nesnesi ele geçirilmiş", rules_etw_lost(), NULL, NULL, 0,
                       L"başka bir program Global\\TokenWatch-stop nesnesini önce oluşturdu; izleme sürüyor "
                       L"ama tokenwatch --stop bu oturumu durduramaz" };
        fwprintf(stderr, L"uyarı: %ls\n", d.why);
        alert_emit(&d, 0, NULL);
    }
    /* Own thread: main_loop keeps draining alerts while the scan fills the queue. Not
       without a worker: nothing would free space and stop could not wake the scan. */
    if (dll_ok)
        scan = CreateThread(NULL, 0, scan_running, NULL, 0, NULL);
    if (dll_ok && !scan)
        fwprintf(stderr, L"uyarı: açılış DLL taraması başlatılamadı (%lu)\n", GetLastError());
    wprintf(L"izleniyor (çıkmak için tepsi > Çıkış ya da tokenwatch --stop)\n");
    fflush(stdout);

    etw_ended = main_loop();
    etw_stop();
    /* Stop wakes a scan waiting for queue space; it then ends at its next post. */
    dllguard_stop();
    if (scan) {
        WaitForSingleObject(scan, INFINITE);
        CloseHandle(scan);
    }
    if (etw_ended) {
        /* Stopped from outside (another admin tool) or failed: monitoring is off, say so. */
        decision d = { SEV_YUKSEK, L"izleme durdu", rules_etw_lost(), NULL, NULL, 0,
                       L"ETW oturumu beklenmedik şekilde kapandı; TokenWatch artık izlemiyor" };
        alert_emit(&d, 0, NULL);
    }
    alert_drain();
    if (etw_ended)
        ui_notice(L"TokenWatch", L"İzleme oturumu (ETW) beklenmedik şekilde kapandı; TokenWatch artık "
                                 L"izlemiyor ve kapanacak. Başka bir yönetici aracı oturumu durdurmuş "
                                 L"olabilir. TokenWatch'ı yeniden başlatın.", TRUE);
    ui_shutdown();
    alert_shutdown();
    wprintf(L"oturum kapatıldı\n");
    return etw_ended ? 1 : 0;
}

/* A window app has no console: unless the caller captures stderr (test scripts do), both
   streams go to the log the About page shows. Its folder is made private first. rotate: this
   start would monitor; the log is rotated only if no TokenWatch runs, else that one would
   keep writing into the renamed .old file. */
static void open_log(BOOL rotate)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH], old[MAX_PATH];
    WIN32_FILE_ATTRIBUTE_DATA fa;
    HANDLE h;
    FILE *f;
    int fd;

    if (!is_elevated() || !paths_expand_vars(L"%ProgramData%\\TokenWatch", dir, MAX_PATH) ||
        !paths_ensure_private_dir(dir) ||
        !paths_format(path, MAX_PATH, L"%ls\\%ls", dir, TW_LOG_NAME) ||
        !paths_format(old, MAX_PATH, L"%ls.old", path))
        return;
    if (rotate) {
        HANDLE running = OpenEventW(SYNCHRONIZE | READ_CONTROL, FALSE, STOP_EVENT_NAME);
        rotate = !running || !admin_owned(running);
        if (running)
            CloseHandle(running);
    }
    if (rotate && GetFileAttributesExW(path, GetFileExInfoStandard, &fa) &&
        (fa.nFileSizeHigh || fa.nFileSizeLow > TW_LOG_MAX))
        MoveFileExW(path, old, MOVEFILE_REPLACE_EXISTING);
    /* Shared for reading (the About page shows it while we append). A window app starts
       with invalid std streams: reopen both on NUL for real descriptors, then point them
       at the log. */
    h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return;
    paths_own_by_admins(path);
    fd = _open_osfhandle((intptr_t)h, _O_APPEND | _O_WRONLY);
    if (fd < 0) {
        CloseHandle(h);
        return;
    }
    if (_wfreopen_s(&f, L"NUL", L"w", stdout) != 0 || _wfreopen_s(&f, L"NUL", L"w", stderr) != 0 ||
        _dup2(fd, _fileno(stdout)) != 0 || _dup2(fd, _fileno(stderr)) != 0) {
        _close(fd);
        return;
    }
    _close(fd);
    _setmode(_fileno(stdout), _O_U8TEXT);
    _setmode(_fileno(stderr), _O_U8TEXT);
    setvbuf(stdout, NULL, _IONBF, 0);
    {
        SYSTEMTIME st;
        GetLocalTime(&st);
        fwprintf(stderr, L"--- %04u-%02u-%02u %02u:%02u:%02u tokenwatch %ls başladı\n", st.wYear,
                 st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, TW_VERSION);
    }
}

int wmain(int argc, wchar_t **argv)
{
    /* Later loads (COM, the shell) also skip the exe's folder; see /DEPENDENTLOADFLAG. */
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (GetStdHandle(STD_ERROR_HANDLE)) {
        _setmode(_fileno(stdout), _O_U16TEXT);
        _setmode(_fileno(stderr), _O_U16TEXT);
    } else {
        g_windowed = TRUE;
        open_log(argc == 1 || (argc == 2 && wcscmp(argv[1], L"--no-audit") == 0));
    }

    if (argc == 2 && wcscmp(argv[1], L"--version") == 0) {
        wprintf(L"tokenwatch %ls\n", TW_VERSION);
        return 0;
    }
    if (argc == 1)
        return run();
    if (argc == 2 && wcscmp(argv[1], L"--stop") == 0)
        return stop_running();
    if (argc == 2 && wcscmp(argv[1], L"--no-audit") == 0) {
        etw_disable_audit();
        wprintf(L"Süreç erişimi izleme kapalı (--no-audit).\n");
        return run();
    }
    if (argc == 2 && (wcscmp(argv[1], L"--autostart-on") == 0 ||
                      wcscmp(argv[1], L"--autostart-off") == 0)) {
        if (!is_elevated()) {
            fwprintf(stderr, L"hata: yönetici yetkisi gerekli. Terminali yönetici olarak açın.\n");
            return 1;
        }
        return set_autostart(wcscmp(argv[1], L"--autostart-on") == 0);
    }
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
