#include "alert.h"

#include <shellapi.h>
#include <stdio.h>
#include <wchar.h>

#include "paths.h"
#include "status.h"

#define QUEUE_MAX 256
#define HIGH_HISTORY 32
#define WM_TRAY (WM_APP + 1)
#define WM_TW_DRAIN (WM_APP + 2) /* posted by alert_emit: modal loops dispatch it too */
#define TRAY_ID 1
#define TRAY_RETRY_TIMER 1
#define TRAY_RETRY_MS 5000
#define NOTICE_BALLOON_MS 60000 /* at most one ORTA monitoring-gap balloon a minute */

/* Queue: filled by the ETW thread, drained by the main thread. */
static CRITICAL_SECTION g_lock;
static HANDLE g_queue_event;
static alert_rec g_queue[QUEUE_MAX];
static int g_head, g_len;
static LONG g_dropped;

/* Main thread only. */
static wchar_t g_dir[MAX_PATH];
static wchar_t g_jsonl[MAX_PATH];
static alert_tray_cb g_cb;
static alert_rec g_high[HIGH_HISTORY]; /* unread, oldest first */
static int g_high_count;
/* Set before the ETW thread starts, cleared after it stopped: alert_emit reads it there. */
static HWND g_wnd;
static UINT g_show_msg; /* ALERT_SHOW_MESSAGE */
static UINT g_taskbar_msg; /* "TaskbarCreated": Explorer (re)started */
static NOTIFYICONDATAW g_nid;
static BOOL g_tray;
static BOOL g_notice_balloon; /* the last balloon was an ORTA notice, listed only in the history */
static BOOL g_draining, g_drain_again;
static HICON g_icons[3]; /* indexed by TW_TRAY_*; owned by the caller, NULL = fallback */
static BOOL g_restricted;
static FILETIME g_last_logged;
static BOOL g_has_logged;

/* ---- escaping ---------------------------------------------------------- */

static BOOL append(wchar_t *out, size_t cch, size_t *n, const wchar_t *s)
{
    size_t len = wcslen(s);
    if (*n + len >= cch)
        return FALSE;
    wmemcpy(out + *n, s, len);
    *n += len;
    out[*n] = L'\0';
    return TRUE;
}

BOOL alert_escape_json(const wchar_t *in, wchar_t *out, size_t cch)
{
    size_t n = 0;
    wchar_t tmp[8];
    if (cch == 0)
        return FALSE;
    out[0] = L'\0';
    for (; *in; in++) {
        const wchar_t *rep = tmp;
        if (*in == L'"')
            rep = L"\\\"";
        else if (*in == L'\\')
            rep = L"\\\\";
        else if (*in < 0x20)
            swprintf_s(tmp, ARRAYSIZE(tmp), L"\\u%04x", (unsigned)*in);
        else {
            tmp[0] = *in;
            tmp[1] = L'\0';
        }
        if (!append(out, cch, &n, rep))
            return FALSE;
    }
    return TRUE;
}

/* ---- output helpers ---------------------------------------------------- */

static void put(FILE *f, const wchar_t *s)
{
    char buf[4096];
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, buf, sizeof(buf), NULL, NULL);
    if (n > 1)
        fwrite(buf, 1, (size_t)n - 1, f);
}

static const wchar_t *exe_or_unknown(const alert_rec *a)
{
    return a->exe[0] ? a->exe : L"<bilinmiyor>";
}

static const wchar_t *base_name(const wchar_t *path)
{
    const wchar_t *s = wcsrchr(path, L'\\');
    return s ? s + 1 : path;
}

/* ---- queue ------------------------------------------------------------- */

HANDLE alert_queue_event(void)
{
    return g_queue_event;
}

void alert_emit_signed(const decision *d, DWORD pid, const wchar_t *exe, const wchar_t *signer)
{
    alert_rec *a;
    BOOL was_empty;
    HWND wnd = g_wnd;
    EnterCriticalSection(&g_lock);
    was_empty = g_len == 0;
    if (g_len == QUEUE_MAX) {
        /* A flood of cheap ORTA alerts must not push out a YÜKSEK: it takes the newest
           non-YÜKSEK slot instead. Only lower alerts (or a full queue of highs) are lost. */
        int i = g_len;
        while (d->sev == SEV_YUKSEK && i > 0 && g_queue[(g_head + i - 1) % QUEUE_MAX].sev == SEV_YUKSEK)
            i--;
        InterlockedIncrement(&g_dropped);
        if (d->sev != SEV_YUKSEK || i == 0) {
            LeaveCriticalSection(&g_lock);
            return;
        }
        /* Drop that slot and move the highs after it down, so the queue (and events.jsonl)
           stays in time order; the new one goes at the end. */
        for (; i < g_len; i++)
            g_queue[(g_head + i - 1) % QUEUE_MAX] = g_queue[(g_head + i) % QUEUE_MAX];
        a = &g_queue[(g_head + g_len - 1) % QUEUE_MAX];
    } else {
        a = &g_queue[(g_head + g_len) % QUEUE_MAX];
        g_len++;
    }
    GetSystemTimeAsFileTime(&a->when);
    a->sev = d->sev;
    a->action = d->action;
    a->rule = d->rule;
    a->pid = pid;
    if (!exe || !paths_copy(a->exe, ARRAYSIZE(a->exe), exe))
        a->exe[0] = L'\0';
    if (!d->path || !paths_copy(a->file, ARRAYSIZE(a->file), d->path))
        a->file[0] = L'\0';
    if (!d->sha256 || !paths_copy(a->sha256, ARRAYSIZE(a->sha256), d->sha256))
        a->sha256[0] = L'\0';
    a->access = d->access;
    if (!d->why || !paths_copy(a->why, ARRAYSIZE(a->why), d->why))
        a->why[0] = L'\0';
    if (!signer || !paths_copy(a->signer, ARRAYSIZE(a->signer), signer))
        a->signer[0] = L'\0';
    LeaveCriticalSection(&g_lock);
    SetEvent(g_queue_event);
    /* The event only wakes main_loop. While a modal loop runs (MessageBox, the confirm
       dialog, the tray menu) main_loop does not, but posted messages are still dispatched.
       One message per batch: a drain empties the whole queue. */
    if (was_empty && wnd)
        PostMessageW(wnd, WM_TW_DRAIN, 0, 0);
}

void alert_emit(const decision *d, DWORD pid, const wchar_t *exe)
{
    alert_emit_signed(d, pid, exe, NULL);
}

static BOOL dequeue(alert_rec *out)
{
    BOOL ok = FALSE;
    EnterCriticalSection(&g_lock);
    if (g_len > 0) {
        *out = g_queue[g_head];
        g_head = (g_head + 1) % QUEUE_MAX;
        g_len--;
        ok = TRUE;
    }
    LeaveCriticalSection(&g_lock);
    return ok;
}

/* ---- sinks ------------------------------------------------------------- */

/* A path full of control characters grows sixfold when escaped; then they are written as
   U+FFFD, so the alert is never lost for its name. */
static BOOL escape_path(const wchar_t *in, wchar_t *out, size_t cch)
{
    wchar_t shown[ARRAYSIZE(((alert_rec *)0)->file)];
    if (alert_escape_json(in, out, cch))
        return TRUE;
    paths_display(shown, ARRAYSIZE(shown), in);
    return alert_escape_json(shown, out, cch);
}

static BOOL write_jsonl(const alert_rec *a)
{
    wchar_t line[MAX_PATH * 8], file[MAX_PATH * 4], exe[MAX_PATH * 2], hash[96] = L"";
    wchar_t why[DECISION_WHY_CCH * 2], neden[DECISION_WHY_CCH * 2 + 16] = L"";
    SYSTEMTIME st;
    FILE *f;

    FileTimeToSystemTime(&a->when, &st);
    if (!escape_path(a->file, file, ARRAYSIZE(file)) ||
        !escape_path(exe_or_unknown(a), exe, ARRAYSIZE(exe)))
        return FALSE;
    if (a->sha256[0] && !paths_format(hash, ARRAYSIZE(hash), L",\"sha256\":\"%ls\"", a->sha256))
        return FALSE;
    /* Never both: sha256 comes only with DLL alerts, access only with process opens. */
    if (a->access && !paths_format(hash, ARRAYSIZE(hash), L",\"erişim\":\"0x%08lX\"", a->access))
        return FALSE;
    if (a->why[0] && (!alert_escape_json(a->why, why, ARRAYSIZE(why)) ||
                      !paths_format(neden, ARRAYSIZE(neden), L",\"neden\":\"%ls\"", why)))
        return FALSE;
    if (!paths_format(line, ARRAYSIZE(line),
                   L"{\"zaman\":\"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ\",\"önem\":\"%ls\","
                   L"\"eylem\":\"%ls\",\"kural\":\"%ls\",\"dosya\":\"%ls\",\"pid\":%lu,\"exe\":\"%ls\"%ls%ls}\n",
                   st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                   st.wMilliseconds, severity_name(a->sev), a->action, a->rule->name, file,
                   a->pid, exe, hash, neden))
        return FALSE;
    if (_wfopen_s(&f, g_jsonl, L"ab") || !f) {
        fwprintf(stderr, L"uyarı: kayıt yazılamadı: %ls\n", g_jsonl);
        return FALSE;
    }
    put(f, line);
    fclose(f);
    {
        static BOOL owned;
        if (!owned) {
            owned = TRUE;
            paths_own_by_admins(g_jsonl); /* an owner could reopen it (fails in unelevated tests) */
        }
    }
    return TRUE;
}

static void print_console(const alert_rec *a)
{
    wprintf(L"[%ls] %ls  %ls (pid %lu) -> %ls: %ls\n", severity_name(a->sev), a->action,
            exe_or_unknown(a), a->pid, a->rule->name, a->file);
}

static void print_guide_console(const alert_rec *a)
{
    const rule_guide *gs[16];
    int i, n = 1;
    if (a->rule == rules_etw_lost())
        return; /* TokenWatch's own notice: nothing was read */
    gs[0] = rules_general_guide(); /* only YÜKSEK alerts get here */
    if (a->rule->is_decoy) {
        wprintf(L"  Tuzak açıldı: makinede büyük olasılıkla stealer var. Hepsini uygulayın:\n");
        n += rules_all_guides(gs + 1, ARRAYSIZE(gs) - 1);
    } else if (rules_guide(a->rule)) {
        gs[n++] = rules_guide(a->rule);
    }
    for (i = 0; i < n; i++)
        wprintf(L"  - %ls: %ls\n", gs[i]->title, gs[i]->text);
}

static void notify(int event)
{
    if (g_cb)
        g_cb(event);
}

/* Tray icon follows the unread count and restricted mode. No tray: nothing to do. */
static void apply_tray_icon(void)
{
    HICON icon;
    if (!g_tray)
        return;
    icon = g_icons[status_tray_state(g_high_count, g_restricted)];
    if (!icon)
        icon = LoadIconW(NULL, IDI_APPLICATION);
    g_nid.hIcon = icon;
    g_nid.uFlags = NIF_ICON;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

/* Tray tip follows the unread count. */
static void update_tip(void)
{
    if (!g_tray)
        return;
    if (g_high_count == 0)
        paths_copy(g_nid.szTip, ARRAYSIZE(g_nid.szTip), L"TokenWatch izliyor");
    else
        paths_format(g_nid.szTip, ARRAYSIZE(g_nid.szTip), L"TokenWatch: %d okunmamış uyarı",
                     g_high_count);
    g_nid.uFlags = NIF_TIP;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

static void show_balloon(const alert_rec *a)
{
    wchar_t name[MAX_PATH];
    if (!g_tray)
        return;
    g_notice_balloon = a->sev != SEV_YUKSEK;
    if (a->rule == rules_etw_lost()) { /* TokenWatch's own notice: no process, no file */
        g_nid.uFlags = NIF_INFO;
        g_nid.dwInfoFlags = NIIF_WARNING;
        wcscpy_s(g_nid.szInfoTitle, ARRAYSIZE(g_nid.szInfoTitle), L"TokenWatch — izleme uyarısı");
        paths_format(g_nid.szInfo, ARRAYSIZE(g_nid.szInfo), L"%ls. Ayrıntılar Güvenlik Geçmişi'nde.",
                     a->why[0] ? a->why : a->action);
        Shell_NotifyIconW(NIM_MODIFY, &g_nid);
        return;
    }
    /* Attacker-chosen file name; capped at 40 chars so a long one cannot push the rule and
       the action out of the 256-char balloon. */
    paths_display(name, 41, base_name(a->exe));
    g_nid.uFlags = NIF_INFO;
    g_nid.dwInfoFlags = NIIF_WARNING;
    wcscpy_s(g_nid.szInfoTitle, ARRAYSIZE(g_nid.szInfoTitle), L"TokenWatch — şüpheli erişim");
    /* Truncation is fine for the balloon text. */
    paths_format(g_nid.szInfo, ARRAYSIZE(g_nid.szInfo), L"%ls, %ls verisini %ls. Ayrıntılar için tıklayın.",
               a->exe[0] ? name : L"Bilinmeyen süreç", a->rule->name, a->action);
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

static void drain_once(void)
{
    alert_rec a;
    BOOL logged = FALSE;
    LONG dropped = InterlockedExchange(&g_dropped, 0);
    if (dropped)
        fwprintf(stderr, L"uyarı: kuyruk doldu, %ld uyarı kayboldu\n", dropped);

    while (dequeue(&a)) {
        print_console(&a);
        if (write_jsonl(&a)) {
            g_last_logged = a.when;
            g_has_logged = TRUE;
        }
        logged = TRUE;
        if (a.sev != SEV_YUKSEK) {
            /* A monitoring gap (loss, eviction, budgets) stays ORTA but must be seen: an
               attacker floods first, then reads. Throttled, the history keeps every one. */
            static ULONG64 last_notice;
            ULONG64 now = GetTickCount64();
            if (a.rule == rules_etw_lost() && (!last_notice || now - last_notice >= NOTICE_BALLOON_MS)) {
                last_notice = now;
                show_balloon(&a);
            }
            continue;
        }
        if (g_high_count == HIGH_HISTORY) {
            MoveMemory(g_high, g_high + 1, sizeof(g_high[0]) * (HIGH_HISTORY - 1));
            g_high_count--;
        }
        g_high[g_high_count++] = a;
        update_tip();
        apply_tray_icon();
        print_guide_console(&a);
        show_balloon(&a);
        notify(ALERT_NEW_HIGH);
    }
    fflush(stdout);
    if (logged)
        notify(ALERT_LOGGED);
}

void alert_drain(void)
{
    /* A tray callback may pump messages and deliver WM_TW_DRAIN again. Never nest: note it
       and let the running drain go round once more. */
    if (g_draining) {
        g_drain_again = TRUE;
        return;
    }
    g_draining = TRUE;
    do {
        g_drain_again = FALSE;
        drain_once();
    } while (g_drain_again);
    g_draining = FALSE;
}

int alert_unread_count(void)
{
    return g_high_count;
}

const alert_rec *alert_unread_get(int i)
{
    if (i < 0 || i >= g_high_count)
        return NULL;
    return &g_high[g_high_count - 1 - i];
}

void alert_mark_read(int i)
{
    int j = g_high_count - 1 - i;
    if (i < 0 || i >= g_high_count)
        return;
    MoveMemory(g_high + j, g_high + j + 1, sizeof(g_high[0]) * (size_t)(g_high_count - 1 - j));
    g_high_count--;
    update_tip();
    apply_tray_icon();
}

void alert_set_tray_icons(HICON normal, HICON uyari, HICON kisitli)
{
    g_icons[TW_TRAY_NORMAL] = normal;
    g_icons[TW_TRAY_UYARI] = uyari;
    g_icons[TW_TRAY_KISITLI] = kisitli;
    apply_tray_icon();
}

void alert_set_restricted(BOOL restricted)
{
    g_restricted = restricted;
    apply_tray_icon();
}

BOOL alert_last_logged(FILETIME *out)
{
    if (!g_has_logged)
        return FALSE;
    *out = g_last_logged;
    return TRUE;
}

void alert_set_tray_callback(alert_tray_cb cb)
{
    g_cb = cb;
}

const wchar_t *alert_jsonl_path(void)
{
    return g_jsonl;
}

/* ---- tray -------------------------------------------------------------- */

static void show_tray_menu(HWND hwnd, int x, int y)
{
    HMENU menu = CreatePopupMenu();
    UINT cmd;
    if (!menu)
        return;
    AppendMenuW(menu, MF_STRING, 1, L"Çıkış");
    /* Without foreground the menu would not close on an outside click. */
    SetForegroundWindow(hwnd);
    cmd = (UINT)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, x, y, 0, hwnd,
                               NULL);
    DestroyMenu(menu);
    PostMessageW(hwnd, WM_NULL, 0, 0);
    if (cmd == 1)
        notify(ALERT_TRAY_EXIT);
}

/* Adds the icon (again); on failure retries on a timer. The balloon is the only channel for
   YÜKSEK alerts: at logon the taskbar may not exist yet, and Explorer may restart. */
static void add_tray(void)
{
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    /* MODIFY: an icon that is still there (a TaskbarCreated we did not need) counts too. */
    g_tray = Shell_NotifyIconW(NIM_ADD, &g_nid) || Shell_NotifyIconW(NIM_MODIFY, &g_nid);
    if (!g_tray) {
        SetTimer(g_wnd, TRAY_RETRY_TIMER, TRAY_RETRY_MS, NULL);
        return;
    }
    KillTimer(g_wnd, TRAY_RETRY_TIMER);
    g_nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &g_nid);
    update_tip();
    apply_tray_icon();
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if ((msg == g_taskbar_msg && msg) || (msg == WM_TIMER && wp == TRAY_RETRY_TIMER)) {
        add_tray();
        return 0;
    }
    if (msg == WM_TW_DRAIN) {
        alert_drain();
        return 0;
    }
    if (msg == WM_TRAY) {
        UINT ev = LOWORD(lp);
        if (ev == NIN_BALLOONUSERCLICK)
            notify(g_notice_balloon ? ALERT_TRAY_OPEN_HISTORY : ALERT_TRAY_OPEN_ALERTS);
        else if (ev == NIN_SELECT || ev == NIN_KEYSELECT)
            notify(ALERT_TRAY_OPEN);
        else if (ev == WM_CONTEXTMENU)
            show_tray_menu(hwnd, (short)LOWORD(wp), (short)HIWORD(wp));
        return 0;
    }
    if (msg == g_show_msg && msg) {
        notify(ALERT_TRAY_OPEN);
        return 0;
    }
    /* No console any more to deliver the shutdown: stop like "Çıkış". */
    if (msg == WM_ENDSESSION && wp) {
        notify(ALERT_TRAY_EXIT);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void init_tray(void)
{
    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = ALERT_TRAY_CLASS;
    g_show_msg = RegisterWindowMessageW(ALERT_SHOW_MESSAGE);
    g_taskbar_msg = RegisterWindowMessageW(L"TaskbarCreated");
    if (!RegisterClassW(&wc))
        return;
    g_wnd = CreateWindowExW(0, wc.lpszClassName, L"TokenWatch", 0, 0, 0, 0, 0, NULL, NULL,
                            wc.hInstance, NULL);
    if (!g_wnd)
        return;
    /* Elevated: UIPI drops Explorer's broadcast unless this one message is let through. */
    if (g_taskbar_msg)
        ChangeWindowMessageFilterEx(g_wnd, g_taskbar_msg, MSGFLT_ALLOW, NULL);

    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_wnd;
    g_nid.uID = TRAY_ID;
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    g_nid.uCallbackMessage = WM_TRAY;
    g_nid.hIcon = LoadIconW(NULL, IDI_APPLICATION);
    wcscpy_s(g_nid.szTip, ARRAYSIZE(g_nid.szTip), L"TokenWatch izliyor");
    add_tray();
}

/* Queue and log path only: no private-directory reset (needs admin), no tray. */
static BOOL init_queue(void)
{
    if (!paths_format(g_jsonl, MAX_PATH, L"%ls\\events.jsonl", g_dir))
        return FALSE;
    InitializeCriticalSection(&g_lock);
    g_queue_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    return g_queue_event != NULL;
}

BOOL alert_init_for_test(const wchar_t *dir)
{
    return paths_copy(g_dir, MAX_PATH, dir) && init_queue();
}

BOOL alert_init(void)
{
    if (!paths_expand_vars(L"%ProgramData%\\TokenWatch", g_dir, MAX_PATH))
        return FALSE;
    if (!paths_ensure_private_dir(g_dir))
        return FALSE;
    if (!init_queue())
        return FALSE;
    init_tray();
    if (!g_tray)
        fwprintf(stderr, L"uyarı: tepsi simgesi eklenemedi; görev çubuğu hazır olunca yeniden denenecek\n");
    return TRUE;
}

void alert_shutdown(void)
{
    if (g_tray) {
        g_nid.uFlags = 0;
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        g_tray = FALSE;
    }
    if (g_wnd) {
        DestroyWindow(g_wnd);
        g_wnd = NULL;
    }
}
