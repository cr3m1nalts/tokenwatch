#include "detect.h"

#include <shellapi.h>
#include <stdio.h>

#include "paths.h"

#define SUPPRESS_MAX 128

typedef struct {
    ULONG64 file_object;
    const rule *rule;
    ULONG64 last_seen;
    wchar_t path[MAX_PATH];
    /* Diagnostics for reads by another process (Spotify FP, 2026-12-13): who opened it. */
    DWORD opener_pid;
    ULONG64 opened;
    wchar_t opener[64]; /* exe file name, cut to fit */
    BOOL dir_like;      /* kept only as a folder: a move counts, a read does not */
    BOOL opener_allowed; /* the opener may touch the rule's files */
} tracked_file;

typedef struct {
    wchar_t who[MAX_PATH]; /* exe path, or "pid N" when unknown */
    const rule *rule;
    severity sev;
    ULONG64 time;
} recent_alert;

static tracked_file g_files[DETECT_TABLE_MAX];
static int g_file_count;
static volatile LONG g_evicted; /* entries pushed out of a full table */
static recent_alert g_recent[SUPPRESS_MAX];
static int g_recent_next;

void detect_reset(void)
{
    g_file_count = 0;
    g_evicted = 0;
    g_recent_next = 0;
    ZeroMemory(g_recent, sizeof(g_recent));
}

static int find_file(ULONG64 fo)
{
    int i;
    for (i = 0; i < g_file_count; i++)
        if (g_files[i].file_object == fo)
            return i;
    return -1;
}

static void remove_file(int i)
{
    g_files[i] = g_files[--g_file_count];
}

BOOL detect_tracks(ULONG64 file_object)
{
    return g_file_count > 0 && find_file(file_object) >= 0;
}

LONG detect_evicted(void)
{
    return g_evicted;
}

int detect_tracked_count(void)
{
    return g_file_count;
}

/* Close events can be lost; drop entries not seen for DETECT_AGE_MS. */
static void expire(ULONG64 now)
{
    int i = 0;
    while (i < g_file_count) {
        if (now - g_files[i].last_seen > DETECT_AGE_MS)
            remove_file(i);
        else
            i++;
    }
}

static void track(const tw_event *ev, const rule *r, BOOL dir_like, BOOL opener_allowed)
{
    int i = find_file(ev->file_object);
    tracked_file *f;

    if (i < 0) {
        if (g_file_count >= DETECT_TABLE_MAX)
            expire(ev->time_ms);
        if (g_file_count >= DETECT_TABLE_MAX) {
            int oldest = 0, j;
            for (j = 1; j < g_file_count; j++)
                if (g_files[j].last_seen < g_files[oldest].last_seen)
                    oldest = j;
            remove_file(oldest);
            InterlockedIncrement(&g_evicted);
        }
        i = g_file_count++;
    }
    f = &g_files[i];
    f->file_object = ev->file_object;
    f->rule = r;
    f->dir_like = dir_like;
    f->opener_allowed = opener_allowed;
    f->last_seen = ev->time_ms;
    f->opener_pid = ev->pid;
    f->opened = ev->time_ms;
    {
        const wchar_t *name = ev->exe ? wcsrchr(ev->exe, L'\\') : NULL;
        name = name ? name + 1 : (ev->exe ? ev->exe : L"?");
        wcsncpy_s(f->opener, ARRAYSIZE(f->opener), name, _TRUNCATE);
    }
    if (!paths_copy(f->path, MAX_PATH, ev->path))
        f->path[0] = L'\0';
}

static void who_key(const tw_event *ev, wchar_t *out)
{
    if (!ev->exe || !paths_copy(out, MAX_PATH, ev->exe))
        swprintf_s(out, MAX_PATH, L"pid %lu", ev->pid);
}

/* At most one alert per (exe, rule, severity) per DETECT_SUPPRESS_MS. */
static BOOL suppressed(const tw_event *ev, const rule *r, severity sev)
{
    wchar_t who[MAX_PATH];
    recent_alert *slot;
    int i;

    who_key(ev, who);
    for (i = 0; i < SUPPRESS_MAX; i++) {
        recent_alert *a = &g_recent[i];
        if (a->rule == r && a->sev == sev && a->time && ev->time_ms - a->time < DETECT_SUPPRESS_MS &&
            paths_equal(a->who, who))
            return TRUE;
    }
    slot = &g_recent[g_recent_next];
    g_recent_next = (g_recent_next + 1) % SUPPRESS_MAX;
    wcscpy_s(slot->who, MAX_PATH, who);
    slot->rule = r;
    slot->sev = sev;
    slot->time = ev->time_ms ? ev->time_ms : 1;
    return FALSE;
}

/* base::kWhitespaceUTF16 */
static const wchar_t CHROMIUM_SPACE[] =
    L"\x09\x0A\x0B\x0C\x0D\x20\x85\xA0\x1680\x2000\x2001\x2002\x2003\x2004\x2005\x2006\x2007"
    L"\x2008\x2009\x200A\x2028\x2029\x202F\x205F\x3000";

/* Chromium and Firefox accept any case and "-", "--" or "/" before a switch. argv comes from
   CommandLineToArgvW, as the apps split it, so quotes inside a switch ("--remote-"debugging"-port")
   are gone. The same text inside a URL ("?q=remote-debugging-port", "#--type=") is no switch. */
static BOOL has_switch(wchar_t **argv, int argc, const wchar_t *name)
{
    size_t n = wcslen(name);
    const wchar_t *q;
    int i;
    for (i = 0; i < argc; i++) {
        q = argv[i];
        while (*q && wcschr(CHROMIUM_SPACE, *q)) /* it trims each argument first */
            q++;
        if (*q != L'-' && *q != L'/')
            continue;
        q = *q == L'/' ? q + 1 : q + (q[1] == L'-' ? 2 : 1);
        if (_wcsnicmp(q, name, n) == 0)
            return TRUE;
    }
    return FALSE;
}

/* Switches that open a remote debugging or automation port (Chromium, Firefox). */
static BOOL has_debug_switch(wchar_t **argv, int argc)
{
    return has_switch(argv, argc, L"remote-debugging-port") ||
           has_switch(argv, argc, L"remote-debugging-pipe") ||
           has_switch(argv, argc, L"start-debugger-server") || has_switch(argv, argc, L"marionette");
}

/* Specific process rights a request ends up with: generic rights map through the process
   type's mapping, and MAXIMUM_ALLOWED gets everything a same-user caller may have. */
static DWORD effective_access(DWORD access)
{
    if (access & (MAXIMUM_ALLOWED | GENERIC_ALL))
        access |= PROCESS_ALL_ACCESS;
    if (access & GENERIC_WRITE)
        access |= DETECT_INJECT_ACCESS | PROCESS_DUP_HANDLE;
    if (access & GENERIC_READ)
        access |= PROCESS_VM_READ;
    return access;
}

static decision make(const tw_event *ev, const rule *r, severity sev, const wchar_t *action,
                     const wchar_t *path)
{
    decision d = { SEV_NONE, NULL, NULL, NULL };
    if (suppressed(ev, r, sev))
        return d;
    d.sev = sev;
    d.action = action;
    d.rule = r;
    d.path = path;
    d.access = ev->type == EV_PROC_OPEN ? ev->access : 0;
    return d;
}

decision detect_event(const tw_event *ev)
{
    decision none = { SEV_NONE, NULL, NULL, NULL };
    const rule *r;
    DWORD access;
    BOOL dir_like, allowed;
    int i;

    switch (ev->type) {
    case EV_CREATE:
        r = !ev->path || ev->is_directory ? NULL : rules_match(ev->path);
        /* Rename opens a folder without saying it is one (neither flag): such opens near
           protected files are kept as folders too, but only two levels into a prefix so a
           browser's cache files do not flood the table. */
        dir_like = !r && ev->path && !ev->not_directory;
        if (dir_like)
            r = rules_match_dir(ev->path, ev->is_directory ? -1 : 2);
        if (!r) {
            /* A reused file_object now points at another file. */
            i = find_file(ev->file_object);
            if (i >= 0)
                remove_file(i);
            return none;
        }
        /* Opening a folder is routine; only moving it away counts (EV_LINK). */
        allowed = !dir_like && rules_allowed(r, ev->pid, ev->exe);
        /* Track allowed opens too: a foreign process may read through a duplicated handle. */
        track(ev, r, dir_like, allowed);
        if (dir_like || allowed)
            return none;
        /* Decoys have no legitimate reader: even an open is high severity. */
        return make(ev, r, r->is_decoy ? SEV_YUKSEK : SEV_ORTA, T(S_ACT_OPEN), ev->path);

    case EV_READ:
        i = find_file(ev->file_object);
        if (i < 0)
            return none;
        /* No age check: a read proves the handle is alive (a reused FileObject comes through
           a Create first), and an open left idle must not make a later read silent. */
        g_files[i].last_seen = ev->time_ms;
        r = g_files[i].rule;
        /* Not a protected file: a read here was seen on Edge "User Data\PKIMetadata" (brave.exe). */
        if (g_files[i].dir_like)
            return none;
        if (rules_allowed(r, ev->pid, ev->exe))
            return none;
        {
            static wchar_t why[DECISION_WHY_CCH]; /* ETW thread only; alert_emit copies it */
            const tracked_file *f = &g_files[i];
            /* Paging I/O (IRP_PAGING_IO 0x2) on another pid's open is charged to whatever thread
               ran it (seen live: Antigravity IDE on brave.exe's Local State). Getting an allowed
               opener's handle needs DUP_HANDLE on it, which alerts on its own; an untrusted opener
               can hand its handle to a child freely, so that stays high. Decoys stay high. */
            BOOL paged_other = f->opener_pid != ev->pid && (ev->io_flags & 0x2) && !r->is_decoy &&
                               f->opener_allowed;
            decision d = make(ev, r, paged_other || rules_orta_reader(r, ev->pid, ev->exe) ? SEV_ORTA : SEV_YUKSEK,
                              T(S_ACT_READ), f->path);
            if (d.sev != SEV_NONE && f->opener_pid != ev->pid &&
                paths_format(why, ARRAYSIZE(why), T(S_WHY_OTHER_OPENER),
                             f->opener, f->opener_pid, ev->time_ms - f->opened, ev->io_flags))
                d.why = why;
            return d;
        }

    case EV_LINK:
        /* A hard link or a move gives the file (or its folder) a name no rule knows, and
           reading it there is silent. Linking needs the file opened by its own name first,
           moving needs the folder opened: both are tracked. */
        i = find_file(ev->file_object);
        if (i < 0)
            return none;
        r = g_files[i].rule;
        if (rules_allowed(r, ev->pid, ev->exe))
            return none;
        return make(ev, r, SEV_YUKSEK,
                    ev->access == DETECT_LINK_RENAME ? T(S_ACT_MOVE) : T(S_ACT_LINK),
                    g_files[i].path);

    case EV_CLOSE:
        i = find_file(ev->file_object);
        if (i >= 0)
            remove_file(i);
        return none;

    case EV_SHADOW_OPEN:
        /* No browser reads its profile through a shadow copy: only the global list is quiet. */
        r = ev->path ? rules_match_shadow(ev->path) : NULL;
        if (!r || rules_allowed(rules_raw_disk(), ev->pid, ev->exe))
            return none;
        return make(ev, r, SEV_YUKSEK, T(S_ACT_SHADOW_OPEN), ev->path);

    case EV_RAW_OPEN:
        if (rules_allowed(rules_raw_disk(), ev->pid, ev->exe))
            return none;
        return make(ev, rules_raw_disk(), SEV_ORTA, T(S_ACT_RAW_OPEN), ev->path);

    case EV_PROC_OPEN:
        r = rules_owner(ev->path);
        if (!r || rules_proc_access_allowed(r, ev->pid, ev->exe))
            return none;
        /* A console program starts its own conhost, which opens it with MAXIMUM_ALLOWED
           (seen for Discord gpu_encoder_helper and Steam steamsysinfo, 2026-12-08/09), or
           inherits its starter's console, whose conhost then opens it (PyInstaller's
           hardwareupdater child, 2026-12-13). Only that exact request is quiet; named
           rights still alert. Starting the target already gives a full handle anyway. */
        if (ev->access == MAXIMUM_ALLOWED && (ev->from_descendant || ev->shares_starter) &&
            rules_is_console_host(ev->exe))
            return none;
        /* Only rights asked for by name count as injection or handle copying. Ones that come
           from MAXIMUM_ALLOWED or a generic right may never be granted (a low-integrity
           caller gets query rights only), so they are judged like a memory read below. */
        access = effective_access(ev->access) & ~ev->access;
        if (ev->access & DETECT_INJECT_ACCESS)
            return make(ev, r, SEV_YUKSEK, T(S_ACT_INJECT), ev->path);
        /* A game taking handles from the launcher that started it (steam.exe -> launcher ->
           game) is routine: ORTA, but only where the rule opts in. Dup rights reach the
           target's memory (its own pseudo-handle can be copied), so a file a browser or chat
           app opened for the user must not get this. */
        if (ev->access & PROCESS_DUP_HANDLE)
            return make(ev, r, ev->from_descendant && r->descendant_dup_ok ? SEV_ORTA : SEV_YUKSEK,
                        T(S_ACT_DUP_HANDLE), ev->path);
        /* Decrypted cookies and tokens sit in the target's memory: reading it is theft. */
        if (!(ev->access & PROCESS_VM_READ) &&
            !(access & (DETECT_INJECT_ACCESS | PROCESS_DUP_HANDLE | PROCESS_VM_READ)))
            return none;
        if (!rules_trusted_reader(ev->pid, ev->exe))
            return make(ev, r, SEV_YUKSEK,
                        ev->access & PROCESS_VM_READ ? T(S_ACT_MEM_READ) : T(S_ACT_FULL_ACCESS),
                        ev->path);
        /* A trusted reader may read by name; a generic or MAXIMUM_ALLOWED request may also be
           granted write, thread and dup rights, so it is told (ORTA), not passed silently. */
        if (access & (DETECT_INJECT_ACCESS | PROCESS_DUP_HANDLE | PROCESS_VM_READ))
            return make(ev, r, SEV_ORTA, T(S_ACT_FULL_ACCESS), ev->path);
        return none;

    case EV_PROC_START: {
        wchar_t **argv;
        int argc = 0;
        BOOL debug, child;
        r = rules_owner(ev->path);
        if (!r)
            return none;
        /* Unread (gone, padded, access refused): a debug port cannot be ruled out. */
        argv = ev->cmdline ? CommandLineToArgvW(ev->cmdline, &argc) : NULL;
        if (!argv)
            return make(ev, r, SEV_ORTA, T(S_ACT_START_UNREAD), ev->path);
        debug = has_debug_switch(argv, argc);
        child = has_switch(argv, argc, L"type=");
        LocalFree(argv);
        if (!debug)
            return none;
        /* Chromium passes the flag on to its children (--type=renderer, gpu-process...);
           the browser process itself already alerted. Only the browser starts those, so a
           "--type=" from anyone else (even hidden in a URL) does not count. */
        if (child && rules_allowed(r, ev->pid, ev->exe))
            return none;
        return make(ev, r, SEV_YUKSEK, T(S_ACT_START_DEBUG), ev->path);
    }
    }
    return none;
}

BOOL detect_never_allowed(const wchar_t *action)
{
    return lang_is(action, S_ACT_START_DEBUG) || lang_is(action, S_ACT_SHADOW_OPEN);
}

const wchar_t *severity_name(severity s)
{
    switch (s) {
    case SEV_YUKSEK: return L"YÜKSEK";
    case SEV_ORTA: return L"ORTA";
    default: return L"YOK";
    }
}

const wchar_t *severity_label(severity s)
{
    switch (s) {
    case SEV_YUKSEK: return T(S_SEV_HIGH);
    case SEV_ORTA: return T(S_SEV_MEDIUM);
    default: return T(S_SEV_NONE);
    }
}

severity severity_parse(const wchar_t *stored)
{
    if (wcscmp(stored, severity_name(SEV_YUKSEK)) == 0)
        return SEV_YUKSEK;
    return wcscmp(stored, severity_name(SEV_ORTA)) == 0 ? SEV_ORTA : SEV_NONE;
}
