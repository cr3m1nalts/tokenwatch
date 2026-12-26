#include "dllguard.h"

#include "paths.h"

/* An alert already given for this process: by digest, or by path when there is none. */
typedef struct {
    BOOL used;
    DWORD pid;
    BOOL by_hash;
    wchar_t key[MAX_PATH];
} seen;

static dllguard_os g_os;
static seen g_seen[DLLGUARD_SUPPRESS_MAX];
static int g_next; /* ring: the oldest entry is overwritten when full */

void dllguard_set_os(const dllguard_os *os)
{
    g_os = *os;
}

void dllguard_reset(void)
{
    ZeroMemory(g_seen, sizeof(g_seen));
    g_next = 0;
}

void dllguard_forget(DWORD pid)
{
    int i;
    for (i = 0; i < DLLGUARD_SUPPRESS_MAX; i++)
        if (g_seen[i].used && g_seen[i].pid == pid)
            g_seen[i].used = FALSE;
}

static BOOL seen_before(DWORD pid, BOOL by_hash, const wchar_t *key)
{
    int i;
    for (i = 0; i < DLLGUARD_SUPPRESS_MAX; i++)
        if (g_seen[i].used && g_seen[i].pid == pid && g_seen[i].by_hash == by_hash &&
            paths_equal(g_seen[i].key, key))
            return TRUE;
    return FALSE;
}

/* TRUE if this (pid, key) alerted before; otherwise remembers it. */
static BOOL suppressed(DWORD pid, BOOL by_hash, const wchar_t *key)
{
    seen *s;
    if (seen_before(pid, by_hash, key))
        return TRUE;
    s = &g_seen[g_next];
    g_next = (g_next + 1) % DLLGUARD_SUPPRESS_MAX;
    s->used = TRUE;
    s->pid = pid;
    s->by_hash = by_hash;
    if (!paths_copy(s->key, ARRAYSIZE(s->key), key))
        s->key[0] = L'\0';
    return FALSE;
}

/* Suppression keys of unverified alerts; never equal to an absolute path. */
#define KEY_YUKSEK L"*yuksek"
#define KEY_ORTA   L"*orta"

/* A suspect DLL alerts once per digest (each can be approved on its own). Unverified loads
   alert once per process and severity: a PyInstaller app unpacks a dozen DLLs and deletes
   them all on exit, and a YÜKSEK one already says what an ORTA one would. */
static decision alert(DWORD pid, const rule *r, severity sev, const wchar_t *action,
                      const wchar_t *path, const wchar_t *hash)
{
    decision d = { SEV_NONE, NULL, NULL, NULL, NULL };
    if (hash ? suppressed(pid, TRUE, hash)
             : (sev == SEV_ORTA && seen_before(pid, FALSE, KEY_YUKSEK)) ||
                   suppressed(pid, FALSE, sev == SEV_ORTA ? KEY_ORTA : KEY_YUKSEK))
        return d;
    d.sev = sev;
    d.action = action;
    d.rule = r;
    d.path = path;
    d.sha256 = hash;
    return d;
}

static wchar_t g_why[DECISION_WHY_CCH]; /* single-threaded like g_seen */

/* An unverified alert naming the failed stage and, for an OS call, the OS's own detail. */
static decision unverified(DWORD pid, const rule *r, severity sev, const wchar_t *path,
                           const wchar_t *stage, const wchar_t *detail, const wchar_t *note)
{
    decision d = alert(pid, r, sev, T(S_ACT_DLL_UNVERIFIED), path, NULL);
    /* Truncation is fine: the text is for a person reading the log. */
    paths_format(g_why, ARRAYSIZE(g_why), L"%ls%ls%ls%ls", stage, detail && detail[0] ? L": " : L"",
                 detail ? detail : L"", note ? note : L"");
    d.why = g_why;
    return d;
}

/* TRUE if path sits directly inside %LOCALAPPDATA%\Temp\_MEI*\ (PyInstaller unpack folder). */
static BOOL is_pyinstaller_temp_dll(const wchar_t *path)
{
    wchar_t temp[MAX_PATH], norm[MAX_PATH], tag[5];
    const wchar_t *rest, *slash;
    size_t n;

    if (!paths_expand_vars(L"%LOCALAPPDATA%\\Temp", temp, ARRAYSIZE(temp)))
        return FALSE;
    paths_normalize(temp);
    if (!paths_copy(norm, ARRAYSIZE(norm), path))
        return FALSE;
    paths_normalize(norm);
    if (!paths_under_dir(norm, temp))
        return FALSE;
    n = wcslen(temp);
    rest = norm + n;
    if (temp[n - 1] != L'\\') {
        if (*rest != L'\\')
            return FALSE;
        rest++;
    }
    slash = wcschr(rest, L'\\');
    if (!slash || !slash[1] || wcschr(slash + 1, L'\\') || slash - rest < 4)
        return FALSE;
    tag[0] = rest[0];
    tag[1] = rest[1];
    tag[2] = rest[2];
    tag[3] = rest[3];
    tag[4] = L'\0';
    return paths_equal(tag, L"_MEI");
}

/* dllguard_check; *file is the held DLL (NULL if none), released by the caller. scan: the
   job came from the startup scan, whose dll path is the process's own loader list (code
   in the process can rewrite it) and whose loaded is the scan time, not the load. */
static decision check(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                      ULONG64 size, ULONG64 loaded, wchar_t *hash_out, wchar_t *path_out,
                      BOOL scan, HANDLE *file)
{
    decision none = { SEV_NONE, NULL, NULL, NULL, NULL };
    wchar_t signer[DLLGUARD_SIGNER_CCH] = L"", exe_signer[DLLGUARD_SIGNER_CCH] = L"";
    BOOL writable, exe_writable, is_signed = FALSE, microsoft = FALSE, exe_signed = FALSE, exe_ms;
    int map = DLLGUARD_MAP_GONE; /* base unknown: only the event path exists */
    const wchar_t *stage = NULL; /* the last OS call made for the map; NULL: none */
    const rule *r = rules_owner(exe);

    if (!r || (dll && paths_equal(dll, exe)))
        return none;
    /* The loaded file can be renamed away and an approved one put at its path: check the
       file really mapped in the process, held so it cannot be swapped while checked. */
    if (base) {
        stage = T(S_WHY_MAP);
        map = g_os.mapped_path ? g_os.mapped_path(pid, base, size, path_out, MAX_PATH)
                               : DLLGUARD_MAP_FAIL;
    }
    if (map == DLLGUARD_MAP_OK) {
        stage = T(S_WHY_HOLD);
        map = g_os.hold ? g_os.hold(pid, base, size, path_out, loaded, file) : DLLGUARD_MAP_FAIL;
    }
    if (map != DLLGUARD_MAP_OK && !paths_copy(path_out, MAX_PATH, dll ? dll : L""))
        path_out[0] = L'\0';
    /* A scan path is no kernel name: never fall back to it. */
    if (map == DLLGUARD_MAP_GONE && scan)
        map = DLLGUARD_MAP_FAIL;
    /* Exited, image freed (or base unknown): only the event path is left, and the file there
       may have been swapped since; held and dated against the load like a mapped one. */
    if (map == DLLGUARD_MAP_GONE && path_out[0] && g_os.hold) {
        stage = T(S_WHY_HOLD);
        map = g_os.hold(pid, 0, 0, path_out, loaded, file);
    } else if (map == DLLGUARD_MAP_GONE) {
        map = DLLGUARD_MAP_FAIL;
    }
    /* Unreadable or not provably the loaded file (access denied, renamed past MAX_PATH,
       renamed, locked or changed since the load): the
       event path proves nothing about the mapped file, unless only admins can write it
       (then it is outside the threat model whatever is mapped). A scan path is the
       process's own loader list, which code in it can point at a System32 file. */
    if (map != DLLGUARD_MAP_OK) {
        if (!scan && path_out[0] && g_os.writable && g_os.writable(path_out, &writable) && !writable)
            return none;
        /* A program that unpacks DLLs to a temp folder and deletes them on exit (PyInstaller)
           looks like load-then-delete. Still alerts, as ORTA, only for rules that opt in,
           when the path sits directly in %LOCALAPPDATA%\Temp\_MEI*, the process is gone,
           the file is gone and the exe is signed in a folder only admins can write; a DLL
           freed and deleted while the process runs stays YÜKSEK. */
        if (r->deleted_dll_orta && path_out[0] && is_pyinstaller_temp_dll(path_out) &&
            g_os.exited && g_os.missing && g_os.writable && g_os.signer &&
            g_os.exited(pid) && g_os.missing(path_out) && g_os.writable(exe, &writable) &&
            !writable &&
            g_os.signer(exe, NULL, &exe_signed, &exe_ms, exe_signer, ARRAYSIZE(exe_signer)) &&
            exe_signed)
            return unverified(pid, r, SEV_ORTA, path_out, stage ? stage : T(S_WHY_NO_PATH),
                              stage && g_os.why ? g_os.why() : NULL,
                              T(S_WHY_CLEANED_UP));
        return unverified(pid, r, SEV_YUKSEK, path_out, stage ? stage : T(S_WHY_NO_PATH),
                          stage && g_os.why ? g_os.why() : NULL, NULL);
    }

    /* Fail closed: a DLL that cannot be checked (deleted after load, locked) alerts. */
    if (!path_out[0] || !g_os.writable || !g_os.writable(path_out, &writable))
        return unverified(pid, r, SEV_YUKSEK, path_out, T(S_WHY_WRITE_ACL), NULL, NULL);
    if (!writable)
        return none; /* only admins can plant it there: outside the threat model */

    if (!g_os.signer ||
        !g_os.signer(path_out, *file, &is_signed, &microsoft, signer, ARRAYSIZE(signer)))
        return unverified(pid, r, SEV_YUKSEK, path_out, T(S_WHY_SIGNATURE), NULL, NULL);
    /* Any valid signature is not enough: a cheap certificate must not pass. For an exe in a
       user-writable folder (or unreadable ACL) the exe on disk could be swapped, so trust only
       the rule's signer pins instead of reading the exe's signer by path. */
    if (is_signed &&
        (microsoft || rules_signer_trusted(r, signer) ||
         (signer[0] &&
          (g_os.writable && g_os.writable(exe, &exe_writable) && !exe_writable
               ? g_os.signer(exe, NULL, &exe_signed, &exe_ms, exe_signer, ARRAYSIZE(exe_signer)) &&
                     exe_signed && wcscmp(signer, exe_signer) == 0
               : rules_pin_ok(r, signer)))))
        return none;

    if (!g_os.sha256 || !g_os.sha256(path_out, *file, hash_out, RULE_SHA256_CCH) ||
        !rules_valid_sha256(hash_out))
        return unverified(pid, r, SEV_YUKSEK, path_out, L"sha256", NULL, NULL);
    if (rules_dll_allowed(r, hash_out))
        return none;
    return alert(pid, r, SEV_YUKSEK, T(S_ACT_DLL_SUSPECT), path_out, hash_out);
}

static decision check_job(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                          ULONG64 size, ULONG64 loaded, wchar_t *hash_out, wchar_t *path_out,
                          BOOL scan)
{
    HANDLE file = NULL;
    decision d = check(pid, exe, dll, base, size, loaded, hash_out, path_out, scan, &file);
    if (file && g_os.release)
        g_os.release(file);
    return d;
}

decision dllguard_check(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                        ULONG64 size, ULONG64 loaded, wchar_t *hash_out, wchar_t *path_out)
{
    return check_job(pid, exe, dll, base, size, loaded, hash_out, path_out, FALSE);
}

/* ---- Queue and worker ------------------------------------------------------------- */

typedef struct {
    BOOL is_exit;
    BOOL from_scan; /* posted by dllguard_post_load_wait: the startup scan */
    DWORD pid;
    ULONG64 base, size, loaded;
    wchar_t exe[MAX_PATH];
    wchar_t dll[MAX_PATH];
} job;

/* SRWLOCK, not a CRITICAL_SECTION: statically initialized, so posts before start and
   after stop need no setup and nothing is ever freed. */
static SRWLOCK g_qlock = SRWLOCK_INIT;
static job g_queue[DLLGUARD_QUEUE_MAX];
static int g_head, g_count;
static LONG g_dropped;
static BOOL g_quit; /* set by stop, cleared by start; ends post_load_wait */
static CONDITION_VARIABLE g_space = CONDITION_VARIABLE_INIT; /* a slot freed, or stop */
static HANDLE g_work, g_idle, g_thread; /* guarded by g_qlock; NULL when stopped */
static dllguard_alert_fn g_cb;

static DWORD WINAPI worker(LPVOID arg)
{
    job j;
    wchar_t hash[RULE_SHA256_CCH], path[MAX_PATH];
    (void)arg;
    for (;;) {
        AcquireSRWLockExclusive(&g_qlock);
        if (g_quit) {
            ReleaseSRWLockExclusive(&g_qlock);
            return 0;
        }
        if (g_count == 0) {
            HANDLE work = g_work;
            SetEvent(g_idle);
            ReleaseSRWLockExclusive(&g_qlock);
            WaitForSingleObject(work, INFINITE);
            continue;
        }
        j = g_queue[g_head];
        g_head = (g_head + 1) % DLLGUARD_QUEUE_MAX;
        g_count--;
        ReleaseSRWLockExclusive(&g_qlock);
        WakeConditionVariable(&g_space);

        if (j.is_exit) {
            dllguard_forget(j.pid);
        } else {
            decision d = check_job(j.pid, j.exe, j.dll, j.base, j.size, j.loaded, hash, path,
                                   j.from_scan);
            if (d.sev != SEV_NONE && g_cb)
                g_cb(&d, j.pid, j.exe);
        }
    }
}

BOOL dllguard_start(dllguard_alert_fn cb)
{
    HANDLE work, idle, thread;
    if (g_thread)
        return TRUE;
    g_cb = cb;
    work = CreateEventW(NULL, FALSE, FALSE, NULL);
    idle = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!work || !idle)
        goto fail;
    AcquireSRWLockExclusive(&g_qlock);
    g_quit = FALSE;
    g_work = work;
    g_idle = idle;
    ReleaseSRWLockExclusive(&g_qlock);
    thread = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    if (thread) {
        g_thread = thread;
        return TRUE;
    }
    AcquireSRWLockExclusive(&g_qlock);
    g_work = g_idle = NULL;
    ReleaseSRWLockExclusive(&g_qlock);
fail:
    if (work)
        CloseHandle(work);
    if (idle)
        CloseHandle(idle);
    return FALSE;
}

void dllguard_stop(void)
{
    HANDLE work, idle;
    if (!g_thread)
        return;
    AcquireSRWLockExclusive(&g_qlock);
    g_quit = TRUE;
    SetEvent(g_work);
    ReleaseSRWLockExclusive(&g_qlock);
    WakeAllConditionVariable(&g_space);
    WaitForSingleObject(g_thread, INFINITE);
    CloseHandle(g_thread);
    g_thread = NULL;
    /* Cleared under the lock: a late post then signals nothing instead of a closed handle. */
    AcquireSRWLockExclusive(&g_qlock);
    work = g_work;
    idle = g_idle;
    g_work = g_idle = NULL;
    ReleaseSRWLockExclusive(&g_qlock);
    CloseHandle(work);
    CloseHandle(idle);
}

static BOOL post(const job *j, BOOL wait)
{
    BOOL ok = FALSE;
    AcquireSRWLockExclusive(&g_qlock);
    while (wait && !g_quit && g_count == DLLGUARD_QUEUE_MAX)
        SleepConditionVariableSRW(&g_space, &g_qlock, INFINITE, 0);
    if (wait && g_quit) {
        /* Stopping: nothing will free a slot, so the waiter gives up uncounted. */
    } else if (g_count < DLLGUARD_QUEUE_MAX) {
        g_queue[(g_head + g_count) % DLLGUARD_QUEUE_MAX] = *j;
        g_count++;
        if (g_idle)
            ResetEvent(g_idle);
        if (g_work)
            SetEvent(g_work);
        ok = TRUE;
    } else {
        g_dropped++;
    }
    ReleaseSRWLockExclusive(&g_qlock);
    return ok;
}

static BOOL post_load(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                      ULONG64 size, ULONG64 loaded, BOOL wait)
{
    job j;
    j.is_exit = FALSE;
    j.from_scan = wait; /* only the startup scan waits for queue space */
    j.pid = pid;
    j.base = base;
    j.size = size;
    j.loaded = loaded;
    if (!exe || !paths_copy(j.exe, MAX_PATH, exe))
        j.exe[0] = L'\0';
    /* Too long: an empty path makes the check alert as unverified, never pass. */
    if (!dll || !paths_copy(j.dll, MAX_PATH, dll))
        j.dll[0] = L'\0';
    return post(&j, wait);
}

BOOL dllguard_post_load(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                        ULONG64 size, ULONG64 loaded)
{
    return post_load(pid, exe, dll, base, size, loaded, FALSE);
}

BOOL dllguard_post_load_wait(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                             ULONG64 size, ULONG64 loaded)
{
    return post_load(pid, exe, dll, base, size, loaded, TRUE);
}

void dllguard_post_exit(DWORD pid)
{
    job j;
    j.is_exit = TRUE;
    j.from_scan = FALSE;
    j.pid = pid;
    j.base = j.size = j.loaded = 0;
    j.exe[0] = j.dll[0] = L'\0';
    /* A lost exit leaves stale suppression for a reused pid: counted like a lost load. */
    post(&j, FALSE);
}

void dllguard_flush(void)
{
    HANDLE idle;
    AcquireSRWLockShared(&g_qlock);
    idle = g_thread ? g_idle : NULL;
    ReleaseSRWLockShared(&g_qlock);
    if (idle)
        WaitForSingleObject(idle, INFINITE);
}

LONG dllguard_dropped(void)
{
    LONG n;
    AcquireSRWLockShared(&g_qlock);
    n = g_dropped;
    ReleaseSRWLockShared(&g_qlock);
    return n;
}

BOOL dllguard_is_dll_action(const wchar_t *action)
{
    return lang_is(action, S_ACT_DLL_SUSPECT) || lang_is(action, S_ACT_DLL_UNVERIFIED);
}

BOOL dllguard_same_dll(const wchar_t *alert_sha, const wchar_t *now_sha, const wchar_t *dn,
                       const wchar_t *now_dn)
{
    return now_sha && alert_sha[0] && wcscmp(now_sha, alert_sha) == 0 && wcscmp(now_dn, dn) == 0;
}
