#include "proc.h"

#include <wchar.h>

#include "dllcheck.h"
#include "paths.h"

#define MAX_SIGS PROC_SIG_CACHE_MAX

typedef struct {
    wchar_t exe[MAX_PATH];
    BOOL ok;
} sig_entry;

/* Shared by the ETW thread and the UI thread. */
static SRWLOCK g_sig_lock = SRWLOCK_INIT;
static sig_entry g_sigs[MAX_SIGS];
static int g_sig_count, g_sig_next;

/* dllcheck's check: the embedded signature, then the system catalogs (powershell.exe and
   most System32 exes are catalog-only). */
static BOOL verify(const wchar_t *exe)
{
    wchar_t signer[DLLGUARD_SIGNER_CCH];
    BOOL is_signed = FALSE, microsoft;
    return dllcheck_signer(exe, NULL, &is_signed, &microsoft, signer, ARRAYSIZE(signer)) &&
           is_signed;
}

/* Index of exe in the cache, or -1. Caller holds g_sig_lock (shared is enough). */
static int sig_find(const wchar_t *exe)
{
    int i;
    for (i = 0; i < g_sig_count; i++)
        if (paths_equal(g_sigs[i].exe, exe))
            return i;
    return -1;
}

BOOL proc_signature_ok(const wchar_t *exe)
{
    sig_entry *e;
    BOOL ok, inserted = FALSE;
    int i;

    if (wcslen(exe) >= MAX_PATH)
        return FALSE; /* never cached, so never found either */
    AcquireSRWLockShared(&g_sig_lock);
    i = sig_find(exe);
    ok = i >= 0 && g_sigs[i].ok;
    ReleaseSRWLockShared(&g_sig_lock);
    if (i >= 0)
        return ok;

    /* Verifying hashes the whole file: never hold the lock across it. An entry is
       only ever published complete (exe and ok together). */
    ok = verify(exe);
    AcquireSRWLockExclusive(&g_sig_lock);
    if (sig_find(exe) < 0) { /* another thread may have added it meanwhile */
        /* Ring replacement once full. */
        e = &g_sigs[g_sig_count < MAX_SIGS ? g_sig_count++ : g_sig_next];
        if (g_sig_count == MAX_SIGS)
            g_sig_next = (g_sig_next + 1) % MAX_SIGS;
        wcscpy_s(e->exe, MAX_PATH, exe);
        e->ok = ok;
        inserted = TRUE;
    }
    ReleaseSRWLockExclusive(&g_sig_lock);
    if (!ok && inserted)
        wprintf(L"not: imza geçersiz, izinli sayılmayacak: %ls\n", exe);
    return ok;
}

int proc_sig_cache_size(void)
{
    int n;
    AcquireSRWLockShared(&g_sig_lock);
    n = g_sig_count;
    ReleaseSRWLockShared(&g_sig_lock);
    return n;
}

#define MAX_PROCS PROC_TABLE_MAX

typedef struct {
    DWORD pid;
    ULONGLONG seq;
} proc_link;

typedef struct {
    DWORD pid;
    ULONGLONG stopped; /* GetTickCount64 at the stop event, 0 while running */
    ULONGLONG seq;     /* unique per entry, so a reused ancestor pid never matches */
    /* Creator first, then its creator...; copied at start, so a launcher that has exited
       since (steam.exe -> GGDLauncher.exe -> game) keeps the chain. pid 0 ends it. */
    proc_link anc[PROC_MAX_ANCESTORS];
    int sig; /* proc_process_signed: 0 not yet decided, 1 signed, 2 not */
    int dn;  /* sig 1: signer subject, index into g_dns */
    wchar_t exe[MAX_PATH];
} proc_entry;

static proc_entry g_procs[MAX_PROCS];
static int g_count;
static ULONGLONG g_seq;
static volatile LONG g_procs_lost; /* starts not recorded: the table was full */

/* Drops entries whose grace period after the stop event is over. */
static void purge_stopped(void)
{
    ULONGLONG now = GetTickCount64();
    int i = 0;
    while (i < g_count) {
        if (g_procs[i].stopped && now - g_procs[i].stopped > PROC_STOP_GRACE_MS)
            g_procs[i] = g_procs[--g_count];
        else
            i++;
    }
}

static proc_entry *find(DWORD pid)
{
    int i;
    for (i = 0; i < g_count; i++)
        if (g_procs[i].pid == pid) {
            if (g_procs[i].stopped &&
                GetTickCount64() - g_procs[i].stopped > PROC_STOP_GRACE_MS) {
                g_procs[i] = g_procs[--g_count];
                return NULL;
            }
            return &g_procs[i];
        }
    return NULL;
}

/* FALSE only when no process has pid (a protected or inaccessible one still exists). */
static BOOL pid_exists(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h) {
        CloseHandle(h);
        return TRUE;
    }
    return GetLastError() != ERROR_INVALID_PARAMETER;
}

LONG proc_table_lost(void)
{
    return g_procs_lost;
}

/* Long form of an 8.3 path in place. FALSE if it has a '~' that cannot be expanded or the
   long form does not fit. */
static BOOL long_exe(wchar_t *exe)
{
    wchar_t buf[MAX_PATH * 2];
    DWORD n;
    if (!wcschr(exe, L'~'))
        return TRUE;
    n = GetLongPathNameW(exe, buf, ARRAYSIZE(buf));
    return n && n < ARRAYSIZE(buf) && paths_copy(exe, MAX_PATH, buf);
}

void proc_add(DWORD pid, const wchar_t *exe_in, DWORD creator)
{
    proc_entry *e, *c;
    ULONGLONG cseq;
    int i;
    wchar_t exe[MAX_PATH];
    /* Copied before the next find: a find can move entries. */
    proc_link chain[PROC_MAX_ANCESTORS] = { 0 };
    /* A process started by its 8.3 name (C:\PROGRA~1\...) must still match its rule, allow
       and exclude; one whose name cannot be expanded is stored as unknown. */
    if (!exe_in || !exe_in[0] || !paths_copy(exe, MAX_PATH, exe_in) || !long_exe(exe)) {
        proc_evict(pid);
        return; /* never store a truncated path: it could match an allow prefix */
    }
    c = creator ? find(creator) : NULL;
    cseq = c && !c->stopped ? c->seq : 0;
    if (cseq) {
        chain[0].pid = creator;
        chain[0].seq = cseq;
        for (i = 1; i < PROC_MAX_ANCESTORS; i++)
            chain[i] = c->anc[i - 1];
    }
    e = find(pid);
    if (!e) {
        /* Lost stop events leave entries behind: drop every pid that no longer exists, in
           one pass, so a table full of live ones is the only case left to count. */
        if (g_count >= MAX_PROCS)
            purge_stopped();
        if (g_count >= MAX_PROCS)
            for (i = 0; i < g_count;)
                if (!pid_exists(g_procs[i].pid))
                    g_procs[i] = g_procs[--g_count];
                else
                    i++;
        if (g_count >= MAX_PROCS) {
            proc_evict(pid);
            InterlockedIncrement(&g_procs_lost);
            return;
        }
        e = &g_procs[g_count++];
        e->pid = pid;
    }
    e->stopped = 0;
    e->seq = ++g_seq;
    e->sig = 0;
    memcpy(e->anc, chain, sizeof(e->anc));
    wcscpy_s(e->exe, MAX_PATH, exe);
}

BOOL proc_shares_starter(DWORD opener, DWORD target)
{
    proc_entry *o = find(opener), *c;
    if (!o || !o->anc[0].pid)
        return FALSE;
    c = find(o->anc[0].pid);
    return c && c->seq == o->anc[0].seq && proc_descends_from(target, c->pid);
}

BOOL proc_descends_from(DWORD pid, DWORD ancestor)
{
    proc_entry *e = find(pid), *a;
    ULONGLONG seq = 0;
    int i;
    for (i = 0; e && i < PROC_MAX_ANCESTORS && e->anc[i].pid; i++)
        if (e->anc[i].pid == ancestor) {
            seq = e->anc[i].seq;
            break;
        }
    if (!seq)
        return FALSE;
    a = find(ancestor);
    return a && a->seq == seq;
}

void proc_remove(DWORD pid)
{
    proc_entry *e = find(pid);
    if (e)
        e->stopped = GetTickCount64() ? GetTickCount64() : 1;
    purge_stopped();
}

void proc_evict(DWORD pid)
{
    int i;
    for (i = 0; i < g_count; i++)
        if (g_procs[i].pid == pid) {
            g_procs[i] = g_procs[--g_count];
            return;
        }
}

const wchar_t *proc_lookup(DWORD pid)
{
    proc_entry *e = find(pid);
    HANDLE h;
    wchar_t exe[MAX_PATH];
    DWORD n = MAX_PATH;

    if (e)
        return e->exe[0] ? e->exe : NULL;

    h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return NULL;
    if (!QueryFullProcessImageNameW(h, 0, exe, &n))
        n = 0;
    CloseHandle(h);
    if (n == 0)
        return NULL;
    proc_add(pid, exe, 0);
    e = find(pid);
    return e && e->exe[0] ? e->exe : NULL;
}

#define MB (1024ull * 1024ull)
static ULONG64 g_hash_tokens = PROC_HASH_BUCKET_MB * MB, g_hash_last;
static volatile LONG g_hash_skipped;

BOOL proc_hash_budget_take(ULONG64 bytes, ULONG64 now_ms)
{
    if (now_ms > g_hash_last) {
        ULONG64 add = (now_ms - g_hash_last) * (PROC_HASH_REFILL_MB * MB) / 1000;
        g_hash_tokens = add >= PROC_HASH_BUCKET_MB * MB - g_hash_tokens ? PROC_HASH_BUCKET_MB * MB
                                                                        : g_hash_tokens + add;
        g_hash_last = now_ms;
    }
    if (bytes > g_hash_tokens)
        return FALSE;
    g_hash_tokens -= bytes;
    return TRUE;
}

LONG proc_hash_skipped(void)
{
    return g_hash_skipped;
}

#define IMAGE_UNSIGNED 0
#define IMAGE_SIGNED 1
#define IMAGE_NO_BUDGET 2 /* not checked: do not remember */
#define IMAGE_NO_ROOM 3   /* signer table full: unsigned, do not remember */

/* Signer subjects seen, interned so rules.c may keep the pointers: never freed. */
#define MAX_DNS PROC_DN_TABLE_MAX
static wchar_t g_dns[MAX_DNS][DLLGUARD_SIGNER_CCH];
static int g_dn_count;
static volatile LONG g_dns_lost; /* signed processes counted unsigned: the table was full */

static int dn_intern(const wchar_t *dn)
{
    int i;
    for (i = 0; i < g_dn_count; i++)
        if (wcscmp(g_dns[i], dn) == 0)
            return i;
    if (g_dn_count >= MAX_DNS) {
        InterlockedIncrement(&g_dns_lost);
        return -1;
    }
    if (!paths_copy(g_dns[g_dn_count], DLLGUARD_SIGNER_CCH, dn))
        return -1;
    return g_dn_count++;
}

LONG proc_signer_table_lost(void)
{
    return g_dns_lost;
}

/* The file at exe, held so it cannot change, must be the one the process started from:
   neither it nor a folder above it changed since the process was created. *dn: on
   IMAGE_SIGNED, the signer's index in g_dns. */
static int image_signed(DWORD pid, const wchar_t *exe, int *dn)
{
    LARGE_INTEGER size;
    FILETIME created, x1, x2, x3;
    ULARGE_INTEGER t;
    wchar_t signer[DLLGUARD_SIGNER_CCH];
    BOOL ok = FALSE, is_signed = FALSE, microsoft;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid), file;

    if (!h)
        return IMAGE_UNSIGNED; /* gone before a first look: cannot vouch for it */
    ok = GetProcessTimes(h, &created, &x1, &x2, &x3);
    CloseHandle(h);
    if (!ok)
        return IMAGE_UNSIGNED;
    t.LowPart = created.dwLowDateTime;
    t.HighPart = created.dwHighDateTime;
    if (dllcheck_hold(pid, 0, 0, exe, t.QuadPart, &file) != DLLGUARD_MAP_OK) {
        wprintf(L"not: süreç imajı doğrulanamadı (%ls), izinli sayılmayacak: %ls\n",
                dllcheck_why(), exe);
        return IMAGE_UNSIGNED;
    }
    if (!dllcheck_is_cached(exe, file) &&
        (!GetFileSizeEx(file, &size) ||
         !proc_hash_budget_take((ULONG64)size.QuadPart, GetTickCount64()))) {
        dllcheck_release(file);
        InterlockedIncrement(&g_hash_skipped);
        wprintf(L"not: imza denetim bütçesi bitti, izinli sayılmayacak: %ls\n", exe);
        return IMAGE_NO_BUDGET;
    }
    ok = dllcheck_signer(exe, file, &is_signed, &microsoft, signer, ARRAYSIZE(signer)) &&
         is_signed;
    dllcheck_release(file);
    if (!ok) {
        wprintf(L"not: imza geçersiz, izinli sayılmayacak: %ls\n", exe);
        return IMAGE_UNSIGNED;
    }
    if ((*dn = dn_intern(signer)) < 0) {
        wprintf(L"not: imzacı tablosu dolu, izinli sayılmayacak: %ls\n", exe);
        return IMAGE_NO_ROOM;
    }
    return IMAGE_SIGNED;
}

/* Signer of the file at exe, from dllcheck's cache once seen. */
static BOOL path_signer(const wchar_t *exe, const wchar_t **dn)
{
    wchar_t signer[DLLGUARD_SIGNER_CCH];
    BOOL is_signed = FALSE, microsoft;
    int i;
    if (!dllcheck_signer(exe, NULL, &is_signed, &microsoft, signer, ARRAYSIZE(signer)) ||
        !is_signed || (i = dn_intern(signer)) < 0)
        return FALSE;
    *dn = g_dns[i];
    return TRUE;
}

BOOL proc_process_signed(DWORD pid, const wchar_t *exe, BOOL any_folder, const wchar_t **dn)
{
    proc_entry *e;
    BOOL writable = TRUE;
    int v, idx = -1;

    *dn = NULL;
    if (!pid || !exe)
        return exe && proc_signature_ok(exe);
    /* Admin-only folders: only an admin could swap the file, the path cache is enough.
       An unreadable ACL counts as writable. */
    if (dllcheck_writable(exe, &writable) && !writable)
        return any_folder ? path_signer(exe, dn) : proc_signature_ok(exe);
    e = find(pid);
    if (e && e->sig && paths_equal(e->exe, exe)) {
        if (e->sig == 1)
            *dn = g_dns[e->dn];
        return e->sig == 1;
    }
    v = image_signed(pid, exe, &idx);
    e = find(pid); /* image_signed does not touch the table, but stay safe */
    if ((v == IMAGE_SIGNED || v == IMAGE_UNSIGNED) && e && paths_equal(e->exe, exe)) {
        e->sig = v == IMAGE_SIGNED ? 1 : 2;
        e->dn = idx;
    }
    if (v != IMAGE_SIGNED)
        return FALSE;
    *dn = g_dns[idx];
    return TRUE;
}
