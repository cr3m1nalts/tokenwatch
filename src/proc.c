#include "proc.h"

#include "trustroot.h" /* brings wincrypt.h, which softpub.h needs */

#include <softpub.h>
#include <wchar.h>
#include <wintrust.h>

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

static BOOL verify(const wchar_t *exe)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO fi;
    WINTRUST_DATA wd;
    CRYPT_PROVIDER_DATA *pd;
    CRYPT_PROVIDER_SGNR *sg;
    BOOL ok;

    ZeroMemory(&fi, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = exe;

    ZeroMemory(&wd, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    ok = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd) == ERROR_SUCCESS;
    pd = ok ? WTHelperProvDataFromStateData(wd.hWVTStateData) : NULL;
    sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
    ok = sg && trustroot_machine(sg->pChainContext);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    return ok;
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

    /* WinVerifyTrust hashes the whole file: never hold the lock across it. An entry is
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

#define MAX_PROCS 4096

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
    wchar_t exe[MAX_PATH];
} proc_entry;

static proc_entry g_procs[MAX_PROCS];
static int g_count;
static ULONGLONG g_seq;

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

void proc_add(DWORD pid, const wchar_t *exe, DWORD creator)
{
    proc_entry *e, *c = creator ? find(creator) : NULL;
    ULONGLONG cseq = c && !c->stopped ? c->seq : 0;
    int i;
    /* Copied before the next find: a find can move entries. */
    proc_link chain[PROC_MAX_ANCESTORS] = { 0 };
    if (cseq) {
        chain[0].pid = creator;
        chain[0].seq = cseq;
        for (i = 1; i < PROC_MAX_ANCESTORS; i++)
            chain[i] = c->anc[i - 1];
    }
    if (wcslen(exe) >= MAX_PATH)
        return; /* never store a truncated path: it could match an allow prefix */
    e = find(pid);
    if (!e) {
        if (g_count >= MAX_PROCS)
            return;
        e = &g_procs[g_count++];
        e->pid = pid;
    }
    e->stopped = 0;
    e->seq = ++g_seq;
    memcpy(e->anc, chain, sizeof(e->anc));
    wcscpy_s(e->exe, MAX_PATH, exe);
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
