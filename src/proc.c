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
    ULONGLONG stopped; /* GetTickCount64 at the stop event, 0 while running */
    wchar_t exe[MAX_PATH];
} proc_entry;

static proc_entry g_procs[MAX_PROCS];
static int g_count;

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

void proc_add(DWORD pid, const wchar_t *exe)
{
    proc_entry *e = find(pid);
    if (wcslen(exe) >= MAX_PATH)
        return; /* never store a truncated path: it could match an allow prefix */
    if (!e) {
        if (g_count >= MAX_PROCS)
            return;
        e = &g_procs[g_count++];
        e->pid = pid;
    }
    e->stopped = 0;
    wcscpy_s(e->exe, MAX_PATH, exe);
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
    proc_add(pid, exe);
    e = find(pid);
    return e && e->exe[0] ? e->exe : NULL;
}
