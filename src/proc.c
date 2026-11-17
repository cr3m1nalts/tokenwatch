#include "proc.h"

#include <softpub.h>
#include <wchar.h>
#include <wintrust.h>

#include "paths.h"

#define MAX_SIGS 256

typedef struct {
    wchar_t exe[MAX_PATH];
    BOOL ok;
} sig_entry;

static sig_entry g_sigs[MAX_SIGS];
static int g_sig_count, g_sig_next;

static BOOL verify(const wchar_t *exe)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO fi;
    WINTRUST_DATA wd;
    LONG st;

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

    st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wd);
    return st == ERROR_SUCCESS;
}

BOOL proc_signature_ok(const wchar_t *exe)
{
    sig_entry *e;
    int i;
    for (i = 0; i < g_sig_count; i++)
        if (paths_equal(g_sigs[i].exe, exe))
            return g_sigs[i].ok;
    if (wcslen(exe) >= MAX_PATH)
        return FALSE;
    /* Ring replacement once full. */
    e = &g_sigs[g_sig_count < MAX_SIGS ? g_sig_count++ : g_sig_next];
    if (g_sig_count == MAX_SIGS)
        g_sig_next = (g_sig_next + 1) % MAX_SIGS;
    wcscpy_s(e->exe, MAX_PATH, exe);
    e->ok = verify(exe);
    if (!e->ok)
        wprintf(L"not: imza geçersiz, izinli sayılmayacak: %ls\n", exe);
    return e->ok;
}

#define MAX_PROCS 4096

typedef struct {
    DWORD pid;
    wchar_t exe[MAX_PATH];
} proc_entry;

static proc_entry g_procs[MAX_PROCS];
static int g_count;

static proc_entry *find(DWORD pid)
{
    int i;
    for (i = 0; i < g_count; i++)
        if (g_procs[i].pid == pid)
            return &g_procs[i];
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
    wcscpy_s(e->exe, MAX_PATH, exe);
}

void proc_remove(DWORD pid)
{
    proc_entry *e = find(pid);
    if (e)
        *e = g_procs[--g_count];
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
