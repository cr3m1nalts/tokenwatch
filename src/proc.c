#include "proc.h"

#include <wchar.h>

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
