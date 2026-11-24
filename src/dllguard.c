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

/* TRUE if this (pid, key) alerted before; otherwise remembers it. */
static BOOL suppressed(DWORD pid, BOOL by_hash, const wchar_t *key)
{
    seen *s;
    int i;
    for (i = 0; i < DLLGUARD_SUPPRESS_MAX; i++)
        if (g_seen[i].used && g_seen[i].pid == pid && g_seen[i].by_hash == by_hash &&
            paths_equal(g_seen[i].key, key))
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

static decision alert(DWORD pid, const rule *r, const wchar_t *action, const wchar_t *path,
                      const wchar_t *hash)
{
    decision d = { SEV_NONE, NULL, NULL, NULL, NULL };
    /* No path: every such load would share one key and hide the next DLL. */
    if ((hash || path[0]) && suppressed(pid, hash != NULL, hash ? hash : path))
        return d;
    d.sev = SEV_YUKSEK;
    d.action = action;
    d.rule = r;
    d.path = path;
    d.sha256 = hash;
    return d;
}

decision dllguard_check(DWORD pid, const wchar_t *exe, const wchar_t *dll, ULONG64 base,
                        wchar_t *hash_out, wchar_t *path_out)
{
    decision none = { SEV_NONE, NULL, NULL, NULL, NULL };
    wchar_t signer[DLLGUARD_SIGNER_CCH] = L"", exe_signer[DLLGUARD_SIGNER_CCH] = L"";
    BOOL writable, is_signed = FALSE, microsoft = FALSE, exe_signed = FALSE, exe_ms;
    int map = DLLGUARD_MAP_GONE; /* base unknown: only the event path exists */
    const rule *r = rules_owner(exe);

    if (!r || (dll && paths_equal(dll, exe)))
        return none;
    /* The loaded file can be renamed away and an approved one put at its path: check the
       file really mapped in the process.
       shortcut: if the process has exited before the worker gets here the mapping is gone
       and the event path is checked, so that rename race stays open only then; revisit in
       the security pass. */
    if (base)
        map = g_os.mapped_path ? g_os.mapped_path(pid, base, path_out, MAX_PATH)
                               : DLLGUARD_MAP_FAIL;
    if (map != DLLGUARD_MAP_OK && !paths_copy(path_out, MAX_PATH, dll ? dll : L""))
        path_out[0] = L'\0';
    /* Alive but unreadable (access denied, renamed past MAX_PATH): the event path proves
       nothing about the mapped file. */
    if (map != DLLGUARD_MAP_OK && map != DLLGUARD_MAP_GONE)
        return alert(pid, r, DLLGUARD_UNVERIFIED, path_out, NULL);

    /* Fail closed: a DLL that cannot be checked (deleted after load, locked) alerts. */
    if (!path_out[0] || !g_os.writable || !g_os.writable(path_out, &writable))
        return alert(pid, r, DLLGUARD_UNVERIFIED, path_out, NULL);
    if (!writable)
        return none; /* only admins can plant it there: outside the threat model */

    if (!g_os.signer || !g_os.signer(path_out, &is_signed, &microsoft, signer, ARRAYSIZE(signer)))
        return alert(pid, r, DLLGUARD_UNVERIFIED, path_out, NULL);
    /* Any valid signature is not enough: a cheap certificate must not pass. */
    if (is_signed &&
        (microsoft || (signer[0] &&
                       g_os.signer(exe, &exe_signed, &exe_ms, exe_signer, ARRAYSIZE(exe_signer)) &&
                       exe_signed && wcscmp(signer, exe_signer) == 0)))
        return none;

    if (!g_os.sha256 || !g_os.sha256(path_out, hash_out, RULE_SHA256_CCH) ||
        !rules_valid_sha256(hash_out))
        return alert(pid, r, DLLGUARD_UNVERIFIED, path_out, NULL);
    if (rules_dll_allowed(r, hash_out))
        return none;
    return alert(pid, r, DLLGUARD_SUSPECT, path_out, hash_out);
}
