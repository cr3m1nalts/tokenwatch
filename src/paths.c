#include "paths.h"

#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <stdarg.h>
#include <stdio.h>
#include <wchar.h>

BOOL paths_format(wchar_t *out, size_t cch, const wchar_t *fmt, ...)
{
    va_list ap;
    int n;
    if (cch == 0)
        return FALSE;
    va_start(ap, fmt);
    n = _vsnwprintf_s(out, cch, _TRUNCATE, fmt, ap);
    va_end(ap);
    return n >= 0;
}

/* One %name% (n chars) from a fixed table. The elevated process inherits the user's
   environment (HKCU\Environment is user-writable), so no folder comes from it. */
static BOOL known_var(const wchar_t *name, size_t n, BOOL profile, wchar_t *out, size_t cch)
{
    static const struct {
        const wchar_t *name;
        const KNOWNFOLDERID *id; /* NULL: the Windows folder */
        const wchar_t *in_profile; /* where it is unless redirected */
    } VARS[] = {
        { L"ProgramData", &FOLDERID_ProgramData },
        { L"ProgramFiles", &FOLDERID_ProgramFiles },
        { L"ProgramW6432", &FOLDERID_ProgramFiles },
        { L"ProgramFiles(x86)", &FOLDERID_ProgramFilesX86 },
        { L"CommonProgramFiles", &FOLDERID_ProgramFilesCommon },
        { L"CommonProgramFiles(x86)", &FOLDERID_ProgramFilesCommonX86 },
        { L"APPDATA", &FOLDERID_RoamingAppData, L"\\AppData\\Roaming" },
        { L"LOCALAPPDATA", &FOLDERID_LocalAppData, L"\\AppData\\Local" },
        { L"USERPROFILE", &FOLDERID_Profile },
        { L"SystemRoot", NULL },
        { L"windir", NULL },
    };
    size_t i;
    for (i = 0; i < ARRAYSIZE(VARS); i++) {
        PWSTR p = NULL;
        BOOL ok;
        UINT len;
        if (wcslen(VARS[i].name) != n || _wcsnicmp(VARS[i].name, name, n) != 0)
            continue;
        if (!VARS[i].id) {
            len = GetSystemWindowsDirectoryW(out, (UINT)min(cch, MAXDWORD));
            return len != 0 && len < cch;
        }
        profile = profile && VARS[i].in_profile;
        if (FAILED(SHGetKnownFolderPath(profile ? &FOLDERID_Profile : VARS[i].id,
                                        KF_FLAG_DONT_VERIFY, NULL, &p)))
            return FALSE;
        ok = paths_format(out, cch, L"%ls%ls", p, profile ? VARS[i].in_profile : L"");
        CoTaskMemFree(p);
        return ok;
    }
    return FALSE; /* unknown variable: fail closed */
}

static BOOL expand_tmpl(const wchar_t *tmpl, BOOL profile, wchar_t *out, size_t cch)
{
    size_t len = 0;
    if (cch == 0)
        return FALSE;
    while (*tmpl) {
        const wchar_t *end;
        if (*tmpl != L'%') {
            if (len + 1 >= cch)
                return FALSE;
            out[len++] = *tmpl++;
            continue;
        }
        end = wcschr(tmpl + 1, L'%');
        if (!end || !known_var(tmpl + 1, (size_t)(end - tmpl - 1), profile, out + len, cch - len))
            return FALSE;
        len += wcslen(out + len);
        tmpl = end + 1;
    }
    out[len] = L'\0';
    return TRUE;
}

BOOL paths_expand_vars(const wchar_t *tmpl, wchar_t *out, size_t cch)
{
    return expand_tmpl(tmpl, FALSE, out, cch);
}

BOOL paths_expand_profile(const wchar_t *tmpl, wchar_t *out, size_t cch)
{
    return expand_tmpl(tmpl, TRUE, out, cch);
}

BOOL paths_final_path(const wchar_t *path, DWORD flags, wchar_t *out, size_t cch)
{
    wchar_t buf[MAX_PATH + 8];
    DWORD n;
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, flags, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;
    n = GetFinalPathNameByHandleW(h, buf, ARRAYSIZE(buf), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (n == 0 || n >= ARRAYSIZE(buf)) {
        if (n)
            SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return FALSE;
    }
    /* A local drive letter only; a share comes back as \\?\UNC\... */
    if (wcsncmp(buf, L"\\\\?\\", 4) != 0 || !iswalpha(buf[4]) || buf[5] != L':' || buf[6] != L'\\') {
        SetLastError(ERROR_BAD_PATHNAME);
        return FALSE;
    }
    return paths_copy(out, cch, buf + 4);
}

/* Protected (no inheritance from %ProgramData%): SYSTEM and Administrators only. Users get
   nothing: decoys.txt would tell malware which files to skip, rules.ini what is allowed and
   events.jsonl whether it was seen. The UI runs elevated, so it needs no Users ACE. */
#define PRIVATE_DIR_SDDL L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

/* S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464 (TrustedInstaller). */
static const struct {
    BYTE rev, count;
    SID_IDENTIFIER_AUTHORITY auth;
    DWORD sub[6];
} g_trusted_installer = { SID_REVISION, 6, SECURITY_NT_AUTHORITY,
                          { 80, 956008885u, 3418522649u, 1831038044u, 1853292631u, 2271478464u } };

static BOOL trusted_sid(PSID sid)
{
    return IsWellKnownSid(sid, WinLocalSystemSid) ||
           IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
           EqualSid(sid, (PSID)&g_trusted_installer);
}

/* Rights that non-trusted SIDs hold on path; everything when the DACL is NULL or the owner
   is not trusted (an owner can always rewrite the DACL). Deny ACEs are ignored: counting
   too much only means checking more. */
static void untrusted_rights(PSID owner, PACL dacl, DWORD *granted)
{
    ACE_HEADER *ace;
    DWORD i;

    *granted = 0;
    if (!owner || !dacl || !trusted_sid(owner))
        *granted = ~0u;
    else
        for (i = 0; i < dacl->AceCount; i++) {
            if (!GetAce(dacl, i, (void **)&ace)) {
                *granted = ~0u; /* unreadable ACE: assume the worst */
                break;
            }
            if (ace->AceFlags & INHERIT_ONLY_ACE)
                continue;
            /* Callback ACEs share the layout and can grant just the same. */
            if ((ace->AceType == ACCESS_ALLOWED_ACE_TYPE ||
                 ace->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE) &&
                !trusted_sid((PSID)&((ACCESS_ALLOWED_ACE *)ace)->SidStart))
                *granted |= ((ACCESS_ALLOWED_ACE *)ace)->Mask;
        }
}

BOOL paths_untrusted_rights(const wchar_t *path, DWORD *granted)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;

    if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT,
                              OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                              NULL, &dacl, NULL, &sd) != ERROR_SUCCESS)
        return FALSE;
    untrusted_rights(owner, dacl, granted);
    LocalFree(sd);
    return TRUE;
}

BOOL paths_untrusted_rights_handle(HANDLE h, DWORD *granted)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;

    if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, NULL, &dacl, NULL, &sd) != ERROR_SUCCESS)
        return FALSE;
    untrusted_rights(owner, dacl, granted);
    LocalFree(sd);
    return TRUE;
}

BOOL paths_handle_at(HANDLE h, const wchar_t *path)
{
    wchar_t buf[MAX_PATH + 8];
    DWORD n = GetFinalPathNameByHandleW(h, buf, ARRAYSIZE(buf), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    return n && n < ARRAYSIZE(buf) && wcsncmp(buf, L"\\\\?\\", 4) == 0 && paths_equal(buf + 4, path);
}

HANDLE paths_open_real_dir(const wchar_t *path, DWORD access)
{
    BY_HANDLE_FILE_INFORMATION fi;
    /* No FILE_SHARE_DELETE: the folder cannot be renamed away while the handle is open. */
    HANDLE h = CreateFileW(path, access | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return h;
    if (!GetFileInformationByHandle(h, &fi) ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !(fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
        CloseHandle(h);
        SetLastError(ERROR_DIRECTORY);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

void paths_strip_streams(wchar_t *nt)
{
    wchar_t *src = nt, *dst = nt;
    while (*src) {
        if (*src == L':') {
            while (*src && *src != L'\\')
                src++;
            continue;
        }
        *dst++ = *src++;
    }
    *dst = L'\0';
}

BOOL paths_expand_short(wchar_t *path, size_t cch)
{
    wchar_t buf[2048];
    DWORD n;
    if (!wcschr(path, L'~'))
        return TRUE;
    n = GetLongPathNameW(path, buf, ARRAYSIZE(buf));
    if (n == 0 || n >= ARRAYSIZE(buf))
        return TRUE; /* gone or unreadable: keep the name as opened */
    return paths_copy(path, cch, buf);
}

/* ---- 8.3 names on the ETW thread (B3) ------------------------------------
   GetLongPathNameW per event let one thread opening "x~1.tmp" files saturate the ETW
   thread (measured 2026-12-13). Folders go through a short-lived cache, file names are
   expanded only where a protected file could be, and lookups are capped per second. */
#define SHORT_CACHE_MAX 64
#define SHORT_CACHE_MS 2000 /* short: a renamed folder must not keep its old long name */

typedef struct {
    wchar_t short_dir[MAX_PATH];
    wchar_t long_dir[MAX_PATH];
    ULONG64 time; /* 0 = empty */
} short_entry;

static short_entry g_short[SHORT_CACHE_MAX];
static int g_short_next;
static ULONG64 g_budget_start;
static int g_budget_used;
static volatile LONG g_short_skipped;

static BOOL spend(ULONG64 now)
{
    if (now - g_budget_start >= 1000) {
        g_budget_start = now;
        g_budget_used = 0;
    }
    if (g_budget_used >= PATHS_SHORT_BUDGET) {
        InterlockedIncrement(&g_short_skipped);
        return FALSE;
    }
    g_budget_used++;
    return TRUE;
}

/* Long form of dir into out; FALSE if the budget is spent. */
static BOOL long_dir(const wchar_t *dir, wchar_t *out, size_t cch, ULONG64 now)
{
    short_entry *e;
    int i;
    for (i = 0; i < SHORT_CACHE_MAX; i++)
        if (g_short[i].time && now - g_short[i].time < SHORT_CACHE_MS &&
            _wcsicmp(g_short[i].short_dir, dir) == 0)
            return paths_copy(out, cch, g_short[i].long_dir);
    if (!spend(now) || !paths_copy(out, cch, dir) || !paths_expand_short(out, cch))
        return FALSE;
    e = &g_short[g_short_next];
    e->time = 0;
    if (paths_copy(e->short_dir, MAX_PATH, dir) && paths_copy(e->long_dir, MAX_PATH, out)) {
        e->time = now ? now : 1;
        g_short_next = (g_short_next + 1) % SHORT_CACHE_MAX;
    }
    return TRUE;
}

void paths_expand_short_fast(wchar_t *path, size_t cch, ULONG64 now_ms,
                             BOOL (*relevant)(const wchar_t *dir))
{
    wchar_t dir[2048], full[2048];
    const wchar_t *slash, *leaf;
    size_t n;

    if (!wcschr(path, L'~') || !(slash = wcsrchr(path, L'\\')))
        return;
    leaf = slash + 1;
    n = (size_t)(slash - path);
    if (n == 2 && path[1] == L':')
        n++; /* keep "C:\" */
    if (n >= ARRAYSIZE(dir))
        return;
    wmemcpy(dir, path, n);
    dir[n] = L'\0';
    if (wcschr(dir, L'~')) {
        if (!long_dir(dir, full, ARRAYSIZE(full), now_ms))
            return;
    } else if (!paths_copy(full, ARRAYSIZE(full), dir)) {
        return;
    }
    if (!relevant(full))
        return; /* nothing in this folder can be protected: keep the name as opened */
    n = wcslen(full);
    if (!paths_format(full + n, ARRAYSIZE(full) - n, L"%ls%ls",
                      n && full[n - 1] == L'\\' ? L"" : L"\\", leaf))
        return;
    if (wcschr(leaf, L'~') && (!spend(now_ms) || !paths_expand_short(full, ARRAYSIZE(full))))
        return;
    paths_copy(path, cch, full);
}

LONG paths_short_skipped(void)
{
    return g_short_skipped;
}

BOOL paths_own_by_admins(const wchar_t *path)
{
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof(sid);
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &n) &&
           SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid,
                                 NULL, NULL, NULL) == ERROR_SUCCESS;
}

/* A folder someone else made first (a junction, a file, a folder they own or can write, or
   one holding their pre-created files) is moved aside, not re-secured in place: its DACL is
   not enough, as open handles and planted children keep their access. */
static BOOL move_aside(const wchar_t *dir)
{
    wchar_t aside[MAX_PATH];
    if (!paths_format(aside, MAX_PATH, L"%ls.guvenilmez-%llu", dir, GetTickCount64()) ||
        !MoveFileExW(dir, aside, 0))
        return FALSE;
    fwprintf(stderr, L"uyarı: %ls yönetici olmayan biri tarafından hazırlanmıştı; kenara taşındı: %ls\n",
             dir, aside);
    return TRUE;
}

BOOL paths_ensure_private_dir(const wchar_t *dir)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    PACL dacl = NULL;
    PSID owner = NULL;
    BOOL present = FALSE, defaulted = FALSE, ok = FALSE;
    DWORD err, granted;
    HANDLE h;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(PRIVATE_DIR_SDDL, SDDL_REVISION_1,
                                                              &sd, NULL))
        return FALSE;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    if (!CreateDirectoryW(dir, &sa)) {
        if (GetLastError() != ERROR_ALREADY_EXISTS)
            goto out;
        h = paths_open_real_dir(dir, READ_CONTROL);
        ok = h != INVALID_HANDLE_VALUE && paths_untrusted_rights_handle(h, &granted) && granted == 0;
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
        if (!ok && (!move_aside(dir) || !CreateDirectoryW(dir, &sa)))
            goto out;
        ok = FALSE;
    }
    /* By handle, never by name: the name could be a link by now. Our own folder is reset too,
       in case an admin tool loosened it. SetSecurityInfo reads the folder's SD to propagate
       inheritance, so without READ_CONTROL it fails with ERROR_ACCESS_DENIED. */
    h = paths_open_real_dir(dir, READ_CONTROL | WRITE_DAC | WRITE_OWNER);
    if (h == INVALID_HANDLE_VALUE)
        goto out;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) &&
        GetSecurityDescriptorOwner(sd, &owner, &defaulted)) {
        err = SetSecurityInfo(h, SE_FILE_OBJECT,
                              OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
                                  PROTECTED_DACL_SECURITY_INFORMATION,
                              owner, NULL, dacl, NULL);
        ok = err == ERROR_SUCCESS;
        if (!ok)
            SetLastError(err);
    }
    CloseHandle(h);
out:
    LocalFree(sd);
    return ok;
}

typedef struct {
    wchar_t letter[3];        /* "C:" */
    wchar_t device[MAX_PATH]; /* "\Device\HarddiskVolume3" */
    size_t device_len;
} drive_map;

static drive_map g_drives[26];
static int g_drive_count;

BOOL paths_copy(wchar_t *dst, size_t cch, const wchar_t *src)
{
    size_t n = wcslen(src);
    if (n >= cch)
        return FALSE;
    wmemcpy(dst, src, n + 1);
    return TRUE;
}

void paths_display(wchar_t *dst, size_t cch, const wchar_t *src)
{
    size_t i;
    if (cch == 0)
        return;
    for (i = 0; i + 1 < cch && src[i]; i++) {
        wchar_t c = src[i];
        BOOL bad = c < 0x20 || (c >= 0x7F && c <= 0x9F) || (c >= 0x200B && c <= 0x200F) ||
                   c == 0x061C || c == 0x2028 || c == 0x2029 || (c >= 0x202A && c <= 0x202E) ||
                   (c >= 0x2066 && c <= 0x2069) || c == 0xFEFF;
        dst[i] = bad ? (wchar_t)0xFFFD : c;
    }
    /* Do not end on half a surrogate pair. */
    if (src[i] && i > 0 && dst[i - 1] >= 0xD800 && dst[i - 1] <= 0xDBFF)
        i--;
    dst[i] = 0;
}

void paths_add_drive(const wchar_t *letter, const wchar_t *device)
{
    drive_map *d;
    if (g_drive_count >= ARRAYSIZE(g_drives))
        return;
    d = &g_drives[g_drive_count];
    if (!paths_copy(d->letter, ARRAYSIZE(d->letter), letter) ||
        !paths_copy(d->device, ARRAYSIZE(d->device), device))
        return;
    d->device_len = wcslen(d->device);
    g_drive_count++;
}

void paths_init(void)
{
    wchar_t letter[3] = L"A:";
    wchar_t device[MAX_PATH];
    DWORD mask = GetLogicalDrives();
    int i;

    g_drive_count = 0;
    for (i = 0; i < 26; i++) {
        if (!(mask & (1u << i)))
            continue;
        letter[0] = (wchar_t)(L'A' + i);
        if (QueryDosDeviceW(letter, device, MAX_PATH))
            paths_add_drive(letter, device);
    }
}

static BOOL prefix_ci(const wchar_t *s, const wchar_t *prefix, size_t n)
{
    return wcslen(s) >= n &&
           CompareStringOrdinal(s, (int)n, prefix, (int)n, TRUE) == CSTR_EQUAL;
}

BOOL paths_equal(const wchar_t *a, const wchar_t *b)
{
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

BOOL paths_nt_to_dos(const wchar_t *nt, wchar_t *out, size_t cch)
{
    int i;
    for (i = 0; i < g_drive_count; i++) {
        const drive_map *d = &g_drives[i];
        const wchar_t *rest;
        if (!prefix_ci(nt, d->device, d->device_len))
            continue;
        /* Require a separator so HarddiskVolume1 does not match HarddiskVolume10. */
        rest = nt + d->device_len;
        if (*rest != L'\\' && *rest != L'\0')
            continue;
        if (!*rest)
            rest = L"\\";
        if (wcslen(d->letter) + wcslen(rest) >= cch)
            return FALSE;
        wcscpy_s(out, cch, d->letter);
        wcscat_s(out, cch, rest);
        return TRUE;
    }
    return FALSE;
}

BOOL paths_admin_share_to_dos(const wchar_t *nt, wchar_t *out, size_t cch)
{
    static const wchar_t MUP[] = L"\\Device\\Mup\\";
    const wchar_t *p;
    int part;
    if (!prefix_ci(nt, MUP, ARRAYSIZE(MUP) - 1))
        return FALSE;
    /* "server\C$\...", or ";LanmanRedirector\;Z:session\server\C$\..." for a mapped drive. */
    p = nt + ARRAYSIZE(MUP) - 1;
    for (part = 0; part < 3; part++) {
        while (*p && *p != L'\\')
            p++;
        if (!*p)
            return FALSE;
        p++;
        if (((*p >= L'A' && *p <= L'Z') || (*p >= L'a' && *p <= L'z')) && p[1] == L'$' && p[2] == L'\\')
            return paths_format(out, cch, L"%lc:%ls", *p, p + 2);
    }
    return FALSE;
}

/* Skips "<prefix><digits>" at the start of s; returns the rest, or NULL. */
static const wchar_t *skip_numbered(const wchar_t *s, const wchar_t *prefix)
{
    size_t n = wcslen(prefix);
    if (!prefix_ci(s, prefix, n) || !iswdigit(s[n]))
        return NULL;
    for (s += n; iswdigit(*s); s++)
        ;
    return s;
}

const wchar_t *paths_shadow_rest(const wchar_t *nt)
{
    const wchar_t *rest = skip_numbered(nt, L"\\Device\\HarddiskVolumeShadowCopy");
    return rest && rest[0] == L'\\' && rest[1] ? rest : NULL;
}

BOOL paths_is_raw_device(const wchar_t *nt)
{
    const wchar_t *rest = skip_numbered(nt, L"\\Device\\HarddiskVolumeShadowCopy");
    if (!rest)
        rest = skip_numbered(nt, L"\\Device\\HarddiskVolume");
    if (rest)
        return *rest == L'\0';
    rest = skip_numbered(nt, L"\\Device\\Harddisk");
    if (!rest)
        return FALSE;
    rest = skip_numbered(rest, L"\\DR");
    return rest && *rest == L'\0';
}

void paths_normalize(wchar_t *path)
{
    size_t n;
    wchar_t *p, *dst = path;
    for (p = path; *p; p++) {
        wchar_t c = *p == L'/' ? L'\\' : *p;
        if (c == L'\\' && dst > path + 1 && dst[-1] == L'\\')
            continue; /* Windows opens "a\\b" too, but reports it as "a\b" */
        *dst++ = c;
    }
    *dst = L'\0';
    n = wcslen(path);
    while (n > 3 && path[n - 1] == L'\\')
        path[--n] = L'\0';
}

BOOL paths_under_dir(const wchar_t *path, const wchar_t *dir)
{
    size_t n = wcslen(dir);
    if (n == 0 || !prefix_ci(path, dir, n))
        return FALSE;
    /* "C:\" already ends with a separator. */
    return path[n] == L'\0' || path[n] == L'\\' || dir[n - 1] == L'\\';
}

BOOL paths_match(const wchar_t *path, const wchar_t *dir, const wchar_t *const *leaves)
{
    const wchar_t *leaf;
    if (!paths_under_dir(path, dir) || wcslen(path) <= wcslen(dir))
        return FALSE;
    if (!leaves)
        return TRUE;
    leaf = wcsrchr(path, L'\\');
    leaf = leaf ? leaf + 1 : path;
    for (; *leaves; leaves++)
        if (paths_equal(leaf, *leaves))
            return TRUE;
    return FALSE;
}
