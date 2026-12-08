#include "paths.h"

#include <aclapi.h>
#include <sddl.h>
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

/* Protected (no inheritance from %ProgramData%): SYSTEM and Administrators only. Users get
   nothing: decoys.txt would tell malware which files to skip, rules.ini what is allowed and
   events.jsonl whether it was seen. The UI runs elevated, so it needs no Users ACE. */
#define PRIVATE_DIR_SDDL L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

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
BOOL paths_untrusted_rights(const wchar_t *path, DWORD *granted)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;
    ACE_HEADER *ace;
    DWORD i;

    if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT,
                              OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                              NULL, &dacl, NULL, &sd) != ERROR_SUCCESS)
        return FALSE;
    *granted = 0;
    if (!owner || !dacl || !trusted_sid(owner))
        *granted = ~0u;
    else
        for (i = 0; i < dacl->AceCount; i++) {
            if (!GetAce(dacl, i, (void **)&ace) || (ace->AceFlags & INHERIT_ONLY_ACE))
                continue;
            /* Callback ACEs share the layout and can grant just the same. */
            if ((ace->AceType == ACCESS_ALLOWED_ACE_TYPE ||
                 ace->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE) &&
                !trusted_sid((PSID)&((ACCESS_ALLOWED_ACE *)ace)->SidStart))
                *granted |= ((ACCESS_ALLOWED_ACE *)ace)->Mask;
        }
    LocalFree(sd);
    return TRUE;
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

BOOL paths_own_by_admins(const wchar_t *path)
{
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD n = sizeof(sid);
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, sid, &n) &&
           SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid,
                                 NULL, NULL, NULL) == ERROR_SUCCESS;
}

BOOL paths_ensure_private_dir(const wchar_t *dir)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES sa;
    PACL dacl = NULL;
    BOOL present = FALSE, defaulted = FALSE, ok = FALSE;
    DWORD err;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(PRIVATE_DIR_SDDL, SDDL_REVISION_1,
                                                              &sd, NULL))
        return FALSE;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    if (CreateDirectoryW(dir, &sa)) {
        ok = TRUE;
    } else if (GetLastError() == ERROR_ALREADY_EXISTS &&
               GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted)) {
        /* Existing folder may predate us or have been planted: reset owner and DACL. */
        PSID admins = NULL;
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                     0, 0, 0, 0, 0, 0, &admins)) {
            err = SetNamedSecurityInfoW((LPWSTR)dir, SE_FILE_OBJECT,
                                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION |
                                            PROTECTED_DACL_SECURITY_INFORMATION,
                                        admins, NULL, dacl, NULL);
            ok = err == ERROR_SUCCESS;
            if (!ok)
                SetLastError(err);
            FreeSid(admins);
        }
    }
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
    wchar_t *p;
    for (p = path; *p; p++)
        if (*p == L'/')
            *p = L'\\';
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
