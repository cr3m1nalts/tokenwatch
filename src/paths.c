#include "paths.h"

#include <stdio.h>
#include <wchar.h>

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
