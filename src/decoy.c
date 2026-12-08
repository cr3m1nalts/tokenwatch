#define _CRT_RAND_S
#include "decoy.h"

#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "paths.h"

#define ETH_PREFIX L"UTC--2021-03-14T09-12-45.000000000Z--"

typedef struct {
    BOOL local;          /* under %LOCALAPPDATA%, not %APPDATA% */
    const wchar_t *root; /* app folder under the base; must not exist */
    const wchar_t *dir;  /* folder of the decoy file, relative to the base */
    const wchar_t *leaf; /* NULL: Ethereum keystore name with random address */
} decoy_spec;

/* Places common stealers read (plan M7.7). No allow list: nothing legitimate opens them. */
static const decoy_spec DECOYS[] = {
    { FALSE, L"Exodus", L"Exodus\\exodus.wallet", L"seed.seco" },
    { FALSE, L"Ethereum", L"Ethereum\\keystore", NULL },
    { FALSE, L"Opera Software", L"Opera Software\\Opera Stable", L"Login Data" },
    { FALSE, L"Electrum", L"Electrum\\wallets", L"default_wallet" },
    { FALSE, L"Bitcoin", L"Bitcoin\\wallets", L"wallet.dat" },
    { FALSE, L"atomic", L"atomic\\Local Storage\\leveldb", L"000003.log" },
    { FALSE, L"FileZilla", L"FileZilla", L"recentservers.xml" },
    { TRUE, L"EpicGamesLauncher", L"EpicGamesLauncher\\Saved\\Config\\Windows",
      L"GameUserSettings.ini" },
};

static BOOL manifest_path(wchar_t *out)
{
    DWORD n = ExpandEnvironmentStringsW(L"%ProgramData%\\TokenWatch\\decoys.txt", out, MAX_PATH);
    return n > 0 && n <= MAX_PATH;
}

static BOOL env_dir(const wchar_t *var, wchar_t *out)
{
    DWORD n = ExpandEnvironmentStringsW(var, out, MAX_PATH);
    if (n == 0 || n > MAX_PATH || wcschr(out, L'%'))
        return FALSE;
    paths_normalize(out);
    return TRUE;
}

static BOOL join(wchar_t *out, const wchar_t *a, const wchar_t *b)
{
    return paths_format(out, MAX_PATH, L"%ls\\%ls", a, b);
}

static BOOL base_dirs(wchar_t *appdata, wchar_t *local)
{
    return env_dir(L"%APPDATA%", appdata) && env_dir(L"%LOCALAPPDATA%", local);
}

BOOL decoy_is_known_path(const wchar_t *path, const wchar_t *appdata, const wchar_t *local)
{
    size_t i;
    for (i = 0; i < ARRAYSIZE(DECOYS); i++) {
        wchar_t dir[MAX_PATH], full[MAX_PATH];
        const wchar_t *slash, *leaf;
        if (!join(dir, DECOYS[i].local ? local : appdata, DECOYS[i].dir))
            continue;
        slash = wcsrchr(path, L'\\');
        if (!slash || (size_t)(slash - path) != wcslen(dir) ||
            CompareStringOrdinal(path, (int)wcslen(dir), dir, -1, TRUE) != CSTR_EQUAL)
            continue;
        leaf = slash + 1;
        if (DECOYS[i].leaf) {
            if (join(full, dir, DECOYS[i].leaf) && paths_equal(path, full))
                return TRUE;
        } else if (wcslen(leaf) == wcslen(ETH_PREFIX) + 40 &&
                   wcsncmp(leaf, ETH_PREFIX, wcslen(ETH_PREFIX)) == 0 &&
                   wcsspn(leaf + wcslen(ETH_PREFIX), L"0123456789abcdef") == 40) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL random_bytes(BYTE *buf, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned int r;
        if (rand_s(&r))
            return FALSE;
        buf[i] = (BYTE)r;
    }
    return TRUE;
}

static BOOL write_new_file(const wchar_t *path)
{
    BYTE buf[2048];
    unsigned int len;
    DWORD written = 0;
    HANDLE h;
    BOOL ok;

    if (rand_s(&len) || !random_bytes(buf, sizeof(buf)))
        return FALSE;
    len = 512 + len % (sizeof(buf) - 512);
    /* CREATE_NEW: never overwrite an existing file. */
    h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = WriteFile(h, buf, len, &written, NULL) && written == len;
    CloseHandle(h);
    if (!ok)
        DeleteFileW(path);
    return ok;
}

static void eth_name(wchar_t *out, size_t cch)
{
    static const wchar_t HEX[] = L"0123456789abcdef";
    BYTE b[20];
    wchar_t hex[41];
    int i;
    if (!random_bytes(b, sizeof(b)))
        ZeroMemory(b, sizeof(b));
    for (i = 0; i < 20; i++) {
        hex[i * 2] = HEX[b[i] >> 4];
        hex[i * 2 + 1] = HEX[b[i] & 15];
    }
    hex[40] = L'\0';
    if (!paths_format(out, cch, L"%ls%ls", ETH_PREFIX, hex))
        out[0] = L'\0';
}

static BOOL manifest_has_entries(const wchar_t *manifest)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    return GetFileAttributesExW(manifest, GetFileExInfoStandard, &a) &&
           (a.nFileSizeLow || a.nFileSizeHigh);
}

static void put_line(FILE *f, const wchar_t *path)
{
    char buf[MAX_PATH * 4];
    if (WideCharToMultiByte(CP_UTF8, 0, path, -1, buf, sizeof(buf), NULL, NULL)) {
        fputs(buf, f);
        fputs("\n", f);
    }
}

int decoy_install(void)
{
    wchar_t appdata[MAX_PATH], local[MAX_PATH], manifest[MAX_PATH], twdir[MAX_PATH];
    FILE *f;
    size_t i;
    int created = 0;

    if (!base_dirs(appdata, local) || !manifest_path(manifest) ||
        !ExpandEnvironmentStringsW(L"%ProgramData%\\TokenWatch", twdir, MAX_PATH)) {
        fwprintf(stderr, L"hata: ortam değişkenleri okunamadı\n");
        return 1;
    }
    if (manifest_has_entries(manifest)) {
        fwprintf(stderr, L"tuzaklar zaten kurulu. Önce --remove-decoys çalıştırın.\n");
        return 1;
    }
    if (!paths_ensure_private_dir(twdir)) {
        fwprintf(stderr, L"hata: %ls hazırlanamadı (%lu)\n", twdir, GetLastError());
        return 1;
    }
    if (_wfopen_s(&f, manifest, L"wb") || !f) {
        fwprintf(stderr, L"hata: manifest yazılamadı: %ls\n", manifest);
        return 1;
    }
    paths_own_by_admins(manifest); /* else rules.c refuses to load it */

    wprintf(L"profil: %ls\n", appdata);
    for (i = 0; i < ARRAYSIZE(DECOYS); i++) {
        const decoy_spec *s = &DECOYS[i];
        wchar_t root[MAX_PATH], dir[MAX_PATH], file[MAX_PATH], leaf[96];
        const wchar_t *base = s->local ? local : appdata;
        int rc;

        if (!join(root, base, s->root) || !join(dir, base, s->dir))
            continue;
        if (GetFileAttributesW(root) != INVALID_FILE_ATTRIBUTES) {
            wprintf(L"  atlandı (uygulama kurulu): %ls\n", root);
            continue;
        }
        if (s->leaf)
            wcscpy_s(leaf, ARRAYSIZE(leaf), s->leaf);
        else
            eth_name(leaf, ARRAYSIZE(leaf));
        if (!leaf[0] || !join(file, dir, leaf))
            continue;

        rc = SHCreateDirectoryExW(NULL, dir, NULL);
        if (rc != ERROR_SUCCESS) {
            fwprintf(stderr, L"  hata: klasör oluşturulamadı (%d): %ls\n", rc, dir);
            continue;
        }
        if (!write_new_file(file)) {
            fwprintf(stderr, L"  hata: dosya yazılamadı (%lu): %ls\n", GetLastError(), file);
            continue;
        }
        put_line(f, file);
        fflush(f);
        wprintf(L"  oluşturuldu: %ls\n", file);
        created++;
    }
    fclose(f);
    if (!created)
        DeleteFileW(manifest);
    wprintf(L"%d tuzak kuruldu.\n", created);
    return 0;
}

/* Removes empty folders from dir upwards, stopping at (and keeping) appdata. */
static void remove_empty_parents(wchar_t *dir, const wchar_t *appdata)
{
    while (wcslen(dir) > wcslen(appdata) && paths_under_dir(dir, appdata)) {
        wchar_t *slash;
        if (!RemoveDirectoryW(dir))
            return;
        slash = wcsrchr(dir, L'\\');
        if (!slash)
            return;
        *slash = L'\0';
    }
}

int decoy_remove(void)
{
    wchar_t appdata[MAX_PATH], local[MAX_PATH], manifest[MAX_PATH];
    char line[MAX_PATH * 4];
    FILE *f;
    int removed = 0, refused = 0;

    if (!base_dirs(appdata, local) || !manifest_path(manifest)) {
        fwprintf(stderr, L"hata: ortam değişkenleri okunamadı\n");
        return 1;
    }
    if (_wfopen_s(&f, manifest, L"rb") || !f) {
        wprintf(L"kurulu tuzak yok\n");
        return 0;
    }
    while (fgets(line, sizeof(line), f)) {
        wchar_t path[MAX_PATH];
        wchar_t *slash;
        line[strcspn(line, "\r\n")] = '\0';
        if (!line[0] || !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, line, -1, path, MAX_PATH))
            continue;
        if (!decoy_is_known_path(path, appdata, local)) {
            fwprintf(stderr, L"  reddedildi (bilinen tuzak yolu değil): %ls\n", path);
            refused++;
            continue;
        }
        if (DeleteFileW(path) || GetLastError() == ERROR_FILE_NOT_FOUND ||
            GetLastError() == ERROR_PATH_NOT_FOUND) {
            wprintf(L"  silindi: %ls\n", path);
            removed++;
        } else {
            fwprintf(stderr, L"  hata: silinemedi (%lu): %ls\n", GetLastError(), path);
            refused++;
            continue;
        }
        slash = wcsrchr(path, L'\\');
        if (slash) {
            *slash = L'\0';
            remove_empty_parents(path, paths_under_dir(path, local) ? local : appdata);
        }
    }
    fclose(f);
    if (refused) {
        fwprintf(stderr, L"%d kayıt işlenemedi; manifest yerinde bırakıldı: %ls\n", refused, manifest);
        return 1;
    }
    DeleteFileW(manifest);
    wprintf(L"%d tuzak kaldırıldı\n", removed);
    return 0;
}
