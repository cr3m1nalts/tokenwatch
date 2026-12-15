#define _CRT_RAND_S
#include "decoy.h"

#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "paths.h"

/* geth's keystore name; '#' is a digit. */
#define ETH_PATTERN L"UTC--####-##-##T##-##-##.#########Z--"
#define FT_DAY 864000000000ULL /* FILETIME ticks (100 ns) per day */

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

static BOOL eth_name_valid(const wchar_t *leaf)
{
    size_t n = wcslen(ETH_PATTERN), i;
    SYSTEMTIME st = { 0 };
    FILETIME ft;
    if (wcslen(leaf) != n + 40 || wcsspn(leaf + n, L"0123456789abcdef") != 40)
        return FALSE;
    for (i = 0; i < n; i++) {
        if (ETH_PATTERN[i] == L'#' ? leaf[i] < L'0' || leaf[i] > L'9' : leaf[i] != ETH_PATTERN[i])
            return FALSE;
    }
    st.wYear = (WORD)_wtoi(leaf + 5);
    st.wMonth = (WORD)_wtoi(leaf + 10);
    st.wDay = (WORD)_wtoi(leaf + 13);
    st.wHour = (WORD)_wtoi(leaf + 16);
    st.wMinute = (WORD)_wtoi(leaf + 19);
    st.wSecond = (WORD)_wtoi(leaf + 22);
    return SystemTimeToFileTime(&st, &ft); /* rejects month 13, Feb 30, hour 24... */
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
        } else if (eth_name_valid(leaf)) {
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

/* Uniform in [0, n); n > 0. The modulo bias of 64 random bits is negligible here. */
static BOOL rand_below(ULONGLONG n, ULONGLONG *out)
{
    unsigned int a, b;
    if (rand_s(&a) || rand_s(&b))
        return FALSE;
    *out = (((ULONGLONG)a << 32) | b) % n;
    return TRUE;
}

static FILETIME to_ft(ULONGLONG v)
{
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)v;
    ft.dwHighDateTime = (DWORD)(v >> 32);
    return ft;
}

/* Random past times, separate per decoy, so an install does not stamp every decoy with the
   same "just now" a stealer could look for. rand_s is RtlGenRandom (a CSPRNG); a public,
   deterministic derivation could be recomputed by the attacker. */
BOOL decoy_random_times(FILETIME *created, FILETIME *written, FILETIME *accessed)
{
    FILETIME now_ft;
    ULONGLONG now, c, w, a;
    GetSystemTimeAsFileTime(&now_ft);
    now = ((ULONGLONG)now_ft.dwHighDateTime << 32) | now_ft.dwLowDateTime;
    if (!rand_below(3 * 365 * FT_DAY - 30 * FT_DAY, &c))
        return FALSE;
    c = now - 30 * FT_DAY - c; /* 30 days to ~3 years ago */
    if (!rand_below(now - c, &w) || !rand_below(now - (c + w), &a))
        return FALSE;
    w += c;
    a += w;
    *created = to_ft(c);
    *written = to_ft(w);
    *accessed = to_ft(a);
    return TRUE;
}

BOOL decoy_write_file(const wchar_t *path, const FILETIME *created, const FILETIME *written_at,
                      const FILETIME *accessed)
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
    ok = WriteFile(h, buf, len, &written, NULL) && written == len &&
         SetFileTime(h, created, accessed, written_at);
    CloseHandle(h);
    if (!ok)
        DeleteFileW(path);
    return ok;
}

BOOL decoy_backdate_dirs(const wchar_t *dir, const wchar_t *base, const FILETIME *file_created)
{
    wchar_t d[MAX_PATH];
    FILETIME now_ft;
    ULONGLONG now, child = ((ULONGLONG)file_created->dwHighDateTime << 32) |
                           file_created->dwLowDateTime;
    GetSystemTimeAsFileTime(&now_ft);
    now = ((ULONGLONG)now_ft.dwHighDateTime << 32) | now_ft.dwLowDateTime;
    if (!paths_copy(d, MAX_PATH, dir))
        return FALSE;
    /* Deepest first: a folder's write time is when its child entry appeared, and setting a
       parent last keeps nothing from bumping it afterwards. */
    while (wcslen(d) > wcslen(base) && paths_under_dir(d, base)) {
        ULONGLONG back, a;
        FILETIME c, w, acc;
        wchar_t *slash;
        HANDLE h;
        BOOL ok;
        if (!rand_below(7 * FT_DAY, &back) || !rand_below(now - child + 1, &a))
            return FALSE;
        c = to_ft(child - back);
        w = to_ft(child);
        acc = to_ft(child + a);
        h = CreateFileW(d, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h == INVALID_HANDLE_VALUE)
            return FALSE;
        ok = SetFileTime(h, &c, &acc, &w);
        CloseHandle(h);
        if (!ok)
            return FALSE;
        child -= back;
        slash = wcsrchr(d, L'\\');
        if (!slash)
            return FALSE;
        *slash = L'\0';
    }
    return TRUE;
}

/* geth names a keystore after its creation time (UTC) and address. */
static void eth_name(wchar_t *out, size_t cch, const FILETIME *created)
{
    static const wchar_t HEX[] = L"0123456789abcdef";
    BYTE b[20];
    wchar_t hex[41];
    SYSTEMTIME st;
    int i;
    out[0] = L'\0';
    if (!random_bytes(b, sizeof(b)) || !FileTimeToSystemTime(created, &st))
        return;
    for (i = 0; i < 20; i++) {
        hex[i * 2] = HEX[b[i] >> 4];
        hex[i * 2 + 1] = HEX[b[i] & 15];
    }
    hex[40] = L'\0';
    if (!paths_format(out, cch, L"UTC--%04u-%02u-%02uT%02u-%02u-%02u.%09luZ--%ls", st.wYear,
                      st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                      (unsigned long)((((ULONGLONG)created->dwHighDateTime << 32) |
                                       created->dwLowDateTime) % 10000000 * 100), hex))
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
        FILETIME ct, wt, at;
        int rc;

        if (!join(root, base, s->root) || !join(dir, base, s->dir))
            continue;
        if (GetFileAttributesW(root) != INVALID_FILE_ATTRIBUTES) {
            wprintf(L"  atlandı (uygulama kurulu): %ls\n", root);
            continue;
        }
        if (!decoy_random_times(&ct, &wt, &at))
            continue;
        if (s->leaf)
            wcscpy_s(leaf, ARRAYSIZE(leaf), s->leaf);
        else
            eth_name(leaf, ARRAYSIZE(leaf), &ct);
        if (!leaf[0] || !join(file, dir, leaf))
            continue;

        rc = SHCreateDirectoryExW(NULL, dir, NULL);
        if (rc != ERROR_SUCCESS) {
            fwprintf(stderr, L"  hata: klasör oluşturulamadı (%d): %ls\n", rc, dir);
            continue;
        }
        if (!decoy_write_file(file, &ct, &wt, &at)) {
            fwprintf(stderr, L"  hata: dosya yazılamadı (%lu): %ls\n", GetLastError(), file);
            continue;
        }
        /* Every folder from root down is ours: install skips the app when root exists. */
        decoy_backdate_dirs(dir, base, &ct);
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
