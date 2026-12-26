#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include "../src/decoy.h"
#include "../src/lang.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

#define AD L"C:\\Users\\a\\AppData\\Roaming"
#define LAD L"C:\\Users\\a\\AppData\\Local"
#define KS AD L"\\Ethereum\\keystore\\"
#define ETH KS L"UTC--2021-03-14T09-12-45.000000000Z--"
#define HEX40 L"0123456789abcdef0123456789abcdef01234567"

static ULONGLONG u64(FILETIME ft)
{
    return ((ULONGLONG)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

/* %TEMP% with long names: decoy writes check the final path, which never has 8.3 names
   (CI's RUNNER~1). */
static BOOL long_temp(wchar_t *out)
{
    wchar_t t[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, t);
    if (n == 0 || n >= MAX_PATH)
        return FALSE;
    n = GetLongPathNameW(t, out, MAX_PATH);
    return n > 0 && n < MAX_PATH;
}

/* C2/H5: through a junction (a folder the user swapped), nothing is written or dated. */
static void check_junction_refused(void)
{
    wchar_t tmp[MAX_PATH], real[MAX_PATH], link[MAX_PATH], via[MAX_PATH], landed[MAX_PATH];
    wchar_t cmd[3 * MAX_PATH];
    FILETIME c, w, a;

    if (!long_temp(tmp) || !decoy_random_times(&c, &w, &a)) {
        CHECK(!"setup");
        return;
    }
    swprintf(real, MAX_PATH, L"%lstw_decoy_real_%lu", tmp, GetCurrentProcessId());
    swprintf(link, MAX_PATH, L"%lstw_decoy_link_%lu", tmp, GetCurrentProcessId());
    swprintf(via, MAX_PATH, L"%ls\\seed.seco", link);
    swprintf(landed, MAX_PATH, L"%ls\\seed.seco", real);
    swprintf(cmd, ARRAYSIZE(cmd), L"mklink /J \"%ls\" \"%ls\" >NUL", link, real);
    CHECK(CreateDirectoryW(real, NULL));
    CHECK(_wsystem(cmd) == 0);
    CHECK(!decoy_write_file(via, &c, &w, &a));
    CHECK(GetFileAttributesW(landed) == INVALID_FILE_ATTRIBUTES);
    CHECK(!decoy_backdate_dirs(link, tmp, &c));
    RemoveDirectoryW(link); /* the junction only */
    RemoveDirectoryW(real);
}

/* Writes decoys into a scratch folder under %TEMP% and checks the times that landed on disk. */
static void check_file_times(void)
{
    wchar_t dir[MAX_PATH], file[MAX_PATH];
    ULONGLONG prev_c = 0, now;
    FILETIME now_ft;
    int i;

    CHECK(long_temp(dir));
    swprintf(dir + wcslen(dir), MAX_PATH - wcslen(dir), L"tw_test_decoy_%lu", GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL));
    for (i = 0; i < 4; i++) {
        FILETIME c, w, a;
        WIN32_FILE_ATTRIBUTE_DATA d;
        swprintf(file, MAX_PATH, L"%ls\\d%d", dir, i);
        CHECK(decoy_random_times(&c, &w, &a));
        CHECK(decoy_write_file(file, &c, &w, &a));
        CHECK(!decoy_write_file(file, &c, &w, &a)); /* never overwrites */
        CHECK(GetFileAttributesExW(file, GetFileExInfoStandard, &d));
        GetSystemTimeAsFileTime(&now_ft);
        now = u64(now_ft);
        CHECK(u64(d.ftCreationTime) == u64(c));
        CHECK(u64(d.ftLastWriteTime) == u64(w));
        CHECK(u64(d.ftLastAccessTime) == u64(a));
        CHECK(u64(c) <= now - 30 * 864000000000ULL);
        CHECK(u64(c) >= now - 3 * 366 * 864000000000ULL);
        CHECK(u64(c) <= u64(w) && u64(w) <= u64(a) && u64(a) <= now);
        CHECK(u64(c) != prev_c);
        prev_c = u64(c);
        DeleteFileW(file);
    }
    RemoveDirectoryW(dir);
}

static void dir_times(const wchar_t *path, WIN32_FILE_ATTRIBUTE_DATA *d)
{
    ZeroMemory(d, sizeof(*d));
    CHECK(GetFileAttributesExW(path, GetFileExInfoStandard, d));
}

/* Folders install made get past times ordered against the file; the pre-existing base not. */
static void check_dir_times(void)
{
    wchar_t base[MAX_PATH], mid[MAX_PATH], leafdir[MAX_PATH], file[MAX_PATH];
    WIN32_FILE_ATTRIBUTE_DATA b0, b1, m, l, f;
    FILETIME c, w, a, now_ft;

    CHECK(long_temp(base));
    swprintf(base + wcslen(base), MAX_PATH - wcslen(base), L"tw_test_decoydir_%lu", GetCurrentProcessId());
    swprintf(mid, MAX_PATH, L"%ls\\App", base);
    swprintf(leafdir, MAX_PATH, L"%ls\\wallets", mid);
    swprintf(file, MAX_PATH, L"%ls\\wallet.dat", leafdir);
    CHECK(CreateDirectoryW(base, NULL));
    CHECK(CreateDirectoryW(mid, NULL) && CreateDirectoryW(leafdir, NULL));
    CHECK(decoy_random_times(&c, &w, &a) && decoy_write_file(file, &c, &w, &a));
    dir_times(base, &b0); /* after mid was added to it */
    CHECK(decoy_backdate_dirs(leafdir, base, &c));
    dir_times(base, &b1);
    dir_times(mid, &m);
    dir_times(leafdir, &l);
    dir_times(file, &f);
    GetSystemTimeAsFileTime(&now_ft);

    CHECK(u64(b1.ftCreationTime) == u64(b0.ftCreationTime));
    CHECK(u64(b1.ftLastWriteTime) == u64(b0.ftLastWriteTime));
    CHECK(u64(f.ftCreationTime) == u64(c));
    CHECK(u64(f.ftLastWriteTime) == u64(w)); /* untouched by the folder pass */
    CHECK(u64(l.ftCreationTime) <= u64(c) && u64(l.ftLastWriteTime) == u64(c));
    CHECK(u64(m.ftCreationTime) <= u64(l.ftCreationTime));
    CHECK(u64(m.ftLastWriteTime) == u64(l.ftCreationTime));
    CHECK(u64(l.ftLastAccessTime) >= u64(l.ftLastWriteTime) && u64(l.ftLastAccessTime) <= u64(now_ft));
    CHECK(u64(m.ftLastAccessTime) >= u64(m.ftLastWriteTime) && u64(m.ftLastAccessTime) <= u64(now_ft));
    CHECK(u64(m.ftCreationTime) < u64(now_ft) - 29 * 864000000000ULL);

    DeleteFileW(file);
    RemoveDirectoryW(leafdir);
    RemoveDirectoryW(mid);
    RemoveDirectoryW(base);
}

/* A keystore name the way decoy_install builds it, from a fresh random creation time. */
static void check_random_eth_name(void)
{
    FILETIME c, w, a;
    SYSTEMTIME st;
    wchar_t path[MAX_PATH];
    if (!decoy_random_times(&c, &w, &a) || !FileTimeToSystemTime(&c, &st)) {
        CHECK(!"random times");
        return;
    }
    swprintf(path, MAX_PATH, KS L"UTC--%04u-%02u-%02uT%02u-%02u-%02u.%09luZ--" HEX40, st.wYear,
             st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
             (unsigned long)(u64(c) % 10000000 * 100));
    CHECK(decoy_is_known_path(path, AD, LAD));
}

int main(void)
{
    lang_set(LANG_TR);
    CHECK(decoy_is_known_path(AD L"\\Exodus\\exodus.wallet\\seed.seco", AD, LAD));
    CHECK(decoy_is_known_path(AD L"\\opera software\\opera stable\\login data", AD, LAD));
    CHECK(decoy_is_known_path(ETH HEX40, AD, LAD)); /* name from older installs */
    CHECK(decoy_is_known_path(KS L"UTC--2024-02-29T23-59-58.123456700Z--" HEX40, AD, LAD));
    check_random_eth_name();
    CHECK(decoy_is_known_path(AD L"\\FileZilla\\recentservers.xml", AD, LAD));
    CHECK(decoy_is_known_path(LAD L"\\EpicGamesLauncher\\Saved\\Config\\Windows\\GameUserSettings.ini", AD, LAD));
    /* Each decoy only under its own base. */
    CHECK(!decoy_is_known_path(AD L"\\EpicGamesLauncher\\Saved\\Config\\Windows\\GameUserSettings.ini", AD, LAD));
    CHECK(!decoy_is_known_path(LAD L"\\FileZilla\\recentservers.xml", AD, LAD));

    /* A tampered manifest must not make the elevated tool delete other files. */
    CHECK(!decoy_is_known_path(L"C:\\Windows\\System32\\config\\SAM", AD, LAD));
    CHECK(!decoy_is_known_path(AD L"\\Exodus\\exodus.wallet\\..\\..\\important.txt", AD, LAD));
    CHECK(!decoy_is_known_path(AD L"\\Exodus\\exodus.wallet\\other.seco", AD, LAD));
    CHECK(!decoy_is_known_path(AD L"\\Exodus\\exodus.wallet\\sub\\seed.seco", AD, LAD));
    CHECK(!decoy_is_known_path(ETH L"0123", AD, LAD));
    CHECK(!decoy_is_known_path(ETH L"0123456789abcdef0123456789abcdef0123456\\", AD, LAD));
    CHECK(!decoy_is_known_path(ETH L"0123456789ABCDEF0123456789abcdef01234567", AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2021-13-14T09-12-45.000000000Z--" HEX40, AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2023-02-29T09-12-45.000000000Z--" HEX40, AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2021-04-31T09-12-45.000000000Z--" HEX40, AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2021-03-14T24-12-45.000000000Z--" HEX40, AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2021-03-14T09-12-45.00000000aZ--" HEX40, AD, LAD));
    CHECK(!decoy_is_known_path(KS L"utc--2021-03-14T09-12-45.000000000Z--" HEX40, AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2021-03-14T09-12-45.000000000Z--" HEX40 L"8", AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2021-03-14T09-12-45.000000000Z--0123456789abcdef0123456789abcdef0123456", AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2021-03-14T09-12-45.000000000Z--0123456789abcdef0123456789abcdef0123456g", AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--..\\..\\-14T09-12-45.000000000Z--" HEX40, AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC--2021-03-14T09-12-45.000000000Z--..\\..\\9abcdef0123456789abcdef01234567", AD, LAD));
    CHECK(!decoy_is_known_path(KS L"UTC-- 2021-3-14T09-12-45.000000000Z--" HEX40, AD, LAD));
    CHECK(!decoy_is_known_path(L"C:\\Users\\b\\AppData\\Roaming\\Exodus\\exodus.wallet\\seed.seco", AD, LAD));

    check_file_times();
    check_dir_times();
    check_junction_refused();

    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_decoy: all passed\n");
    return 0;
}
