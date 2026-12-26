#include <stdio.h>
#include <wchar.h>

#include <windows.h>
#include <shlobj.h>

#include "../src/paths.h"
#include "../src/rules.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

static const wchar_t *const BROWSER[] = { L"Cookies", L"Login Data", NULL };

static void test_nt_to_dos(void)
{
    wchar_t out[MAX_PATH];
    paths_add_drive(L"C:", L"\\Device\\HarddiskVolume1");
    paths_add_drive(L"D:", L"\\Device\\HarddiskVolume10");

    CHECK(paths_nt_to_dos(L"\\Device\\HarddiskVolume1\\Users\\a\\f.txt", out, MAX_PATH));
    CHECK(wcscmp(out, L"C:\\Users\\a\\f.txt") == 0);

    /* Volume10 must not be taken for Volume1. */
    CHECK(paths_nt_to_dos(L"\\Device\\HarddiskVolume10\\x", out, MAX_PATH));
    CHECK(wcscmp(out, L"D:\\x") == 0);

    CHECK(paths_nt_to_dos(L"\\device\\harddiskvolume1\\x", out, MAX_PATH));
    CHECK(wcscmp(out, L"C:\\x") == 0);

    CHECK(!paths_nt_to_dos(L"\\Device\\Mup\\server\\share", out, MAX_PATH));
    CHECK(!paths_nt_to_dos(L"\\Device\\HarddiskVolume1\\long", out, 5));
}

static void test_shadow_raw(void)
{
    const wchar_t *rest = paths_shadow_rest(L"\\Device\\HarddiskVolumeShadowCopy12\\Users\\a\\x");
    CHECK(rest && wcscmp(rest, L"\\Users\\a\\x") == 0);
    CHECK(!paths_shadow_rest(L"\\Device\\HarddiskVolumeShadowCopy12"));
    CHECK(!paths_shadow_rest(L"\\Device\\HarddiskVolume1\\Users"));
    CHECK(!paths_shadow_rest(L"\\Device\\HarddiskVolumeShadowCopy\\Users"));

    CHECK(paths_is_raw_device(L"\\Device\\HarddiskVolume3"));
    CHECK(paths_is_raw_device(L"\\device\\harddiskvolumeshadowcopy2"));
    CHECK(paths_is_raw_device(L"\\Device\\Harddisk0\\DR0"));
    CHECK(!paths_is_raw_device(L"\\Device\\HarddiskVolume3\\"));
    CHECK(!paths_is_raw_device(L"\\Device\\HarddiskVolume3\\Users"));
    CHECK(!paths_is_raw_device(L"\\Device\\HarddiskVolumeShadowCopy2\\Users"));
    CHECK(!paths_is_raw_device(L"\\Device\\Harddisk0\\Partition1"));
    CHECK(!paths_is_raw_device(L""));
}

static void test_normalize(void)
{
    wchar_t p[MAX_PATH] = L"C:/Users/a/";
    paths_normalize(p);
    CHECK(wcscmp(p, L"C:\\Users\\a") == 0);
    wcscpy_s(p, MAX_PATH, L"C:\\");
    paths_normalize(p);
    CHECK(wcscmp(p, L"C:\\") == 0);
}

static void test_match(void)
{
    const wchar_t *ud = L"C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data";

    CHECK(paths_match(L"C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies",
                      ud, BROWSER));
    CHECK(paths_match(L"c:\\users\\A\\appdata\\local\\google\\chrome\\user data\\Profile 1\\login data",
                      ud, BROWSER));
    /* Prefix-like but different folder. */
    CHECK(!paths_match(L"C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data2\\Default\\Cookies",
                       ud, BROWSER));
    CHECK(!paths_match(L"C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cookies-journal",
                       ud, BROWSER));
    CHECK(!paths_match(ud, ud, NULL));
    CHECK(paths_match(L"C:\\x\\tdata\\any\\file", L"C:\\x\\tdata", NULL));
    CHECK(paths_under_dir(L"C:\\anything", L"C:\\"));
}

static void test_rules(void)
{
    const rule *r;
    rules_clear();
    rules_set_self_pid(999);
    rules_add(L"chrome", L"C:\\U\\Chrome\\User Data\\", BROWSER, L"C:\\Program Files\\Google\\Chrome\\Application");
    rules_add_decoy(L"C:\\U\\Opera Stable\\Login Data");

    r = rules_match(L"C:\\U\\Chrome\\User Data\\Default\\Cookies");
    CHECK(r && wcscmp(r->name, L"chrome") == 0);
    CHECK(rules_allowed(r, 100, L"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"));
    /* Name alone is not enough. */
    CHECK(!rules_allowed(r, 100, L"C:\\Users\\a\\Downloads\\chrome.exe"));
    CHECK(!rules_allowed(r, 100, NULL));
    CHECK(rules_allowed(r, 4, NULL));
    CHECK(rules_allowed(r, 999, NULL));

    r = rules_match(L"c:\\u\\opera stable\\login data");
    CHECK(r && r->is_decoy);
    CHECK(rules_match(L"C:\\U\\elsewhere\\Cookies") == NULL);
}

static BOOL g_sig_result;
static const wchar_t *g_sig_dn;
static BOOL fake_sig(DWORD pid, const wchar_t *exe, BOOL any_folder, const wchar_t **dn)
{
    (void)pid;
    (void)exe;
    (void)any_folder;
    *dn = g_sig_dn;
    return g_sig_result;
}

static void test_signature_hook(void)
{
    const rule *r;
    rules_clear();
    rules_add(L"discord", L"C:\\U\\discord\\leveldb", NULL, L"C:\\U\\Local\\Discord");
    r = rules_match(L"C:\\U\\discord\\leveldb\\000003.log");
    rules_set_signature_check(fake_sig);
    g_sig_result = FALSE;
    CHECK(!rules_allowed(r, 100, L"C:\\U\\Local\\Discord\\app-1\\Discord.exe"));
    g_sig_result = TRUE;
    CHECK(rules_allowed(r, 100, L"C:\\U\\Local\\Discord\\app-1\\Discord.exe"));
    rules_set_signature_check(NULL);
}

static void test_ini(void)
{
    wchar_t dir[MAX_PATH], ini[MAX_PATH], prefix[MAX_PATH], file[MAX_PATH];
    const rule *r;
    FILE *f;

    GetTempPathW(MAX_PATH, dir);
    swprintf_s(prefix, MAX_PATH, L"%lstw_ini_test_%lu", dir, GetCurrentProcessId());
    swprintf_s(ini, MAX_PATH, L"%ls.ini", prefix);
    CreateDirectoryW(prefix, NULL);

    rules_clear();
    rules_add(L"chrome", L"C:\\U\\Chrome\\User Data", BROWSER, L"C:\\PF\\Chrome");
    CHECK(_wfopen_s(&f, ini, L"w") == 0 && f);
    if (!f)
        return;
    fwprintf(f, L"[rule myapp]\nprefix=%ls\nleaves=token.db; session.json\nallow=C:\\PF\\MyApp\n\n"
                L"[allow chrome]\nallow=C:\\PF\\Backup;relative\\bad\n\n"
                L"[global]\nallow=C:\\Tools\\backup.exe\n\n[rule nope]\nprefix=C:\\does\\not\\exist\n",
             prefix);
    fclose(f);

    CHECK(rules_load_ini(ini) == 3);
    swprintf_s(file, MAX_PATH, L"%ls\\sub\\token.db", prefix);
    r = rules_match(file);
    CHECK(r && wcscmp(r->name, L"myapp") == 0);
    CHECK(r && r->guide != NULL);
    CHECK(r && rules_allowed(r, 100, L"C:\\PF\\MyApp\\myapp.exe"));
    swprintf_s(file, MAX_PATH, L"%ls\\other.txt", prefix);
    CHECK(rules_match(file) == NULL);

    r = rules_match(L"C:\\U\\Chrome\\User Data\\Default\\Cookies");
    CHECK(r && r->allow_count == 2); /* relative path rejected */
    CHECK(r && rules_allowed(r, 100, L"C:\\PF\\Backup\\b.exe"));
    CHECK(r && rules_allowed(r, 100, L"C:\\Tools\\backup.exe"));
    CHECK(r && !rules_allowed(r, 100, L"C:\\Tools\\backup2.exe"));

    DeleteFileW(ini);
    RemoveDirectoryW(prefix);
}

/* System32 entries of the global list must not match user-writable subfolders. */
static void test_global_system32_depth(void)
{
    static const wchar_t *const LEAVES[] = { L"Cookies", NULL };
    wchar_t ok[MAX_PATH], planted[MAX_PATH];
    const rule *r;

    rules_init(); /* expands the global list from the real %SystemRoot% */
    rules_add(L"t", L"C:\\U\\T", LEAVES, L"C:\\PF\\T");
    r = rules_get(rules_count() - 1);
    ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\SearchIndexer.exe", ok, MAX_PATH);
    ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\spool\\drivers\\color\\SearchIndexer.exe",
                              planted, MAX_PATH);
    CHECK(rules_allowed(r, 100, ok));
    CHECK(!rules_allowed(r, 100, planted));
}

/* Attacker-chosen exe and folder names must not fake lines or reorder text on screen. */
static void test_display(void)
{
    wchar_t out[64];

    paths_display(out, ARRAYSIZE(out), L"C:\\Users\\Öykü\\a b.exe");
    CHECK(wcscmp(out, L"C:\\Users\\Öykü\\a b.exe") == 0);

    paths_display(out, ARRAYSIZE(out), L"x\r\nİmza: imza geçerli\t\x7f");
    CHECK(wcscmp(out, L"x\xFFFD\xFFFDİmza: imza geçerli\xFFFD\xFFFD") == 0);

    /* U+202E "abc" -> visually "cba"; every embedding/override/isolate control goes. */
    paths_display(out, ARRAYSIZE(out), L"\x202A\x202B\x202C\x202D\x202E" L"exe.txt\x2066\x2067\x2068\x2069");
    CHECK(wcscmp(out, L"\xFFFD\xFFFD\xFFFD\xFFFD\xFFFD" L"exe.txt\xFFFD\xFFFD\xFFFD\xFFFD") == 0);
    /* Marks, zero-width chars, line separators and C1 controls go too. */
    paths_display(out, ARRAYSIZE(out), L"\x200B\x200E\x200F\x061C\x2028\x2029\xFEFF\x0085\x009F");
    CHECK(wcscmp(out, L"\xFFFD\xFFFD\xFFFD\xFFFD\xFFFD\xFFFD\xFFFD\xFFFD\xFFFD") == 0);
    /* Neighbours stay. */
    paths_display(out, ARRAYSIZE(out), L"\x2010\x202F\x2065\x206A\x00A0");
    CHECK(wcscmp(out, L"\x2010\x202F\x2065\x206A\x00A0") == 0);

    /* Too long: truncated, still terminated, no crash. */
    paths_display(out, 4, L"abcdef");
    CHECK(wcscmp(out, L"abc") == 0);
    paths_display(out, 1, L"abc");
    CHECK(out[0] == 0);
}

/* rules.ini and decoys.txt are applied only when no one but admins can write them. */
static void test_untrusted_rights(void)
{
    wchar_t dir[MAX_PATH], file[MAX_PATH];
    DWORD granted = 0;
    HANDLE h;

    /* Shipped with Windows: owner TrustedInstaller, Users read only. */
    CHECK(GetSystemDirectoryW(dir, MAX_PATH));
    CHECK(paths_format(file, MAX_PATH, L"%ls\\kernel32.dll", dir));
    CHECK(paths_untrusted_rights(file, &granted));
    CHECK((granted & PATHS_WRITE_MASK) == 0);

    /* Made by this (test) user, as malware would plant it. */
    CHECK(GetTempPathW(MAX_PATH, dir));
    CHECK(paths_format(file, MAX_PATH, L"%lstw_untrusted_%lu.ini", dir, GetCurrentProcessId()));
    h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    granted = 0;
    CHECK(paths_untrusted_rights(file, &granted));
    CHECK((granted & PATHS_WRITE_MASK) != 0);
    DeleteFileW(file);

    CHECK(!paths_untrusted_rights(L"C:\\tw-no-such-dir\\x.ini", &granted));
}

/* Other names for the same file must not slip past the leaf match. */
static void test_alias_names(void)
{
    wchar_t p[MAX_PATH], dir[MAX_PATH], file[MAX_PATH], shortp[MAX_PATH], longf[MAX_PATH];
    HANDLE h;

    wcscpy_s(p, MAX_PATH, L"\\Device\\HarddiskVolume1\\U\\Login Data::$DATA");
    paths_strip_streams(p);
    CHECK(wcscmp(p, L"\\Device\\HarddiskVolume1\\U\\Login Data") == 0);
    wcscpy_s(p, MAX_PATH, L"\\Device\\HarddiskVolume1\\U::$INDEX_ALLOCATION\\a:s:$DATA");
    paths_strip_streams(p);
    CHECK(wcscmp(p, L"\\Device\\HarddiskVolume1\\U\\a") == 0);
    wcscpy_s(p, MAX_PATH, L"\\Device\\HarddiskVolume1\\plain");
    paths_strip_streams(p);
    CHECK(wcscmp(p, L"\\Device\\HarddiskVolume1\\plain") == 0);

    /* 8.3: only checkable where the volume makes short names. */
    CHECK(GetTempPathW(MAX_PATH, dir));
    CHECK(paths_format(file, MAX_PATH, L"%lstw long name test %lu.txt", dir, GetCurrentProcessId()));
    h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    /* %TEMP% may itself be short (CI: C:\Users\RUNNER~1): compare with the long form. */
    if (!GetLongPathNameW(file, longf, MAX_PATH))
        wcscpy_s(longf, MAX_PATH, file);
    if (GetShortPathNameW(file, shortp, MAX_PATH) && wcschr(shortp, L'~')) {
        CHECK(paths_expand_short(shortp, MAX_PATH));
        CHECK(_wcsicmp(shortp, longf) == 0);
    } else {
        printf("test_alias_names: no 8.3 names on this volume, short-name check skipped\n");
    }
    DeleteFileW(file);
    wcscpy_s(p, MAX_PATH, L"C:\\tw-no-such\\A~1.TXT");
    CHECK(paths_expand_short(p, MAX_PATH));
    CHECK(wcscmp(p, L"C:\\tw-no-such\\A~1.TXT") == 0);
}

static BOOL relevant_yes(const wchar_t *dir) { (void)dir; return TRUE; }
static BOOL relevant_no(const wchar_t *dir) { (void)dir; return FALSE; }

/* B3: '~' names under a flood: expand only where relevant, at most the budget per second. */
static void test_expand_short_fast(void)
{
    wchar_t dir[MAX_PATH], sub[MAX_PATH], file[MAX_PATH], shortp[MAX_PATH], p[MAX_PATH],
        longf[MAX_PATH];
    LONG skipped;
    HANDLE h;
    int i, unchanged = 0;

    wcscpy_s(p, MAX_PATH, L"C:\\plain\\name.txt");
    paths_expand_short_fast(p, MAX_PATH, 10000, relevant_yes);
    CHECK(wcscmp(p, L"C:\\plain\\name.txt") == 0);

    CHECK(GetTempPathW(MAX_PATH, dir));
    CHECK(paths_format(sub, MAX_PATH, L"%lstw long dir %lu", dir, GetCurrentProcessId()));
    CHECK(CreateDirectoryW(sub, NULL));
    CHECK(paths_format(file, MAX_PATH, L"%ls\\tw long file.txt", sub));
    h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    if (!GetLongPathNameW(file, longf, MAX_PATH)) /* %TEMP% may itself be short */
        wcscpy_s(longf, MAX_PATH, file);
    if (!GetShortPathNameW(file, shortp, MAX_PATH) || !wcschr(shortp, L'~')) {
        printf("test_expand_short_fast: no 8.3 names on this volume, skipped\n");
        goto out;
    }
    wcscpy_s(p, MAX_PATH, shortp);
    paths_expand_short_fast(p, MAX_PATH, 10000, relevant_no);
    CHECK(wcscmp(p, shortp) == 0); /* not relevant: left as opened */
    wcscpy_s(p, MAX_PATH, shortp);
    paths_expand_short_fast(p, MAX_PATH, 10000, relevant_yes);
    CHECK(_wcsicmp(p, longf) == 0);

    /* A fresh second: folder is cached, every file name costs one lookup. */
    skipped = paths_short_skipped();
    for (i = 0; i < PATHS_SHORT_BUDGET + 100; i++) {
        wcscpy_s(p, MAX_PATH, shortp);
        paths_expand_short_fast(p, MAX_PATH, 20000, relevant_yes);
        unchanged += wcscmp(p, shortp) == 0;
    }
    CHECK(unchanged >= 100 && unchanged <= 102);
    CHECK(paths_short_skipped() - skipped == unchanged);
    wcscpy_s(p, MAX_PATH, shortp);
    paths_expand_short_fast(p, MAX_PATH, 21000, relevant_yes); /* next second: budget back */
    CHECK(_wcsicmp(p, longf) == 0);
out:
    DeleteFileW(file);
    RemoveDirectoryW(sub);
}

/* S1: %VAR% comes from known folders, never from the (user-writable) environment. */
static void test_admin_share(void)
{
    wchar_t out[MAX_PATH], prof[MAX_PATH];
    CHECK(paths_admin_share_to_dos(L"\\Device\\Mup\\localhost\\C$\\Users\\a\\x.txt", out, MAX_PATH) &&
          wcscmp(out, L"C:\\Users\\a\\x.txt") == 0);
    CHECK(paths_admin_share_to_dos(L"\\Device\\Mup\\;LanmanRedirector\\;Z\\::1\\d$\\x", out, MAX_PATH) &&
          wcscmp(out, L"d:\\x") == 0);
    CHECK(!paths_admin_share_to_dos(L"\\Device\\Mup\\localhost\\Users\\a\\x.txt", out, MAX_PATH));
    CHECK(!paths_admin_share_to_dos(L"\\Device\\Mup\\localhost", out, MAX_PATH));
    CHECK(!paths_admin_share_to_dos(L"\\Device\\Mup\\localhost\\C$", out, MAX_PATH));
    CHECK(!paths_admin_share_to_dos(L"\\Device\\Mup\\localhost\\C$\\Users", out, 4));
    CHECK(!paths_nt_to_dos(L"\\Device\\Mup\\localhost\\C$\\Users\\a", out, MAX_PATH)); /* exe paths */

    CHECK(paths_expand_profile(L"%LOCALAPPDATA%\\x", out, MAX_PATH) &&
          paths_expand_vars(L"%USERPROFILE%\\AppData\\Local\\x", prof, MAX_PATH) && wcscmp(out, prof) == 0);
    CHECK(paths_expand_profile(L"%appdata%", out, MAX_PATH) &&
          paths_expand_vars(L"%USERPROFILE%\\AppData\\Roaming", prof, MAX_PATH) && wcscmp(out, prof) == 0);

    wcscpy_s(out, MAX_PATH, L"C:\\\\a//b\\\\");
    paths_normalize(out);
    CHECK(wcscmp(out, L"C:\\a\\b") == 0);
    wcscpy_s(out, MAX_PATH, L"\\\\srv\\\\s");
    paths_normalize(out);
    CHECK(wcscmp(out, L"\\\\srv\\s") == 0);
}

static void test_expand_vars(void)
{
    wchar_t out[MAX_PATH], want[MAX_PATH], win[MAX_PATH], old_pf[MAX_PATH], old_sr[MAX_PATH];
    PWSTR pf = NULL;

    CHECK(GetEnvironmentVariableW(L"ProgramFiles", old_pf, MAX_PATH) - 1 < MAX_PATH - 1);
    CHECK(GetEnvironmentVariableW(L"SystemRoot", old_sr, MAX_PATH) - 1 < MAX_PATH - 1);

    CHECK(SUCCEEDED(SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, NULL, &pf)));
    CHECK(pf && paths_format(want, MAX_PATH, L"%ls\\Norton", pf));
    CoTaskMemFree(pf);
    CHECK(SetEnvironmentVariableW(L"ProgramFiles", L"C:\\Users\\evil\\pf"));
    CHECK(SetEnvironmentVariableW(L"SystemRoot", L"C:\\Users\\evil\\w"));
    CHECK(paths_expand_vars(L"%ProgramFiles%\\Norton", out, MAX_PATH) && wcscmp(out, want) == 0);
    CHECK(paths_expand_vars(L"%programfiles%\\Norton", out, MAX_PATH) && wcscmp(out, want) == 0);
    CHECK(GetSystemWindowsDirectoryW(win, MAX_PATH) > 0);
    CHECK(paths_expand_vars(L"%SystemRoot%", out, MAX_PATH) && wcscmp(out, win) == 0);
    CHECK(paths_expand_vars(L"%windir%", out, MAX_PATH) && wcscmp(out, win) == 0);
    CHECK(paths_expand_vars(L"%LOCALAPPDATA%\\x", out, MAX_PATH) && out[1] == L':');
    CHECK(paths_expand_vars(L"C:\\plain", out, MAX_PATH) && wcscmp(out, L"C:\\plain") == 0);
    CHECK(paths_expand_vars(L"", out, MAX_PATH) && out[0] == 0);
    /* Unknown, unclosed or empty names fail closed. */
    CHECK(!paths_expand_vars(L"%TEMP%\\x", out, MAX_PATH));
    CHECK(!paths_expand_vars(L"%ProgramFiles\\x", out, MAX_PATH));
    CHECK(!paths_expand_vars(L"%%\\x", out, MAX_PATH));
    CHECK(!paths_expand_vars(L"C:\\a%", out, MAX_PATH));
    /* Too small: FALSE, never truncated. */
    CHECK(!paths_expand_vars(L"%SystemRoot%", out, 4));
    CHECK(!paths_expand_vars(L"abcd", out, 4));
    CHECK(paths_expand_vars(L"abc", out, 4) && wcscmp(out, L"abc") == 0);
    CHECK(!paths_expand_vars(L"a", out, 0));
    SetEnvironmentVariableW(L"ProgramFiles", old_pf); /* later tests expand %SystemRoot% */
    SetEnvironmentVariableW(L"SystemRoot", old_sr);
}

/* S7: a junction or a file where the private folder goes is never opened as that folder. */
static void test_open_real_dir(void)
{
    wchar_t tmp[MAX_PATH], dir[MAX_PATH], link[MAX_PATH], file[MAX_PATH], cmd[3 * MAX_PATH];
    DWORD granted = 0;
    HANDLE h;

    if (!GetTempPathW(MAX_PATH, tmp) ||
        !paths_format(dir, MAX_PATH, L"%lstw-real-%lu", tmp, GetCurrentProcessId()) ||
        !paths_format(link, MAX_PATH, L"%ls-link", dir) ||
        !paths_format(file, MAX_PATH, L"%ls-file", dir)) {
        CHECK(FALSE);
        return;
    }
    CHECK(CreateDirectoryW(dir, NULL));
    h = paths_open_real_dir(dir, READ_CONTROL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        /* The user's own temp folder is not admin-only. */
        CHECK(paths_untrusted_rights_handle(h, &granted) && granted != 0);
        CloseHandle(h);
    }
    CHECK(paths_format(cmd, ARRAYSIZE(cmd), L"mklink /J \"%ls\" \"%ls\" >NUL", link, dir));
    CHECK(_wsystem(cmd) == 0);
    CHECK(paths_open_real_dir(link, READ_CONTROL) == INVALID_HANDLE_VALUE &&
          GetLastError() == ERROR_DIRECTORY);
    h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    CHECK(paths_open_real_dir(file, READ_CONTROL) == INVALID_HANDLE_VALUE);
    CHECK(paths_open_real_dir(L"C:\\tw-no-such-dir", READ_CONTROL) == INVALID_HANDLE_VALUE);
    RemoveDirectoryW(link); /* removes the junction, not its target */
    DeleteFileW(file);
    RemoveDirectoryW(dir);
}

int main(void)
{
    lang_set(LANG_TR);
    test_open_real_dir();
    test_expand_vars();
    test_admin_share();
    test_alias_names();
    test_expand_short_fast();
    test_untrusted_rights();
    test_display();
    test_global_system32_depth();
    test_nt_to_dos();
    test_shadow_raw();
    test_normalize();
    test_match();
    test_rules();
    test_signature_hook();
    test_ini();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_paths: all passed\n");
    return 0;
}
