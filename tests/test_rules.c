#include <stdio.h>
#include <wchar.h>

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
static const wchar_t *const EDGE_COOKIES = L"C:\\U\\Edge\\User Data\\Default\\Cookies";
static const wchar_t *const EXE_X = L"C:\\Users\\Öykü\\app\\x.exe";
static const wchar_t *const EXE_Y = L"C:\\Users\\Öykü\\app\\y.exe";

static wchar_t g_ini[MAX_PATH];

/* Empty table with edge (and optionally discord) rules and a fresh temp rules.ini. */
static void setup(BOOL with_discord)
{
    wchar_t dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf_s(g_ini, MAX_PATH, L"%lstw_rules_test_%lu.ini", dir, GetCurrentProcessId());
    DeleteFileW(g_ini);
    rules_clear();
    rules_set_ini_path(g_ini);
    rules_add(L"edge", L"C:\\U\\Edge\\User Data", BROWSER, L"C:\\PF\\Edge");
    if (with_discord)
        rules_add(L"discord", L"C:\\U\\discord\\leveldb", NULL, L"C:\\PF\\Discord");
}

/* Same rules, rebuilt from the file only. */
static void reload(BOOL with_discord)
{
    rules_clear();
    rules_add(L"edge", L"C:\\U\\Edge\\User Data", BROWSER, L"C:\\PF\\Edge");
    if (with_discord)
        rules_add(L"discord", L"C:\\U\\discord\\leveldb", NULL, L"C:\\PF\\Discord");
    rules_load_ini(g_ini);
}

static const rule *find(const wchar_t *name)
{
    int i;
    for (i = 0; i < rules_count(); i++)
        if (wcscmp(rules_get(i)->name, name) == 0)
            return rules_get(i);
    return NULL;
}

static void test_allow_roundtrip(void)
{
    rules_user_allow ua[8];
    const rule *r;

    setup(FALSE);
    r = find(L"edge");
    CHECK(rules_allow_app(L"edge", EXE_X, NULL, TRUE) == ERROR_SUCCESS);
    CHECK(rules_allowed(r, 100, EXE_X));
    CHECK(!rules_allowed(r, 100, EXE_Y));

    reload(FALSE);
    r = find(L"edge");
    CHECK(rules_allowed(r, 100, EXE_X));
    CHECK(rules_user_allows(ua, 8) == 1);
    CHECK(wcscmp(ua[0].rule, L"edge") == 0);
    CHECK(wcscmp(ua[0].path, EXE_X) == 0);
    DeleteFileW(g_ini);
}

static void test_allow_only_that_app(void)
{
    setup(TRUE);
    CHECK(rules_allow_app(L"edge", EXE_X, NULL, TRUE) == ERROR_SUCCESS);
    CHECK(rules_allowed(find(L"edge"), 100, EXE_X));
    CHECK(!rules_allowed(find(L"discord"), 100, EXE_X));
    CHECK(rules_allow_app(L"nope", EXE_X, NULL, TRUE) == ERROR_NOT_FOUND);
    /* A ';' in the path would widen the entry to its parent folder on reload. */
    CHECK(rules_allow_app(L"edge", L"C:\\T\\a;b\\x.exe", NULL, TRUE) == ERROR_INVALID_PARAMETER);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\T\\a\\y.exe"));
    DeleteFileW(g_ini);
}

static void test_allow_no_duplicate(void)
{
    rules_user_allow ua[8];
    setup(FALSE);
    CHECK(rules_allow_app(L"edge", EXE_X, NULL, TRUE) == ERROR_SUCCESS);
    CHECK(rules_allow_app(L"edge", EXE_X, NULL, TRUE) == ERROR_SUCCESS);
    CHECK(rules_user_allows(ua, 8) == 1);
    CHECK(find(L"edge")->allow_count == 2);
    DeleteFileW(g_ini);
}

static void test_unallow(void)
{
    rules_user_allow ua[8];
    setup(FALSE);
    CHECK(rules_allow_app(L"edge", EXE_X, NULL, TRUE) == ERROR_SUCCESS);
    CHECK(rules_unallow(L"edge", EXE_X) == ERROR_SUCCESS);
    CHECK(!rules_allowed(find(L"edge"), 100, EXE_X));
    reload(FALSE);
    CHECK(!rules_allowed(find(L"edge"), 100, EXE_X));
    CHECK(rules_user_allows(ua, 8) == 0);

    /* global entry */
    {
        FILE *f;
        CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
        if (f) {
            fwprintf(f, L"[global]\nallow=C:\\Tools\\a.exe;C:\\Tools\\b.exe\n");
            fclose(f);
        }
    }
    reload(FALSE);
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\Tools\\a.exe"));
    CHECK(rules_user_allows(ua, 8) == 2 && ua[0].rule[0] == 0);
    CHECK(rules_unallow(NULL, L"C:\\Tools\\a.exe") == ERROR_SUCCESS);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\Tools\\a.exe"));
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\Tools\\b.exe"));
    reload(FALSE);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\Tools\\a.exe"));
    CHECK(rules_user_allows(ua, 8) == 1);
    DeleteFileW(g_ini);
}

static void test_ansi_file_rejects_non_ascii(void)
{
    char before[256], after[256];
    size_t nb, na;
    FILE *f;

    setup(FALSE);
    CHECK(_wfopen_s(&f, g_ini, L"wb") == 0 && f);
    if (!f)
        return;
    fputs("[global]\nallow=C:\\Tools\n", f);
    fclose(f);
    CHECK(_wfopen_s(&f, g_ini, L"rb") == 0 && f);
    if (!f)
        return;
    nb = fread(before, 1, sizeof(before), f);
    fclose(f);

    CHECK(rules_allow_app(L"edge", EXE_X, NULL, TRUE) == ERROR_NO_UNICODE_TRANSLATION);
    CHECK(rules_allow_app(L"edge", L"C:\\Tools\\ok.exe", NULL, TRUE) == ERROR_SUCCESS);
    CHECK(rules_unallow(L"edge", L"C:\\Tools\\ok.exe") == ERROR_SUCCESS);

    CHECK(_wfopen_s(&f, g_ini, L"rb") == 0 && f);
    if (!f)
        return;
    na = fread(after, 1, sizeof(after), f);
    fclose(f);
    /* the failed call changed nothing; the ASCII round trip leaves the entry-free section gone */
    CHECK(nb > 0 && na > 0 && before[0] == '[' && after[0] == '[');
    DeleteFileW(g_ini);

    /* exact bytes after a rejected call on a fresh ANSI file */
    CHECK(_wfopen_s(&f, g_ini, L"wb") == 0 && f);
    if (!f)
        return;
    fputs("[global]\nallow=C:\\Tools\n", f);
    fclose(f);
    CHECK(rules_allow_app(L"edge", EXE_X, NULL, TRUE) == ERROR_NO_UNICODE_TRANSLATION);
    CHECK(_wfopen_s(&f, g_ini, L"rb") == 0 && f);
    if (!f)
        return;
    na = fread(after, 1, sizeof(after), f);
    fclose(f);
    CHECK(na == nb && memcmp(before, after, nb) == 0);
    DeleteFileW(g_ini);
}

static void test_disable_rule(void)
{
    const wchar_t *owner_exe = L"C:\\PF\\Edge\\msedge.exe";

    setup(FALSE);
    CHECK(rules_match(EDGE_COOKIES) != NULL);
    CHECK(rules_owner(owner_exe) != NULL);
    CHECK(rules_set_enabled(L"edge", FALSE) == ERROR_SUCCESS);
    CHECK(rules_match(EDGE_COOKIES) == NULL);
    CHECK(rules_owner(owner_exe) == NULL);
    CHECK(find(L"edge")->disabled);

    reload(FALSE);
    CHECK(rules_match(EDGE_COOKIES) == NULL);
    CHECK(rules_owner(owner_exe) == NULL);

    CHECK(rules_set_enabled(L"edge", TRUE) == ERROR_SUCCESS);
    CHECK(rules_match(EDGE_COOKIES) != NULL);
    CHECK(rules_owner(owner_exe) != NULL);
    reload(FALSE);
    CHECK(rules_match(EDGE_COOKIES) != NULL);

    CHECK(rules_set_enabled(L"no such rule", FALSE) == ERROR_NOT_FOUND);
    CHECK(rules_builtin_count() > 0 && wcscmp(rules_builtin_name(0), L"chrome") == 0);
    DeleteFileW(g_ini);
}

static void test_raw_disk_toggle(void)
{
    setup(FALSE);
    CHECK(!rules_raw_disk_enabled());
    CHECK(rules_set_raw_disk(TRUE) == ERROR_SUCCESS);
    CHECK(rules_raw_disk_enabled());
    reload(FALSE);
    CHECK(rules_raw_disk_enabled());
    CHECK(rules_set_raw_disk(FALSE) == ERROR_SUCCESS);
    reload(FALSE);
    CHECK(!rules_raw_disk_enabled());
    DeleteFileW(g_ini);
}

static const wchar_t *t7_exe(void)
{
    static wchar_t exe[MAX_PATH];
    if (!exe[0] && !paths_expand_vars(L"%windir%\\x.exe", exe, MAX_PATH))
        exe[0] = L'\0';
    return exe;
}

static void test_unallow_expands_env(void)
{
    rules_user_allow ua[8];
    FILE *f;

    setup(FALSE);
    t7_exe(); /* %windir%: only known-folder variables expand (S1) */
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (!f)
        return;
    fwprintf(f, L"[allow edge]\nallow=%%windir%%\\x.exe\n");
    fclose(f);
    reload(FALSE);
    CHECK(rules_allowed(find(L"edge"), 100, t7_exe()));
    CHECK(rules_unallow(L"edge", t7_exe()) == ERROR_SUCCESS);
    CHECK(!rules_allowed(find(L"edge"), 100, t7_exe()));
    CHECK(rules_user_allows(ua, 8) == 0);
    DeleteFileW(g_ini);
}

/* H20: a key too long to read whole is never applied cut, and a cut exclude= or pin= keeps
   the rest of its section from applying too. */
static void write_long_key(const wchar_t *head, const wchar_t *key)
{
    FILE *f;
    int i;
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (!f)
        return;
    fwprintf(f, L"%ls\n%ls=", head, key);
    for (i = 0; i < 1000; i++) /* ~15000 chars, past the 8192 a list may hold */
        fwprintf(f, L"C:\\Tools\\x%04d.exe;", i);
    fwprintf(f, L"\n");
    fclose(f);
}

static void test_long_key_refused(void)
{
    setup(FALSE);
    write_long_key(L"[allow edge]\nallow=C:\\Tools\\ok.exe", L"exclude");
    reload(FALSE);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\Tools\\ok.exe"));
    write_long_key(L"[allow edge]", L"allow");
    reload(FALSE);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\Tools\\x0000.exe"));
    write_long_key(L"[global]", L"allow");
    reload(FALSE);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\Tools\\x0000.exe"));
    /* Control: a short one still applies. */
    write_long_key(L"[allow edge]\nallow=C:\\Tools\\ok.exe", L"x");
    reload(FALSE);
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\Tools\\ok.exe"));
    DeleteFileW(g_ini);
}

/* S1: a variable outside the known-folder table (here from the environment) is refused. */
static void test_unknown_var_refused(void)
{
    wchar_t tmp[MAX_PATH];
    FILE *f;

    setup(FALSE);
    _wputenv_s(L"TW_T7_DIR", L"C:\\Tools");
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (!f)
        return;
    fwprintf(f, L"[allow edge]\nallow=%%TW_T7_DIR%%\\x.exe;%%TEMP%%\\y.exe\n");
    fclose(f);
    reload(FALSE);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\Tools\\x.exe"));
    CHECK(GetTempPathW(MAX_PATH, tmp) && wcscat_s(tmp, MAX_PATH, L"y.exe") == 0);
    CHECK(!rules_allowed(find(L"edge"), 100, tmp));
    DeleteFileW(g_ini);
}

static void test_unallow_raw_env_form(void)
{
    rules_user_allow ua[8];
    FILE *f;

    setup(FALSE);
    t7_exe(); /* %windir%: only known-folder variables expand (S1) */
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (!f)
        return;
    fwprintf(f, L"[allow edge]\nallow=%%windir%%\\x.exe\n");
    fclose(f);
    reload(FALSE);
    CHECK(rules_user_allows(ua, 8) == 1 && wcschr(ua[0].path, L'%'));
    CHECK(rules_unallow(L"edge", ua[0].path) == ERROR_SUCCESS);
    CHECK(!rules_allowed(find(L"edge"), 100, t7_exe()));
    CHECK(rules_user_allows(ua, 8) == 0);
    DeleteFileW(g_ini);
}

static void test_allow_builtin_dir_then_unallow(void)
{
    setup(FALSE);
    CHECK(rules_allow_app(L"edge", L"C:\\PF\\Edge", NULL, TRUE) == ERROR_SUCCESS);
    rules_unallow(L"edge", L"C:\\PF\\Edge");
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\PF\\Edge\\msedge.exe"));
    reload(FALSE);
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\PF\\Edge\\msedge.exe"));
    DeleteFileW(g_ini);
}

static void test_unallow_keeps_builtin_dir(void)
{
    setup(FALSE);
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\PF\\Edge\\msedge.exe"));
    CHECK(rules_unallow(L"edge", L"C:\\PF\\Edge") == ERROR_NOT_FOUND);
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\PF\\Edge\\msedge.exe"));
    CHECK(rules_unallow(NULL, L"C:\\Nowhere\\a.exe") == ERROR_NOT_FOUND);
    DeleteFileW(g_ini);
}

static void test_allow_rejects_bad_path(void)
{
    setup(FALSE);
    CHECK(rules_allow_app(L"edge", L"relative\\x.exe", NULL, TRUE) == ERROR_INVALID_PARAMETER);
    CHECK(rules_allow_app(L"edge", L"%APPDATA%\\x.exe", NULL, TRUE) == ERROR_INVALID_PARAMETER);
    CHECK(rules_allow_app(L"edge", L"C:\\Tools\\%X%.exe", NULL, TRUE) == ERROR_INVALID_PARAMETER);
    CHECK(GetFileAttributesW(g_ini) == INVALID_FILE_ATTRIBUTES);
    CHECK(find(L"edge")->allow_count == 1);
    DeleteFileW(g_ini);
}

static void write_ini(const wchar_t *text)
{
    FILE *f;
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (f) {
        fputws(text, f);
        fclose(f);
    }
}

/* [allow X] for a rule that is not loaded (app not installed) is listed in the window,
   so Kaldır must remove it from the file. */
static void test_unallow_unloaded_rule(void)
{
    rules_user_allow ua[8];
    setup(FALSE);
    write_ini(L"[allow ghost]\nallow=C:\\Tools\\g.exe\n");
    reload(FALSE);
    CHECK(rules_user_allows(ua, 8) == 1);
    CHECK(rules_unallow(L"ghost", L"C:\\Tools\\other.exe") == ERROR_NOT_FOUND);
    CHECK(rules_user_allows(ua, 8) == 1);
    CHECK(rules_unallow(L"ghost", L"C:\\Tools\\g.exe") == ERROR_SUCCESS);
    CHECK(rules_user_allows(ua, 8) == 0);
    DeleteFileW(g_ini);
}

/* A path listed twice in the file: removing it removes every copy, in file and memory. */
static void test_unallow_duplicates(void)
{
    rules_user_allow ua[8];
    setup(FALSE);
    write_ini(L"[allow edge]\nallow=C:\\Tools\\x.exe;C:\\Tools\\y.exe;c:\\tools\\x.exe\n");
    reload(FALSE);
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\Tools\\x.exe"));
    CHECK(rules_unallow(L"edge", L"C:\\Tools\\x.exe") == ERROR_SUCCESS);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\Tools\\x.exe"));
    CHECK(rules_allowed(find(L"edge"), 100, L"C:\\Tools\\y.exe"));
    CHECK(rules_user_allows(ua, 8) == 1 && wcscmp(ua[0].path, L"C:\\Tools\\y.exe") == 0);
    reload(FALSE);
    CHECK(!rules_allowed(find(L"edge"), 100, L"C:\\Tools\\x.exe"));
    DeleteFileW(g_ini);
}

/* A list longer than list_edit can hold must not be rewritten (entries would be lost). */
static void test_long_list_not_truncated(void)
{
    static wchar_t text[8192];
    wchar_t got[8192], item[32];
    int i;

    setup(FALSE);
    swprintf_s(text, ARRAYSIZE(text), L"[rule-off]\nnames=");
    for (i = 0; i < 130; i++) {
        swprintf_s(item, ARRAYSIZE(item), L"%lsn%d", i ? L";" : L"", i);
        wcscat_s(text, ARRAYSIZE(text), item);
    }
    wcscat_s(text, ARRAYSIZE(text), L"\n[allow edge]\nallow=");
    for (i = 0; i < 130; i++) {
        swprintf_s(item, ARRAYSIZE(item), L"%lsC:\\T\\e%d.exe", i ? L";" : L"", i);
        wcscat_s(text, ARRAYSIZE(text), item);
    }
    wcscat_s(text, ARRAYSIZE(text), L"\n");
    write_ini(text);

    CHECK(rules_set_enabled(L"edge", FALSE) != ERROR_SUCCESS);
    GetPrivateProfileStringW(L"rule-off", L"names", L"", got, ARRAYSIZE(got), g_ini);
    CHECK(wcsstr(got, L";n129") != NULL);
    CHECK(wcsstr(got, L"edge") == NULL);

    CHECK(rules_unallow(L"edge", L"C:\\T\\e0.exe") != ERROR_SUCCESS);
    GetPrivateProfileStringW(L"allow edge", L"allow", L"", got, ARRAYSIZE(got), g_ini);
    CHECK(wcsncmp(got, L"C:\\T\\e0.exe;", 11) == 0);
    CHECK(wcsstr(got, L"e129.exe") != NULL);
    DeleteFileW(g_ini);
}

/* Whole file as text (UTF-16LE with BOM, as the live test and the window write it). */
static void read_ini_raw(wchar_t *out, size_t cch)
{
    FILE *f;
    size_t n = 0;
    out[0] = 0;
    if (_wfopen_s(&f, g_ini, L"rb") || !f)
        return;
    n = fread(out, sizeof(wchar_t), cch - 1, f);
    fclose(f);
    out[n] = 0;
}

static void write_ini_utf16(const wchar_t *text)
{
    FILE *f;
    CHECK(_wfopen_s(&f, g_ini, L"wb") == 0 && f);
    if (f) {
        fputwc(0xFEFF, f);
        fwrite(text, sizeof(wchar_t), wcslen(text), f);
        fclose(f);
    }
}

/* Live test steps 13-15: a UTF-16 file with a %VAR% allow; Kaldır and the switch must reach
   the file on disk, not only the profile API's view of it. */
static void test_utf16_file_edits_reach_disk(void)
{
    rules_user_allow ua[8];
    wchar_t raw[1024];

    setup(FALSE);
    t7_exe(); /* %windir%: only known-folder variables expand (S1) */
    write_ini_utf16(L"[allow edge]\r\nallow=%windir%\\x.exe\r\n");
    reload(FALSE);
    CHECK(rules_user_allows(ua, 8) == 1);
    CHECK(rules_unallow(L"edge", ua[0].path) == ERROR_SUCCESS);
    read_ini_raw(raw, ARRAYSIZE(raw));
    CHECK(wcsstr(raw, L"x.exe") == NULL);

    CHECK(rules_set_enabled(L"edge", FALSE) == ERROR_SUCCESS);
    read_ini_raw(raw, ARRAYSIZE(raw));
    CHECK(wcsstr(raw, L"[allow edge]") == NULL); /* no empty section left behind */
    CHECK(wcsstr(raw, L"names=edge") != NULL);
    CHECK(rules_match(EDGE_COOKIES) == NULL);

    CHECK(rules_set_enabled(L"edge", TRUE) == ERROR_SUCCESS);
    read_ini_raw(raw, ARRAYSIZE(raw));
    CHECK(wcsstr(raw, L"[rule-off]") == NULL);
    CHECK(rules_match(EDGE_COOKIES) != NULL);

    /* A section that still holds something else stays. */
    write_ini_utf16(L"[global]\r\nraw_disk=1\r\nallow=C:\\Tools\\a.exe\r\n");
    reload(FALSE);
    CHECK(rules_unallow(NULL, L"C:\\Tools\\a.exe") == ERROR_SUCCESS);
    CHECK(rules_raw_disk_enabled());
    read_ini_raw(raw, ARRAYSIZE(raw));
    CHECK(wcsstr(raw, L"[global]") != NULL && wcsstr(raw, L"raw_disk=1") != NULL);
    DeleteFileW(g_ini);
}

/* Rule "oyun" over the temp dir (prefix must exist); extra is appended to the ini. */
static void load_oyun(const wchar_t *rule_extra, const wchar_t *tail)
{
    wchar_t dir[MAX_PATH], text[1024];
    GetTempPathW(MAX_PATH, dir);
    dir[wcslen(dir) - 1] = L'\0';
    setup(FALSE);
    swprintf_s(text, ARRAYSIZE(text), L"[rule oyun]\nprefix=%ls\nallow=C:\\PF\\Steam\n%ls%ls",
               dir, rule_extra, tail);
    write_ini(text);
    rules_load_ini(g_ini);
}

static void check_excluded(void)
{
    const rule *r = find(L"oyun");
    CHECK(r != NULL);
    CHECK(rules_owner(L"C:\\PF\\Steam\\steam.exe") != NULL);
    CHECK(rules_owner(L"C:\\PF\\Steam\\steamapps\\common\\G\\g.exe") == NULL);
    CHECK(r && rules_allowed(r, 10, L"C:\\PF\\Steam\\steamapps\\common\\G\\g.exe") == FALSE);
    CHECK(r && rules_allowed(r, 10, L"C:\\PF\\Steam\\steam.exe") == TRUE);
}

static void test_exclude_from_ini(void)
{
    load_oyun(L"exclude=C:\\PF\\Steam\\steamapps\n", L"");
    check_excluded();
    DeleteFileW(g_ini);
}

static void test_exclude_in_allow_section(void)
{
    load_oyun(L"", L"[allow oyun]\nexclude=C:\\PF\\Steam\\steamapps\n");
    check_excluded();
    DeleteFileW(g_ini);
}

static void test_explicit_allow_beats_exclude(void)
{
    const rule *r;
    load_oyun(L"exclude=C:\\PF\\Steam\\steamapps\n",
              L"[allow oyun]\nallow=C:\\PF\\Steam\\steamapps\\common\\G\n");
    r = find(L"oyun");
    CHECK(r != NULL);
    CHECK(rules_owner(L"C:\\PF\\Steam\\steamapps\\common\\G\\g.exe") == NULL); /* access, not the app itself */
    CHECK(r && rules_allowed(r, 10, L"C:\\PF\\Steam\\steamapps\\common\\G\\g.exe"));
    /* Only the listed folder: its neighbours stay excluded. */
    CHECK(rules_owner(L"C:\\PF\\Steam\\steamapps\\common\\H\\h.exe") == NULL);
    CHECK(r && !rules_allowed(r, 10, L"C:\\PF\\Steam\\steamapps\\common\\H\\h.exe"));
    DeleteFileW(g_ini);
}

static void test_signer_from_ini(void)
{
    wchar_t text[2048], big[300];
    const rule *r;
    int i;

    load_oyun(L"signer=CN=A, O=X ;  CN=B ;;\n", L"[allow oyun]\nsigner=CN=C\n");
    r = find(L"oyun");
    CHECK(r && r->signer_count == 3);
    CHECK(r && wcscmp(r->signers[0], L"CN=A, O=X") == 0 && wcscmp(r->signers[1], L"CN=B") == 0 &&
          wcscmp(r->signers[2], L"CN=C") == 0);
    DeleteFileW(g_ini);

    /* Too many entries: the extra ones are dropped. */
    load_oyun(L"signer=CN=1;CN=2;CN=3;CN=4;CN=5;CN=6;CN=7;CN=8;CN=9;CN=10\n", L"");
    r = find(L"oyun");
    CHECK(r && r->signer_count == RULE_MAX_SIGNER);
    DeleteFileW(g_ini);

    /* Over-long entry: rejected, the others stay. */
    for (i = 0; i < 280; i++)
        big[i] = L'x';
    big[280] = 0;
    swprintf_s(text, ARRAYSIZE(text), L"signer=CN=%ls;CN=ok\n", big);
    load_oyun(text, L"");
    r = find(L"oyun");
    CHECK(r && r->signer_count == 1 && wcscmp(r->signers[0], L"CN=ok") == 0);
    DeleteFileW(g_ini);
}

static void test_rule_signer_trusted(void)
{
    const rule *r;
    load_oyun(L"signer=CN=Google LLC, O=Google LLC\n", L"");
    r = find(L"oyun");
    CHECK(r != NULL);
    CHECK(r && rules_signer_trusted(r, L"CN=Google LLC, O=Google LLC"));
    CHECK(r && !rules_signer_trusted(r, L"cn=google llc, o=google llc")); /* exact */
    CHECK(r && !rules_signer_trusted(r, L"CN=Google LLC"));               /* not a prefix */
    CHECK(r && !rules_signer_trusted(r, L"CN=Google LLC, O=Google LLC, X=1"));
    CHECK(r && !rules_signer_trusted(r, L""));
    CHECK(!rules_signer_trusted(NULL, L"CN=Google LLC, O=Google LLC"));
    CHECK(r && !rules_signer_trusted(r, NULL));
    CHECK(!rules_signer_trusted(find(L"edge"), L"CN=Google LLC, O=Google LLC")); /* per rule */
    DeleteFileW(g_ini);
}

static void test_exclude_prefix_not_substring(void)
{
    load_oyun(L"exclude=C:\\PF\\Steam\\steamapps\n", L"");
    CHECK(rules_owner(L"C:\\PF\\Steam\\steamappsX\\a.exe") != NULL);
    DeleteFileW(g_ini);
}

static const wchar_t *const H1 =
    L"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
static const wchar_t *const H2 =
    L"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

static void test_valid_sha256(void)
{
    wchar_t s[80];
    CHECK(rules_valid_sha256(H1));
    CHECK(!rules_valid_sha256(NULL));
    CHECK(!rules_valid_sha256(L""));
    wcscpy_s(s, ARRAYSIZE(s), H1);
    s[63] = 0;
    CHECK(!rules_valid_sha256(s));
    wcscat_s(s, ARRAYSIZE(s), L"ab");
    CHECK(!rules_valid_sha256(s));
    wcscpy_s(s, ARRAYSIZE(s), H1);
    s[10] = L'g';
    CHECK(!rules_valid_sha256(s));
    wcscpy_s(s, ARRAYSIZE(s), H1);
    s[10] = L'A';
    CHECK(!rules_valid_sha256(s));
}

static void test_allow_dll_roundtrip(void)
{
    wchar_t raw[1024];
    setup(FALSE);
    rules_add(L"chrome", L"C:\\U\\Chrome\\User Data", BROWSER, L"C:\\PF\\Chrome");
    CHECK(rules_allow_dll(L"chrome", H1) == ERROR_SUCCESS);
    CHECK(rules_dll_allowed(find(L"chrome"), H1));
    CHECK(!rules_dll_allowed(find(L"chrome"), H2));
    CHECK(!rules_dll_allowed(find(L"edge"), H1));
    read_ini_raw(raw, ARRAYSIZE(raw));
    CHECK(wcsstr(raw, L"[dll chrome]") != NULL && wcsstr(raw, H1) != NULL);

    rules_clear();
    rules_add(L"chrome", L"C:\\U\\Chrome\\User Data", BROWSER, L"C:\\PF\\Chrome");
    rules_load_ini(g_ini);
    CHECK(rules_dll_allowed(find(L"chrome"), H1));
    DeleteFileW(g_ini);
}

static void test_allow_dll_rejects(void)
{
    wchar_t got[512];
    setup(FALSE);
    rules_add(L"chrome", L"C:\\U\\Chrome\\User Data", BROWSER, L"C:\\PF\\Chrome");
    CHECK(rules_allow_dll(L"chrome", L"nothex") == ERROR_INVALID_PARAMETER);
    CHECK(GetFileAttributesW(g_ini) == INVALID_FILE_ATTRIBUTES);
    CHECK(rules_allow_dll(L"nope", H1) == ERROR_NOT_FOUND);
    CHECK(rules_allow_dll(L"chrome", H1) == ERROR_SUCCESS);
    CHECK(rules_allow_dll(L"chrome", H1) == ERROR_SUCCESS);
    CHECK(find(L"chrome")->dll_ok_count == 1);
    GetPrivateProfileStringW(L"dll chrome", L"sha256", L"", got, ARRAYSIZE(got), g_ini);
    CHECK(wcscmp(got, H1) == 0);
    DeleteFileW(g_ini);
}

static void test_dll_section_bad_hash_skipped(void)
{
    wchar_t text[512];
    setup(FALSE);
    rules_add(L"chrome", L"C:\\U\\Chrome\\User Data", BROWSER, L"C:\\PF\\Chrome");
    swprintf_s(text, ARRAYSIZE(text), L"[dll chrome]\nsha256=zz;%ls\n", H1);
    write_ini(text);
    rules_load_ini(g_ini);
    CHECK(find(L"chrome")->dll_ok_count == 1);
    CHECK(rules_dll_allowed(find(L"chrome"), H1));
    DeleteFileW(g_ini);
}

/* "Trust this signer" from the alert window: written to [allow edge] signer=, survives a
   reload, added once, and ';' (the list separator) is refused. */
static void test_allow_signer(void)
{
    static const wchar_t DN[] = L"CN=WeMod LLC, O=WeMod LLC, L=New York, S=New York, C=US";
    setup(FALSE);
    CHECK(!rules_signer_trusted(find(L"edge"), DN));
    CHECK(rules_allow_signer(L"edge", DN) == ERROR_SUCCESS);
    CHECK(rules_signer_trusted(find(L"edge"), DN));
    CHECK(rules_allow_signer(L"edge", DN) == ERROR_SUCCESS);
    CHECK(find(L"edge")->signer_count == 1);
    reload(FALSE);
    CHECK(rules_signer_trusted(find(L"edge"), DN));
    CHECK(find(L"edge")->signer_count == 1);
    CHECK(rules_allow_signer(L"edge", L"CN=a;CN=b") == ERROR_INVALID_PARAMETER);
    /* M5: a DN with a line break would write new sections into rules.ini. */
    CHECK(rules_allow_signer(L"edge", L"CN=a\r\n[global]\r\nallow=C:\\") == ERROR_INVALID_PARAMETER);
    CHECK(rules_allow_signer(L"edge", L"CN=a\nO=b") == ERROR_INVALID_PARAMETER);
    CHECK(rules_allow_signer(L"edge", L"") == ERROR_INVALID_PARAMETER);
    CHECK(rules_allow_signer(L"nosuch", DN) == ERROR_NOT_FOUND);
    DeleteFileW(g_ini);
}

static BOOL g_sig_result;
static const wchar_t *g_sig_dn;
static BOOL g_sig_admin_only; /* like proc_process_signed there: DN only when any_folder */
static BOOL sig_stub(DWORD pid, const wchar_t *exe, BOOL any_folder, const wchar_t **dn)
{
    (void)pid;
    (void)exe;
    *dn = g_sig_admin_only && !any_folder ? NULL : g_sig_dn;
    return g_sig_result;
}

static const wchar_t DISCORD_DN[] =
    L"C=US, S=California, L=San Francisco, O=Discord Inc., CN=Discord Inc.";
static const wchar_t DISCORD_EXE[] = L"C:\\PF\\Discord\\app-1\\Discord.exe";

/* C1: a signed exe in Discord's user-writable folder must be signed by Discord itself. */
static void test_signer_pin(void)
{
    const rule *r;
    setup(TRUE);
    write_ini(L"[allow discord]\npin=CN=Discord Inc., O=Discord Inc.; O=\"Foo, Inc.\"\n");
    rules_load_ini(g_ini);
    r = find(L"discord");
    CHECK(r && r->pin_count == 2);
    CHECK(r && wcscmp(r->pins[1], L"O=\"Foo, Inc.\"") == 0);
    rules_set_signature_check(sig_stub);
    g_sig_result = TRUE;
    g_sig_dn = DISCORD_DN; /* pin RDNs in another order, among others */
    CHECK(rules_allowed(r, 10, DISCORD_EXE));
    g_sig_dn = L"C=US, O=Evil LLC, CN=Discord Inc.";
    CHECK(!rules_allowed(r, 10, DISCORD_EXE));
    g_sig_dn = L"O=Discord Inc., CN=Discord Inc. Ltd";
    CHECK(!rules_allowed(r, 10, DISCORD_EXE));
    g_sig_dn = L"o=discord inc., cn=discord inc.";
    CHECK(!rules_allowed(r, 10, DISCORD_EXE));
    g_sig_dn = L"C=US, O=\"Foo, Inc.\", CN=Foo";
    CHECK(rules_allowed(r, 10, DISCORD_EXE));
    g_sig_dn = L"C=US, O=Foo, CN=Inc.";
    CHECK(!rules_allowed(r, 10, DISCORD_EXE));
    g_sig_dn = NULL; /* admin-only folder: no pin needed */
    CHECK(rules_allowed(r, 10, DISCORD_EXE));
    g_sig_result = FALSE;
    CHECK(!rules_allowed(r, 10, DISCORD_EXE));
    g_sig_result = TRUE;

    /* The owner's pin also holds for memory reads. */
    g_sig_dn = L"O=Evil LLC, CN=Evil LLC";
    CHECK(!rules_trusted_reader(10, DISCORD_EXE));
    g_sig_dn = DISCORD_DN;
    CHECK(rules_trusted_reader(10, DISCORD_EXE));
    /* Without pins, a signed exe in a user-writable folder may be any copied binary
       (catalog-signed powershell.exe): no quiet memory reads. Admin-only folders pass. */
    g_sig_dn = L"O=Microsoft Corporation, CN=Microsoft Windows";
    CHECK(!rules_trusted_reader(10, L"C:\\PF\\Edge\\p.exe"));
    CHECK(rules_allowed(find(L"edge"), 10, L"C:\\PF\\Edge\\p.exe")); /* files: unchanged */
    g_sig_dn = NULL;
    CHECK(rules_trusted_reader(10, L"C:\\PF\\Edge\\p.exe"));

    /* No pins: any valid signature. */
    g_sig_dn = L"O=Evil LLC, CN=Evil LLC";
    CHECK(rules_allowed(find(L"edge"), 10, L"C:\\PF\\Edge\\msedge.exe"));
    rules_set_signature_check(NULL);
    g_sig_dn = NULL;
    DeleteFileW(g_ini);
}

/* A pin with no RDN in it never matches. */
static void test_signer_pin_empty(void)
{
    setup(TRUE);
    write_ini(L"[allow discord]\npin= , \n");
    rules_load_ini(g_ini);
    CHECK(find(L"discord")->pin_count == 1);
    rules_set_signature_check(sig_stub);
    g_sig_result = TRUE;
    g_sig_dn = DISCORD_DN;
    CHECK(!rules_allowed(find(L"discord"), 10, DISCORD_EXE));
    rules_set_signature_check(NULL);
    g_sig_dn = NULL;
    DeleteFileW(g_ini);
}

/* Spaces around a pin's parts are not part of them. */
static void test_signer_pin_spaces(void)
{
    setup(TRUE);
    write_ini(L"[allow discord]\npin=CN=Discord Inc. , O=Discord Inc.\n\n"
              L"[allow edge]\npin=CN=Discord Inc.,O=Discord Inc.\n");
    rules_load_ini(g_ini);
    rules_set_signature_check(sig_stub);
    g_sig_result = TRUE;
    g_sig_dn = DISCORD_DN;
    CHECK(rules_allowed(find(L"discord"), 10, DISCORD_EXE));
    CHECK(rules_allowed(find(L"edge"), 10, L"C:\\PF\\Edge\\msedge.exe"));
    g_sig_dn = L"O=Discord Inc., CN=Discord Inc. Ltd";
    CHECK(!rules_allowed(find(L"discord"), 10, DISCORD_EXE));
    rules_set_signature_check(NULL);
    g_sig_dn = NULL;
    DeleteFileW(g_ini);
}

static const wchar_t NV_EXE[] = L"C:\\PF\\NVIDIA Corporation\\NvContainer\\nvcontainer.exe";
static const wchar_t NV_DN[] = L"C=US, S=California, L=Santa Clara, O=NVIDIA Corporation, "
                               L"OU=2008B9F, CN=NVIDIA Corporation";

/* NVIDIA's nvcontainer may read Steam's config: that exact path, NVIDIA's signer, even in
   an admin-only folder, and only for the steam rule's files. */
static void test_pinned_exe(void)
{
    const rule *steam, *edge;
    setup(FALSE);
    edge = find(L"edge");
    rules_add(L"steam", L"C:\\PF\\Steam\\config", NULL, L"C:\\PF\\Steam");
    rules_add_pinned(NV_EXE, L"CN=NVIDIA Corporation, O=NVIDIA Corporation", FALSE);
    steam = find(L"steam");
    CHECK(steam && steam->pinned_count == 1);
    CHECK(!rules_allowed(steam, 10, NV_EXE)); /* no checker: the pin cannot hold */
    rules_set_signature_check(sig_stub);
    g_sig_result = TRUE;
    g_sig_admin_only = TRUE;
    g_sig_dn = NV_DN;
    CHECK(rules_allowed(steam, 10, NV_EXE));
    CHECK(!rules_allowed(steam, 10, L"C:\\PF\\NVIDIA Corporation\\NvContainer\\x\\nvcontainer.exe"));
    CHECK(!rules_allowed(steam, 10, L"C:\\Users\\a\\Downloads\\nvcontainer.exe"));
    CHECK(!rules_allowed(edge, 10, NV_EXE));
    CHECK(!rules_proc_access_allowed(steam, 10, NV_EXE)); /* files only */
    CHECK(!rules_orta_reader(steam, 10, NV_EXE));
    /* An ORTA entry is never allowed, only lowered. */
    rules_add(L"brave", L"C:\\U\\Brave\\User Data", NULL, L"C:\\PF\\Brave");
    rules_add_pinned(NV_EXE, L"CN=NVIDIA Corporation, O=NVIDIA Corporation", TRUE);
    CHECK(!rules_allowed(find(L"brave"), 10, NV_EXE));
    CHECK(rules_orta_reader(find(L"brave"), 10, NV_EXE));
    g_sig_dn = L"C=US, O=Evil LLC, CN=NVIDIA Corporation";
    CHECK(!rules_allowed(steam, 10, NV_EXE));
    g_sig_dn = L"O=Nvidia Corporation, CN=Nvidia Corporation"; /* case-sensitive, like pins */
    CHECK(!rules_allowed(steam, 10, NV_EXE));
    g_sig_dn = NULL;
    CHECK(!rules_allowed(steam, 10, NV_EXE));
    g_sig_dn = NV_DN;
    g_sig_result = FALSE;
    CHECK(!rules_allowed(steam, 10, NV_EXE));
    rules_set_signature_check(NULL);
    g_sig_result = FALSE;
    g_sig_admin_only = FALSE;
    g_sig_dn = NULL;
    DeleteFileW(g_ini);
}

/* Process access: exact System32 paths, and signed exes in installed driver packages. */
static void test_proc_access_system(void)
{
    wchar_t root[MAX_PATH], exe[MAX_PATH];
    const rule *r;
    GetEnvironmentVariableW(L"SystemRoot", root, MAX_PATH);
    rules_init(); /* expands from the real %SystemRoot% */
    {
        /* Only a game launcher opts in to medium for its descendants' handle copies. */
        int i;
        for (i = 0; i < rules_count(); i++)
            CHECK(!rules_get(i)->descendant_dup_ok || wcscmp(rules_get(i)->name, L"steam") == 0);
        /* Built-in pinned exes are expanded exact paths (where the rule is installed). */
        for (i = 0; i < rules_count(); i++)
            if (wcscmp(rules_get(i)->name, L"steam") == 0)
                CHECK(rules_get(i)->pinned_count == 1 && !rules_get(i)->pinned[0].orta &&
                      wcsstr(rules_get(i)->pinned[0].exe, L"\\NvContainer\\nvcontainer.exe") &&
                      !wcschr(rules_get(i)->pinned[0].exe, L'%'));
            else if (wcscmp(rules_get(i)->name, L"brave") == 0)
                CHECK(rules_get(i)->pinned_count == 1 && rules_get(i)->pinned[0].orta &&
                      wcsstr(rules_get(i)->pinned[0].exe, L"\\ClickToRun\\OfficeC2RClient.exe") &&
                      !wcschr(rules_get(i)->pinned[0].exe, L'%'));
    }
    rules_add(L"steam", L"C:\\PF\\Steam\\config", NULL, L"C:\\PF\\Steam");
    r = find(L"steam");
    rules_set_signature_check(sig_stub);
    g_sig_result = TRUE;
    swprintf_s(exe, MAX_PATH, L"%ls\\System32\\atieah64.exe", root);
    CHECK(rules_proc_access_allowed(r, 1, exe));
    swprintf_s(exe, MAX_PATH, L"%ls\\System32\\sub\\atieah64.exe", root);
    CHECK(!rules_proc_access_allowed(r, 1, exe));
    swprintf_s(exe, MAX_PATH, L"%ls\\System32\\DriverStore\\FileRepository\\u1.inf_amd64_x\\B1\\atieclxx.exe",
               root);
    CHECK(rules_proc_access_allowed(r, 1, exe));
    g_sig_result = FALSE; /* unsigned there: no pass */
    CHECK(!rules_proc_access_allowed(r, 1, exe));
    swprintf_s(exe, MAX_PATH, L"%ls\\System32\\DriverStoreX\\a.exe", root);
    g_sig_result = TRUE;
    CHECK(!rules_proc_access_allowed(r, 1, exe));
    rules_set_signature_check(NULL);
}

/* B3: only folders on the way to (or inside) a rule folder or decoy need 8.3 expansion. */
static void test_dir_relevant(void)
{
    setup(FALSE);
    rules_add_decoy(L"C:\\U\\Opera Stable\\Login Data");
    CHECK(rules_dir_relevant(L"C:\\"));
    CHECK(rules_dir_relevant(L"C:\\U"));
    CHECK(rules_dir_relevant(L"C:\\U\\Edge\\User Data"));
    CHECK(rules_dir_relevant(L"C:\\U\\Edge\\User Data\\Default\\Network"));
    CHECK(rules_dir_relevant(L"C:\\U\\Opera Stable"));
    CHECK(!rules_dir_relevant(L"C:\\Temp"));
    CHECK(!rules_dir_relevant(L"C:\\U\\Edgex"));
    CHECK(!rules_dir_relevant(L"C:\\U\\Opera Stable\\sub"));
    DeleteFileW(g_ini);
}

/* H14: rules_pin_ok checks a signer DN against a rule's pins. */
static void test_rules_pin_ok(void)
{
    const rule *discord, *edge;
    setup(TRUE);
    write_ini(L"[allow discord]\npin=CN=Discord Inc., O=Discord Inc.\n");
    rules_load_ini(g_ini);
    discord = find(L"discord");
    edge = find(L"edge");
    CHECK(discord != NULL && edge != NULL);
    CHECK(!rules_pin_ok(NULL, DISCORD_DN));
    CHECK(!rules_pin_ok(discord, NULL));
    CHECK(!rules_pin_ok(discord, L""));
    CHECK(!rules_pin_ok(edge, DISCORD_DN)); /* no pins */
    CHECK(rules_pin_ok(discord, DISCORD_DN));
    CHECK(!rules_pin_ok(discord, L"C=US, O=Evil LLC, CN=Discord Inc."));
    CHECK(!rules_pin_ok(discord, L"o=discord inc., cn=discord inc."));
    DeleteFileW(g_ini);
}

/* H16: among built-in rules, only steam opts in to ORTA for deleted Temp\_MEI* DLLs. */
static void test_deleted_dll_orta_builtin(void)
{
    int i;
    const rule *steam;
    setup(FALSE);
    CHECK(!find(L"edge")->deleted_dll_orta);
    rules_set_deleted_dll_orta(TRUE);
    CHECK(find(L"edge")->deleted_dll_orta);
    rules_init();
    for (i = 0; i < rules_count(); i++)
        CHECK(!rules_get(i)->deleted_dll_orta || wcscmp(rules_get(i)->name, L"steam") == 0);
    steam = find(L"steam");
    if (steam)
        CHECK(steam->deleted_dll_orta);
    DeleteFileW(g_ini);
}

/* H19: admin_only TRUE writes allow=; admin_only FALSE writes pinned= with CN+O pin. */
static void test_allow_app_pinned_roundtrip(void)
{
    static const wchar_t DN[] = L"C=US, O=Foo Inc., CN=Foo Inc.";
    static const wchar_t USER_EXE[] = L"C:\\Users\\a\\AppData\\Local\\Foo\\foo.exe";
    static const wchar_t ADMIN_EXE[] = L"C:\\Program Files\\Bar\\bar.exe";
    wchar_t got[1024];
    const rule *r;

    setup(FALSE);
    /* (1) admin_only TRUE -> allow= written as before. */
    CHECK(rules_allow_app(L"edge", ADMIN_EXE, NULL, TRUE) == ERROR_SUCCESS);
    GetPrivateProfileStringW(L"allow edge", L"allow", L"", got, ARRAYSIZE(got), g_ini);
    CHECK(wcscmp(got, ADMIN_EXE) == 0);

    /* (2) admin_only FALSE -> pinned= written, reloads into r->pinned with orta=FALSE. */
    CHECK(rules_allow_app(L"edge", USER_EXE, DN, FALSE) == ERROR_SUCCESS);
    GetPrivateProfileStringW(L"allow edge", L"pinned", L"", got, ARRAYSIZE(got), g_ini);
    CHECK(wcscmp(got, L"C:\\Users\\a\\AppData\\Local\\Foo\\foo.exe|CN=Foo Inc., O=Foo Inc.") == 0);
    /* (7) same entry twice -> written once. */
    CHECK(rules_allow_app(L"edge", USER_EXE, DN, FALSE) == ERROR_SUCCESS);
    r = find(L"edge");
    CHECK(r && r->pinned_count == 1);
    GetPrivateProfileStringW(L"allow edge", L"pinned", L"", got, ARRAYSIZE(got), g_ini);
    CHECK(wcschr(got, L';') == NULL);

    reload(FALSE);
    r = find(L"edge");
    CHECK(r && r->pinned_count == 1 && !r->pinned[0].orta);
    CHECK(r && paths_equal(r->pinned[0].exe, USER_EXE));
    CHECK(r && r->pinned[0].pin && wcscmp(r->pinned[0].pin, L"CN=Foo Inc., O=Foo Inc.") == 0);

    rules_set_signature_check(sig_stub);
    g_sig_result = TRUE;
    g_sig_dn = DN;
    CHECK(rules_allowed(r, 10, USER_EXE));
    g_sig_dn = L"C=US, O=Evil LLC, CN=Foo Inc.";
    CHECK(!rules_allowed(r, 10, USER_EXE));
    rules_set_signature_check(NULL);
    g_sig_dn = NULL;
    DeleteFileW(g_ini);
}

static void test_allow_app_pinned_rejects(void)
{
    static const wchar_t DN[] = L"C=US, O=Foo Inc., CN=Foo Inc.";
    static const wchar_t USER_EXE[] = L"C:\\Users\\a\\foo.exe";

    setup(FALSE);
    /* (3) user-writable with NULL / empty signer -> refused, file unchanged. */
    CHECK(rules_allow_app(L"edge", USER_EXE, NULL, FALSE) == ERROR_INVALID_PARAMETER);
    CHECK(rules_allow_app(L"edge", USER_EXE, L"", FALSE) == ERROR_INVALID_PARAMETER);
    /* (4) signer without O= -> refused. */
    CHECK(rules_allow_app(L"edge", USER_EXE, L"C=US, CN=Foo Inc.", FALSE) == ERROR_INVALID_PARAMETER);
    /* (5) exe containing '|' or ';' -> refused. */
    CHECK(rules_allow_app(L"edge", L"C:\\Users\\a|b\\foo.exe", DN, FALSE) == ERROR_INVALID_PARAMETER);
    CHECK(rules_allow_app(L"edge", L"C:\\Users\\a;b\\foo.exe", DN, FALSE) == ERROR_INVALID_PARAMETER);
    CHECK(rules_allow_app(L"edge", L"C:\\Users\\a|b\\foo.exe", NULL, TRUE) == ERROR_INVALID_PARAMETER);
    CHECK(GetFileAttributesW(g_ini) == INVALID_FILE_ATTRIBUTES);
    CHECK(find(L"edge")->pinned_count == 0);
    DeleteFileW(g_ini);
}

static void test_ini_pinned_bad_entries_skipped(void)
{
    const rule *r;
    setup(FALSE);
    /* (6) bad entries (no '|', extra '|', relative path, '%', empty pin) skipped; good ones load. */
    write_ini(L"[allow edge]\n"
              L"pinned=C:\\NoBar.exe;"
              L"C:\\Two|Bars|CN=A, O=B;"
              L"rel\\a.exe|CN=A, O=B;"
              L"C:\\Users\\%USER%\\a.exe|CN=A, O=B;"
              L"C:\\Good\\a.exe| , ;"
              L"C:\\Good\\ok1.exe|CN=Foo Inc., O=Foo Inc.;"
              L"C:\\Good\\ok2.exe|O=\"Bar, LLC\", CN=Bar\n");
    reload(FALSE);
    r = find(L"edge");
    CHECK(r && r->pinned_count == 2);
    CHECK(r && paths_equal(r->pinned[0].exe, L"C:\\Good\\ok1.exe") && !r->pinned[0].orta &&
          wcscmp(r->pinned[0].pin, L"CN=Foo Inc., O=Foo Inc.") == 0);
    CHECK(r && paths_equal(r->pinned[1].exe, L"C:\\Good\\ok2.exe") && !r->pinned[1].orta &&
          wcscmp(r->pinned[1].pin, L"O=\"Bar, LLC\", CN=Bar") == 0);
    DeleteFileW(g_ini);
}

/* The user's own pinned entry covers the processes too, is listed, and can be removed. */
static void test_user_pinned_full_cycle(void)
{
    static const wchar_t OLD_DN[] = L"C=US, O=Foo Inc., CN=Foo Inc.";
    static const wchar_t NEW_DN[] = L"C=US, O=Foo Holding, CN=Foo Holding";
    static const wchar_t USER_EXE[] = L"C:\\Users\\a\\AppData\\Local\\Foo\\foo.exe";
    static const wchar_t STEAM_TOOL[] = L"C:\\PF\\Steam\\tool.exe";
    rules_user_allow ua[8];
    const rule *edge, *steam;

    setup(FALSE);
    rules_add(L"steam", L"C:\\PF\\Steam\\config", NULL, L"C:\\PF\\Steam");
    rules_add_pinned(NV_EXE, L"CN=NVIDIA Corporation, O=NVIDIA Corporation", FALSE);
    write_ini(L"[allow steam]\npin=CN=Valve Corp., O=Valve Corp.\n");
    rules_load_ini(g_ini);
    edge = find(L"edge");
    steam = find(L"steam");
    rules_set_signature_check(sig_stub);
    g_sig_result = TRUE;
    g_sig_dn = OLD_DN;
    CHECK(rules_allow_app(L"edge", USER_EXE, OLD_DN, FALSE) == ERROR_SUCCESS);
    CHECK(rules_proc_access_allowed(edge, 10, USER_EXE));
    g_sig_dn = NEW_DN; /* signer changed: alerts again, and a second allow works */
    CHECK(!rules_allowed(edge, 10, USER_EXE) && !rules_proc_access_allowed(edge, 10, USER_EXE));
    CHECK(rules_allow_app(L"edge", USER_EXE, NEW_DN, FALSE) == ERROR_SUCCESS);
    CHECK(rules_allowed(edge, 10, USER_EXE) && rules_proc_access_allowed(edge, 10, USER_EXE));

    /* Inside the rule's own folder the folder's pin refuses it; the user's entry counts. */
    CHECK(!rules_allowed(steam, 10, STEAM_TOOL));
    CHECK(rules_allow_app(L"steam", STEAM_TOOL, NEW_DN, FALSE) == ERROR_SUCCESS);
    CHECK(rules_allowed(steam, 10, STEAM_TOOL) && rules_proc_access_allowed(steam, 10, STEAM_TOOL));

    CHECK(rules_user_allows(ua, 8) == 3);
    CHECK(rules_unallow(L"edge", USER_EXE) == ERROR_SUCCESS); /* both signers */
    CHECK(!rules_allowed(edge, 10, USER_EXE));
    CHECK(rules_user_allows(ua, 8) == 1 && paths_equal(ua[0].path, STEAM_TOOL));
    CHECK(rules_unallow(L"steam", NV_EXE) == ERROR_NOT_FOUND); /* built-in: stays */
    CHECK(rules_unallow(L"steam", STEAM_TOOL) == ERROR_SUCCESS);
    CHECK(steam->pinned_count == 1 && steam->pin_count == 1);
    g_sig_dn = NV_DN;
    CHECK(rules_allowed(steam, 10, NV_EXE) && !rules_proc_access_allowed(steam, 10, NV_EXE));
    CHECK(rules_user_allows(ua, 8) == 0);
    rules_set_signature_check(NULL);
    g_sig_result = FALSE;
    g_sig_dn = NULL;
    DeleteFileW(g_ini);
}

/* An exact exe in the rule's own allow= is the protected app; one in [allow X] is a guest. */
static void test_owner_exact_exe(void)
{
    wchar_t tmp[MAX_PATH], text[1024];
    const rule *r;
    setup(FALSE);
    GetTempPathW(MAX_PATH, tmp);
    swprintf_s(text, ARRAYSIZE(text),
               L"[rule mine]\nprefix=%ls\nallow=C:\\Apps\\my.exe\n"
               L"[allow mine]\nallow=C:\\Tools\\guest.exe;C:\\Backup\n", tmp);
    write_ini(text);
    rules_load_ini(g_ini);
    r = find(L"mine");
    CHECK(r && rules_owner(L"C:\\Apps\\my.exe") == r);
    CHECK(!rules_owner(L"C:\\Apps\\my.exe2"));
    CHECK(!rules_owner(L"C:\\Backup\\b.exe") && r && rules_allowed(r, 10, L"C:\\Backup\\b.exe"));
    CHECK(!rules_owner(L"C:\\Tools\\guest.exe") && r && rules_allowed(r, 10, L"C:\\Tools\\guest.exe"));
    DeleteFileW(g_ini);
}

/* Lists longer than the table must not allow more or watch less than written. */
static void test_overlong_lists(void)
{
    wchar_t tmp[MAX_PATH], text[1500];
    const rule *r;
    setup(FALSE);
    write_ini(L"[allow edge]\nallow=C:\\A\nexclude=C:\\A\\1;C:\\A\\2;C:\\A\\3;C:\\A\\4;C:\\A\\5\n");
    rules_load_ini(g_ini);
    CHECK(!rules_allowed(find(L"edge"), 10, L"C:\\A\\5\\x.exe"));
    CHECK(!rules_allowed(find(L"edge"), 10, L"C:\\A\\x.exe"));
    GetTempPathW(MAX_PATH, tmp);
    swprintf_s(text, ARRAYSIZE(text),
               L"[rule many]\nprefix=%ls\nleaves=a;b;c;d;e;f;g;h;i;j;k;l;m;n;o;p;q\n", tmp);
    write_ini(text);
    rules_load_ini(g_ini);
    r = find(L"many");
    CHECK(r && r->leaves == NULL);
    DeleteFileW(g_ini);
}

/* A rule folder reached through a junction is watched under its real path as well. */
static void test_prefix_alias(void)
{
    wchar_t tmp[MAX_PATH], real[MAX_PATH], link[MAX_PATH], path[MAX_PATH], text[1024];
    const rule *r;
    setup(FALSE);
    GetTempPathW(MAX_PATH, tmp);
    CHECK(GetLongPathNameW(tmp, tmp, MAX_PATH) != 0);
    swprintf_s(real, MAX_PATH, L"%lstw-alias-%lu", tmp, GetCurrentProcessId());
    swprintf_s(link, MAX_PATH, L"%ls-link", real);
    swprintf_s(text, ARRAYSIZE(text), L"mklink /J \"%ls\" \"%ls\" >NUL", link, real);
    CHECK(CreateDirectoryW(real, NULL) && _wsystem(text) == 0);
    /* The doubled separator is written by hand often enough; events never have it. */
    swprintf_s(text, ARRAYSIZE(text), L"[rule moved]\nprefix=%ls\\\\\nleaves=s.txt\n", link);
    write_ini(text);
    rules_load_ini(g_ini);
    r = find(L"moved");
    CHECK(r && r->alias_count == 1);
    swprintf_s(path, MAX_PATH, L"%ls\\sub\\s.txt", real);
    CHECK(r && rules_match(path) == r && rules_match_shadow(path + 2) == r);
    CHECK(r && rules_match_dir(real, 2) == r && rules_dir_relevant(real));
    swprintf_s(path, MAX_PATH, L"%ls\\s.txt", link);
    CHECK(r && rules_match(path) == r);
    CHECK(rules_set_enabled(L"moved", FALSE) != ERROR_SUCCESS || !rules_match(path));
    RemoveDirectoryW(link);
    RemoveDirectoryW(real);
    DeleteFileW(g_ini);
}

/* Per-user installs of the browsers are the browsers, with their maker's signature only. */
static void test_per_user_browser(void)
{
    static const struct { const wchar_t *rule, *exe, *dn; } APPS[] = {
        { L"chrome", L"%LOCALAPPDATA%\\Google\\Chrome\\Application\\chrome.exe",
          L"C=US, L=Mountain View, O=Google LLC, CN=Google LLC" },
        { L"brave", L"%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
          L"C=US, S=California, L=San Francisco, O=\"Brave Software, Inc.\", CN=\"Brave Software, Inc.\"" },
        { L"firefox", L"%LOCALAPPDATA%\\Mozilla Firefox\\firefox.exe",
          L"C=US, O=Mozilla Corporation, OU=Firefox Engineering Operations, CN=Mozilla Corporation" },
    };
    wchar_t exe[MAX_PATH];
    size_t i;
    rules_init();
    rules_set_signature_check(sig_stub);
    g_sig_result = TRUE;
    for (i = 0; i < ARRAYSIZE(APPS); i++) {
        const rule *r = find(APPS[i].rule);
        if (!r) /* that browser has no profile on this machine */
            continue;
        CHECK(paths_expand_vars(APPS[i].exe, exe, MAX_PATH));
        g_sig_dn = APPS[i].dn;
        CHECK(rules_owner(exe) == r && rules_allowed(r, 10, exe));
        g_sig_dn = L"C=US, O=Evil LLC, CN=Evil LLC";
        CHECK(!rules_allowed(r, 10, exe));
    }
    rules_set_signature_check(NULL);
    g_sig_result = FALSE;
    g_sig_dn = NULL;
}

static void test_rules_lang_read(void)
{
    setup(FALSE);
    write_ini(L"[global]\nlang=en\n");
    CHECK(rules_load_ini(g_ini) == 0); /* a language alone is no applied rule */
    CHECK(rules_lang() == LANG_EN);
    write_ini(L"[global]\nlang=xx\n");
    rules_load_ini(g_ini);
    CHECK(rules_lang() == LANG_UNSET);
    write_ini(L"[global]\nlang=TR\n");
    rules_load_ini(g_ini);
    CHECK(rules_lang() == LANG_TR);
    write_ini(L"[rule-off]\nnames=edge\n");
    rules_load_ini(g_ini);
    CHECK(rules_lang() == LANG_UNSET);
    write_ini(L"[global]\nlang=en\n");
    rules_load_ini(g_ini);
    rules_clear();
    CHECK(rules_lang() == LANG_UNSET);
    DeleteFileW(g_ini);
    CHECK(rules_set_lang(LANG_TR)); /* a missing file is created */
    CHECK(rules_lang() == LANG_TR);
    reload(FALSE);
    CHECK(rules_lang() == LANG_TR);
    DeleteFileW(g_ini);
}

/* The command line reads the language alone, before any rule is loaded. */
static void test_rules_read_lang(void)
{
    setup(FALSE);
    CHECK(rules_read_lang(g_ini, FALSE) == LANG_UNSET); /* no file */
    write_ini(L"[global]\nraw_disk=1\nlang=en\n");
    CHECK(rules_read_lang(g_ini, FALSE) == LANG_EN);
    CHECK(rules_lang() == LANG_UNSET && !rules_raw_disk_enabled()); /* nothing else applied */
    write_ini(L"[global]\nlang=TR\n");
    CHECK(rules_read_lang(g_ini, FALSE) == LANG_TR);
    write_ini(L"[global]\nlang=english-and-more-than-the-buffer\n");
    CHECK(rules_read_lang(g_ini, FALSE) == LANG_UNSET);
    write_ini(L"[rule-off]\nlang=en\n");
    CHECK(rules_read_lang(g_ini, FALSE) == LANG_UNSET);
    DeleteFileW(g_ini);
    CHECK(rules_set_lang(LANG_EN)); /* UTF-16, as the window writes it */
    CHECK(rules_read_lang(g_ini, FALSE) == LANG_EN);
    DeleteFileW(g_ini);
}

static DWORD WINAPI read_lang_thread(LPVOID out)
{
    *(tw_lang *)out = rules_read_lang(g_ini, TRUE);
    return 0;
}

/* A non-admin's file is not read at all: a lock on it would block the start for ever. */
static void test_rules_read_lang_locked(void)
{
    tw_lang l = LANG_EN;
    OVERLAPPED at = { 0 };
    HANDLE f, th;

    setup(FALSE);
    write_ini(L"[global]\nlang=en\n");
    CHECK(rules_read_lang(g_ini, TRUE) == LANG_UNSET);
    f = CreateFileW(g_ini, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    CHECK(LockFileEx(f, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, MAXDWORD, 0, &at));
    th = CreateThread(NULL, 0, read_lang_thread, &l, 0, NULL);
    CHECK(th != NULL);
    CHECK(th && WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(f); /* drops the lock, so a thread that did block ends too */
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    CHECK(l == LANG_UNSET);
    DeleteFileW(g_ini);
}

static size_t read_bytes(BYTE *out, size_t cap)
{
    FILE *f;
    size_t n = 0;
    if (_wfopen_s(&f, g_ini, L"rb") || !f)
        return 0;
    n = fread(out, 1, cap, f);
    fclose(f);
    return n;
}

static void test_rules_set_lang_keeps_sections(void)
{
    wchar_t text[1024], raw[1024];
    BYTE before[2048], after[2048];
    size_t n;
    const rule *r;

    setup(FALSE);
    swprintf_s(text, ARRAYSIZE(text),
               L"[allow edge]\r\nallow=C:\\Tools\\x.exe\r\n"
               L"pinned=C:\\Tools\\p.exe|CN=Foo Inc., O=Foo Inc.\r\n"
               L"[dll edge]\r\nsha256=%ls\r\n", H1);
    write_ini_utf16(text);
    CHECK(rules_set_lang(LANG_EN));
    CHECK(rules_lang() == LANG_EN);
    read_ini_raw(raw, ARRAYSIZE(raw));
    CHECK(raw[0] == 0xFEFF && wcsstr(raw, L"lang=en") != NULL);

    reload(FALSE);
    CHECK(rules_lang() == LANG_EN);
    r = find(L"edge");
    CHECK(r && rules_allowed(r, 100, L"C:\\Tools\\x.exe"));
    CHECK(r && r->pinned_count == 1 && paths_equal(r->pinned[0].exe, L"C:\\Tools\\p.exe") &&
          wcscmp(r->pinned[0].pin, L"CN=Foo Inc., O=Foo Inc.") == 0);
    CHECK(r && rules_dll_allowed(r, H1));

    n = read_bytes(before, sizeof(before));
    CHECK(!rules_set_lang(LANG_UNSET));
    CHECK(rules_lang() == LANG_EN);
    CHECK(n > 0 && read_bytes(after, sizeof(after)) == n && memcmp(before, after, n) == 0);
    DeleteFileW(g_ini);
}

static void test_guides_both_languages(void)
{
    static const tw_lang LANGS[] = { LANG_TR, LANG_EN };
    const rule_guide *gs[16];
    int i, l, n = rules_all_guides(gs, ARRAYSIZE(gs) - 1);
    rules_clear(); /* names the pseudo rules */
    CHECK(n == 4);
    gs[n++] = rules_general_guide();
    for (l = 0; l < 2; l++) {
        lang_set(LANGS[l]);
        for (i = 0; i < n; i++) {
            const wchar_t *title = T(gs[i]->title), *text = T(gs[i]->text);
            CHECK(title[0] && text[0]);
            CHECK(wcslen(title) + wcslen(text) + 6 < MAX_PATH * 3); /* ui_alerts.c line[] */
            if (LANGS[l] == LANG_EN)
                CHECK(!wcspbrk(title, L"çğıöşüÇĞİÖŞÜ") && !wcspbrk(text, L"çğıöşüÇĞİÖŞÜ"));
        }
    }
    CHECK(wcscmp(rules_display_name(L"tuzak"), L"decoy") == 0);
    CHECK(wcscmp(rules_display_name(rules_raw_disk()->name), L"raw disk") == 0);
    CHECK(wcscmp(rules_display_name(rules_etw_lost()->name), L"event loss") == 0);
    CHECK(wcscmp(rules_display_name(L"edge"), L"edge") == 0);
    lang_set(LANG_TR);
}

int main(void)
{
    lang_set(LANG_TR);
    test_guides_both_languages();
    test_rules_lang_read();
    test_rules_read_lang();
    test_rules_read_lang_locked();
    test_rules_set_lang_keeps_sections();
    test_user_pinned_full_cycle();
    test_owner_exact_exe();
    test_overlong_lists();
    test_prefix_alias();
    test_per_user_browser();
    test_dir_relevant();
    test_valid_sha256();
    test_allow_dll_roundtrip();
    test_allow_dll_rejects();
    test_dll_section_bad_hash_skipped();
    test_exclude_from_ini();
    test_exclude_in_allow_section();
    test_explicit_allow_beats_exclude();
    test_signer_from_ini();
    test_rule_signer_trusted();
    test_exclude_prefix_not_substring();
    test_utf16_file_edits_reach_disk();
    test_unallow_unloaded_rule();
    test_unallow_duplicates();
    test_long_list_not_truncated();
    test_allow_roundtrip();
    test_allow_only_that_app();
    test_allow_no_duplicate();
    test_unallow();
    test_ansi_file_rejects_non_ascii();
    test_disable_rule();
    test_raw_disk_toggle();
    test_unallow_expands_env();
    test_unknown_var_refused();
    test_long_key_refused();
    test_unallow_raw_env_form();
    test_allow_builtin_dir_then_unallow();
    test_unallow_keeps_builtin_dir();
    test_allow_rejects_bad_path();
    test_allow_signer();
    test_signer_pin();
    test_signer_pin_empty();
    test_signer_pin_spaces();
    test_pinned_exe();
    test_proc_access_system();
    test_rules_pin_ok();
    test_deleted_dll_orta_builtin();
    test_allow_app_pinned_roundtrip();
    test_allow_app_pinned_rejects();
    test_ini_pinned_bad_entries_skipped();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_rules: all passed\n");
    return 0;
}
