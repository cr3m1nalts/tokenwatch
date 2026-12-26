#include <stdio.h>
#include <wchar.h>

#include "../src/dllguard.h"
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

#define X8(s) s s s s s s s s
#define H1 X8(L"11111111")
#define H2 X8(L"22222222")
#define H3 X8(L"33333333")

#define EXE         L"C:\\App\\app.exe"
#define EXE_NOSIG   L"C:\\App\\nosig.exe"
#define DLL_A       L"C:\\App\\a.dll"
#define DLL_B       L"C:\\App\\b.dll"
#define DLL_ADMIN   L"C:\\App\\admin.dll"
#define DLL_SAME    L"C:\\App\\same.dll"
#define DLL_MS      L"C:\\App\\ms.dll"
#define DLL_OTHER   L"C:\\App\\other.dll"
#define DLL_RENAMED L"C:\\App\\renamed.dll"
#define DLL_NONAME  L"C:\\App\\noname.dll"
#define EXE_NONAME  L"C:\\App\\noname.exe"
#define EXE_FAKED   L"C:\\App\\faked.exe"
#define EXE_BETA    L"C:\\Beta\\beta.exe"
#define EXE_USER    L"C:\\App\\user.exe"

/* The fake file system: every answer comes from this table, looked up by path. */
typedef struct {
    const wchar_t *path;
    BOOL writable, is_signed, microsoft;
    const wchar_t *signer;
    const wchar_t *hash;
} fake_file;

static const fake_file FILES[] = {
    { EXE,         FALSE, TRUE,  FALSE, L"CN=App Inc", NULL },
    { EXE_NOSIG,   FALSE, FALSE, FALSE, L"",           NULL },
    { DLL_A,       TRUE,  FALSE, FALSE, L"",           H1 },
    { DLL_B,       TRUE,  FALSE, FALSE, L"",           H2 },
    { DLL_ADMIN,   FALSE, FALSE, FALSE, L"",           H3 },
    { DLL_SAME,    TRUE,  TRUE,  FALSE, L"CN=App Inc", H3 },
    { DLL_MS,      TRUE,  TRUE,  TRUE,  L"CN=Microsoft Windows", H3 },
    { DLL_OTHER,   TRUE,  TRUE,  FALSE, L"CN=Other",   H3 },
    { DLL_RENAMED, TRUE,  FALSE, FALSE, L"",           H2 },
    { DLL_NONAME,  TRUE,  TRUE,  FALSE, L"",           H3 },
    { EXE_NONAME,  FALSE, TRUE,  FALSE, L"",           NULL },
    { EXE_FAKED,   FALSE, FALSE, FALSE, L"CN=App Inc", NULL }, /* unsigned: name proves nothing */
    { EXE_BETA,    FALSE, TRUE,  FALSE, L"CN=Beta Inc", NULL },
    { EXE_USER,    TRUE,  TRUE,  FALSE, L"CN=App Inc", NULL }, /* signed but user-writable */
};

static int n_writable, n_signer, n_sha256, n_mapped, n_hold;
static BOOL fail_writable, fail_signer, fail_sha256;
static const wchar_t *g_mapped;   /* NULL: mapped_path returns g_map_result */
static int g_map_result;
static ULONG64 g_last_size;       /* size the last mapped_path call got */
static const wchar_t *g_new_hash; /* not NULL: every file now hashes to this */
static BOOL g_seq_hash;           /* every call hashes differently */
#define FAKE_FILE ((HANDLE)(ULONG_PTR)0x7e57)
static int g_hold_result;         /* what hold returns for a mapped file (base != 0) */
#define LOADED 1000000ULL          /* load time check() reports */
static ULONG64 g_changed;          /* time of the held file's last change (USN record) */
static ULONG64 g_last_loaded, g_last_hold_base;
static wchar_t g_held[MAX_PATH];  /* path held now, "" when none */
static wchar_t g_hold_path[2][MAX_PATH]; /* path and base of the first two hold calls */
static ULONG64 g_hold_base[2];
static int g_held_total, g_released_total, g_bad_file; /* over the whole run */

/* A held path must be read through its handle, any other path never through one. */
static void check_file(const wchar_t *path, HANDLE file)
{
    if (file ? file != FAKE_FILE || wcscmp(path, g_held) != 0 : wcscmp(path, g_held) == 0)
        g_bad_file++;
}

static const fake_file *find(const wchar_t *path)
{
    size_t i;
    for (i = 0; i < ARRAYSIZE(FILES); i++)
        if (wcscmp(FILES[i].path, path) == 0)
            return &FILES[i];
    return NULL;
}

static BOOL fake_writable(const wchar_t *path, BOOL *out)
{
    const fake_file *f = find(path);
    n_writable++;
    if (fail_writable || !f)
        return FALSE;
    *out = f->writable;
    return TRUE;
}

static BOOL fake_signer(const wchar_t *path, HANDLE file, BOOL *is_signed, BOOL *microsoft,
                        wchar_t *signer, size_t cch)
{
    const fake_file *f = find(path);
    n_signer++;
    check_file(path, file);
    if (fail_signer || !f)
        return FALSE;
    *is_signed = f->is_signed;
    *microsoft = f->microsoft;
    wcscpy_s(signer, cch, f->signer);
    return TRUE;
}

static BOOL fake_sha256(const wchar_t *path, HANDLE file, wchar_t *hex, size_t cch)
{
    const fake_file *f = find(path);
    n_sha256++;
    check_file(path, file);
    if (fail_sha256 || !f || !f->hash)
        return FALSE;
    if (g_seq_hash)
        return swprintf_s(hex, cch, L"%064x", n_sha256) == 64;
    wcscpy_s(hex, cch, g_new_hash ? g_new_hash : f->hash);
    return TRUE;
}

static int fake_mapped(DWORD pid, ULONG64 base, ULONG64 size, wchar_t *path, size_t cch)
{
    (void)pid;
    (void)base;
    n_mapped++;
    g_last_size = size;
    if (!g_mapped)
        return g_map_result;
    wcscpy_s(path, cch, g_mapped);
    return DLLGUARD_MAP_OK;
}

/* Models dllcheck_hold: base 0 holds the path only (never GONE); a file changed at or
   after the load fails. */
static int fake_hold(DWORD pid, ULONG64 base, ULONG64 size, const wchar_t *path, ULONG64 loaded,
                     HANDLE *file)
{
    (void)pid;
    (void)size;
    n_hold++;
    g_last_loaded = loaded;
    g_last_hold_base = base;
    if (n_hold <= 2) {
        wcscpy_s(g_hold_path[n_hold - 1], MAX_PATH, path);
        g_hold_base[n_hold - 1] = base;
    }
    *file = NULL;
    if (base && g_hold_result != DLLGUARD_MAP_OK)
        return g_hold_result;
    if (!loaded || g_changed >= loaded)
        return DLLGUARD_MAP_FAIL;
    wcscpy_s(g_held, ARRAYSIZE(g_held), path);
    g_held_total++;
    *file = FAKE_FILE;
    return DLLGUARD_MAP_OK;
}

static void fake_release(HANDLE file)
{
    if (file != FAKE_FILE)
        g_bad_file++;
    g_held[0] = L'\0';
    g_released_total++;
}

static BOOL g_exited, g_missing; /* what exited / missing answer */

static BOOL fake_exited(DWORD pid)
{
    (void)pid;
    return g_exited;
}

static BOOL fake_missing(const wchar_t *path)
{
    (void)path;
    return g_missing;
}

static const dllguard_os FAKE = { fake_writable, fake_signer, fake_sha256, fake_mapped,
                                  fake_hold, fake_release, NULL, fake_exited, fake_missing };

static wchar_t g_ini[MAX_PATH];
static wchar_t g_hash[RULE_SHA256_CCH], g_path[MAX_PATH];

static void setup(void)
{
    wchar_t dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf_s(g_ini, MAX_PATH, L"%lstw_dllguard_test_%lu.ini", dir, GetCurrentProcessId());
    DeleteFileW(g_ini);
    rules_clear();
    rules_set_ini_path(g_ini);
    rules_add(L"app", dir, NULL, L"C:\\App");
    dllguard_reset();
    dllguard_set_os(&FAKE);
    n_writable = n_signer = n_sha256 = n_mapped = n_hold = 0;
    fail_writable = fail_signer = fail_sha256 = FALSE;
    g_mapped = NULL;
    g_map_result = DLLGUARD_MAP_GONE;
    g_last_size = 0;
    g_new_hash = NULL;
    g_seq_hash = FALSE;
    g_hold_result = DLLGUARD_MAP_OK;
    g_changed = 1;
    g_last_loaded = g_last_hold_base = 0;
    g_hold_path[0][0] = g_hold_path[1][0] = L'\0';
    g_hold_base[0] = g_hold_base[1] = 0;
    g_exited = g_missing = FALSE;
}

static decision check(DWORD pid, const wchar_t *exe, const wchar_t *dll)
{
    return dllguard_check(pid, exe, dll, 0x10000, 0x2000, LOADED, g_hash, g_path);
}

static int calls(void)
{
    return n_writable + n_signer + n_sha256 + n_mapped + n_hold;
}

static void test_not_protected(void)
{
    setup();
    CHECK(check(1, L"C:\\Other\\x.exe", DLL_A).sev == SEV_NONE);
    CHECK(check(1, NULL, DLL_A).sev == SEV_NONE);
    CHECK(calls() == 0);
}

static void test_self_image(void)
{
    setup();
    CHECK(check(1, EXE, L"c:\\app\\APP.exe").sev == SEV_NONE);
    CHECK(calls() == 0);
}

static void test_admin_only_folder(void)
{
    setup();
    CHECK(check(1, EXE, DLL_ADMIN).sev == SEV_NONE);
    CHECK(n_writable == 1);
    CHECK(n_signer == 0 && n_sha256 == 0);
}

static void test_same_signer(void)
{
    setup();
    CHECK(check(1, EXE, DLL_SAME).sev == SEV_NONE);
    CHECK(n_signer == 2);
    CHECK(n_sha256 == 0);
}

static void test_microsoft_signer(void)
{
    setup();
    CHECK(check(1, EXE_NOSIG, DLL_MS).sev == SEV_NONE);
    CHECK(n_sha256 == 0);
}

static void test_foreign_signer(void)
{
    decision d;
    setup();
    d = check(1, EXE, DLL_OTHER);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_SUSPECT));
    CHECK(d.sha256 == g_hash && wcscmp(d.sha256, H3) == 0);
    CHECK(d.why == NULL); /* only unverified alerts carry a reason */
}

/* Matching signers count only when both are signed and the subject is not empty. */
static void test_signer_match_needs_signed_exe(void)
{
    setup();
    CHECK(check(1, EXE_FAKED, DLL_SAME).sev == SEV_YUKSEK);
    CHECK(check(2, EXE_NONAME, DLL_NONAME).sev == SEV_YUKSEK);
    CHECK(n_sha256 == 2);
}

/* A signer listed on one rule is trusted for that rule's processes only. */
static void test_rule_extra_signer(void)
{
    FILE *f;
    setup();
    rules_add(L"beta", L"C:\\BetaData", NULL, L"C:\\Beta");
    CHECK(check(1, EXE, DLL_OTHER).sev == SEV_YUKSEK);
    CHECK(check(2, EXE_BETA, DLL_OTHER).sev == SEV_YUKSEK);
    dllguard_reset();
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (f) {
        fputws(L"[allow app]\nsigner=CN=Other\n", f);
        fclose(f);
    }
    rules_clear();
    rules_add(L"app", L"C:\\AppData", NULL, L"C:\\App");
    rules_add(L"beta", L"C:\\BetaData", NULL, L"C:\\Beta");
    CHECK(rules_load_ini(g_ini) > 0);
    CHECK(check(3, EXE, DLL_OTHER).sev == SEV_NONE);
    CHECK(n_sha256 == 2);
    CHECK(check(4, EXE_BETA, DLL_OTHER).sev == SEV_YUKSEK);
    CHECK(check(5, EXE, DLL_A).sev == SEV_YUKSEK); /* unsigned stays suspect */
    DeleteFileW(g_ini);
}

static void test_uses_mapped_path(void)
{
    decision d;
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_mapped = DLL_RENAMED;
    d = check(1, EXE, DLL_A);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(n_mapped == 1);
    CHECK(n_hold == 1 && g_held[0] == L'\0'); /* held for the checks, released after */
    CHECK(n_signer == 1 && n_sha256 == 1);    /* through the handle: see check_file */
    CHECK(d.path == g_path && wcscmp(d.path, DLL_RENAMED) == 0);
    CHECK(d.sha256 && wcscmp(d.sha256, H2) == 0);
    CHECK(g_last_size == 0x2000);

    /* Unknown base: nothing to look up, the event path is checked. */
    n_mapped = 0;
    d = dllguard_check(2, EXE, DLL_A, 0, 0, LOADED, g_hash, g_path);
    CHECK(n_mapped == 0);
    CHECK(d.sev == SEV_NONE);
}

/* Alive but unreadable: an approved file at the event path proves nothing. */
static void test_mapped_fail_alerts(void)
{
    decision d;
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_map_result = DLLGUARD_MAP_FAIL;
    fail_writable = TRUE; /* event path's ACL unreadable too */
    d = check(1, EXE, DLL_A);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(d.sha256 == NULL);
    CHECK(n_signer == 0 && n_sha256 == 0);

    /* No event path: nothing to fall back on. */
    d = check(2, EXE, L"");
    CHECK(d.sev == SEV_YUKSEK && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
}

/* Mapping already gone (image freed before the worker looked): a file only admins can
   write is outside the threat model, wherever it is mapped. */
static const wchar_t *fake_why(void)
{
    return n_hold ? L"USN seviye 1 neden 0x00000002 +3 ms" : L"durum=0x1000 tür=0x40000";
}

/* A map or hold failure names its stage and carries the OS's own detail. */
static void test_unverified_says_why(void)
{
    dllguard_os os = FAKE;
    decision d;
    setup();
    os.why = fake_why;
    dllguard_set_os(&os);
    g_map_result = DLLGUARD_MAP_FAIL;
    fail_writable = TRUE;
    d = check(1, EXE, DLL_A);
    CHECK(d.why != NULL && wcscmp(d.why, L"eşleme: durum=0x1000 tür=0x40000") == 0);
    g_changed = LOADED; /* GONE, then the event path changed at the load */
    g_map_result = DLLGUARD_MAP_GONE;
    d = check(2, EXE, DLL_A);
    CHECK(d.why != NULL && wcscmp(d.why, L"tutma: USN seviye 1 neden 0x00000002 +3 ms") == 0);
    n_hold = 0;
    d = check(3, EXE, L""); /* base known, no event path left: still the map stage */
    CHECK(d.why != NULL && wcscmp(d.why, L"eşleme: durum=0x1000 tür=0x40000") == 0);
    d = dllguard_check(4, EXE, L"", 0, 0, LOADED, g_hash, g_path); /* no OS call made */
    CHECK(d.why != NULL && wcscmp(d.why, L"yol yok") == 0);
}

/* The window tells DLL alerts apart by action: a DLL alert raised before a language switch must
   still be one after it, and never look like any other action. */
static void test_action_survives_language_switch(void)
{
    static const tw_lang LANGS[] = { LANG_TR, LANG_EN };
    decision suspect, unverified;
    int i;
    for (i = 0; i < 2; i++) {
        lang_set(LANGS[i]);
        setup();
        suspect = check(1, EXE, DLL_OTHER);
        g_map_result = DLLGUARD_MAP_FAIL;
        unverified = check(2, EXE, DLL_A);
        if (LANGS[i] == LANG_EN)
            CHECK(unverified.why && wcscmp(unverified.why, L"map") == 0);
        lang_set(LANGS[!i]);
        CHECK(lang_is(suspect.action, S_ACT_DLL_SUSPECT));
        CHECK(!lang_is(suspect.action, S_ACT_DLL_UNVERIFIED));
        CHECK(lang_is(unverified.action, S_ACT_DLL_UNVERIFIED));
        CHECK(!lang_is(unverified.action, S_ACT_DLL_SUSPECT));
        CHECK(dllguard_is_dll_action(suspect.action));
        CHECK(dllguard_is_dll_action(unverified.action));
        CHECK(!dllguard_is_dll_action(lang_text(LANGS[i], S_ACT_OPEN)));
    }
    CHECK(!dllguard_is_dll_action(NULL));
    lang_set(LANG_TR);
}

static void test_mapped_fail_admin_only_is_silent(void)
{
    setup();
    g_map_result = DLLGUARD_MAP_FAIL;
    CHECK(check(1, EXE, DLL_ADMIN).sev == SEV_NONE);
    CHECK(n_writable == 1 && n_signer == 0 && n_sha256 == 0);
}

static void test_mapped_fail_writable_alerts(void)
{
    decision d;
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_map_result = DLLGUARD_MAP_FAIL;
    d = check(1, EXE, DLL_A);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(d.sha256 == NULL);
    CHECK(n_writable == 1 && n_signer == 0 && n_sha256 == 0);
}

/* Mapped file renamed again before it could be held, or held open by someone who could
   rename it: the event path proves nothing, as for MAP_FAIL. */
static void test_hold_fail_alerts(void)
{
    decision d;
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_mapped = DLL_A;
    g_hold_result = DLLGUARD_MAP_FAIL;
    d = check(1, EXE, DLL_A);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(d.sha256 == NULL);
    CHECK(n_hold == 1 && n_signer == 0 && n_sha256 == 0);

    setup();
    g_mapped = DLL_ADMIN;
    g_hold_result = DLLGUARD_MAP_FAIL;
    CHECK(check(1, EXE, DLL_ADMIN).sev == SEV_NONE); /* admin-only rule as for MAP_FAIL */
}

/* Hold fails on a writable mapped (renamed) file whose event path only admins can write:
   the event path decides (silent). Moving a file out of an admin-only tree needs admin. */
static void test_hold_fail_event_path_decides(void)
{
    setup();
    g_mapped = DLL_RENAMED;
    g_hold_result = DLLGUARD_MAP_FAIL;
    CHECK(check(1, EXE, DLL_ADMIN).sev == SEV_NONE);
    CHECK(n_hold == 1 && n_writable == 1 && n_signer == 0 && n_sha256 == 0);
}

static void test_hold_gone_uses_event_path(void)
{
    decision d;
    setup();
    g_mapped = DLL_RENAMED;
    g_hold_result = DLLGUARD_MAP_GONE;
    d = check(1, EXE, DLL_B);
    CHECK(n_hold == 2 && g_last_hold_base == 0); /* then the event path is held */
    CHECK(wcscmp(g_hold_path[0], DLL_RENAMED) == 0 && g_hold_base[0] == 0x10000);
    CHECK(wcscmp(g_hold_path[1], DLL_B) == 0 && g_hold_base[1] == 0);
    CHECK(n_signer == 1 && n_sha256 == 1);      /* through its handle: see check_file */
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.path != NULL && wcscmp(d.path, DLL_B) == 0);
    CHECK(d.sha256 != NULL && wcscmp(d.sha256, H2) == 0);
}

/* The file at the mapped path changed after the load (a hard link kept the loaded file,
   its name was refilled): not the loaded file, so unverified, unless only admins can
   write it. */
static void test_changed_after_load_alerts(void)
{
    decision d;
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_mapped = DLL_A;
    g_changed = LOADED;
    d = check(1, EXE, DLL_A);
    CHECK(g_last_loaded == LOADED && g_last_hold_base == 0x10000);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(d.sha256 == NULL && n_signer == 0 && n_sha256 == 0);

    setup();
    g_mapped = DLL_ADMIN;
    g_changed = LOADED + 1;
    CHECK(check(1, EXE, DLL_ADMIN).sev == SEV_NONE);
}

/* Older than the load: the checks go on (an approved digest passes). */
static void test_older_than_load_proceeds(void)
{
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_mapped = DLL_A;
    g_changed = LOADED - 1;
    CHECK(check(1, EXE, DLL_A).sev == SEV_NONE);
    CHECK(n_hold == 1 && n_sha256 == 1);
}

/* Process gone: the event path is held and dated the same way. */
static void test_gone_changed_after_load_alerts(void)
{
    decision d;
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_map_result = DLLGUARD_MAP_GONE;
    g_changed = LOADED + 5;
    d = check(1, EXE, DLL_A);
    CHECK(n_hold == 1 && g_last_hold_base == 0 && g_last_loaded == LOADED);
    CHECK(d.sev == SEV_YUKSEK && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(n_signer == 0 && n_sha256 == 0);

    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_map_result = DLLGUARD_MAP_GONE;
    CHECK(check(1, EXE, DLL_A).sev == SEV_NONE); /* unchanged, approved */
    CHECK(n_hold == 1 && n_sha256 == 1);
}

/* No load time: the held file cannot be dated, so even an approved DLL is unverified. */
static void test_unknown_load_time_alerts(void)
{
    decision d;
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_mapped = DLL_A;
    d = dllguard_check(1, EXE, DLL_A, 0x10000, 0x2000, 0, g_hash, g_path);
    CHECK(d.sev == SEV_YUKSEK && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(n_hold == 1 && g_last_loaded == 0 && n_sha256 == 0);
}

/* The exe's signer is read by path while the DLL is held. */
static void test_held_dll_exe_by_path(void)
{
    setup();
    g_mapped = DLL_SAME;
    CHECK(check(1, EXE, DLL_SAME).sev == SEV_NONE);
    CHECK(n_hold == 1 && n_signer == 2);
}

static void test_mapped_gone_uses_event_path(void)
{
    decision d;
    setup();
    g_map_result = DLLGUARD_MAP_GONE;
    d = check(1, EXE, DLL_B);
    CHECK(n_mapped == 1);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.path != NULL && wcscmp(d.path, DLL_B) == 0);
    CHECK(d.sha256 != NULL && wcscmp(d.sha256, H2) == 0);
}

/* Paths too long for path_out still alert, as unverified with no path. */
static void test_empty_path_alerts(void)
{
    wchar_t a[400];
    decision d;
    setup();
    wcscpy_s(a, ARRAYSIZE(a), L"C:\\App\\");
    while (wcslen(a) < 320)
        wcscat_s(a, ARRAYSIZE(a), L"a");
    d = check(1, EXE, a);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(d.path != NULL && d.path[0] == L'\0');
}

/* Unverified loads alert once per process and severity. */
static void test_unverified_once_per_process(void)
{
    setup();
    g_hold_result = DLLGUARD_MAP_FAIL;
    g_mapped = DLL_A;
    CHECK(check(1, EXE, DLL_A).sev == SEV_YUKSEK);
    g_mapped = DLL_B;
    CHECK(check(1, EXE, DLL_B).sev == SEV_NONE);  /* same process: one alert */
    CHECK(check(2, EXE, DLL_B).sev == SEV_YUKSEK); /* another process alerts */
    dllguard_forget(1);
    CHECK(check(1, EXE, DLL_B).sev == SEV_YUKSEK); /* pid reused after exit */
}

/* Process exited, file gone (PyInstaller cleanup), exe signed and admin-only: ORTA. */
static void cleaned_up(void)
{
    setup();
    g_map_result = DLLGUARD_MAP_GONE;
    g_changed = LOADED; /* the event path cannot be held as the loaded file */
    g_exited = g_missing = TRUE;
}

static void temp_path(const wchar_t *rel, wchar_t *out, size_t cch)
{
    wchar_t base[MAX_PATH];
    CHECK(paths_expand_vars(L"%LOCALAPPDATA%\\Temp", base, ARRAYSIZE(base)));
    CHECK(paths_format(out, cch, L"%ls\\%ls", base, rel));
}

static void test_cleaned_up_after_exit_is_orta(void)
{
    wchar_t mei_a[MAX_PATH], mei_b[MAX_PATH];
    decision d;
    temp_path(L"_MEI12345\\a.dll", mei_a, ARRAYSIZE(mei_a));
    temp_path(L"_MEI12345\\b.dll", mei_b, ARRAYSIZE(mei_b));

    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    d = check(1, EXE, mei_a);
    CHECK(d.sev == SEV_ORTA);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(d.why != NULL && wcsstr(d.why, L"süreç kapandı") != NULL);
    CHECK(check(1, EXE, mei_b).sev == SEV_NONE);  /* grouped */

    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    g_exited = FALSE; /* freed and deleted while the process runs */
    CHECK(check(1, EXE, mei_a).sev == SEV_YUKSEK);

    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    g_missing = FALSE; /* file there but changed since the load */
    CHECK(check(1, EXE, mei_a).sev == SEV_YUKSEK);

    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    CHECK(check(1, EXE_NOSIG, mei_a).sev == SEV_YUKSEK);

    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    CHECK(check(1, EXE_USER, mei_a).sev == SEV_YUKSEK);

    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    fail_signer = TRUE; /* exe signature cannot be read */
    CHECK(check(1, EXE, mei_a).sev == SEV_YUKSEK);
}

/* A YÜKSEK hides a later ORTA of the same process, never the other way round. */
static void test_orta_never_hides_yuksek(void)
{
    wchar_t mei_a[MAX_PATH], mei_b[MAX_PATH];
    temp_path(L"_MEI12345\\a.dll", mei_a, ARRAYSIZE(mei_a));
    temp_path(L"_MEI12345\\b.dll", mei_b, ARRAYSIZE(mei_b));
    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    CHECK(check(1, EXE, mei_a).sev == SEV_ORTA);
    g_exited = FALSE;
    CHECK(check(1, EXE, mei_b).sev == SEV_YUKSEK);
    g_exited = TRUE;
    CHECK(check(1, EXE, mei_a).sev == SEV_NONE);
}

static void test_unsigned_alerts(void)
{
    decision d;
    setup();
    d = check(1, EXE, DLL_A);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_SUSPECT));
    CHECK(d.path != NULL && wcscmp(d.path, DLL_A) == 0);
    CHECK(d.rule == rules_owner(EXE) && d.rule != NULL);
    CHECK(d.sha256 != NULL && wcslen(d.sha256) == 64);
}

static void test_hash_approval_is_content(void)
{
    setup();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    CHECK(check(1, EXE, DLL_A).sev == SEV_NONE);
    /* Same path, new content. */
    g_new_hash = H2;
    CHECK(check(1, EXE, DLL_A).sev == SEV_YUKSEK);
}

/* why: the reason, naming the failed stage. */
static void check_unverified(const wchar_t *why)
{
    decision d = check(1, EXE, DLL_A);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.why != NULL && wcscmp(d.why, why) == 0);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_UNVERIFIED));
    CHECK(d.sha256 == NULL);
    CHECK(d.path != NULL && wcscmp(d.path, DLL_A) == 0);
}

static void test_unverifiable_writable(void)
{
    setup();
    fail_writable = TRUE;
    check_unverified(L"yazma izni");
    CHECK(n_signer == 0 && n_sha256 == 0);
}

static void test_unverifiable_signer(void)
{
    setup();
    fail_signer = TRUE;
    check_unverified(L"imza");
    CHECK(n_sha256 == 0);
}

static void test_unverifiable_hash(void)
{
    setup();
    fail_sha256 = TRUE;
    check_unverified(L"sha256");
}

/* Not set: every check is "cannot tell", so the load alerts instead of passing. */
static void test_no_os_fails_closed(void)
{
    static const dllguard_os none = { NULL, NULL, NULL, NULL, NULL, NULL };
    setup();
    dllguard_set_os(&none);
    check_unverified(L"eşleme");
}

static void test_unverified_suppressed_by_process(void)
{
    setup();
    fail_writable = TRUE;
    CHECK(check(1, EXE, DLL_A).sev == SEV_YUKSEK);
    CHECK(check(1, EXE, DLL_A).sev == SEV_NONE);
    CHECK(check(1, EXE, DLL_B).sev == SEV_NONE);
}

static void test_two_dlls_two_alerts(void)
{
    setup();
    CHECK(check(1, EXE, DLL_A).sev == SEV_YUKSEK);
    CHECK(check(1, EXE, DLL_B).sev == SEV_YUKSEK);
}

static void test_suppressed_per_process(void)
{
    setup();
    CHECK(check(1, EXE, DLL_A).sev == SEV_YUKSEK);
    CHECK(check(1, EXE, DLL_A).sev == SEV_NONE);
    CHECK(check(2, EXE, DLL_A).sev == SEV_YUKSEK);
    dllguard_forget(1);
    CHECK(check(1, EXE, DLL_A).sev == SEV_YUKSEK);
    CHECK(check(2, EXE, DLL_A).sev == SEV_NONE);
}

static void test_suppress_ring_overwrites_oldest(void)
{
    DWORD pid;
    setup();
    for (pid = 1; pid <= DLLGUARD_SUPPRESS_MAX + 1; pid++)
        CHECK(check(pid, EXE, DLL_A).sev == SEV_YUKSEK);
    CHECK(check(1, EXE, DLL_A).sev == SEV_YUKSEK); /* oldest entry was overwritten */
    CHECK(check(DLLGUARD_SUPPRESS_MAX + 1, EXE, DLL_A).sev == SEV_NONE);
}

static void test_excluded_exe(void)
{
    FILE *f;
    setup();
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (f) {
        fputs("[allow app]\nexclude=C:\\App\\Games\n", f);
        fclose(f);
    }
    CHECK(rules_load_ini(g_ini) == 1);
    CHECK(check(1, L"C:\\App\\Games\\g.exe", DLL_A).sev == SEV_NONE);
    CHECK(calls() == 0);
    CHECK(check(1, EXE, DLL_A).sev == SEV_YUKSEK);
}

static volatile LONG g_alerts, g_alerts_high, g_alerts_pid8;
static HANDLE g_gate; /* not NULL: the callback holds the worker until it is set */

static void on_alert(const decision *d, DWORD pid, const wchar_t *exe)
{
    InterlockedIncrement(&g_alerts);
    if (d->sev == SEV_YUKSEK && exe && wcscmp(exe, EXE) == 0)
        InterlockedIncrement(&g_alerts_high);
    if (pid == 8)
        InterlockedIncrement(&g_alerts_pid8);
    if (g_gate)
        WaitForSingleObject(g_gate, INFINITE);
}

static void start_queue(void)
{
    setup();
    g_alerts = g_alerts_high = 0;
    CHECK(dllguard_start(on_alert));
}

static void test_queue_alerts_via_callback(void)
{
    start_queue();
    CHECK(dllguard_post_load(7, EXE, DLL_A, 0x10000, 0x3000, LOADED));
    CHECK(dllguard_post_load(7, EXE, DLL_B, 0x20000, 0x5000, LOADED));
    dllguard_flush();
    CHECK(g_alerts == 2 && g_alerts_high == 2);
    CHECK(g_last_size == 0x5000); /* the size rides the queue */
    dllguard_stop();
    dllguard_stop(); /* safe twice */
}

/* An approved or trusted DLL passes through the queue only if its load time rides along:
   the hold dates the file against it. */
static void test_queue_carries_load_time(void)
{
    start_queue();
    CHECK(rules_allow_dll(L"app", H1) == ERROR_SUCCESS);
    g_mapped = DLL_A;
    CHECK(dllguard_post_load(7, EXE, DLL_A, 0x10000, 0x3000, LOADED + 7));
    dllguard_flush();
    CHECK(g_alerts == 0 && g_last_loaded == LOADED + 7);
    g_mapped = DLL_SAME;
    CHECK(dllguard_post_load(7, EXE, DLL_SAME, 0x20000, 0x3000, LOADED + 8));
    dllguard_flush();
    CHECK(g_alerts == 0 && g_last_loaded == LOADED + 8);
    /* The startup scan's path. */
    g_mapped = DLL_A;
    CHECK(dllguard_post_load_wait(9, EXE, DLL_A, 0x10000, 0x3000, LOADED + 9));
    dllguard_flush();
    CHECK(g_alerts == 0 && g_last_loaded == LOADED + 9);
    dllguard_stop();
}

/* A freed image: an ETW job holds its kernel-given event path; a startup-scan job never
   falls back to its path (the process's own loader list) and alerts as unverified. */
static void test_scan_gone_never_uses_path(void)
{
    start_queue();
    g_map_result = DLLGUARD_MAP_GONE;
    CHECK(dllguard_post_load(7, EXE, DLL_A, 0x10000, 0x3000, LOADED));
    dllguard_flush();
    CHECK(n_hold == 1 && g_last_hold_base == 0 && wcscmp(g_hold_path[0], DLL_A) == 0);
    g_alerts = 0;
    CHECK(dllguard_post_load_wait(9, EXE, DLL_B, 0x20000, 0x3000, LOADED));
    dllguard_flush();
    CHECK(g_alerts == 1 && n_hold == 1); /* alerted, path never held */
    /* An admin-only path is quiet only when the kernel gave it, not the loader list. */
    g_alerts = 0;
    g_map_result = DLLGUARD_MAP_FAIL;
    CHECK(dllguard_post_load(10, EXE, DLL_ADMIN, 0x30000, 0x3000, LOADED));
    dllguard_flush();
    CHECK(g_alerts == 0);
    CHECK(dllguard_post_load_wait(11, EXE, DLL_ADMIN, 0x30000, 0x3000, LOADED)); /* new pid: unsuppressed */
    dllguard_flush();
    CHECK(g_alerts == 1);
    dllguard_stop();
}

static void test_exit_clears_suppression_in_order(void)
{
    start_queue();
    CHECK(dllguard_post_load(7, EXE, DLL_A, 0x10000, 0, LOADED));
    dllguard_post_exit(7);
    CHECK(dllguard_post_load(7, EXE, DLL_A, 0x10000, 0, LOADED));
    dllguard_flush();
    CHECK(g_alerts == 2);
    dllguard_stop();
}

static void test_queue_full_counts(void)
{
    int i;
    setup();
    g_seq_hash = TRUE;
    g_alerts = g_alerts_high = 0;
    for (i = 0; i < DLLGUARD_QUEUE_MAX; i++)
        CHECK(dllguard_post_load(7, EXE, DLL_A, 0x10000, 0, LOADED));
    CHECK(!dllguard_post_load(7, EXE, DLL_A, 0x10000, 0, LOADED));
    CHECK(dllguard_dropped() == 1);
    CHECK(dllguard_start(on_alert));
    dllguard_flush();
    dllguard_stop();
    CHECK(g_alerts == DLLGUARD_QUEUE_MAX && g_alerts_high == DLLGUARD_QUEUE_MAX);
}

static volatile LONG g_wait_result;

static DWORD WINAPI wait_poster(LPVOID arg)
{
    (void)arg;
    g_wait_result = dllguard_post_load_wait(8, EXE, DLL_B, 0x30000, 0, LOADED);
    return 0;
}

static DWORD WINAPI stopper(LPVOID arg)
{
    (void)arg;
    dllguard_stop();
    return 0;
}

/* Worker held inside a callback and the queue full: the waiting post must block. */
static HANDLE block_waiting_post(void)
{
    HANDLE t;
    int i;
    setup();
    g_seq_hash = TRUE;
    g_alerts = g_alerts_high = g_alerts_pid8 = 0;
    g_wait_result = -1;
    g_gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(dllguard_start(on_alert));
    CHECK(dllguard_post_load(7, EXE, DLL_A, 0x10000, 0, LOADED));
    while (g_alerts == 0)
        Sleep(1);
    for (i = 0; i < DLLGUARD_QUEUE_MAX; i++)
        CHECK(dllguard_post_load(7, EXE, DLL_A, 0x10000, 0, LOADED));
    t = CreateThread(NULL, 0, wait_poster, NULL, 0, NULL);
    CHECK(t != NULL);
    CHECK(WaitForSingleObject(t, 200) == WAIT_TIMEOUT);
    CHECK(g_wait_result == -1);
    return t;
}

static void release_gate(void)
{
    SetEvent(g_gate);
    CloseHandle(g_gate);
    g_gate = NULL;
}

static void test_post_wait_blocks_until_space(void)
{
    LONG dropped = dllguard_dropped();
    HANDLE t = block_waiting_post();
    SetEvent(g_gate);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    dllguard_flush();
    CHECK(g_wait_result == TRUE);
    CHECK(g_alerts_pid8 == 1);
    CHECK(g_alerts == DLLGUARD_QUEUE_MAX + 2);
    CHECK(dllguard_dropped() == dropped);
    dllguard_stop();
    release_gate();
}

static void test_post_wait_returns_false_on_stop(void)
{
    HANDLE t = block_waiting_post(), s;
    s = CreateThread(NULL, 0, stopper, NULL, 0, NULL);
    CHECK(s != NULL);
    /* Woken by stop while the worker is still held: stop must not wait for space. */
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
    CloseHandle(t);
    CHECK(g_wait_result == FALSE);
    release_gate();
    WaitForSingleObject(s, INFINITE);
    CloseHandle(s);
    CHECK(!dllguard_post_load_wait(8, EXE, DLL_B, 0x30000, 0, LOADED)); /* stopped: no new waits */
    CHECK(g_alerts_pid8 == 0);
    /* Process what stop left queued so the queue is empty again. */
    CHECK(dllguard_start(on_alert));
    dllguard_flush();
    dllguard_stop();
}

/* Batch approval: only the same bytes from the same signer join, a deleted file never. */
static void test_same_dll_for_batch(void)
{
    CHECK(dllguard_same_dll(H1, H1, L"CN=Firm", L"CN=Firm"));
    CHECK(dllguard_same_dll(H1, H1, L"", L""));              /* both unsigned */
    CHECK(!dllguard_same_dll(H1, H2, L"CN=Firm", L"CN=Firm")); /* changed since the alert */
    CHECK(!dllguard_same_dll(H1, H1, L"CN=Firm", L"CN=Other"));
    CHECK(!dllguard_same_dll(H1, H1, L"CN=Firm", L""));
    CHECK(!dllguard_same_dll(H1, H1, L"", L"CN=Firm"));
    CHECK(!dllguard_same_dll(H1, NULL, L"CN=Firm", L""));    /* deleted: stays unread */
    CHECK(!dllguard_same_dll(H1, NULL, L"", L""));
    CHECK(!dllguard_same_dll(L"", L"", L"", L""));           /* no digest proves nothing */
}

/* H14: for an exe in a user-writable folder, do not read the exe's signer by path; only a
   matching rule pin passes, while an admin-only exe still uses same-signer matching. */
static void test_user_writable_exe_same_signer_needs_pin(void)
{
    FILE *f;
    decision d;

    /* User-writable exe, same non-MS signer, no pins: YÜKSEK (exe signer never read). */
    setup();
    d = check(1, EXE_USER, DLL_SAME);
    CHECK(d.sev == SEV_YUKSEK);
    CHECK(d.action != NULL && lang_is(d.action, S_ACT_DLL_SUSPECT));
    CHECK(n_signer == 1 && n_sha256 == 1);

    /* Same, with a matching rule pin: SEV_NONE. */
    setup();
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (f) {
        fputws(L"[allow app]\npin=CN=App Inc\n", f);
        fclose(f);
    }
    CHECK(rules_load_ini(g_ini) == 1);
    CHECK(check(2, EXE_USER, DLL_SAME).sev == SEV_NONE);
    CHECK(n_signer == 1 && n_sha256 == 0);

    /* Same, with a non-matching rule pin: YÜKSEK. */
    setup();
    CHECK(_wfopen_s(&f, g_ini, L"w") == 0 && f);
    if (f) {
        fputws(L"[allow app]\npin=CN=Other\n", f);
        fclose(f);
    }
    CHECK(rules_load_ini(g_ini) == 1);
    CHECK(check(3, EXE_USER, DLL_SAME).sev == SEV_YUKSEK);
    CHECK(n_signer == 1 && n_sha256 == 1);

    /* Admin-only exe, same signer, no pins: unchanged SEV_NONE. */
    setup();
    CHECK(check(4, EXE, DLL_SAME).sev == SEV_NONE);
    CHECK(n_signer == 2 && n_sha256 == 0);
    DeleteFileW(g_ini);
}

/* H16: ORTA for a deleted DLL requires both deleted_dll_orta and a direct _MEI* folder
   under %LOCALAPPDATA%\Temp. */
static void test_deleted_dll_orta_requires_flag_and_mei_path(void)
{
    wchar_t p[MAX_PATH];

    /* Flag off + _MEI path: YÜKSEK. */
    cleaned_up();
    temp_path(L"_MEI12345\\x.dll", p, ARRAYSIZE(p));
    CHECK(check(1, EXE, p).sev == SEV_YUKSEK);

    /* Flag on + non-_MEI folder under Temp: YÜKSEK. */
    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    temp_path(L"other\\x.dll", p, ARRAYSIZE(p));
    CHECK(check(1, EXE, p).sev == SEV_YUKSEK);

    /* Flag on + nested subfolder inside _MEI1 (not a direct child): YÜKSEK. */
    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    temp_path(L"_MEI1\\sub\\x.dll", p, ARRAYSIZE(p));
    CHECK(check(1, EXE, p).sev == SEV_YUKSEK);

    /* Flag on + _MEI1 folder outside Temp: YÜKSEK. */
    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    CHECK(check(1, EXE, L"C:\\_MEI1\\x.dll").sev == SEV_YUKSEK);

    /* Flag on + lowercase _mei folder directly under Temp: ORTA. */
    cleaned_up();
    rules_set_deleted_dll_orta(TRUE);
    temp_path(L"_mei9\\x.dll", p, ARRAYSIZE(p));
    CHECK(check(1, EXE, p).sev == SEV_ORTA);
}

int main(void)
{
    lang_set(LANG_TR);
    test_not_protected();
    test_self_image();
    test_admin_only_folder();
    test_same_signer();
    test_microsoft_signer();
    test_foreign_signer();
    test_signer_match_needs_signed_exe();
    test_rule_extra_signer();
    test_uses_mapped_path();
    test_mapped_fail_alerts();
    test_unverified_says_why();
    test_action_survives_language_switch();
    test_mapped_fail_admin_only_is_silent();
    test_mapped_fail_writable_alerts();
    test_mapped_gone_uses_event_path();
    test_hold_fail_alerts();
    test_hold_fail_event_path_decides();
    test_hold_gone_uses_event_path();
    test_unknown_load_time_alerts();
    test_held_dll_exe_by_path();
    test_changed_after_load_alerts();
    test_older_than_load_proceeds();
    test_gone_changed_after_load_alerts();
    test_empty_path_alerts();
    test_unverified_once_per_process();
    test_cleaned_up_after_exit_is_orta();
    test_orta_never_hides_yuksek();
    test_unsigned_alerts();
    test_hash_approval_is_content();
    test_unverifiable_writable();
    test_unverifiable_signer();
    test_unverifiable_hash();
    test_no_os_fails_closed();
    test_unverified_suppressed_by_process();
    test_two_dlls_two_alerts();
    test_suppressed_per_process();
    test_suppress_ring_overwrites_oldest();
    test_excluded_exe();
    test_queue_alerts_via_callback();
    test_queue_carries_load_time();
    test_scan_gone_never_uses_path();
    test_exit_clears_suppression_in_order();
    test_queue_full_counts();
    test_post_wait_blocks_until_space();
    test_post_wait_returns_false_on_stop();
    test_same_dll_for_batch();
    test_user_writable_exe_same_signer_needs_pin();
    test_deleted_dll_orta_requires_flag_and_mei_path();
    DeleteFileW(g_ini);
    CHECK(g_held_total > 0 && g_held_total == g_released_total);
    CHECK(g_bad_file == 0);

    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_dllguard: all passed\n");
    return 0;
}
