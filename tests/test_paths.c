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

int main(void)
{
    test_nt_to_dos();
    test_normalize();
    test_match();
    test_rules();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_paths: all passed\n");
    return 0;
}
