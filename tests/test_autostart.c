#include <stdio.h>
#include <wchar.h>

#include "../src/autostart.h"
#include "../src/paths.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

static void test_gate(void)
{
    CHECK(autostart_gate(TRUE, FALSE));
    CHECK(!autostart_gate(TRUE, TRUE));
    /* Unreadable ACL: refused whatever the flag says. */
    CHECK(!autostart_gate(FALSE, FALSE));
    CHECK(!autostart_gate(FALSE, TRUE));
}

static void test_same_path(void)
{
    const wchar_t *exe = L"C:\\Program Files\\TokenWatch\\tokenwatch.exe";
    CHECK(autostart_same_path(L"\"C:\\Program Files\\TokenWatch\\tokenwatch.exe\"", exe));
    CHECK(autostart_same_path(L"C:\\Program Files\\TokenWatch\\tokenwatch.exe", exe));
    CHECK(autostart_same_path(L"\"c:\\program files\\tokenwatch\\TOKENWATCH.EXE\"", exe));
    CHECK(!autostart_same_path(L"\"C:\\Users\\a\\Downloads\\tokenwatch.exe\"", exe));
    CHECK(!autostart_same_path(L"\"C:\\Program Files\\TokenWatch\\tokenwatch.exe", exe)); /* unbalanced */
    CHECK(!autostart_same_path(L"\"C:\\Program Files\\TokenWatch\\tokenwatch.exe\" --x", exe));
    CHECK(!autostart_same_path(L"\"\"", exe));
    CHECK(!autostart_same_path(L"\"", exe));
    CHECK(!autostart_same_path(L"", exe));
    CHECK(!autostart_same_path(NULL, exe));
}

/* The real ACL walk: System32 is admin-only, a file in %TEMP% is the user's own. */
static void test_exe_safe(void)
{
    wchar_t dir[MAX_PATH], sys[MAX_PATH], tmp[MAX_PATH], file[MAX_PATH];

    if (GetSystemDirectoryW(dir, MAX_PATH) && paths_format(sys, MAX_PATH, L"%ls\\kernel32.dll", dir))
        CHECK(autostart_exe_safe(sys));
    if (GetTempPathW(MAX_PATH, tmp) && GetTempFileNameW(tmp, L"tw", 0, file)) {
        CHECK(!autostart_exe_safe(file));
        DeleteFileW(file);
    }
    CHECK(!autostart_exe_safe(L"relative.exe"));
}

/* Read-only: the COM plumbing works and a task for another path does not count. */
static void test_query(void)
{
    BOOL on = TRUE;
    CHECK(SUCCEEDED(autostart_query(L"C:\\tw_no_such_dir\\tokenwatch.exe", &on)));
    CHECK(!on);
}

int main(void)
{
    test_gate();
    test_same_path();
    test_exe_safe();
    test_query();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("all autostart tests passed\n");
    return 0;
}
