#include <stdio.h>
#include <stdlib.h>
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

/* S2: only a path that is already final counts; links, SUBST and 8.3 names resolve first. */
static void test_final_path(void)
{
    wchar_t sys[MAX_PATH], dll[MAX_PATH], out[MAX_PATH], shortp[MAX_PATH], tmp[MAX_PATH];
    wchar_t link[MAX_PATH], via[MAX_PATH], cmd[3 * MAX_PATH];

    if (!GetSystemDirectoryW(sys, MAX_PATH) || !paths_format(dll, MAX_PATH, L"%ls\\kernel32.dll", sys)) {
        CHECK(FALSE);
        return;
    }
    CHECK(autostart_final_path(dll, out, MAX_PATH) && paths_equal(out, dll));
    CHECK(!autostart_final_path(L"C:\\tw_no_such_dir\\x.exe", out, MAX_PATH));
    /* Task Scheduler would expand it from the user's environment. */
    CHECK(!autostart_exe_safe(L"C:\\%windir%\\System32\\kernel32.dll"));
    if (GetShortPathNameW(dll, shortp, MAX_PATH) && !paths_equal(shortp, dll)) {
        CHECK(autostart_final_path(shortp, out, MAX_PATH) && paths_equal(out, dll));
        CHECK(!autostart_exe_safe(shortp));
    }
    /* A junction to System32: the target is admin-only, the link is the user's. */
    if (GetTempPathW(MAX_PATH, tmp) &&
        paths_format(link, MAX_PATH, L"%lstw-as-%lu", tmp, GetCurrentProcessId()) &&
        paths_format(via, MAX_PATH, L"%ls\\kernel32.dll", link) &&
        paths_format(cmd, ARRAYSIZE(cmd), L"mklink /J \"%ls\" \"%ls\" >NUL", link, sys)) {
        CHECK(_wsystem(cmd) == 0);
        CHECK(autostart_final_path(via, out, MAX_PATH) && paths_equal(out, dll));
        CHECK(!autostart_exe_safe(via));
        RemoveDirectoryW(link); /* the junction only */
    }
}

/* Read-only: reading the task's own path works whether or not one exists. */
static void test_check_task(void)
{
    BOOL exists = TRUE, safe = FALSE;
    CHECK(SUCCEEDED(autostart_check_task(&exists, &safe)));
    CHECK(exists || safe);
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
    test_final_path();
    test_check_task();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("all autostart tests passed\n");
    return 0;
}
