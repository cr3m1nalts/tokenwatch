#include <stdio.h>

#include <wchar.h>

#include "../src/proc.h"
#include "../src/procguard.h"
#include <winioctl.h>

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

#define THREADS 4
#define PATHS 600
#define ROUNDS 3
#define SIGNED_MAX 4

/* Embedded-signed system files. */
static const wchar_t *const SIGNED_REL[SIGNED_MAX] = { L"\\System32\\ntdll.dll",
                                                       L"\\System32\\drivers\\ntfs.sys",
                                                       L"\\explorer.exe",
                                                       L"\\System32\\ntoskrnl.exe" };
static wchar_t g_signed[SIGNED_MAX][MAX_PATH];
static int g_signed_n;

static volatile LONG g_wrong_missing, g_wrong_signed, g_overrun;

/* The ETW thread and the UI thread both call proc_signature_ok. The threads walk the same
   missing paths (so they insert and look up the same entries at once) mixed with signed
   files whose slots the ring keeps reusing. A missing file must never come back signed
   (a slot shared between two threads), a signed one never unsigned, and the cache must
   never grow past its size. */
static DWORD WINAPI hammer(void *arg)
{
    int start = (int)(INT_PTR)arg, r, i;
    wchar_t p[MAX_PATH];
    for (r = 0; r < ROUNDS; r++)
        for (i = 0; i < PATHS; i++) {
            swprintf_s(p, MAX_PATH, L"C:\\tw_no_such_dir\\%d.exe", (i + start) % PATHS);
            if (proc_signature_ok(p))
                InterlockedIncrement(&g_wrong_missing);
            if (g_signed_n && i % 8 == 0 && !proc_signature_ok(g_signed[(i / 8) % g_signed_n]))
                InterlockedIncrement(&g_wrong_signed);
            if (proc_sig_cache_size() > PROC_SIG_CACHE_MAX)
                InterlockedIncrement(&g_overrun);
        }
    return 0;
}

/* Starts exe suspended (never runs); 0 on failure. */
static DWORD start_suspended(const wchar_t *exe, HANDLE *proc)
{
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(exe, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi))
        return 0;
    CloseHandle(pi.hThread);
    *proc = pi.hProcess;
    return pi.dwProcessId;
}

/* TRUE if path's volume keeps a USN journal (the same query dllcheck makes). Without one a
   process in a user-writable folder cannot be proven unchanged and never counts as signed
   (CI's D: drive has none). */
static BOOL volume_has_usn(const wchar_t *path)
{
    USN_JOURNAL_DATA_V0 jd;
    DWORD n = 0;
    BOOL ok;
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE |
                           FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, NULL, 0, &jd, sizeof(jd), &n, NULL) &&
         n >= sizeof(jd);
    CloseHandle(h);
    return ok;
}

/* C1: in a user-writable folder the verdict comes from the file the process started from.
   explorer.exe: embedded-signed on every Windows (most System32 exes are catalog-only).
   Copies keep their names and stay out of %TEMP%. Behavior-based antivirus (Norton
   IDP.Generic) still kills this test: it swaps a running exe, which is what malware does. */
static void test_process_signed(const wchar_t *signed_src)
{
    wchar_t root[MAX_PATH], dir_a[MAX_PATH], dir_b[MAX_PATH], good[MAX_PATH], bad[MAX_PATH],
        moved[MAX_PATH], unsigned_src[MAX_PATH];
    wchar_t *slash;
    HANDLE h1 = NULL, h2 = NULL;
    DWORD p1, p2;
    const wchar_t *dn;

    /* fake_reader.exe, built next to this test: not signed. Not this exe itself: an
       antivirus kills a process that copies its own image. */
    GetModuleFileNameW(NULL, unsigned_src, MAX_PATH);
    slash = wcsrchr(unsigned_src, L'\\');
    CHECK(slash != NULL);
    if (!slash)
        return;
    *slash = 0;
    swprintf_s(root, MAX_PATH, L"%ls\\tw_c1_test", unsigned_src);
    swprintf_s(dir_a, MAX_PATH, L"%ls\\a", root);
    swprintf_s(dir_b, MAX_PATH, L"%ls\\b", root);
    swprintf_s(good, MAX_PATH, L"%ls\\explorer.exe", dir_a);
    swprintf_s(bad, MAX_PATH, L"%ls\\explorer.exe", dir_b);
    swprintf_s(moved, MAX_PATH, L"%ls\\old.exe", dir_b);
    wcscat_s(unsigned_src, MAX_PATH, L"\\fake_reader.exe");
    CreateDirectoryW(root, NULL);
    CreateDirectoryW(dir_a, NULL);
    CreateDirectoryW(dir_b, NULL);
    DeleteFileW(good);
    DeleteFileW(bad);
    DeleteFileW(moved);
    CHECK(CopyFileW(signed_src, good, FALSE));
    CHECK(CopyFileW(unsigned_src, bad, FALSE));
    Sleep(100); /* changes within USN_SLACK of a process start count as after it */
    if (!volume_has_usn(good)) {
        printf("test_process_signed: no USN journal on this volume, skipped\n");
        goto out;
    }

    p1 = start_suspended(good, &h1);
    CHECK(p1 != 0);
    if (p1) {
        proc_add(p1, good, 0);
        CHECK(proc_process_signed(p1, good, FALSE, &dn));
        /* User-writable folder: the signer comes back for the rule's pins. */
        CHECK(dn && wcsstr(dn, L"O=Microsoft Corporation") != NULL);
        CHECK(proc_process_signed(p1, good, FALSE, &dn)); /* cached for the pid */
        CHECK(dn && wcsstr(dn, L"O=Microsoft Corporation") != NULL);
        /* Admin-only folder: no DN unless a pinned exe entry asks for it. */
        CHECK(proc_process_signed(p1, signed_src, FALSE, &dn) && dn == NULL);
        CHECK(proc_process_signed(p1, signed_src, TRUE, &dn));
        CHECK(dn && wcsstr(dn, L"O=Microsoft Corporation") != NULL);
    }
    /* Unsigned process; its file is renamed away and a signed copy takes its name. */
    p2 = start_suspended(bad, &h2);
    CHECK(p2 != 0);
    if (p2) {
        proc_add(p2, bad, 0);
        CHECK(MoveFileW(bad, moved));
        CHECK(CopyFileW(signed_src, bad, FALSE));
        CHECK(proc_signature_ok(bad));        /* the path alone is fooled */
        CHECK(!proc_process_signed(p2, bad, FALSE, &dn)); /* the process check is not */
        CHECK(dn == NULL);
    }
    CHECK(!proc_process_signed(0xFFFFFFF0, good, FALSE, &dn)); /* no such process: fail closed */
    if (h1) {
        TerminateProcess(h1, 0);
        WaitForSingleObject(h1, 5000);
        CloseHandle(h1);
        proc_remove(p1);
    }
    if (h2) {
        TerminateProcess(h2, 0);
        WaitForSingleObject(h2, 5000);
        CloseHandle(h2);
        proc_remove(p2);
    }
out:
    DeleteFileW(good);
    DeleteFileW(bad);
    DeleteFileW(moved);
    RemoveDirectoryW(dir_a);
    RemoveDirectoryW(dir_b);
    RemoveDirectoryW(root);
}

/* Catalog-only exes count as signed; fake_reader.exe (built next to this test) does not. */
static void test_catalog_signed(const wchar_t *win)
{
    wchar_t p[MAX_PATH], *slash;
    swprintf_s(p, MAX_PATH, L"%ls\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", win);
    CHECK(proc_signature_ok(p));
    swprintf_s(p, MAX_PATH, L"%ls\\System32\\where.exe", win);
    CHECK(proc_signature_ok(p));
    GetModuleFileNameW(NULL, p, MAX_PATH);
    slash = wcsrchr(p, L'\\');
    CHECK(slash != NULL);
    if (!slash)
        return;
    *slash = 0;
    wcscat_s(p, MAX_PATH, L"\\fake_reader.exe");
    CHECK(!proc_signature_ok(p));
}

/* The longest command line Windows allows (32767 chars with the NUL) is read whole: padding
   must not push a switch out of reach. fake_reader.exe never runs (suspended). */
static void test_long_cmdline(void)
{
    static wchar_t cmd[32767];
    wchar_t exe[MAX_PATH], *slash;
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    const wchar_t *got;
    size_t n;

    GetModuleFileNameW(NULL, exe, MAX_PATH);
    slash = wcsrchr(exe, L'\\');
    CHECK(slash != NULL);
    if (!slash)
        return;
    *slash = 0;
    wcscat_s(exe, MAX_PATH, L"\\fake_reader.exe");
    swprintf_s(cmd, ARRAYSIZE(cmd), L"\"%ls\" ", exe);
    for (n = wcslen(cmd); n < ARRAYSIZE(cmd) - 1; n++)
        cmd[n] = L' ';
    cmd[n] = 0;
    wmemcpy(cmd + n - 9, L"--x=9222", 8);
    BOOL gone = FALSE;
    CHECK(!procguard_cmdline(0xFFFFFFF0, &gone) && gone); /* no such process */
    if (!CreateProcessW(exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        CHECK(!"CreateProcessW");
        return;
    }
    gone = TRUE;
    got = procguard_cmdline(pi.dwProcessId, &gone);
    CHECK(got && wcslen(got) == ARRAYSIZE(cmd) - 1 && wcsstr(got, L"--x=9222 "));
    CHECK(!gone);
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    /* Exited before the start event was handled (our handle keeps the pid): no port can
       be open any more, so it is told apart from a refused read. */
    gone = FALSE;
    CHECK(!procguard_cmdline(pi.dwProcessId, &gone) && gone);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

/* R4: lost stop events must not fill the table for good. Fake pids (no such process) fill
   it; the next start drops them instead of being refused. */
static void test_table_full_evicts_dead(void)
{
    const DWORD fake = 0x40000000; /* far above any real pid */
    DWORD i;
    const wchar_t *exe;
    for (i = 0; i < PROC_TABLE_MAX; i++)
        proc_add(fake + i * 4, L"C:\\gone\\old.exe", 0);
    proc_add(GetCurrentProcessId(), L"C:\\tw\\me.exe", 0);
    exe = proc_lookup(GetCurrentProcessId());
    CHECK(exe && wcscmp(exe, L"C:\\tw\\me.exe") == 0);
    CHECK(proc_lookup(fake) == NULL); /* dropped: no process has it */
    CHECK(proc_table_lost() == 0);
    proc_remove(GetCurrentProcessId());
}

/* B3: uncached hashing draws on a refilling bucket; a refused take costs nothing. */
static void test_hash_budget(void)
{
    const ULONG64 mb = 1024 * 1024, t = GetTickCount64() + 1000000; /* bucket full */
    /* Discord's 2.0 exe is 543 MB: one that never fits is a false alert on every start. */
    CHECK(proc_hash_budget_take(543 * mb, t));
    CHECK(!proc_hash_budget_take(500 * mb, t)); /* 481 left */
    CHECK(proc_hash_budget_take(500 * mb, t + 1000)); /* +50 */
    CHECK(!proc_hash_budget_take((PROC_HASH_BUCKET_MB + 1) * mb, t + 1000000)); /* bigger than the bucket */
    CHECK(proc_hash_budget_take(PROC_HASH_BUCKET_MB * mb, t + 1000000));
}

/* H17: a reused pid whose new exe cannot be stored must not inherit the old grace entry. */
static void test_reused_pid_long_path_evicts(void)
{
    const DWORD pid = 0xFFFFFFA0;
    wchar_t long_exe[MAX_PATH + 16];
    const wchar_t *exe;
    int i;

    wmemcpy(long_exe, L"C:\\", 3);
    for (i = 3; i < MAX_PATH + 8; i++)
        long_exe[i] = L'a';
    long_exe[i] = L'\0';

    proc_add(pid, L"C:\\PF\\Trusted\\app.exe", 0);
    proc_remove(pid);
    exe = proc_lookup(pid);
    CHECK(exe && wcscmp(exe, L"C:\\PF\\Trusted\\app.exe") == 0);
    proc_add(pid, long_exe, 0);
    CHECK(proc_lookup(pid) == NULL);

    proc_add(pid, L"C:\\PF\\Trusted\\app.exe", 0);
    proc_remove(pid);
    proc_add(pid, L"", 0);
    CHECK(proc_lookup(pid) == NULL);

    proc_add(pid, L"C:\\PF\\Trusted\\app.exe", 0);
    proc_remove(pid);
    proc_add(pid, NULL, 0);
    CHECK(proc_lookup(pid) == NULL);
}

static void test_proc_evict_drops_grace(void)
{
    const DWORD pid = 0xFFFFFFA4;
    const wchar_t *exe;

    proc_add(pid, L"C:\\PF\\Trusted\\app.exe", 0);
    proc_remove(pid);
    exe = proc_lookup(pid);
    CHECK(exe && wcscmp(exe, L"C:\\PF\\Trusted\\app.exe") == 0);
    proc_evict(pid);
    CHECK(proc_lookup(pid) == NULL);
    proc_evict(pid); /* already gone: safe no-op */
}

/* H11: a process started by its 8.3 name is stored under its long name; a '~' name that
   cannot be expanded is stored as unknown. */
static void test_short_name_expanded(void)
{
    const DWORD pid = 0xFFFFFFA8;
    wchar_t dir[MAX_PATH], file[MAX_PATH], shrt[MAX_PATH], lng[MAX_PATH];
    const wchar_t *exe;
    HANDLE h;

    proc_add(pid, L"C:\\NOPE~1\\x.exe", 0);
    CHECK(proc_lookup(pid) == NULL);

    if (!GetTempPathW(MAX_PATH, dir) || wcscat_s(dir, MAX_PATH, L"tw long folder name") != 0)
        return;
    CreateDirectoryW(dir, NULL);
    swprintf_s(file, MAX_PATH, L"%ls\\long file name.exe", dir);
    h = CreateFileW(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    if (GetShortPathNameW(file, shrt, MAX_PATH) && wcschr(shrt, L'~') &&
        GetLongPathNameW(file, lng, MAX_PATH)) {
        proc_add(pid, shrt, 0);
        exe = proc_lookup(pid);
        CHECK(exe && _wcsicmp(exe, lng) == 0);
    } else {
        fprintf(stderr, "test_proc: no 8.3 names on this volume, short-name check skipped\n");
    }
    proc_evict(pid);
    DeleteFileW(file);
    RemoveDirectoryW(dir);
}

int main(void)
{
    HANDLE t[THREADS];
    wchar_t win[MAX_PATH];
    FILE *null_out;
    int i;

    /* proc.c reports every unsigned file on stdout; results go to stderr. */
    if (!GetEnvironmentVariableW(L"TW_VERBOSE", NULL, 0)) freopen_s(&null_out, "NUL", "w", stdout);

    /* Single-threaded first: keep only the files that really are signed on this machine. */
    if (GetWindowsDirectoryW(win, MAX_PATH))
        for (i = 0; i < SIGNED_MAX; i++)
            if (swprintf_s(g_signed[g_signed_n], MAX_PATH, L"%ls%ls", win, SIGNED_REL[i]) > 0 &&
                proc_signature_ok(g_signed[g_signed_n]))
                g_signed_n++;
    fprintf(stderr, "test_proc: %d signed reference file(s)\n", g_signed_n);
    CHECK(g_signed_n > 0); /* Microsoft roots are in LocalMachine ROOT */
    {
        wchar_t explorer[MAX_PATH];
        swprintf_s(explorer, MAX_PATH, L"%ls\\explorer.exe", win);
        test_process_signed(explorer);
    }
    test_catalog_signed(win);
    test_long_cmdline();
    test_table_full_evicts_dead();
    test_reused_pid_long_path_evicts();
    test_proc_evict_drops_grace();
    test_short_name_expanded();
    test_hash_budget(); /* after the real checks: it leaves the bucket empty */

    for (i = 0; i < THREADS; i++)
        t[i] = CreateThread(NULL, 0, hammer, (void *)(INT_PTR)(i * 3), 0, NULL);
    WaitForMultipleObjects(THREADS, t, TRUE, INFINITE);
    for (i = 0; i < THREADS; i++)
        CloseHandle(t[i]);
    fprintf(stderr, "test_proc: wrong missing=%ld signed=%ld overrun=%ld\n", g_wrong_missing,
            g_wrong_signed, g_overrun);
    CHECK(g_wrong_missing == 0);
    CHECK(g_wrong_signed == 0);
    CHECK(g_overrun == 0);
    CHECK(proc_sig_cache_size() == PROC_SIG_CACHE_MAX);
    CHECK(!proc_signature_ok(L"C:\\tw_no_such_dir\\1.exe"));

    {
        /* A killed process's last reads come after its stop event: keep its exe a while. */
        const DWORD dead = 0xFFFFFFF0; /* no such process: lookup cannot fall back */
        const wchar_t *exe;
        proc_add(dead, L"C:\\b\\browser.exe", 0);
        {
            /* Creator link: kept while the creator lives, lost when its pid is reused. */
            const DWORD kid = 0xFFFFFFE0;
            proc_add(kid, L"C:\\g\\game.exe", dead);
            CHECK(proc_descends_from(kid, dead));
            CHECK(!proc_descends_from(kid, 0xFFFFFFE4));
            proc_add(dead, L"C:\\x\\impostor.exe", 0); /* same pid, new process */
            CHECK(!proc_descends_from(kid, dead));
            proc_add(0xFFFFFFE8, L"C:\\g\\orphan.exe", 0xFFFFFFEC); /* creator unknown */
            CHECK(!proc_descends_from(0xFFFFFFE8, 0xFFFFFFEC));
            proc_add(dead, L"C:\\b\\browser.exe", 0);
        }
        {
            /* steam -> launcher -> game: the game descends from steam even after the
               launcher is gone; a chain longer than PROC_MAX_ANCESTORS does not. */
            const DWORD steam = 0xFFFFFFD0, launcher = 0xFFFFFFD4, game = 0xFFFFFFD8;
            DWORD p = 0xFFFFFF00, prev = steam;
            int k;
            proc_add(steam, L"C:\\s\\steam.exe", 0);
            proc_add(launcher, L"C:\\s\\apps\\launcher.exe", steam);
            proc_add(game, L"C:\\s\\apps\\game.exe", launcher);
            proc_remove(launcher);
            Sleep(PROC_STOP_GRACE_MS + 200);
            proc_remove(0xFFFFFFFC); /* purges the launcher's entry */
            CHECK(proc_descends_from(game, steam));
            CHECK(!proc_descends_from(steam, game));
            for (k = 0; k <= PROC_MAX_ANCESTORS; k++, p += 4) {
                proc_add(p, L"C:\\s\\deep.exe", prev);
                prev = p;
            }
            CHECK(!proc_descends_from(prev, steam)); /* PROC_MAX_ANCESTORS + 1 levels down */
            CHECK(proc_descends_from(prev - 4, steam));
            proc_add(steam, L"C:\\x\\impostor.exe", 0); /* reused pid */
            CHECK(!proc_descends_from(game, steam));
        }
        {
            /* PyInstaller: parent starts conhost and its child copy; the child shares the
               parent's console, so that conhost opens it. */
            const DWORD parent = 0xFFFFFE00, host = 0xFFFFFE04, child = 0xFFFFFE08,
                        other = 0xFFFFFE0C;
            proc_add(parent, L"C:\\s\\hwu.exe", 0);
            proc_add(host, L"C:\\Windows\\System32\\conhost.exe", parent);
            proc_add(child, L"C:\\s\\hwu.exe", parent);
            proc_add(other, L"C:\\d\\discord.exe", 0);
            CHECK(proc_shares_starter(host, child));
            CHECK(!proc_shares_starter(host, other));
            CHECK(!proc_shares_starter(other, child)); /* no known starter */
            proc_add(parent, L"C:\\x\\impostor.exe", 0); /* starter pid reused */
            CHECK(!proc_shares_starter(host, child));
        }
        proc_remove(dead);
        exe = proc_lookup(dead);
        CHECK(exe && wcscmp(exe, L"C:\\b\\browser.exe") == 0);
        /* A reused pid starts fresh. */
        proc_remove(dead);
        proc_add(dead, L"C:\\x\\other.exe", 0);
        Sleep(PROC_STOP_GRACE_MS + 200);
        exe = proc_lookup(dead);
        CHECK(exe && wcscmp(exe, L"C:\\x\\other.exe") == 0);
        /* After the grace period the exited pid is forgotten. */
        proc_remove(dead);
        Sleep(PROC_STOP_GRACE_MS + 200);
        CHECK(proc_lookup(dead) == NULL);
    }

    if (g_failed) {
        fprintf(stderr, "%d check(s) failed\n", g_failed);
        return 1;
    }
    fprintf(stderr, "test_proc: all passed\n");
    return 0;
}
