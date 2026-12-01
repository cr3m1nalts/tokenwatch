#include <stdio.h>
#include <wchar.h>

#include "../src/proc.h"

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

/* Embedded-signed system files (catalog-only files like notepad.exe do not count). */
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

int main(void)
{
    HANDLE t[THREADS];
    wchar_t win[MAX_PATH];
    FILE *null_out;
    int i;

    /* proc.c reports every unsigned file on stdout; results go to stderr. */
    freopen_s(&null_out, "NUL", "w", stdout);

    /* Single-threaded first: keep only the files that really are signed on this machine. */
    if (GetWindowsDirectoryW(win, MAX_PATH))
        for (i = 0; i < SIGNED_MAX; i++)
            if (swprintf_s(g_signed[g_signed_n], MAX_PATH, L"%ls%ls", win, SIGNED_REL[i]) > 0 &&
                proc_signature_ok(g_signed[g_signed_n]))
                g_signed_n++;
    fprintf(stderr, "test_proc: %d signed reference file(s)\n", g_signed_n);
    CHECK(g_signed_n > 0); /* Microsoft roots are in LocalMachine ROOT */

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
