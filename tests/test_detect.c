#include <stdio.h>
#include <wchar.h>

#include "../src/detect.h"
#include "../src/rules.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

static const wchar_t *const LEAVES[] = { L"Cookies", NULL };

#define COOKIES L"C:\\U\\Chrome\\User Data\\Default\\Network\\Cookies"
#define DECOY   L"C:\\U\\Opera Stable\\Login Data"
#define CHROME  L"C:\\PF\\Chrome\\Application\\chrome.exe"
#define STEALER L"C:\\Users\\a\\Downloads\\stealer.exe"

static void setup(void)
{
    rules_clear();
    rules_set_self_pid(999);
    rules_add(L"chrome", L"C:\\U\\Chrome\\User Data", LEAVES, L"C:\\PF\\Chrome\\Application");
    rules_add_decoy(DECOY);
    detect_reset();
}

static severity send(event_type t, DWORD pid, const wchar_t *exe, ULONG64 fo,
                     const wchar_t *path, ULONG64 time)
{
    tw_event ev;
    ZeroMemory(&ev, sizeof(ev));
    ev.type = t;
    ev.pid = pid;
    ev.exe = exe;
    ev.file_object = fo;
    ev.path = path;
    ev.time_ms = time;
    return detect_event(&ev).sev;
}

static void test_allowed_silent(void)
{
    setup();
    CHECK(send(EV_CREATE, 10, CHROME, 0xA, COOKIES, 1000) == SEV_NONE);
    CHECK(send(EV_READ, 10, CHROME, 0xA, NULL, 1001) == SEV_NONE);
    CHECK(detect_tracks(0xA));
}

static void test_open_then_read(void)
{
    setup();
    CHECK(send(EV_CREATE, 20, STEALER, 0xB, COOKIES, 1000) == SEV_ORTA);
    CHECK(send(EV_READ, 20, STEALER, 0xB, NULL, 1001) == SEV_YUKSEK);
}

static void test_duplicated_handle_read(void)
{
    setup();
    CHECK(send(EV_CREATE, 10, CHROME, 0xC, COOKIES, 1000) == SEV_NONE);
    CHECK(send(EV_READ, 20, STEALER, 0xC, NULL, 1001) == SEV_YUKSEK);
}

static void test_close_forgets(void)
{
    setup();
    send(EV_CREATE, 10, CHROME, 0xD, COOKIES, 1000);
    CHECK(send(EV_CLOSE, 10, CHROME, 0xD, NULL, 1001) == SEV_NONE);
    CHECK(!detect_tracks(0xD));
    /* Same FileObject value reused after close. */
    CHECK(send(EV_READ, 20, STEALER, 0xD, NULL, 1002) == SEV_NONE);
}

static void test_reuse_by_other_create(void)
{
    setup();
    send(EV_CREATE, 10, CHROME, 0xE, COOKIES, 1000);
    /* Close was lost; the FileObject is reused for an unprotected file. */
    send(EV_CREATE, 20, STEALER, 0xE, L"C:\\temp\\x.txt", 1001);
    CHECK(send(EV_READ, 20, STEALER, 0xE, NULL, 1002) == SEV_NONE);
}

static void test_suppression(void)
{
    setup();
    CHECK(send(EV_CREATE, 20, STEALER, 0x1, COOKIES, 1000) == SEV_ORTA);
    CHECK(send(EV_CREATE, 20, STEALER, 0x2, COOKIES, 30000) == SEV_NONE);
    /* Higher severity is a different key. */
    CHECK(send(EV_READ, 20, STEALER, 0x2, NULL, 30001) == SEV_YUKSEK);
    CHECK(send(EV_READ, 20, STEALER, 0x2, NULL, 30002) == SEV_NONE);
    /* After 60 s it alerts again. */
    CHECK(send(EV_CREATE, 20, STEALER, 0x3, COOKIES, 1000 + DETECT_SUPPRESS_MS) == SEV_ORTA);
}

static void test_decoy_open_is_high(void)
{
    setup();
    CHECK(send(EV_CREATE, 20, STEALER, 0x5, DECOY, 1000) == SEV_YUKSEK);
    CHECK(send(EV_CREATE, 4, NULL, 0x6, DECOY, 1000) == SEV_NONE); /* System */
}

static void test_directory_ignored(void)
{
    tw_event ev;
    setup();
    ZeroMemory(&ev, sizeof(ev));
    ev.type = EV_CREATE;
    ev.pid = 20;
    ev.exe = STEALER;
    ev.file_object = 0x7;
    ev.path = COOKIES;
    ev.is_directory = TRUE;
    ev.time_ms = 1000;
    CHECK(detect_event(&ev).sev == SEV_NONE);
    CHECK(!detect_tracks(0x7));
}

static void test_aging(void)
{
    setup();
    send(EV_CREATE, 10, CHROME, 0x8, COOKIES, 1000);
    CHECK(send(EV_READ, 20, STEALER, 0x8, NULL, 1000 + DETECT_AGE_MS + 1) == SEV_NONE);
    CHECK(!detect_tracks(0x8));
}

int main(void)
{
    test_allowed_silent();
    test_open_then_read();
    test_duplicated_handle_read();
    test_close_forgets();
    test_reuse_by_other_create();
    test_suppression();
    test_decoy_open_is_high();
    test_directory_ignored();
    test_aging();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_detect: all passed\n");
    return 0;
}
