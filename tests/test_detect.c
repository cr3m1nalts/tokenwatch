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

static const wchar_t *const LEAVES[] = { L"Cookies", L"Local State", L"Login Data", NULL };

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

static severity send_dir(DWORD pid, const wchar_t *exe, ULONG64 fo, const wchar_t *path)
{
    tw_event ev;
    ZeroMemory(&ev, sizeof(ev));
    ev.type = EV_CREATE;
    ev.pid = pid;
    ev.exe = exe;
    ev.file_object = fo;
    ev.path = path;
    ev.is_directory = TRUE;
    ev.time_ms = 1000;
    return detect_event(&ev).sev;
}

static severity send_link(DWORD pid, const wchar_t *exe, ULONG64 fo, DWORD how)
{
    tw_event ev;
    ZeroMemory(&ev, sizeof(ev));
    ev.type = EV_LINK;
    ev.pid = pid;
    ev.exe = exe;
    ev.file_object = fo;
    ev.access = how;
    ev.time_ms = 1001;
    return detect_event(&ev).sev;
}

/* A hard link or a moved folder gives protected files a name no rule knows. */
static void test_link_and_move(void)
{
    setup();
    /* Hard link: the file is opened by its own name first. */
    CHECK(send(EV_CREATE, 20, STEALER, 0x51, COOKIES, 1000) == SEV_ORTA);
    CHECK(send_link(20, STEALER, 0x51, 0) == SEV_YUKSEK);
    setup();
    CHECK(send(EV_CREATE, 10, CHROME, 0x52, COOKIES, 1000) == SEV_NONE);
    CHECK(send_link(10, CHROME, 0x52, DETECT_LINK_RENAME) == SEV_NONE);
    /* Opening a protected folder is quiet; moving it is not. */
    setup();
    CHECK(send_dir(20, STEALER, 0x53, L"C:\\U\\Chrome\\User Data\\Default") == SEV_NONE);
    CHECK(detect_tracks(0x53));
    CHECK(send_link(20, STEALER, 0x53, DETECT_LINK_RENAME) == SEV_YUKSEK);
    setup();
    CHECK(send_dir(20, STEALER, 0x54, L"C:\\U\\Chrome") == SEV_NONE); /* parent of the prefix */
    CHECK(send_link(20, STEALER, 0x54, DETECT_LINK_RENAME) == SEV_YUKSEK);
    setup();
    CHECK(send_dir(20, STEALER, 0x55, L"C:\\U\\Opera Stable") == SEV_NONE); /* decoy folder */
    CHECK(send_link(20, STEALER, 0x55, DETECT_LINK_RENAME) == SEV_YUKSEK);
    /* Rename opens the folder with neither directory flag. */
    setup();
    CHECK(send(EV_CREATE, 20, STEALER, 0x58, L"C:\\U\\Opera Stable", 1000) == SEV_NONE);
    CHECK(send_link(20, STEALER, 0x58, DETECT_LINK_RENAME) == SEV_YUKSEK);
    /* Such opens deep inside a prefix (cache files) are not kept. */
    setup();
    CHECK(send(EV_CREATE, 10, CHROME, 0x59, L"C:\\U\\Chrome\\User Data\\Default\\Cache\\f_1", 1000) ==
          SEV_NONE);
    CHECK(!detect_tracks(0x59));
    /* Unrelated folders and files are not tracked. */
    setup();
    CHECK(send_dir(20, STEALER, 0x56, L"C:\\Other\\x") == SEV_NONE);
    CHECK(!detect_tracks(0x56));
    CHECK(send_link(20, STEALER, 0x57, DETECT_LINK_RENAME) == SEV_NONE);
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
    {
        /* The alert names who opened the file and how the read came (diagnostics). */
        tw_event ev;
        decision d;
        ZeroMemory(&ev, sizeof(ev));
        ev.type = EV_READ;
        ev.pid = 20;
        ev.exe = STEALER;
        ev.file_object = 0xC;
        ev.io_flags = 0x41;
        ev.time_ms = 1250;
        d = detect_event(&ev);
        CHECK(d.sev == SEV_YUKSEK);
        CHECK(d.why && wcsstr(d.why, L"chrome.exe pid 10, 250 ms") && wcsstr(d.why, L"0x41"));
        /* Paging I/O charged to another pid on an allowed opener's handle: medium, explained. */
        ev.io_flags = 0x60043;
        ev.time_ms = 1251;
        d = detect_event(&ev);
        CHECK(d.sev == SEV_ORTA);
        CHECK(d.why && wcsstr(d.why, L"0x60043"));
    }
    setup();
    send(EV_CREATE, 20, STEALER, 0xD, COOKIES, 1000);
    {
        tw_event ev;
        decision d;
        ZeroMemory(&ev, sizeof(ev));
        ev.type = EV_READ;
        ev.pid = 20;
        ev.exe = STEALER;
        ev.file_object = 0xD;
        ev.time_ms = 1001;
        d = detect_event(&ev);
        CHECK(d.sev == SEV_YUKSEK && !d.why); /* its own open: nothing to explain */
        /* An untrusted opener can pass its handle to a child (inheritance, DuplicateHandle)
           without touching a protected process: paging reads there stay high. */
        ev.pid = 21;
        ev.exe = L"C:\\Users\\a\\Downloads\\child.exe";
        ev.io_flags = 0x60043;
        ev.time_ms = 1002;
        d = detect_event(&ev);
        CHECK(d.sev == SEV_YUKSEK && d.why && wcsstr(d.why, L"stealer.exe pid 20"));
    }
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

static void test_detect_english_action(void)
{
    tw_event ev;
    decision d;
    const wchar_t *p;

    lang_set(LANG_EN);
    setup();
    ZeroMemory(&ev, sizeof(ev));
    ev.type = EV_CREATE;
    ev.pid = 20;
    ev.exe = STEALER;
    ev.file_object = 0x5;
    ev.path = DECOY;
    ev.time_ms = 1000;
    d = detect_event(&ev);
    CHECK(d.action == T(S_ACT_OPEN) && wcscmp(d.action, L"opened") == 0);
    ev.type = EV_READ;
    ev.path = NULL;
    ev.pid = 21; /* another process reads it: a reason comes along */
    ev.exe = L"C:\\Users\\a\\Downloads\\other.exe";
    ev.time_ms = 1001;
    d = detect_event(&ev);
    CHECK(d.sev == SEV_YUKSEK && d.action == T(S_ACT_READ));
    for (p = d.action; p && *p; p++)
        CHECK(*p < 0x80);
    CHECK(d.why && wcsncmp(d.why, L"opened by another: stealer.exe pid 20", 37) == 0);

    CHECK(wcscmp(severity_name(SEV_YUKSEK), L"YÜKSEK") == 0); /* data token */
    CHECK(wcscmp(severity_label(SEV_YUKSEK), L"HIGH") == 0);
    CHECK(wcscmp(severity_label(SEV_ORTA), L"MEDIUM") == 0);
    lang_set(LANG_TR);
    CHECK(wcscmp(severity_label(SEV_ORTA), L"ORTA") == 0);
    /* An alert raised before a language switch is still recognized. */
    CHECK(lang_is(d.action, S_ACT_READ));
    CHECK(severity_parse(L"ORTA") == SEV_ORTA && severity_parse(L"YÜKSEK") == SEV_YUKSEK);
    CHECK(severity_parse(L"HIGH") == SEV_NONE && severity_parse(L"") == SEV_NONE);
}

/* Raised in one language, judged in the other. */
static void test_never_allowed_action(void)
{
    static const tw_lang LANGS[] = { LANG_TR, LANG_EN };
    int i, k;
    for (i = 0; i < 2; i++) {
        tw_event ev;
        decision debug, shadow, open;

        lang_set(LANGS[i]);
        setup();
        ZeroMemory(&ev, sizeof(ev));
        ev.pid = 20;
        ev.exe = STEALER;
        ev.time_ms = 1000;
        ev.type = EV_PROC_START;
        ev.path = CHROME;
        ev.cmdline = L"chrome.exe --remote-debugging-port=9222";
        debug = detect_event(&ev);
        ev.exe = L"C:\\Users\\a\\Downloads\\b.exe"; /* the same program again would be suppressed */
        ev.type = EV_SHADOW_OPEN;
        ev.path = COOKIES + 2;
        shadow = detect_event(&ev);
        ev.type = EV_CREATE;
        ev.path = COOKIES;
        ev.file_object = 0x5;
        open = detect_event(&ev);
        CHECK(debug.sev != SEV_NONE && shadow.sev != SEV_NONE && open.sev != SEV_NONE);
        lang_set(LANGS[!i]);
        CHECK(detect_never_allowed(debug.action));
        CHECK(detect_never_allowed(shadow.action));
        CHECK(!detect_never_allowed(open.action));
        for (k = S_ACT_FIRST; k <= S_ACT_LAST; k++)
            CHECK(detect_never_allowed(lang_text(LANGS[i], (str_id)k)) ==
                  (k == S_ACT_START_DEBUG || k == S_ACT_SHADOW_OPEN));
    }
    CHECK(!detect_never_allowed(NULL));
    lang_set(LANG_TR);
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
    /* Kept only so that moving the folder can be seen (EV_LINK); a read never comes. */
    CHECK(detect_tracks(0x7));
}

/* An open with neither directory flag near a prefix is kept as a possible folder. */
static void test_folder_like_read(void)
{
    setup();
    CHECK(send(EV_CREATE, 20, STEALER, 0x61, L"C:\\U\\Chrome\\User Data\\PKIMetadata", 1000) == SEV_NONE);
    CHECK(detect_tracks(0x61));
    CHECK(send(EV_READ, 20, STEALER, 0x61, NULL, 1001) == SEV_NONE);
    CHECK(send_link(20, STEALER, 0x61, DETECT_LINK_RENAME) == SEV_YUKSEK);
    setup();
    CHECK(send(EV_CREATE, 20, STEALER, 0x62, L"C:\\U\\Opera Stable", 1000) == SEV_NONE);
    CHECK(send(EV_READ, 20, STEALER, 0x62, NULL, 1001) == SEV_NONE);
    /* Protected files opened the same way are files, one or two levels into the prefix. */
    setup();
    CHECK(send(EV_CREATE, 20, STEALER, 0x63, L"C:\\U\\Chrome\\User Data\\Local State", 1000) ==
          SEV_ORTA);
    CHECK(send(EV_READ, 20, STEALER, 0x63, NULL, 1001) == SEV_YUKSEK);
    setup();
    CHECK(send(EV_CREATE, 10, CHROME, 0x64, L"C:\\U\\Chrome\\User Data\\Default\\Login Data", 1000) ==
          SEV_NONE);
    CHECK(send(EV_READ, 20, STEALER, 0x64, NULL, 1001) == SEV_YUKSEK);
    setup();
    CHECK(send(EV_CREATE, 10, CHROME, 0x65, DECOY, 1000) == SEV_YUKSEK);
    CHECK(send(EV_READ, 20, STEALER, 0x65, NULL, 1001) == SEV_YUKSEK);
}

static void test_aging(void)
{
    setup();
    send(EV_CREATE, 10, CHROME, 0x8, COOKIES, 1000);
    /* A handle idle past the age limit is still read through: judged, not dropped. */
    CHECK(send(EV_READ, 20, STEALER, 0x8, NULL, 1000 + DETECT_AGE_MS + 1) == SEV_YUKSEK);
    CHECK(detect_tracks(0x8));
    /* Age only clears entries when the table is full (lost Close events). */
    {
        ULONG64 j;
        for (j = 1; j < DETECT_TABLE_MAX; j++)
            send(EV_CREATE, 10, CHROME, 0x30000 + j, COOKIES, 1000 + 2 * DETECT_AGE_MS + 2);
        send(EV_CREATE, 10, CHROME, 0x40000, COOKIES, 1000 + 2 * DETECT_AGE_MS + 3);
        CHECK(!detect_tracks(0x8));
        CHECK(detect_evicted() == 0);
    }
}

/* child: 1 = the target started the opener, 2 = the target shares the opener's starter. */
static severity send_conhost(const wchar_t *exe, DWORD access, int child)
{
    tw_event ev;
    ZeroMemory(&ev, sizeof(ev));
    ev.type = EV_PROC_OPEN;
    ev.pid = 30;
    ev.exe = exe;
    ev.path = CHROME;
    ev.access = access;
    ev.from_descendant = child == 1;
    ev.shares_starter = child == 2;
    ev.time_ms = 1000;
    return detect_event(&ev).sev;
}

/* 1c: a console program's own conhost opens it with MAXIMUM_ALLOWED. */
static void test_console_host(void)
{
    wchar_t conhost[MAX_PATH], fake[MAX_PATH];
    CHECK(ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\conhost.exe", conhost, MAX_PATH) > 0);
    CHECK(ExpandEnvironmentStringsW(L"%SystemRoot%\\Temp\\conhost.exe", fake, MAX_PATH) > 0);
    setup();
    CHECK(send_conhost(conhost, MAXIMUM_ALLOWED, TRUE) == SEV_NONE);
    setup();
    CHECK(send_conhost(conhost, MAXIMUM_ALLOWED, 2) == SEV_NONE); /* inherited console */
    setup();
    CHECK(send_conhost(conhost, MAXIMUM_ALLOWED | PROCESS_VM_READ, 2) == SEV_YUKSEK);
    setup();
    CHECK(send_conhost(conhost, MAXIMUM_ALLOWED, FALSE) == SEV_YUKSEK); /* not its client */
    setup();
    CHECK(send_conhost(conhost, MAXIMUM_ALLOWED | PROCESS_VM_READ, TRUE) == SEV_YUKSEK);
    setup();
    CHECK(send_conhost(fake, MAXIMUM_ALLOWED, TRUE) == SEV_YUKSEK); /* not the System32 one */
}

/* A full table drops the oldest entry and counts it, so the main loop can alert. */
static void test_table_full_counts(void)
{
    ULONG64 i;
    setup();
    for (i = 1; i <= DETECT_TABLE_MAX; i++)
        send(EV_CREATE, 10, CHROME, 0x10000 + i, COOKIES, 1000);
    CHECK(detect_evicted() == 0);
    send(EV_CREATE, 10, CHROME, 0x20000, COOKIES, 1000);
    CHECK(detect_evicted() == 1);
    CHECK(!detect_tracks(0x10001)); /* oldest (first of equal times) went */
    CHECK(detect_tracks(0x20000));
    detect_reset();
    CHECK(detect_evicted() == 0);
}

static severity send_proc(event_type t, DWORD pid, const wchar_t *exe, const wchar_t *target,
                          DWORD access, const wchar_t *cmdline)
{
    tw_event ev;
    ZeroMemory(&ev, sizeof(ev));
    ev.type = t;
    ev.pid = pid;
    ev.exe = exe;
    ev.path = target;
    ev.access = access;
    ev.cmdline = cmdline;
    ev.time_ms = 1000;
    return detect_event(&ev).sev;
}

static void test_process_access(void)
{
    setup();
    /* Chrome opening its own child is normal. */
    CHECK(send_proc(EV_PROC_OPEN, 10, CHROME, CHROME, PROCESS_VM_WRITE, NULL) == SEV_NONE);
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, PROCESS_VM_WRITE | PROCESS_VM_READ, NULL) ==
          SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, PROCESS_DUP_HANDLE, NULL) == SEV_YUKSEK);
    setup();
    {
        /* Handles from the app that started it: a file the browser opened for the user
           stays high; only a rule that opts in (a game launcher) gives medium, and
           injection is high there too. */
        tw_event ev;
        rule *chrome = (rule *)rules_owner(CHROME); /* test only: flip the opt-in */
        ZeroMemory(&ev, sizeof(ev));
        ev.type = EV_PROC_OPEN;
        ev.pid = 21;
        ev.exe = STEALER;
        ev.path = CHROME;
        ev.access = PROCESS_DUP_HANDLE;
        ev.from_descendant = TRUE;
        ev.time_ms = 1000;
        CHECK(chrome && !chrome->descendant_dup_ok);
        CHECK(detect_event(&ev).sev == SEV_YUKSEK);
        if (chrome)
            chrome->descendant_dup_ok = TRUE;
        ev.pid = 22;
        CHECK(detect_event(&ev).sev == SEV_ORTA);
        ev.pid = 23;
        ev.exe = L"C:\\U\\x\\other.exe"; /* the stealer's YÜKSEK above is suppressed */
        ev.access = PROCESS_DUP_HANDLE | PROCESS_VM_WRITE;
        CHECK(detect_event(&ev).sev == SEV_YUKSEK);
        if (chrome)
            chrome->descendant_dup_ok = FALSE;
    }
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, PROCESS_VM_READ, NULL) == SEV_YUKSEK);
    /* Forking the target (it becomes the parent of a copy) gives its memory: injection class. */
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, PROCESS_CREATE_PROCESS, NULL) == SEV_YUKSEK);
    C_ASSERT(DETECT_WATCHED_ACCESS & PROCESS_CREATE_PROCESS);
    /* Generic and MAXIMUM_ALLOWED requests are granted the specific rights. */
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, MAXIMUM_ALLOWED, NULL) == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, GENERIC_ALL, NULL) == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, GENERIC_WRITE, NULL) == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, GENERIC_READ, NULL) == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, PROCESS_QUERY_LIMITED_INFORMATION, NULL) ==
          SEV_NONE);
    /* Another protected app (signed, own install dir) reading memory stays quiet... */
    rules_add(L"discord", L"C:\\U\\discord", NULL, L"C:\\U\\Local\\Discord");
    CHECK(send_proc(EV_PROC_OPEN, 30, L"C:\\U\\Local\\Discord\\Discord.exe", CHROME,
                    PROCESS_VM_READ, NULL) == SEV_NONE);
    /* ...but injection from it is still high. */
    CHECK(send_proc(EV_PROC_OPEN, 30, L"C:\\U\\Local\\Discord\\Discord.exe", CHROME,
                    PROCESS_VM_WRITE, NULL) == SEV_YUKSEK);
    /* ...and generic or MAXIMUM_ALLOWED requests from it, which may get write rights, are told. */
    CHECK(send_proc(EV_PROC_OPEN, 30, L"C:\\U\\Local\\Discord\\Discord.exe", CHROME,
                    MAXIMUM_ALLOWED, NULL) == SEV_ORTA);
    CHECK(send_proc(EV_PROC_OPEN, 31, L"C:\\U\\Local\\Discord\\Update.exe", CHROME, /* not suppressed */
                    GENERIC_ALL | PROCESS_VM_READ, NULL) == SEV_ORTA);
    CHECK(send_proc(EV_PROC_OPEN, 32, L"C:\\U\\Local\\Discord\\Discord.exe", CHROME,
                    PROCESS_QUERY_LIMITED_INFORMATION, NULL) == SEV_NONE);
    setup();
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, CHROME, PROCESS_QUERY_LIMITED_INFORMATION, NULL) ==
          SEV_NONE);
    /* Target is not a protected process. */
    CHECK(send_proc(EV_PROC_OPEN, 20, STEALER, L"C:\\Windows\\notepad.exe", PROCESS_VM_WRITE,
                    NULL) == SEV_NONE);
}

static void test_debug_port_start(void)
{
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe --remote-debugging-port=9222 --headless") == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0, L"chrome.exe --remote-debugging-pipe") ==
          SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0, L"chrome.exe --type=renderer") ==
          SEV_NONE);
    /* Children started by the browser inherit the flag. */
    CHECK(send_proc(EV_PROC_START, 10, CHROME, CHROME, 0,
                    L"chrome.exe --type=renderer --remote-debugging-port=9222") == SEV_NONE);
    /* A browser relaunching itself (e.g. elevated -> unelevated) keeps the flag: alert. */
    setup();
    CHECK(send_proc(EV_PROC_START, 10, CHROME, CHROME, 0,
                    L"chrome.exe --remote-debugging-port=9222") == SEV_YUKSEK);
    /* Any case or prefix Chromium accepts. */
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe --REMOTE-DEBUGGING-PORT=9222") == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe /remote-debugging-port=9222") == SEV_YUKSEK);
    /* "--type=" only exempts children the browser started, not one hidden in a URL. */
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe --remote-debugging-port=9222 about:blank#--type=") == SEV_YUKSEK);
    /* The same text inside a URL is no switch. */
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe \"https://x.test/?q=--remote-debugging-port\"") == SEV_NONE);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe -remote-debugging-pipe") == SEV_YUKSEK);
    /* Quotes inside a switch are dropped when the browser splits its command line. */
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe --\"remote-debugging-port=9222\"") == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe --remote-\"debugging\"-port=9222") == SEV_YUKSEK);
    /* Chromium trims white space around an argument. */
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe \" --remote-debugging-port=9222\"") == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe \"\t--remote-debugging-port=9222\"") == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe \"\x00A0--remote-debugging-port=9222\"") == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0,
                    L"chrome.exe \"\x3000--remote-debugging-pipe\"") == SEV_YUKSEK);
    /* Firefox's debugger server and Marionette, in both spellings. */
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0, L"firefox.exe -start-debugger-server 6000") ==
          SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0, L"firefox.exe --start-debugger-server=6000") ==
          SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0, L"firefox.exe -marionette") == SEV_YUKSEK);
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0, L"firefox.exe --marionette") == SEV_YUKSEK);
    /* A command line that could not be read may hide a port: told, not passed. */
    setup();
    CHECK(send_proc(EV_PROC_START, 20, STEALER, CHROME, 0, NULL) == SEV_ORTA);
    CHECK(send_proc(EV_PROC_START, 20, STEALER, L"C:\\tools\\other.exe", 0, NULL) == SEV_NONE);
    /* A bundled Chromium outside the rule's install path is not covered. */
    CHECK(send_proc(EV_PROC_START, 20, STEALER, L"C:\\tools\\chromium\\chrome.exe", 0,
                    L"chrome.exe --remote-debugging-port=9222") == SEV_NONE);
}

static BOOL g_sig_ok;
static const wchar_t *g_sig_dn;
static BOOL sig_stub(DWORD pid, const wchar_t *exe, BOOL any_folder, const wchar_t **dn)
{
    (void)pid;
    (void)exe;
    *dn = any_folder ? g_sig_dn : NULL; /* admin-only folder */
    return g_sig_ok;
}

/* Office Click-to-Run reading a Brave profile file: ORTA, only for that exact path with a
   Microsoft signer. */
static void test_orta_reader(void)
{
    static const wchar_t C2R[] =
        L"C:\\PF\\Common Files\\microsoft shared\\ClickToRun\\OfficeC2RClient.exe";
    static const wchar_t MS_DN[] = L"C=US, S=Washington, L=Redmond, O=Microsoft Corporation, "
                                   L"CN=Microsoft Corporation";
    static const wchar_t ELSEWHERE[] = L"C:\\Users\\a\\Downloads\\OfficeC2RClient.exe";
    rules_set_signature_check(sig_stub);
    g_sig_ok = TRUE;
    g_sig_dn = MS_DN;
    setup();
    rules_add_pinned(C2R, L"CN=Microsoft Corporation, O=Microsoft Corporation", TRUE);
    CHECK(send(EV_CREATE, 30, C2R, 0x61, COOKIES, 1000) == SEV_ORTA); /* still not allowed */
    CHECK(send(EV_CREATE, 10, CHROME, 0x62, COOKIES, 1000) == SEV_NONE);
    CHECK(send(EV_READ, 30, C2R, 0x62, NULL, 1001) == SEV_NONE); /* ORTA, as the open above */
    setup();
    rules_add_pinned(C2R, L"CN=Microsoft Corporation, O=Microsoft Corporation", TRUE);
    CHECK(send(EV_CREATE, 10, CHROME, 0x63, COOKIES, 1000) == SEV_NONE);
    CHECK(send(EV_READ, 30, C2R, 0x63, NULL, 1001) == SEV_ORTA);
    CHECK(send(EV_READ, 31, ELSEWHERE, 0x63, NULL, 1002) == SEV_YUKSEK);
    setup();
    rules_add_pinned(C2R, L"CN=Microsoft Corporation, O=Microsoft Corporation", TRUE);
    g_sig_dn = L"C=US, O=Evil LLC, CN=Microsoft Corporation";
    CHECK(send(EV_CREATE, 10, CHROME, 0x64, COOKIES, 1000) == SEV_NONE);
    CHECK(send(EV_READ, 30, C2R, 0x64, NULL, 1001) == SEV_YUKSEK);
    setup();
    rules_add_pinned(C2R, L"CN=Microsoft Corporation, O=Microsoft Corporation", TRUE);
    g_sig_dn = MS_DN;
    g_sig_ok = FALSE; /* unsigned (Chrome too, so it alerts on open: not under test) */
    send(EV_CREATE, 10, CHROME, 0x65, COOKIES, 1000);
    CHECK(send(EV_READ, 30, C2R, 0x65, NULL, 1001) == SEV_YUKSEK);
    rules_set_signature_check(NULL);
    g_sig_ok = FALSE;
    g_sig_dn = NULL;
}

static void test_shadow_and_raw(void)
{
    setup();
    /* Even the browser itself has no reason to read through a shadow copy. */
    CHECK(send_proc(EV_SHADOW_OPEN, 10, CHROME,
                    L"\\U\\Chrome\\User Data\\Default\\Network\\Cookies", 0, NULL) == SEV_YUKSEK);
    CHECK(send_proc(EV_SHADOW_OPEN, 20, STEALER, L"\\U\\Opera Stable\\Login Data", 0, NULL) ==
          SEV_YUKSEK);
    CHECK(send_proc(EV_SHADOW_OPEN, 20, STEALER, L"\\U\\Chrome\\User Data\\Default\\History", 0,
                    NULL) == SEV_NONE);
    CHECK(send_proc(EV_RAW_OPEN, 20, STEALER, L"\\Device\\HarddiskVolume3", 0, NULL) == SEV_ORTA);
    CHECK(send_proc(EV_RAW_OPEN, 4, NULL, L"\\Device\\HarddiskVolume3", 0, NULL) == SEV_NONE);
}

int main(void)
{
    lang_set(LANG_TR);
    test_link_and_move();
    test_process_access();
    test_debug_port_start();
    test_shadow_and_raw();
    test_orta_reader();
    test_allowed_silent();
    test_open_then_read();
    test_duplicated_handle_read();
    test_close_forgets();
    test_reuse_by_other_create();
    test_suppression();
    test_decoy_open_is_high();
    test_detect_english_action();
    test_never_allowed_action();
    test_directory_ignored();
    test_folder_like_read();
    test_aging();
    test_table_full_counts();
    test_console_host();
    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_detect: all passed\n");
    return 0;
}
