#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include <aclapi.h>
#include <sddl.h>

#include "../src/dllcheck.h"
#include "../src/paths.h"
#include "../src/trustroot.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

#define ABC_SHA256 L"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

static wchar_t g_tmp[MAX_PATH], g_sys[MAX_PATH];

/* New temp file holding data (GetTempFileNameW creates it empty). */
static BOOL temp_file(wchar_t *out, const char *data)
{
    HANDLE h;
    DWORD n = 0;
    BOOL ok;
    if (!GetTempFileNameW(g_tmp, L"twd", 0, out))
        return FALSE;
    h = CreateFileW(out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;
    ok = WriteFile(h, data, (DWORD)strlen(data), &n, NULL) && n == strlen(data);
    CloseHandle(h);
    return ok;
}

/* New empty temp folder. */
static BOOL temp_dir(wchar_t *out)
{
    if (!GetTempFileNameW(g_tmp, L"twd", 0, out) || !DeleteFileW(out))
        return FALSE;
    return CreateDirectoryW(out, NULL);
}

static void test_sha256_abc(void)
{
    wchar_t f[MAX_PATH], hex[65];
    CHECK(temp_file(f, "abc"));
    CHECK(dllcheck_sha256(f, NULL, hex, ARRAYSIZE(hex)));
    CHECK(wcscmp(hex, ABC_SHA256) == 0);
    CHECK(!dllcheck_sha256(f, NULL, hex, 64)); /* no room for the terminator */
    DeleteFileW(f);
}

/* The owner can rewrite a file in place and put back size and all four timestamps; the
   cache must still notice (USN changes on every write). */
static void test_cache_follows_content(void)
{
    wchar_t f[MAX_PATH], g[MAX_PATH], h1[65], h2[65], h3[65];
    FILE_BASIC_INFO bi;
    HANDLE h;
    DWORD n = 0;

    CHECK(temp_file(f, "abc"));
    CHECK(dllcheck_sha256(f, NULL, h1, ARRAYSIZE(h1)));
    h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof(bi)));
    CHECK(WriteFile(h, "abd", 3, &n, NULL) && n == 3);
    CHECK(SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof(bi)));
    CloseHandle(h);

    CHECK(dllcheck_sha256(f, NULL, h2, ARRAYSIZE(h2)));
    CHECK(temp_file(g, "abd"));
    CHECK(dllcheck_sha256(g, NULL, h3, ARRAYSIZE(h3)));
    CHECK(wcscmp(h1, h2) != 0);
    CHECK(wcscmp(h2, h3) == 0);
    DeleteFileW(f);
    DeleteFileW(g);
}

/* SizeOfImage from the PE header of a module mapped in this process. */
static ULONG64 image_size(HMODULE m)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)m;
    return ((const IMAGE_NT_HEADERS *)((const BYTE *)m + dos->e_lfanew))->OptionalHeader.SizeOfImage;
}

/* A loaded DLL cannot be deleted but can be renamed: the mapped path follows the rename. */
static void test_mapped_path_follows_rename(void)
{
    wchar_t dir[MAX_PATH], src[MAX_PATH], a[MAX_PATH], b[MAX_PATH], got[MAX_PATH];
    HMODULE m;

    CHECK(temp_dir(dir));
    CHECK(paths_format(src, MAX_PATH, L"%ls\\version.dll", g_sys));
    CHECK(paths_format(a, MAX_PATH, L"%ls\\tw_a.dll", dir));
    CHECK(paths_format(b, MAX_PATH, L"%ls\\tw_b.dll", dir));
    CHECK(CopyFileW(src, a, TRUE));
    m = LoadLibraryW(a);
    CHECK(m != NULL);
    CHECK(MoveFileW(a, b));
    CHECK(dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)m, image_size(m),
                               got, ARRAYSIZE(got)) == DLLGUARD_MAP_OK);
    CHECK(paths_equal(got, b));
    CHECK(dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)m, 0, got,
                               ARRAYSIZE(got)) == DLLGUARD_MAP_OK); /* size unknown */
    CHECK(dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)m, image_size(m),
                               got, 4) == DLLGUARD_MAP_FAIL);
    if (m)
        FreeLibrary(m);
    DeleteFileW(a);
    DeleteFileW(b);
    RemoveDirectoryW(dir);
}

/* Now, as FILETIME 100 ns units (the load time a test passes to hold). */
static ULONG64 now_ft(void)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return ((ULONG64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

/* Past the USN slack, so a file written before it is provably older. */
#define AFTER_SLACK_MS 100

/* A loaded copy of a system DLL at dir\name (dir: a new temp folder unless it already
   holds a path). *loaded: the time just after the load. */
static HMODULE load_copy(wchar_t *dir, const wchar_t *name, wchar_t *a, ULONG64 *loaded)
{
    wchar_t src[MAX_PATH];
    HMODULE m;
    if ((!dir[0] && !temp_dir(dir)) || !paths_format(src, MAX_PATH, L"%ls\\version.dll", g_sys) ||
        !paths_format(a, MAX_PATH, L"%ls\\%ls", dir, name) || !CopyFileW(src, a, TRUE))
        return NULL;
    Sleep(AFTER_SLACK_MS);
    m = LoadLibraryExW(a, NULL, 0);
    *loaded = now_ft();
    return m;
}

static int hold_module(HMODULE m, const wchar_t *path, ULONG64 loaded, HANDLE *file)
{
    *file = (HANDLE)1;
    return m ? dllcheck_hold(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)m, image_size(m), path,
                             loaded, file)
             : -1;
}

/* While held, the mapped file cannot be renamed away (nor deleted or written), and its
   signer and hash come from that handle. */
static void test_hold_blocks_rename(void)
{
    wchar_t dir[MAX_PATH] = L"", a[MAX_PATH], b[MAX_PATH], h1[65], h2[65], s[DLLGUARD_SIGNER_CCH];
    ULONG64 loaded;
    HMODULE m = load_copy(dir, L"tw_a.dll", a, &loaded);
    HANDLE file;
    BOOL sg = FALSE, ms = FALSE;

    CHECK(m != NULL);
    CHECK(paths_format(b, MAX_PATH, L"%ls\\tw_b.dll", dir));
    CHECK(hold_module(m, a, loaded, &file) == DLLGUARD_MAP_OK);
    CHECK(file != NULL);
    CHECK(!MoveFileW(a, b));
    CHECK(!DeleteFileW(a));
    CHECK(file && dllcheck_sha256(a, file, h1, ARRAYSIZE(h1)));
    CHECK(file && dllcheck_signer(a, file, &sg, &ms, s, ARRAYSIZE(s)) && sg && ms);
    CHECK(dllcheck_sha256(a, NULL, h2, ARRAYSIZE(h2)) && wcscmp(h1, h2) == 0);
    if (file)
        CloseHandle(file);
    CHECK(MoveFileW(a, b)); /* the held handle was what blocked it */
    if (m)
        FreeLibrary(m);
    DeleteFileW(a);
    DeleteFileW(b);
    RemoveDirectoryW(dir);
}

/* The race: the loaded DLL is renamed away and another file put at its path between
   mapped_path and the open. hold must see that the mapping now names another file; the
   renamed original was changed (renamed) after the load, so it does not pass either. */
static void test_hold_remap_mismatch_fails(void)
{
    wchar_t dir[MAX_PATH] = L"", a[MAX_PATH], b[MAX_PATH], got[MAX_PATH];
    ULONG64 loaded;
    HMODULE m = load_copy(dir, L"tw_a.dll", a, &loaded);
    HANDLE h, file;
    DWORD n = 0;

    CHECK(m != NULL);
    CHECK(paths_format(b, MAX_PATH, L"%ls\\tw_b.dll", dir));
    CHECK(MoveFileW(a, b));
    h = CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(WriteFile(h, "abc", 3, &n, NULL) && n == 3);
        CloseHandle(h);
    }
    CHECK(hold_module(m, a, loaded, &file) == DLLGUARD_MAP_FAIL);
    CHECK(file == NULL);
    CHECK(m && dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)m, image_size(m),
                                    got, ARRAYSIZE(got)) == DLLGUARD_MAP_OK &&
          paths_equal(got, b));
    CHECK(hold_module(m, got, loaded, &file) == DLLGUARD_MAP_FAIL);
    CHECK(file == NULL);
    if (m)
        FreeLibrary(m);
    DeleteFileW(a);
    DeleteFileW(b);
    RemoveDirectoryW(dir);
}

/* Someone already holds the file with rename (DELETE) access: hold cannot keep it still,
   so after a few tries it fails (the load then alerts as unverified). */
static void test_hold_sharing_violation_fails(void)
{
    wchar_t dir[MAX_PATH] = L"", a[MAX_PATH];
    ULONG64 loaded;
    HMODULE m = load_copy(dir, L"tw_a.dll", a, &loaded);
    HANDLE other, file;

    CHECK(m != NULL);
    other = CreateFileW(a, DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0,
                        NULL);
    CHECK(other != INVALID_HANDLE_VALUE);
    CHECK(hold_module(m, a, loaded, &file) == DLLGUARD_MAP_FAIL);
    CHECK(file == NULL);
    if (other != INVALID_HANDLE_VALUE)
        CloseHandle(other);
    if (m)
        FreeLibrary(m);
    DeleteFileW(a);
    RemoveDirectoryW(dir);
}

/* Reviewer repro: a hard link keeps the loaded file alive, so its name can be deleted and
   refilled while GetMappedFileNameW still reports that name. Same name, other file. */
static void test_hold_hardlink_refill_fails(void)
{
    wchar_t dir[MAX_PATH] = L"", a[MAX_PATH], b[MAX_PATH], got[MAX_PATH];
    ULONG64 loaded;
    HMODULE m = load_copy(dir, L"h.dll", a, &loaded);
    HANDLE h, file;
    DWORD n = 0;

    CHECK(m != NULL);
    CHECK(paths_format(b, MAX_PATH, L"%ls\\h2.dll", dir));
    CHECK(CreateHardLinkW(b, a, NULL));
    CHECK(DeleteFileW(a));
    h = CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(WriteFile(h, "abc", 3, &n, NULL) && n == 3);
        CloseHandle(h);
    }
    CHECK(m && dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)m, image_size(m),
                                    got, ARRAYSIZE(got)) == DLLGUARD_MAP_OK);
    CHECK(paths_equal(got, a)); /* the name the attack relies on */
    CHECK(hold_module(m, got, loaded, &file) == DLLGUARD_MAP_FAIL);
    CHECK(file == NULL);
    if (m)
        FreeLibrary(m);
    DeleteFileW(a);
    DeleteFileW(b);
    RemoveDirectoryW(dir);
}

/* Reviewer repro: in a case-sensitive folder x.dll and X.dll are two files. The loaded
   x.dll is renamed to X.dll and another file put at x.dll. */
static void test_hold_case_rename_fails(void)
{
    wchar_t dir[MAX_PATH] = L"", a[MAX_PATH], A[MAX_PATH], got[MAX_PATH];
    FILE_CASE_SENSITIVE_INFO cs = { FILE_CS_FLAG_CASE_SENSITIVE_DIR };
    ULONG64 loaded;
    HMODULE m;
    HANDLE d, h, file;
    DWORD n = 0;
    BOOL ok;

    CHECK(temp_dir(dir));
    d = CreateFileW(dir, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    ok = d != INVALID_HANDLE_VALUE &&
         SetFileInformationByHandle(d, FileCaseSensitiveInfo, &cs, sizeof(cs));
    if (d != INVALID_HANDLE_VALUE)
        CloseHandle(d);
    if (!ok) {
        printf("test_dllcheck: case-sensitive folder unavailable (%lu), case rename test "
               "skipped\n", GetLastError());
        RemoveDirectoryW(dir);
        return;
    }
    m = load_copy(dir, L"x.dll", a, &loaded);
    CHECK(m != NULL);
    CHECK(paths_format(A, MAX_PATH, L"%ls\\X.dll", dir));
    CHECK(m && dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)m, image_size(m),
                                    got, ARRAYSIZE(got)) == DLLGUARD_MAP_OK);
    CHECK(MoveFileW(a, A));
    h = CreateFileW(a, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(WriteFile(h, "abc", 3, &n, NULL) && n == 3);
        CloseHandle(h);
    }
    CHECK(hold_module(m, got, loaded, &file) == DLLGUARD_MAP_FAIL);
    CHECK(file == NULL);
    if (m)
        FreeLibrary(m);
    DeleteFileW(a);
    DeleteFileW(A);
    RemoveDirectoryW(dir);
}

/* No base (process gone): only the path is held, and only a file older than the load
   passes. */
static void test_hold_path_needs_old_file(void)
{
    wchar_t f[MAX_PATH];
    ULONG64 before = now_ft(), loaded;
    HANDLE file = NULL;

    CHECK(temp_file(f, "abc"));
    CHECK(dllcheck_hold(GetCurrentProcessId(), 0, 0, f, before, &file) == DLLGUARD_MAP_FAIL);
    CHECK(file == NULL);
    CHECK(dllcheck_hold(GetCurrentProcessId(), 0, 0, f, 0, &file) == DLLGUARD_MAP_FAIL);
    Sleep(AFTER_SLACK_MS);
    loaded = now_ft();
    CHECK(dllcheck_hold(GetCurrentProcessId(), 0, 0, f, loaded, &file) == DLLGUARD_MAP_OK);
    CHECK(file != NULL);
    if (file)
        CloseHandle(file);
    DeleteFileW(f);
}

/* A system DLL loaded long ago and untouched since passes, read and dated without admin. */
static void test_hold_system_dll(void)
{
    wchar_t got[MAX_PATH];
    HMODULE m = GetModuleHandleW(L"kernel32.dll");
    HANDLE file = NULL;
    CHECK(m && dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)m, image_size(m),
                                    got, ARRAYSIZE(got)) == DLLGUARD_MAP_OK);
    CHECK(hold_module(m, got, now_ft(), &file) == DLLGUARD_MAP_OK);
    if (file && file != (HANDLE)1)
        CloseHandle(file);
}

/* Signer and hash read the handle given, not whatever the path names now. */
static void test_reads_come_from_handle(void)
{
    wchar_t f[MAX_PATH], g[MAX_PATH], h1[65], h2[65];
    HANDLE file, h;
    DWORD n = 0;

    CHECK(temp_file(f, "abc"));
    CHECK(paths_format(g, MAX_PATH, L"%ls.moved", f));
    file = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                       OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(MoveFileW(f, g));
    h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE) {
        CHECK(WriteFile(h, "abd", 3, &n, NULL) && n == 3);
        CloseHandle(h);
    }
    CHECK(file != INVALID_HANDLE_VALUE && dllcheck_sha256(f, file, h1, ARRAYSIZE(h1)));
    CHECK(wcscmp(h1, ABC_SHA256) == 0);
    CHECK(dllcheck_sha256(f, NULL, h2, ARRAYSIZE(h2)) && wcscmp(h2, ABC_SHA256) != 0);
    if (file != INVALID_HANDLE_VALUE)
        CloseHandle(file);
    DeleteFileW(f);
    DeleteFileW(g);
}

static void test_mapped_path_dead_process_gone(void)
{
    wchar_t got[MAX_PATH];
    CHECK(dllcheck_mapped_path(0xFFFFFFF0, 0x10000, 0, got, ARRAYSIZE(got)) ==
          DLLGUARD_MAP_GONE);
}

/* Live process, nothing mapped from a file at base: never GONE (that would fall back to
   the event path, which a rename can point at an approved file). */
static void test_mapped_path_bad_base_fail(void)
{
    wchar_t got[MAX_PATH];
    int stack_var = 0;
    CHECK(dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)&stack_var, 0, got,
                               ARRAYSIZE(got)) == DLLGUARD_MAP_FAIL);
}

/* A DLL can unload itself and map another image at its old base: an image of another
   size there is not the one the event reported. */
static void test_mapped_path_size_mismatch_fail(void)
{
    wchar_t got[MAX_PATH];
    HMODULE m = GetModuleHandleW(NULL);
    ULONG64 base = (ULONG64)(ULONG_PTR)m, size = image_size(m);
    CHECK(dllcheck_mapped_path(GetCurrentProcessId(), base, size, got, ARRAYSIZE(got)) ==
          DLLGUARD_MAP_OK);
    CHECK(dllcheck_mapped_path(GetCurrentProcessId(), base, size + 0x1000, got,
                               ARRAYSIZE(got)) == DLLGUARD_MAP_FAIL);
}

/* A plain data view of a file is not a loaded image, whatever file it names. */
static void test_mapped_path_data_view_fail(void)
{
    wchar_t f[MAX_PATH], got[MAX_PATH];
    HANDLE h, map = NULL;
    void *view = NULL;

    CHECK(temp_file(f, "not an image"));
    h = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE)
        map = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL);
    CHECK(map != NULL);
    if (map)
        view = MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
    CHECK(view != NULL);
    if (view) {
        CHECK(dllcheck_mapped_path(GetCurrentProcessId(), (ULONG64)(ULONG_PTR)view, 0, got,
                                   ARRAYSIZE(got)) == DLLGUARD_MAP_FAIL);
        UnmapViewOfFile(view);
    }
    if (map)
        CloseHandle(map);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    DeleteFileW(f);
}

static void test_missing_file_fails(void)
{
    const wchar_t *p = L"C:\\tw_no_such_dir\\x.dll";
    wchar_t s[DLLGUARD_SIGNER_CCH], hex[65];
    BOOL w, sg, ms;
    CHECK(!dllcheck_writable(p, &w));
    CHECK(!dllcheck_signer(p, NULL, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(!dllcheck_sha256(p, NULL, hex, ARRAYSIZE(hex)));
}

static void test_temp_is_writable(void)
{
    wchar_t f[MAX_PATH];
    BOOL w = FALSE;
    CHECK(temp_file(f, "x"));
    CHECK(dllcheck_writable(f, &w));
    CHECK(w);
    DeleteFileW(f);
}

static void test_system32_not_writable(void)
{
    wchar_t f[MAX_PATH];
    BOOL w = TRUE;
    CHECK(paths_format(f, MAX_PATH, L"%ls\\kernel32.dll", g_sys));
    CHECK(dllcheck_writable(f, &w));
    CHECK(!w);
}

static void test_kernel32_microsoft(void)
{
    wchar_t f[MAX_PATH], s[DLLGUARD_SIGNER_CCH];
    BOOL sg = FALSE, ms = FALSE;
    CHECK(paths_format(f, MAX_PATH, L"%ls\\kernel32.dll", g_sys));
    CHECK(dllcheck_signer(f, NULL, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(sg && ms);
    CHECK(wcsstr(s, L"Microsoft") != NULL);
}

/* Edge chains to "Microsoft Root Certificate Authority 2011", an application root that the
   default MICROSOFT_ROOT policy rejects. No file chaining to the 2020 Identity Verification
   root (Trusted Signing) was found on the dev machine, so the "still rejected" side has no
   test: the code passes only the application-root flag. */
static void test_microsoft_application_root(void)
{
    wchar_t s[DLLGUARD_SIGNER_CCH];
    BOOL sg = FALSE, ms = FALSE;
    const wchar_t *f = L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
    if (GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES) {
        printf("test_dllcheck: Edge not installed, application root test skipped\n");
        return;
    }
    CHECK(dllcheck_signer(f, NULL, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(sg && ms);
}

/* A third-party chain (Valve, DigiCert root in LocalMachine ROOT) keeps its signer after the
   machine-root rule. Read in place, never copied. */
static void test_third_party_signer(void)
{
    wchar_t s[DLLGUARD_SIGNER_CCH];
    BOOL sg = FALSE, ms = TRUE;
    const wchar_t *f = L"C:\\Program Files (x86)\\Steam\\steam.exe";
    if (GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES) {
        printf("test_dllcheck: Steam not installed, third-party signer test skipped\n");
        return;
    }
    CHECK(dllcheck_signer(f, NULL, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(sg && !ms);
    CHECK(wcsstr(s, L"Valve") != NULL);
}

/* notepad.exe carries no embedded signature (see test_proc.c): catalog only. */
static void test_notepad_catalog(void)
{
    wchar_t f[MAX_PATH], s[DLLGUARD_SIGNER_CCH];
    BOOL sg = FALSE, ms = FALSE;
    CHECK(paths_format(f, MAX_PATH, L"%ls\\notepad.exe", g_sys));
    CHECK(dllcheck_signer(f, NULL, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(sg);
}

static void test_temp_unsigned(void)
{
    wchar_t f[MAX_PATH], s[DLLGUARD_SIGNER_CCH] = L"x";
    BOOL sg = TRUE, ms = TRUE;
    CHECK(temp_file(f, "MZ not really"));
    CHECK(dllcheck_signer(f, NULL, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(!sg && !ms);
    CHECK(s[0] == 0);
    DeleteFileW(f);
}

/* Built in memory (.NET CertificateRequest, never imported anywhere): a self-signed
   "TokenWatch Test Root" and a code-signing leaf "CN=Valve Corp." it issued. */
static const BYTE TEST_ROOT[] = {
    0x30, 0x82, 0x01, 0x57, 0x30, 0x81, 0xff, 0xa0, 0x03, 0x02, 0x01, 0x02,
    0x02, 0x08, 0x75, 0x5b, 0xe5, 0x66, 0xc1, 0xc0, 0x1b, 0x8e, 0x30, 0x0a,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1f,
    0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x14, 0x54,
    0x6f, 0x6b, 0x65, 0x6e, 0x57, 0x61, 0x74, 0x63, 0x68, 0x20, 0x54, 0x65,
    0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x30, 0x20, 0x17, 0x0d, 0x32,
    0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
    0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x13, 0x14, 0x54, 0x6f, 0x6b, 0x65, 0x6e, 0x57,
    0x61, 0x74, 0x63, 0x68, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f,
    0x6f, 0x74, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
    0x07, 0x03, 0x42, 0x00, 0x04, 0x6f, 0x7b, 0xaf, 0x41, 0xa0, 0x2e, 0xf5,
    0x52, 0x83, 0xf4, 0x9b, 0x0c, 0xb1, 0xe0, 0x01, 0x9a, 0xc6, 0xe0, 0x7b,
    0x76, 0xc3, 0x68, 0x38, 0xcb, 0x2b, 0x0f, 0xfd, 0x95, 0x83, 0xee, 0x57,
    0x64, 0x8a, 0xa3, 0xa9, 0x8b, 0x53, 0xdd, 0x97, 0xdd, 0x17, 0xa7, 0xf3,
    0x27, 0xe7, 0x5a, 0x75, 0xa9, 0xb5, 0xaa, 0xf3, 0x40, 0x77, 0x62, 0xc9,
    0x72, 0x25, 0x43, 0x67, 0xa3, 0x1d, 0x26, 0xd4, 0x74, 0xa3, 0x23, 0x30,
    0x21, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04,
    0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d,
    0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47,
    0x00, 0x30, 0x44, 0x02, 0x20, 0x15, 0x95, 0x31, 0xfa, 0xdd, 0x40, 0xc7,
    0xb1, 0xc2, 0x91, 0x91, 0x22, 0x23, 0xfd, 0x7c, 0xb2, 0x28, 0xd3, 0x99,
    0x21, 0xe4, 0x7d, 0xf5, 0x3f, 0x96, 0x20, 0xf0, 0x91, 0x22, 0xbf, 0xe3,
    0x49, 0x02, 0x20, 0x3c, 0xc1, 0x1e, 0xc2, 0xce, 0x25, 0x85, 0x4d, 0x04,
    0xe3, 0x2a, 0x14, 0x64, 0x7a, 0x86, 0x7f, 0x39, 0xf0, 0xa2, 0xd2, 0xf5,
    0x2b, 0x84, 0x10, 0x76, 0x43, 0xad, 0x31, 0x0c, 0xba, 0x97, 0xe4,
};
static const BYTE TEST_LEAF[] = {
    0x30, 0x82, 0x01, 0x44, 0x30, 0x81, 0xea, 0xa0, 0x03, 0x02, 0x01, 0x02,
    0x02, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x30, 0x0a,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1f,
    0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x14, 0x54,
    0x6f, 0x6b, 0x65, 0x6e, 0x57, 0x61, 0x74, 0x63, 0x68, 0x20, 0x54, 0x65,
    0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x30, 0x20, 0x17, 0x0d, 0x32,
    0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a,
    0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x16, 0x31, 0x14, 0x30, 0x12, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x13, 0x0b, 0x56, 0x61, 0x6c, 0x76, 0x65, 0x20,
    0x43, 0x6f, 0x72, 0x70, 0x2e, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xdc, 0x14, 0x29, 0x9e,
    0x3d, 0x44, 0xee, 0xe2, 0xe7, 0x1a, 0x1b, 0xb3, 0xb7, 0xdc, 0x78, 0xb5,
    0x75, 0x11, 0x7b, 0x4c, 0xda, 0x0d, 0x44, 0x8c, 0xc8, 0x23, 0x4f, 0x2c,
    0x1c, 0x6a, 0x0a, 0xf3, 0x61, 0x79, 0x40, 0x58, 0x84, 0xc2, 0x06, 0x36,
    0x98, 0x0a, 0x0b, 0x42, 0xdf, 0xee, 0xc2, 0xf6, 0x25, 0xfa, 0x14, 0xd2,
    0xb4, 0x7f, 0xbb, 0xe7, 0x08, 0xd6, 0xd7, 0xe7, 0x5e, 0x19, 0x54, 0x11,
    0xa3, 0x17, 0x30, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04,
    0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03,
    0x03, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
    0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0xb2, 0x63, 0xa2,
    0x6e, 0x0c, 0x06, 0x55, 0x0f, 0xe5, 0x8d, 0x53, 0x71, 0x59, 0xa1, 0x8f,
    0x93, 0xe0, 0x82, 0xc8, 0x0e, 0x0d, 0x44, 0x3a, 0x84, 0xd7, 0x1e, 0xfc,
    0xf8, 0xf6, 0xde, 0xa9, 0x13, 0x02, 0x21, 0x00, 0xb4, 0x21, 0x64, 0x29,
    0xd5, 0xb4, 0x42, 0xee, 0x68, 0xa9, 0x79, 0x94, 0x2a, 0x09, 0x3d, 0x64,
    0xf6, 0xfe, 0xe8, 0x61, 0xeb, 0x5b, 0x20, 0x4c, 0xec, 0x68, 0x18, 0xd7,
    0x7d, 0xe2, 0xd4, 0x7d,
};

/* Same-user malware can add its own root to CurrentUser\Root and sign as "Valve". The
   test never touches a real store: a chain engine whose only root store is an in-memory
   one trusts the fake root the way WinVerifyTrust would, and the helper must still refuse. */
static void test_user_root_not_trusted(void)
{
    HCERTSTORE roots = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    HCERTCHAINENGINE engine = NULL;
    PCCERT_CONTEXT leaf = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CERT_CHAIN_ENGINE_CONFIG cfg;
    CERT_CHAIN_PARA para;

    CHECK(roots != NULL);
    CHECK(roots && CertAddEncodedCertificateToStore(roots, X509_ASN_ENCODING, TEST_ROOT,
                                                    sizeof(TEST_ROOT), CERT_STORE_ADD_NEW, NULL));
    leaf = CertCreateCertificateContext(X509_ASN_ENCODING, TEST_LEAF, sizeof(TEST_LEAF));
    CHECK(leaf != NULL);
    ZeroMemory(&cfg, sizeof(cfg));
    cfg.cbSize = sizeof(cfg);
    cfg.hExclusiveRoot = roots;
    CHECK(CertCreateCertificateChainEngine(&cfg, &engine));
    ZeroMemory(&para, sizeof(para));
    para.cbSize = sizeof(para);
    if (engine && leaf)
        CHECK(CertGetCertificateChain(engine, leaf, NULL, roots, &para, 0, NULL, &chain));
    if (chain) {
        CHECK(chain->cChain == 1 && chain->rgpChain[0]->cElement == 2);
        CHECK(!(chain->TrustStatus.dwErrorStatus & CERT_TRUST_IS_UNTRUSTED_ROOT));
        CHECK(!trustroot_machine(chain));
        CertFreeCertificateChain(chain);
    }
    CHECK(!trustroot_machine(NULL));
    if (engine)
        CertFreeCertificateChainEngine(engine);
    if (leaf)
        CertFreeCertificateContext(leaf);
    if (roots)
        CertCloseStore(roots, 0);
}

static BOOL set_dacl(const wchar_t *path, const wchar_t *sddl, SECURITY_INFORMATION extra)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    BOOL present = FALSE, def = FALSE, ok;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL))
        return FALSE;
    ok = GetSecurityDescriptorDacl(sd, &present, &dacl, &def) &&
         SetNamedSecurityInfoW((LPWSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | extra,
                               NULL, NULL, dacl, NULL) == ERROR_SUCCESS;
    LocalFree(sd);
    return ok;
}

/* The DACL gives the user nothing, but the user owns the folder and the file and so can
   rewrite the DACL at will: writable. */
static void test_owner_counts_as_writable(void)
{
    wchar_t dir[MAX_PATH], f[MAX_PATH];
    HANDLE h;
    BOOL w = FALSE;

    CHECK(temp_dir(dir));
    CHECK(paths_format(f, MAX_PATH, L"%ls\\x.dll", dir));
    h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    CHECK(set_dacl(dir, L"D:P(A;OICI;FRFW;;;SY)(A;OICI;FRFW;;;BA)",
                   PROTECTED_DACL_SECURITY_INFORMATION));
    CHECK(dllcheck_writable(f, &w));
    CHECK(w);
    /* Back to an inheriting DACL the owner controls, so the cleanup can delete. */
    CHECK(set_dacl(dir, L"D:(A;OICI;FA;;;OW)", UNPROTECTED_DACL_SECURITY_INFORMATION));
    CHECK(DeleteFileW(f));
    CHECK(RemoveDirectoryW(dir));
}

static void test_os_table(void)
{
    const dllguard_os *os = dllcheck_os();
    CHECK(os->writable == dllcheck_writable && os->signer == dllcheck_signer &&
          os->sha256 == dllcheck_sha256 && os->mapped_path == dllcheck_mapped_path &&
          os->hold == dllcheck_hold && os->release == dllcheck_release);
}

int main(void)
{
    DWORD n = GetTempPathW(MAX_PATH, g_tmp);
    if (!n || n >= MAX_PATH || !GetLongPathNameW(g_tmp, g_tmp, MAX_PATH) ||
        !GetSystemDirectoryW(g_sys, MAX_PATH)) {
        printf("test_dllcheck: no temp or system folder\n");
        return 1;
    }
    paths_init();

    test_sha256_abc();
    test_cache_follows_content();
    test_mapped_path_follows_rename();
    test_hold_blocks_rename();
    test_hold_remap_mismatch_fails();
    test_hold_sharing_violation_fails();
    test_hold_hardlink_refill_fails();
    test_hold_case_rename_fails();
    test_hold_path_needs_old_file();
    test_hold_system_dll();
    test_reads_come_from_handle();
    test_mapped_path_dead_process_gone();
    test_mapped_path_bad_base_fail();
    test_mapped_path_size_mismatch_fail();
    test_mapped_path_data_view_fail();
    test_missing_file_fails();
    test_temp_is_writable();
    test_system32_not_writable();
    test_kernel32_microsoft();
    test_microsoft_application_root();
    test_notepad_catalog();
    test_third_party_signer();
    test_temp_unsigned();
    test_user_root_not_trusted();
    test_owner_counts_as_writable();
    test_os_table();

    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_dllcheck: all passed\n");
    return 0;
}
