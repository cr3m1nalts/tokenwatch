#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include <aclapi.h>
#include <sddl.h>

#include "../src/dllcheck.h"
#include "../src/paths.h"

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
    CHECK(dllcheck_sha256(f, hex, ARRAYSIZE(hex)));
    CHECK(wcscmp(hex, ABC_SHA256) == 0);
    CHECK(!dllcheck_sha256(f, hex, 64)); /* no room for the terminator */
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
    CHECK(dllcheck_sha256(f, h1, ARRAYSIZE(h1)));
    h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    CHECK(GetFileInformationByHandleEx(h, FileBasicInfo, &bi, sizeof(bi)));
    CHECK(WriteFile(h, "abd", 3, &n, NULL) && n == 3);
    CHECK(SetFileInformationByHandle(h, FileBasicInfo, &bi, sizeof(bi)));
    CloseHandle(h);

    CHECK(dllcheck_sha256(f, h2, ARRAYSIZE(h2)));
    CHECK(temp_file(g, "abd"));
    CHECK(dllcheck_sha256(g, h3, ARRAYSIZE(h3)));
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
    CHECK(!dllcheck_signer(p, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(!dllcheck_sha256(p, hex, ARRAYSIZE(hex)));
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
    CHECK(dllcheck_signer(f, &sg, &ms, s, ARRAYSIZE(s)));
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
    CHECK(dllcheck_signer(f, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(sg && ms);
}

/* notepad.exe carries no embedded signature (see test_proc.c): catalog only. */
static void test_notepad_catalog(void)
{
    wchar_t f[MAX_PATH], s[DLLGUARD_SIGNER_CCH];
    BOOL sg = FALSE, ms = FALSE;
    CHECK(paths_format(f, MAX_PATH, L"%ls\\notepad.exe", g_sys));
    CHECK(dllcheck_signer(f, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(sg);
}

static void test_temp_unsigned(void)
{
    wchar_t f[MAX_PATH], s[DLLGUARD_SIGNER_CCH] = L"x";
    BOOL sg = TRUE, ms = TRUE;
    CHECK(temp_file(f, "MZ not really"));
    CHECK(dllcheck_signer(f, &sg, &ms, s, ARRAYSIZE(s)));
    CHECK(!sg && !ms);
    CHECK(s[0] == 0);
    DeleteFileW(f);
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
          os->sha256 == dllcheck_sha256 && os->mapped_path == dllcheck_mapped_path);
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
    test_temp_unsigned();
    test_owner_counts_as_writable();
    test_os_table();

    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_dllcheck: all passed\n");
    return 0;
}
