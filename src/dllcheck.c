#include "dllcheck.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <winioctl.h>
#include <wincrypt.h> /* WIN32_LEAN_AND_MEAN leaves it out; mscat.h needs it first */
#include <wintrust.h>
#include <mscat.h>
#include <psapi.h>
#include <softpub.h>
#include <stdio.h>
#include <wchar.h>
#include <winternl.h>

#include "paths.h"
#include "trustroot.h"

#define HASH_HEX 65
#define CHUNK (64 * 1024)

/* Rights through which a non-admin could replace the file or plant one next to it. */
#define FILE_MASK PATHS_WRITE_MASK
/* The DLL's own folder: FILE_ADD_FILE / FILE_ADD_SUBDIRECTORY are the same bits as
   FILE_WRITE_DATA / FILE_APPEND_DATA. */
#define PARENT_MASK (FILE_MASK | FILE_DELETE_CHILD)
/* Higher folders: only rights that can swap an existing child count. Adding new entries
   cannot replace the path, and C:\ grants Authenticated Users FILE_ADD_SUBDIRECTORY. */
#define ANCESTOR_MASK (PARENT_MASK & ~(FILE_WRITE_DATA | FILE_APPEND_DATA))

typedef struct {
    wchar_t path[MAX_PATH];
    DWORD granted;
} dir_entry;

/* Signature and hash of one file version. Keyed by path + volume + file index + USN: the
   owner can restore size and timestamps after a write, but not the USN. */
typedef struct {
    wchar_t path[MAX_PATH];
    DWORD volume;
    ULONG64 index;
    USN usn;
    BOOL is_signed, microsoft;
    BOOL catalog; /* signed through a system catalog only, no embedded signature */
    wchar_t signer[DLLGUARD_SIGNER_CCH];
    wchar_t hex[HASH_HEX];
} file_entry;

/* The DLL worker and the UI both call in. Heavy work never runs under the lock. */
static SRWLOCK g_lock = SRWLOCK_INIT;
static dir_entry g_dirs[DLLCHECK_CACHE_MAX];
static int g_dir_count, g_dir_next;
static file_entry g_files[DLLCHECK_CACHE_MAX];
static int g_file_count, g_file_next;
/* dllcheck_why: per thread, as both the DLL worker and the UI call in. */
static __declspec(thread) wchar_t g_why[DECISION_WHY_CCH];

/* Folder verdicts are cached for the run: a folder only admins can write keeps its ACL,
   and replacing the folder itself needs rights an ancestor check would flag. */
static BOOL dir_rights(const wchar_t *dir, DWORD *granted)
{
    dir_entry *e;
    BOOL hit;
    int i;

    AcquireSRWLockShared(&g_lock);
    for (i = 0; i < g_dir_count && !paths_equal(g_dirs[i].path, dir); i++)
        ;
    hit = i < g_dir_count; /* decided under the lock: g_dir_count may grow once released */
    if (hit)
        *granted = g_dirs[i].granted;
    ReleaseSRWLockShared(&g_lock);
    if (hit)
        return TRUE;

    if (!paths_untrusted_rights(dir, granted))
        return FALSE;
    AcquireSRWLockExclusive(&g_lock);
    e = &g_dirs[g_dir_count < DLLCHECK_CACHE_MAX ? g_dir_count++ : g_dir_next];
    if (g_dir_count == DLLCHECK_CACHE_MAX)
        g_dir_next = (g_dir_next + 1) % DLLCHECK_CACHE_MAX;
    paths_copy(e->path, MAX_PATH, dir); /* fits: dir is a prefix of a MAX_PATH path */
    e->granted = *granted;
    ReleaseSRWLockExclusive(&g_lock);
    return TRUE;
}

static BOOL writable_walk(const wchar_t *path, BOOL *out, BOOL cached)
{
    wchar_t p[MAX_PATH], *s;
    DWORD granted;
    BOOL parent = TRUE;

    if (!paths_copy(p, MAX_PATH, path) || !paths_untrusted_rights(p, &granted))
        return FALSE;
    *out = (granted & FILE_MASK) != 0;
    /* Every folder up to and including the drive root. */
    while (!*out) {
        s = wcsrchr(p, L'\\');
        if (!s)
            return FALSE; /* not an absolute path */
        if (!s[1])
            break; /* root done */
        if (s == p + 2 && p[1] == L':')
            s[1] = 0;
        else
            *s = 0;
        if (!(cached ? dir_rights(p, &granted) : paths_untrusted_rights(p, &granted)))
            return FALSE;
        *out = (granted & (parent ? PARENT_MASK : ANCESTOR_MASK)) != 0;
        parent = FALSE;
    }
    return TRUE;
}

BOOL dllcheck_writable(const wchar_t *path, BOOL *out)
{
    return writable_walk(path, out, TRUE);
}

BOOL dllcheck_writable_fresh(const wchar_t *path, BOOL *out)
{
    return writable_walk(path, out, FALSE);
}

static BOOL hash_file(HANDLE h, wchar_t *hex)
{
    static const wchar_t digits[] = L"0123456789abcdef";
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hh = NULL;
    LARGE_INTEGER zero = { 0 };
    UCHAR digest[32];
    BYTE *buf;
    DWORD n;
    BOOL ok = FALSE;
    int i;

    buf = HeapAlloc(GetProcessHeap(), 0, CHUNK);
    if (!buf)
        return FALSE;
    if (SetFilePointerEx(h, zero, NULL, FILE_BEGIN) &&
        BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0)) &&
        BCRYPT_SUCCESS(BCryptCreateHash(alg, &hh, NULL, 0, NULL, 0, 0))) {
        while ((ok = ReadFile(h, buf, CHUNK, &n, NULL)) && n)
            if (!BCRYPT_SUCCESS(BCryptHashData(hh, buf, n, 0))) {
                ok = FALSE;
                break;
            }
        ok = ok && BCRYPT_SUCCESS(BCryptFinishHash(hh, digest, sizeof(digest), 0));
    }
    if (hh)
        BCryptDestroyHash(hh);
    if (alg)
        BCryptCloseAlgorithmProvider(alg, 0);
    HeapFree(GetProcessHeap(), 0, buf);
    if (!ok)
        return FALSE;
    for (i = 0; i < 32; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 15];
    }
    hex[64] = 0;
    return TRUE;
}

BOOL dllcheck_trust_passes(LONG status)
{
    switch (status) {
    case ERROR_SUCCESS:
    /* Revocation unknown: no CRL/OCSP answer cached, and the tool never fetches one. Failing
       these would turn every file with an uncached CRL into an alarm. */
    case CERT_E_REVOCATION_FAILURE:
    case CRYPT_E_REVOCATION_OFFLINE:
    case CRYPT_E_NO_REVOCATION_CHECK:
        return TRUE;
    default:
        return FALSE; /* CERT_E_REVOKED, CRYPT_E_REVOKED and every other failure */
    }
}

/* Runs one WinVerifyTrust; on success fills signer and microsoft from its chain. Always
   closes the state. */
static BOOL trust(WINTRUST_DATA *wd, file_entry *e)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    CRYPT_PROVIDER_DATA *pd;
    CRYPT_PROVIDER_SGNR *sg;
    CRYPT_PROVIDER_CERT *leaf;
    CERT_CHAIN_POLICY_PARA para;
    CERT_CHAIN_POLICY_STATUS status;
    BOOL ok;
    LONG st;

    wd->cbStruct = sizeof(*wd);
    wd->dwUIChoice = WTD_UI_NONE;
    wd->fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    wd->dwStateAction = WTD_STATEACTION_VERIFY;
    wd->dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN;
    st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, wd);
    if (st != ERROR_SUCCESS && dllcheck_trust_passes(st)) {
        /* Revocation unknown may be reported instead of another chain error: pass only if
           the check without revocation passes in full. */
        wd->dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, wd);
        wd->hWVTStateData = NULL;
        wd->fdwRevocationChecks = WTD_REVOKE_NONE;
        wd->dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
        wd->dwStateAction = WTD_STATEACTION_VERIFY;
        st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, wd);
    }
    ok = st == ERROR_SUCCESS;
    pd = ok ? WTHelperProvDataFromStateData(wd->hWVTStateData) : NULL;
    sg = pd ? WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0) : NULL;
    ok = sg && trustroot_machine(sg->pChainContext);
    if (ok) {
        leaf = WTHelperGetProvCertFromChain(sg, 0);
        /* A truncated DN could equal another signer's: leave it empty instead. */
        if (leaf && leaf->pCert &&
            CertNameToStrW(X509_ASN_ENCODING, &leaf->pCert->pCertInfo->Subject,
                           CERT_X500_NAME_STR, NULL, 0) <= DLLGUARD_SIGNER_CCH)
            CertNameToStrW(X509_ASN_ENCODING, &leaf->pCert->pCertInfo->Subject,
                           CERT_X500_NAME_STR, e->signer, DLLGUARD_SIGNER_CCH);
        ZeroMemory(&para, sizeof(para));
        para.cbSize = sizeof(para);
        ZeroMemory(&status, sizeof(status));
        status.cbSize = sizeof(status);
        e->microsoft = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                                                        sg->pChainContext, &para, &status) &&
                       status.dwError == 0;
        if (!e->microsoft) {
            /* Microsoft Root 2011 (Edge, Store apps) is an "application root", off by default.
               Only that flag: the 2020 Identity Verification root stays rejected. */
            para.dwFlags = MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG;
            ZeroMemory(&status, sizeof(status));
            status.cbSize = sizeof(status);
            e->microsoft = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                                                            sg->pChainContext, &para, &status) &&
                           status.dwError == 0;
        }
    }
    wd->dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, wd);
    return ok;
}

/* Embedded signature first, then the system catalogs (most of System32 is catalog-only).
   Any failure leaves the file unsigned. */
static void check_signature(HANDLE h, const wchar_t *path, file_entry *e)
{
    static const wchar_t digits[] = L"0123456789ABCDEF";
    GUID driver = DRIVER_ACTION_VERIFY;
    WINTRUST_FILE_INFO fi;
    WINTRUST_CATALOG_INFO ci;
    WINTRUST_DATA wd;
    CATALOG_INFO cat;
    HCATADMIN admin = NULL;
    HCATINFO info = NULL;
    LARGE_INTEGER zero = { 0 };
    BYTE hash[64];
    wchar_t tag[129];
    DWORD cb = sizeof(hash), i;

    ZeroMemory(&fi, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = path;
    fi.hFile = h;
    ZeroMemory(&wd, sizeof(wd));
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    if (SetFilePointerEx(h, zero, NULL, FILE_BEGIN) && trust(&wd, e)) {
        e->is_signed = TRUE;
        return;
    }
    e->signer[0] = 0;
    e->microsoft = FALSE;

    if (!CryptCATAdminAcquireContext2(&admin, &driver, BCRYPT_SHA256_ALGORITHM, NULL, 0))
        return;
    if (SetFilePointerEx(h, zero, NULL, FILE_BEGIN) &&
        CryptCATAdminCalcHashFromFileHandle2(admin, h, &cb, hash, 0) &&
        (info = CryptCATAdminEnumCatalogFromHash(admin, hash, cb, 0, NULL)) != NULL) {
        ZeroMemory(&cat, sizeof(cat));
        cat.cbStruct = sizeof(cat);
        if (CryptCATCatalogInfoFromContext(info, &cat, 0)) {
            for (i = 0; i < cb; i++) {
                tag[i * 2] = digits[hash[i] >> 4];
                tag[i * 2 + 1] = digits[hash[i] & 15];
            }
            tag[cb * 2] = 0;
            ZeroMemory(&ci, sizeof(ci));
            ci.cbStruct = sizeof(ci);
            ci.pcwszCatalogFilePath = cat.wszCatalogFile;
            ci.pcwszMemberTag = tag;
            ci.pcwszMemberFilePath = path;
            ci.hMemberFile = h;
            ci.pbCalculatedFileHash = hash;
            ci.cbCalculatedFileHash = cb;
            ci.hCatAdmin = admin;
            ZeroMemory(&wd, sizeof(wd));
            wd.dwUnionChoice = WTD_CHOICE_CATALOG;
            wd.pCatalog = &ci;
            e->is_signed = e->catalog = trust(&wd, e);
            if (!e->is_signed) {
                e->signer[0] = 0;
                e->microsoft = FALSE;
            }
        }
        CryptCATAdminReleaseCatalogContext(admin, info, 0);
    }
    CryptCATAdminReleaseContext(admin, 0);
}

/* The last USN record of an open file or folder: its USN, its own and its parent's id
   (NTFS's 64-bit ids zero-extended to ReFS's 128). FALSE when the volume keeps no journal.
   USN 0: not changed since the journal was created. */
typedef struct {
    USN usn;
    FILE_ID_128 self, parent;
} usn_rec;

static void id64(FILE_ID_128 *id, DWORDLONG v)
{
    ZeroMemory(id, sizeof(*id));
    memcpy(id->Identifier, &v, sizeof(v));
}

static BOOL usn_of(HANDLE h, usn_rec *u)
{
    union {
        USN_RECORD_COMMON_HEADER head;
        USN_RECORD_V2 v2;
        USN_RECORD_V3 v3;
        BYTE raw[sizeof(USN_RECORD_V3) + MAX_PATH * sizeof(wchar_t)];
    } rec;
    DWORD n = 0;

    if (!DeviceIoControl(h, FSCTL_READ_FILE_USN_DATA, NULL, 0, &rec, sizeof(rec), &n, NULL) ||
        n < sizeof(rec.head))
        return FALSE;
    if (rec.head.MajorVersion == 2 && n >= sizeof(rec.v2)) {
        u->usn = rec.v2.Usn;
        id64(&u->self, rec.v2.FileReferenceNumber);
        id64(&u->parent, rec.v2.ParentFileReferenceNumber);
    } else if (rec.head.MajorVersion == 3 && n >= sizeof(rec.v3)) {
        u->usn = rec.v3.Usn;
        u->self = rec.v3.FileReferenceNumber;
        u->parent = rec.v3.ParentFileReferenceNumber;
    } else {
        return FALSE;
    }
    return TRUE;
}

/* USN of the file's last change, or 0 when the volume keeps no change journal or the file
   has not changed since it began (the file is then never cached). */
static USN file_usn(HANDLE h)
{
    usn_rec u;
    return usn_of(h, &u) ? u.usn : 0;
}

static int file_find(const file_entry *k)
{
    int i;
    for (i = 0; i < g_file_count; i++)
        if (g_files[i].usn == k->usn && g_files[i].index == k->index &&
            g_files[i].volume == k->volume && paths_equal(g_files[i].path, k->path))
            return i;
    return -1;
}

/* Signature, hash and cache key of the open file h (path names it for WinVerifyTrust and
   the cache). */
static BOOL file_key(HANDLE h, const wchar_t *path, file_entry *e)
{
    BY_HANDLE_FILE_INFORMATION bh;

    ZeroMemory(e, sizeof(*e));
    if (!paths_copy(e->path, MAX_PATH, path) || !GetFileInformationByHandle(h, &bh))
        return FALSE;
    e->volume = bh.dwVolumeSerialNumber;
    e->index = ((ULONG64)bh.nFileIndexHigh << 32) | bh.nFileIndexLow;
    e->usn = file_usn(h);
    return TRUE;
}

BOOL dllcheck_is_cached(const wchar_t *path, HANDLE file)
{
    file_entry k;
    int i = -1;
    if (file_key(file, path, &k) && k.usn) {
        AcquireSRWLockShared(&g_lock);
        i = file_find(&k);
        ReleaseSRWLockShared(&g_lock);
    }
    return i >= 0;
}

static BOOL inspect_handle(HANDLE h, const wchar_t *path, file_entry *e)
{
    int i;

    if (!file_key(h, path, e))
        return FALSE;

    if (e->usn) {
        AcquireSRWLockShared(&g_lock);
        i = file_find(e);
        if (i >= 0)
            *e = g_files[i];
        ReleaseSRWLockShared(&g_lock);
        if (i >= 0)
            return TRUE;
    }

    if (!hash_file(h, e->hex))
        return FALSE;
    check_signature(h, path, e);

    if (e->usn) {
        AcquireSRWLockExclusive(&g_lock);
        if (file_find(e) < 0) {
            g_files[g_file_count < DLLCHECK_CACHE_MAX ? g_file_count++ : g_file_next] = *e;
            if (g_file_count == DLLCHECK_CACHE_MAX)
                g_file_next = (g_file_next + 1) % DLLCHECK_CACHE_MAX;
        }
        ReleaseSRWLockExclusive(&g_lock);
    }
    return TRUE;
}

/* file: a handle from dllcheck_hold; NULL opens path for this one call (still one handle
   for signature and hash, so a change in between cannot split them). */
static BOOL inspect(const wchar_t *path, HANDLE file, file_entry *e)
{
    HANDLE h = file;
    BOOL ok;

    if (!h) {
        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                        OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (h == INVALID_HANDLE_VALUE)
            return FALSE;
    }
    ok = inspect_handle(h, path, e);
    if (!file)
        CloseHandle(h);
    return ok;
}

BOOL dllcheck_signer(const wchar_t *path, HANDLE file, BOOL *is_signed, BOOL *microsoft,
                     wchar_t *signer, size_t cch)
{
    file_entry e;
    BOOL writable = TRUE;
    if (!inspect(path, file, &e) || !paths_copy(signer, cch, e.signer))
        return FALSE;
    /* A catalog vouches for content, not place: a copied OS binary (powershell.exe) in a
       folder the user can write runs whatever the user chose. Unreadable ACL: writable. */
    if (e.catalog && (!dllcheck_writable(path, &writable) || writable)) {
        e.is_signed = e.microsoft = FALSE;
        signer[0] = L'\0';
    }
    *is_signed = e.is_signed;
    *microsoft = e.microsoft;
    return TRUE;
}

BOOL dllcheck_sha256(const wchar_t *path, HANDLE file, wchar_t *hex, size_t cch)
{
    file_entry e;
    return inspect(path, file, &e) && paths_copy(hex, cch, e.hex);
}

#define PAGE_ROUND(n) (((ULONG64)(n) + 0xFFF) & ~(ULONG64)0xFFF)

/* TRUE if an image view starts at base (not free, not a plain data view, not the middle of
   something else) and, when size is known, its SizeOfImage matches the event's.
   SizeOfImage sits at the same offset in PE32 and PE32+, so the 32-bit header reads both.
   The view's committed regions cannot be summed instead: they run a page past SizeOfImage
   on current builds. */
static BOOL image_at(HANDLE h, ULONG64 base, ULONG64 size)
{
    MEMORY_BASIC_INFORMATION mbi;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    if (VirtualQueryEx(h, (LPCVOID)(ULONG_PTR)base, &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.Type != MEM_IMAGE || (ULONG64)(ULONG_PTR)mbi.AllocationBase != base)
        return FALSE;
    if (!size)
        return TRUE;
    if (!ReadProcessMemory(h, (LPCVOID)(ULONG_PTR)base, &dos, sizeof(dos), NULL) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        !ReadProcessMemory(h, (LPCVOID)(ULONG_PTR)(base + (ULONG64)dos.e_lfanew), &nt,
                           sizeof(nt), NULL) ||
        nt.Signature != IMAGE_NT_SIGNATURE)
        return FALSE;
    return PAGE_ROUND(nt.OptionalHeader.SizeOfImage) == PAGE_ROUND(size);
}

int dllcheck_mapped_path(DWORD pid, ULONG64 base, ULONG64 size, wchar_t *path, size_t cch)
{
    wchar_t nt[1024];
    MEMORY_BASIC_INFORMATION mbi;
    HANDLE h;
    DWORD n, code, err;
    int r = DLLGUARD_MAP_FAIL;

    g_why[0] = 0;
    /* GONE only when no image is left at base (exited, or the image freed): an image still
       mapped there, even with a damaged header, is FAIL, so code in the process cannot
       choose the event-path check by wiping its own header. */
    h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) {
        err = GetLastError();
        paths_format(g_why, ARRAYSIZE(g_why), L"OpenProcess hata %lu", err);
        return err == ERROR_INVALID_PARAMETER ? DLLGUARD_MAP_GONE : DLLGUARD_MAP_FAIL;
    }
    /* A DLL can unload itself and map another file at its base: only an image starting at
       base, of the size the event reported, is the one loaded.
       shortcut: TimeDateStamp/ImageCheckSum from the event are not compared yet, and
       SizeOfImage comes from the in-process header (writable by code already running
       there), so a same-size image remapped there passes; add in the security sweep. */
    n = image_at(h, base, size)
            ? GetMappedFileNameW(h, (LPVOID)(ULONG_PTR)base, nt, ARRAYSIZE(nt))
            : 0;
    if (n && n < ARRAYSIZE(nt) - 1) {
        if (paths_nt_to_dos(nt, path, cch))
            r = DLLGUARD_MAP_OK;
        else
            paths_format(g_why, ARRAYSIZE(g_why), L"NT yolu çevrilemedi");
    } else if (GetExitCodeProcess(h, &code) && code != STILL_ACTIVE) {
        paths_format(g_why, ARRAYSIZE(g_why), L"süreç çıktı");
        r = DLLGUARD_MAP_GONE;
    } else if (VirtualQueryEx(h, (LPCVOID)(ULONG_PTR)base, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        paths_format(g_why, ARRAYSIZE(g_why), L"durum=0x%lX tür=0x%lX ayırma %ls, ad %lu",
                     mbi.State, mbi.Type,
                     (ULONG64)(ULONG_PTR)mbi.AllocationBase == base ? L"tabanda" : L"başka",
                     n);
        /* Exited, or freed right after the load (Steam does this at startup), the address
           maybe already reused by a heap (steamwebhelper's SDL3.dll, live): like an exit,
           the event path is held and USN-dated against the load. Private memory there names
           no file, so it says nothing about which file was loaded; nor does a data view
           mapped there since (steamwebhelper's tier0_s64.dll, live 2026-12-13). */
        if (mbi.State == MEM_FREE || mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)
            r = DLLGUARD_MAP_GONE;
    } else {
        paths_format(g_why, ARRAYSIZE(g_why), L"VirtualQueryEx hata %lu", GetLastError());
    }
    CloseHandle(h);
    return r;
}

#define HOLD_TRIES 5
#define HOLD_WAIT_MS 20
/* A USN record carries the kernel clock of its tick (measured up to 0.8 ms early here,
   up to 15.6 ms at the default timer rate): a change in the load's own tick can look
   older than the load, but never by more than one tick (15.625 ms at most). One longest
   tick plus a little; a file written that close to its load fails closed (live: an
   updater that writes a DLL and starts the app 25 ms later alerted with 32 ms). */
#define USN_SLACK (16 * 10000LL)
#define NAME_CCH (MAX_PATH + 8)

BOOL dllcheck_usn_time(HANDLE h, const USN_JOURNAL_DATA_V0 *jd, USN usn, const FILE_ID_128 *id,
                       LONGLONG *ts, DWORD *reason)
{
    union {
        USN next;
        BYTE raw[sizeof(USN) + sizeof(USN_RECORD_V3) + MAX_PATH * sizeof(wchar_t)];
    } buf;
    const USN_RECORD_COMMON_HEADER *head = (const USN_RECORD_COMMON_HEADER *)(buf.raw + sizeof(USN));
    const USN_RECORD_V2 *v2 = (const USN_RECORD_V2 *)head;
    const USN_RECORD_V3 *v3 = (const USN_RECORD_V3 *)head;
    READ_USN_JOURNAL_DATA_V1 rd;
    /* USN 0: unchanged since this journal began (deleting a journal resets every USN to 0),
       which is no later than its oldest kept record, so that record decides as if purged. */
    BOOL exact = usn != 0 && usn >= jd->FirstUsn;
    FILE_ID_128 got;
    USN at;
    DWORD n = 0;

    ZeroMemory(&rd, sizeof(rd));
    /* Record purged: it is older than the oldest kept one, so that one decides. Not simply
       TRUE: a user can churn the journal to purge a fresh record. */
    rd.StartUsn = exact ? usn : jd->FirstUsn;
    rd.ReasonMask = 0xFFFFFFFF;
    rd.UsnJournalID = jd->UsnJournalID;
    rd.MinMajorVersion = 2; /* ReFS writes only V3 (128-bit ids) */
    rd.MaxMajorVersion = 3;
    if (!DeviceIoControl(h, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, &rd, sizeof(rd), &buf,
                         sizeof(buf), &n, NULL) ||
        n < sizeof(USN) + sizeof(*head))
        return FALSE;
    if (head->MajorVersion == 2 && n >= sizeof(USN) + sizeof(*v2)) {
        at = v2->Usn;
        id64(&got, v2->FileReferenceNumber);
        *ts = v2->TimeStamp.QuadPart;
        *reason = v2->Reason;
    } else if (head->MajorVersion == 3 && n >= sizeof(USN) + sizeof(*v3)) {
        at = v3->Usn;
        got = v3->FileReferenceNumber;
        *ts = v3->TimeStamp.QuadPart;
        *reason = v3->Reason;
    } else {
        return FALSE;
    }
    return exact ? at == usn && memcmp(&got, id, sizeof(got)) == 0 : at >= jd->FirstUsn;
}

/* TRUE only if the kernel-written journal proves h has not changed since loaded: any
   write, rename, move, new or removed link or attribute change after the load writes a
   newer record, and the user cannot back-date one (unlike the file times). No journal,
   no USN, unknown load time: cannot tell. level (0 the file, 1 its folder, 2 the one
   above, ...) is for the log line only. */
static BOOL unchanged_since(HANDLE h, const USN_JOURNAL_DATA_V0 *jd, ULONG64 loaded,
                            const wchar_t *path, int level, usn_rec *u)
{
    LONGLONG ts = 0;
    DWORD reason = 0;

    if (!usn_of(h, u)) {
        fwprintf(stderr, L"uyarı: DLL doğrulanamadı: %ls (seviye %d: USN kaydı yok)\n", path,
                 level);
        paths_format(g_why, ARRAYSIZE(g_why), L"USN seviye %d kaydı yok", level);
        return FALSE;
    }
    if (dllcheck_usn_time(h, jd, u->usn, &u->self, &ts, &reason) &&
        ts + USN_SLACK < (LONGLONG)loaded)
        return TRUE;
    /* For the live run: which level changed and how (USN_REASON_* bits). */
    fwprintf(stderr, L"uyarı: DLL doğrulanamadı: %ls (seviye %d, USN nedeni 0x%08lx, "
             L"yüklemeye göre %lld ms)\n", path, level, reason,
             ts ? (ts - (LONGLONG)loaded) / 10000 : 0);
    paths_format(g_why, ARRAYSIZE(g_why), L"USN seviye %d neden 0x%08lX %+lld ms", level, reason,
                 ts ? (ts - (LONGLONG)loaded) / 10000 : 0);
    return FALSE;
}

/* TRUE if the file h (opened inside dir) and every folder from dir up to the volume root
   are unchanged since loaded. The mapped name is the name the loaded file had at the load;
   if no name on the held file's path changed since, the held file was at that name then,
   so it is the loaded one. Folders have a single parent, so from dir upward each record's
   parent id is the real one (a file's record may name another link's folder: hence the
   open relative to dir). The journal is queried once, every level is on its volume. */
static BOOL chain_unchanged_since(HANDLE h, HANDLE dir, ULONG64 loaded, const wchar_t *path)
{
    USN_JOURNAL_DATA_V0 jd;
    FILE_ID_DESCRIPTOR fid;
    usn_rec u;
    HANDLE cur = dir;
    DWORD n = 0;
    int level;
    BOOL ok = FALSE;

    if (!loaded ||
        !DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, NULL, 0, &jd, sizeof(jd), &n, NULL) ||
        n < sizeof(jd)) {
        paths_format(g_why, ARRAYSIZE(g_why), loaded ? L"USN günlüğü yok" : L"yükleme zamanı yok");
        return FALSE;
    }
    if (!unchanged_since(h, &jd, loaded, path, 0, &u))
        return FALSE;
    /* named() passed, so the path fits NAME_CCH and each level takes at least 2 of it. */
    for (level = 1; level <= NAME_CCH / 2; level++) {
        if (!unchanged_since(cur, &jd, loaded, path, level, &u))
            break;
        if (memcmp(&u.self, &u.parent, sizeof(u.self)) == 0) { /* the root is its own parent */
            ok = TRUE;
            break;
        }
        ZeroMemory(&fid, sizeof(fid));
        fid.dwSize = sizeof(fid);
        fid.Type = ExtendedFileIdType;
        fid.ExtendedFileId = u.parent;
        if (cur != dir)
            CloseHandle(cur);
        cur = OpenFileById(dir, &fid, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           FILE_FLAG_BACKUP_SEMANTICS);
        if (cur == INVALID_HANDLE_VALUE) {
            paths_format(g_why, ARRAYSIZE(g_why), L"seviye %d klasörü açılamadı", level + 1);
            return FALSE;
        }
    }
    if (cur != dir)
        CloseHandle(cur);
    return ok;
}

/* TRUE if h's own name is path: no junction or symbolic link on the way (the folder walk
   sees only where it was sent), and the same volume. A path loaded by its 8.3 names keeps
   them in the mapping: its long form is the same name (h was opened through path, and the
   walk still dates every folder on h's real chain). */
static BOOL named(HANDLE h, const wchar_t *path)
{
    wchar_t got[NAME_CCH], full[NAME_CCH];
    DWORD n = GetFinalPathNameByHandleW(h, got, ARRAYSIZE(got),
                                        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (n <= 4 || n >= ARRAYSIZE(got) || wcsncmp(got, L"\\\\?\\", 4) != 0)
        return FALSE;
    if (paths_equal(got + 4, path))
        return TRUE;
    n = GetLongPathNameW(path, full, ARRAYSIZE(full));
    return n && n < ARRAYSIZE(full) && paths_equal(got + 4, full);
}

typedef NTSTATUS(NTAPI *create_file_fn)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                        PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG, ULONG,
                                        ULONG, PVOID, ULONG);
#define TW_STATUS_SHARING_VIOLATION ((NTSTATUS)0xC0000043L)

/* Opens path's folder without FILE_SHARE_DELETE (it cannot be renamed while open), then
   path's file relative to that folder handle as CreateFileW(GENERIC_READ, FILE_SHARE_READ)
   would. NULL on failure; *what then names a sharing violation ("klasör"/"dosya"). */
static HANDLE open_in_dir(const wchar_t *path, HANDLE *dir, const wchar_t **what)
{
    static create_file_fn create;
    wchar_t parent[MAX_PATH];
    const wchar_t *leaf = wcsrchr(path, L'\\');
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK io;
    HANDLE h = NULL;
    NTSTATUS st;
    size_t cut;

    *dir = INVALID_HANDLE_VALUE;
    *what = NULL;
    if (!create)
        create = (create_file_fn)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                        "NtCreateFile");
    if (!create || !leaf || !leaf[1] || wcslen(leaf + 1) > MAX_PATH)
        return NULL;
    cut = (size_t)(leaf - path) + (leaf - path == 2); /* keep the backslash of "C:\" */
    if (cut >= ARRAYSIZE(parent))
        return NULL;
    memcpy(parent, path, cut * sizeof(wchar_t));
    parent[cut] = 0;
    *dir = CreateFileW(parent, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                       FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (*dir == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_SHARING_VIOLATION)
            *what = L"klasör";
        return NULL;
    }
    name.Buffer = (PWSTR)(leaf + 1);
    name.Length = name.MaximumLength = (USHORT)(wcslen(leaf + 1) * sizeof(wchar_t));
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, *dir, NULL);
    st = create(&h, GENERIC_READ | SYNCHRONIZE, &oa, &io, NULL, 0, FILE_SHARE_READ, FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_SEQUENTIAL_ONLY,
                NULL, 0);
    if (st >= 0)
        return h;
    if (st == TW_STATUS_SHARING_VIOLATION)
        *what = L"dosya";
    CloseHandle(*dir);
    *dir = INVALID_HANDLE_VALUE;
    return NULL;
}

/* The mapped DLL can be renamed away and another file put at its path at any time before
   it is opened. Opened without FILE_SHARE_DELETE / FILE_SHARE_WRITE it cannot be renamed,
   deleted or written while held. The name alone does not prove the held file is the
   loaded one (a hard link keeps the loaded file while its name is freed and refilled; a
   case-sensitive folder holds x.dll and X.dll; a folder on the path can be swapped), so
   the file and every folder above it must also be unchanged since the load. The folder
   handle is closed after the check: while the file is held NTFS already refuses to
   rename its folder, and what is read later comes from the held file handle. */
int dllcheck_hold(DWORD pid, ULONG64 base, ULONG64 size, const wchar_t *path, ULONG64 loaded,
                  HANDLE *file)
{
    wchar_t now[MAX_PATH];
    const wchar_t *what = NULL;
    HANDLE h, dir;
    int i, r = DLLGUARD_MAP_OK;

    *file = NULL;
    for (i = 1;; i++) {
        h = open_in_dir(path, &dir, &what);
        /* Someone holds it with write or rename rights (an installer, a scanner): wait. */
        if (h || !what || i == HOLD_TRIES)
            break;
        Sleep(HOLD_WAIT_MS);
    }
    if (!h && what)
        fwprintf(stderr, L"uyarı: DLL tutulamadı: %ls (%ls paylaşım ihlali)\n", path, what);
    g_why[0] = 0;
    if (base)
        r = dllcheck_mapped_path(pid, base, size, now, ARRAYSIZE(now));
    if (!h) {
        paths_format(g_why, ARRAYSIZE(g_why), what ? L"%ls paylaşım ihlali" : L"açılamadı",
                     what);
        return r == DLLGUARD_MAP_GONE ? r : DLLGUARD_MAP_FAIL;
    }
    /* Exact: both strings come from dllcheck_mapped_path. */
    if (r == DLLGUARD_MAP_OK && base && wcscmp(now, path) != 0) {
        paths_format(g_why, ARRAYSIZE(g_why), L"eşlenen ad değişti");
        r = DLLGUARD_MAP_FAIL;
    }
    if (r == DLLGUARD_MAP_OK && !named(h, path)) {
        paths_format(g_why, ARRAYSIZE(g_why), L"ad eşleşmedi (bağlantı ya da birim)");
        r = DLLGUARD_MAP_FAIL;
    }
    if (r == DLLGUARD_MAP_OK && !chain_unchanged_since(h, dir, loaded, path))
        r = DLLGUARD_MAP_FAIL;
    CloseHandle(dir);
    if (r == DLLGUARD_MAP_OK)
        *file = h;
    else
        CloseHandle(h);
    return r;
}

void dllcheck_release(HANDLE file)
{
    CloseHandle(file);
}

const wchar_t *dllcheck_why(void)
{
    return g_why;
}

BOOL dllcheck_exited(DWORD pid)
{
    BOOL done;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (!h)
        return GetLastError() == ERROR_INVALID_PARAMETER; /* no process has this pid */
    done = WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
    CloseHandle(h);
    return done;
}

BOOL dllcheck_missing(const wchar_t *path)
{
    DWORD err;
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES)
        return FALSE;
    err = GetLastError();
    return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
}

static const dllguard_os g_os = { dllcheck_writable, dllcheck_signer, dllcheck_sha256,
                                  dllcheck_mapped_path, dllcheck_hold, dllcheck_release,
                                  dllcheck_why, dllcheck_exited, dllcheck_missing };

const dllguard_os *dllcheck_os(void)
{
    return &g_os;
}
