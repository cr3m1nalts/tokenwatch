#include "dllcheck.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <winioctl.h>
#include <wincrypt.h> /* WIN32_LEAN_AND_MEAN leaves it out; mscat.h needs it first */
#include <wintrust.h>
#include <mscat.h>
#include <psapi.h>
#include <softpub.h>
#include <wchar.h>

#include "paths.h"
#include "trustroot.h"

#define HASH_HEX 65
#define CHUNK (64 * 1024)

/* Rights through which a non-admin could replace the file or plant one next to it. */
#define FILE_MASK (FILE_WRITE_DATA | FILE_APPEND_DATA | WRITE_DAC | WRITE_OWNER | DELETE | \
                   GENERIC_WRITE | GENERIC_ALL)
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
    wchar_t signer[DLLGUARD_SIGNER_CCH];
    wchar_t hex[HASH_HEX];
} file_entry;

/* The DLL worker and the UI both call in. Heavy work never runs under the lock. */
static SRWLOCK g_lock = SRWLOCK_INIT;
static dir_entry g_dirs[DLLCHECK_CACHE_MAX];
static int g_dir_count, g_dir_next;
static file_entry g_files[DLLCHECK_CACHE_MAX];
static int g_file_count, g_file_next;

/* S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464 (TrustedInstaller). */
static const struct {
    BYTE rev, count;
    SID_IDENTIFIER_AUTHORITY auth;
    DWORD sub[6];
} g_trusted_installer = { SID_REVISION, 6, SECURITY_NT_AUTHORITY,
                          { 80, 956008885u, 3418522649u, 1831038044u, 1853292631u, 2271478464u } };

static BOOL trusted_sid(PSID sid)
{
    return IsWellKnownSid(sid, WinLocalSystemSid) ||
           IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
           EqualSid(sid, (PSID)&g_trusted_installer);
}

/* Rights that non-trusted SIDs hold on path; everything when the DACL is NULL or the owner
   is not trusted (an owner can always rewrite the DACL). Deny ACEs are ignored: counting
   too much only means checking more. */
static BOOL untrusted_rights(const wchar_t *path, DWORD *granted)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;
    ACE_HEADER *ace;
    DWORD i;

    if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT,
                              OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner,
                              NULL, &dacl, NULL, &sd) != ERROR_SUCCESS)
        return FALSE;
    *granted = 0;
    if (!owner || !dacl || !trusted_sid(owner))
        *granted = ~0u;
    else
        for (i = 0; i < dacl->AceCount; i++) {
            if (!GetAce(dacl, i, (void **)&ace) || (ace->AceFlags & INHERIT_ONLY_ACE))
                continue;
            /* Callback ACEs share the layout and can grant just the same. */
            if ((ace->AceType == ACCESS_ALLOWED_ACE_TYPE ||
                 ace->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE) &&
                !trusted_sid((PSID)&((ACCESS_ALLOWED_ACE *)ace)->SidStart))
                *granted |= ((ACCESS_ALLOWED_ACE *)ace)->Mask;
        }
    LocalFree(sd);
    return TRUE;
}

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

    if (!untrusted_rights(dir, granted))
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

BOOL dllcheck_writable(const wchar_t *path, BOOL *out)
{
    wchar_t p[MAX_PATH], *s;
    DWORD granted;
    BOOL parent = TRUE;

    if (!paths_copy(p, MAX_PATH, path) || !untrusted_rights(p, &granted))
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
        if (!dir_rights(p, &granted))
            return FALSE;
        *out = (granted & (parent ? PARENT_MASK : ANCESTOR_MASK)) != 0;
        parent = FALSE;
    }
    return TRUE;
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

    wd->cbStruct = sizeof(*wd);
    wd->dwUIChoice = WTD_UI_NONE;
    wd->fdwRevocationChecks = WTD_REVOKE_NONE;
    wd->dwStateAction = WTD_STATEACTION_VERIFY;
    wd->dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    ok = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, wd) == ERROR_SUCCESS;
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
            e->is_signed = trust(&wd, e);
            if (!e->is_signed) {
                e->signer[0] = 0;
                e->microsoft = FALSE;
            }
        }
        CryptCATAdminReleaseCatalogContext(admin, info, 0);
    }
    CryptCATAdminReleaseContext(admin, 0);
}

/* USN of the file's last change, or 0 when the volume keeps no change journal (the file
   is then never cached). */
static USN file_usn(HANDLE h)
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
        return 0;
    if (rec.head.MajorVersion == 2 && n >= sizeof(rec.v2))
        return rec.v2.Usn;
    if (rec.head.MajorVersion == 3 && n >= sizeof(rec.v3))
        return rec.v3.Usn;
    return 0;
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
static BOOL inspect_handle(HANDLE h, const wchar_t *path, file_entry *e)
{
    BY_HANDLE_FILE_INFORMATION bh;
    int i;

    ZeroMemory(e, sizeof(*e));
    if (!paths_copy(e->path, MAX_PATH, path) || !GetFileInformationByHandle(h, &bh))
        return FALSE;
    e->volume = bh.dwVolumeSerialNumber;
    e->index = ((ULONG64)bh.nFileIndexHigh << 32) | bh.nFileIndexLow;
    e->usn = file_usn(h);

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
    if (!inspect(path, file, &e) || !paths_copy(signer, cch, e.signer))
        return FALSE;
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
    HANDLE h;
    DWORD n, code;
    int r = DLLGUARD_MAP_FAIL;

    /* Only a process that has really exited is GONE: for a live one the event path may
       already name a different file (rename after load). */
    h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h)
        return GetLastError() == ERROR_INVALID_PARAMETER ? DLLGUARD_MAP_GONE : DLLGUARD_MAP_FAIL;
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
    } else if (GetExitCodeProcess(h, &code) && code != STILL_ACTIVE) {
        r = DLLGUARD_MAP_GONE;
    }
    CloseHandle(h);
    return r;
}

#define HOLD_TRIES 5
#define HOLD_WAIT_MS 20
/* A USN record carries the kernel clock of its tick (measured up to 0.8 ms early here,
   up to 15.6 ms at the default timer rate): a change in the load's own tick can look
   older than the load. Two ticks of margin; a file written that close to its load fails
   closed. */
#define USN_SLACK (32 * 10000LL)

/* Time of the first USN record at or after usn that h's volume journal still holds; exact:
   that record must be usn itself. The unprivileged read needs no admin and no volume handle
   but may skip records of files the caller cannot open, so a later one only ever makes
   the time later. */
static BOOL usn_time(HANDLE h, USN usn, DWORDLONG journal, BOOL exact, LONGLONG *ts)
{
    union {
        USN next;
        BYTE raw[sizeof(USN) + sizeof(USN_RECORD_V2) + MAX_PATH * sizeof(wchar_t)];
    } buf;
    const USN_RECORD_V2 *r = (const USN_RECORD_V2 *)(buf.raw + sizeof(USN));
    READ_USN_JOURNAL_DATA_V0 rd;
    DWORD n = 0;

    ZeroMemory(&rd, sizeof(rd));
    rd.StartUsn = usn;
    rd.ReasonMask = 0xFFFFFFFF;
    rd.UsnJournalID = journal;
    if (!DeviceIoControl(h, FSCTL_READ_UNPRIVILEGED_USN_JOURNAL, &rd, sizeof(rd), &buf,
                         sizeof(buf), &n, NULL) ||
        n < sizeof(USN) + sizeof(*r) || r->MajorVersion != 2 ||
        (exact ? r->Usn != usn : r->Usn < usn))
        return FALSE;
    *ts = r->TimeStamp.QuadPart;
    return TRUE;
}

/* TRUE only if the kernel-written journal proves h's file has not changed since loaded:
   any write, rename, new or removed link or attribute change after the load writes a
   newer record, and the user cannot back-date one (unlike the file times). No journal,
   no USN, unknown load time: cannot tell. */
static BOOL unchanged_since(HANDLE h, ULONG64 loaded)
{
    USN_JOURNAL_DATA_V0 jd;
    USN usn = file_usn(h);
    LONGLONG ts;
    DWORD n = 0;

    if (!usn || !loaded ||
        !DeviceIoControl(h, FSCTL_QUERY_USN_JOURNAL, NULL, 0, &jd, sizeof(jd), &n, NULL) ||
        n < sizeof(jd))
        return FALSE;
    /* Record purged: it is older than the oldest kept one, so that one decides. Not simply
       TRUE: a user can churn the journal to purge a fresh record. */
    if (!usn_time(h, usn < jd.FirstUsn ? jd.FirstUsn : usn, jd.UsnJournalID, usn >= jd.FirstUsn,
                  &ts))
        return FALSE;
    return ts + USN_SLACK < (LONGLONG)loaded;
}

/* The mapped DLL can be renamed away and another file put at its path at any time before
   it is opened. Opened without FILE_SHARE_DELETE / FILE_SHARE_WRITE it cannot be renamed,
   deleted or written while held. The name alone does not prove the held file is the
   loaded one (a hard link keeps the loaded file while its name is freed and refilled; a
   case-sensitive folder holds x.dll and X.dll), so it must also be unchanged since the
   load. */
int dllcheck_hold(DWORD pid, ULONG64 base, ULONG64 size, const wchar_t *path, ULONG64 loaded,
                  HANDLE *file)
{
    wchar_t now[MAX_PATH];
    HANDLE h;
    int i, r = DLLGUARD_MAP_OK;

    *file = NULL;
    for (i = 1;; i++) {
        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                        FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        /* Someone holds it with write or rename rights (an installer, a scanner): wait. */
        if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_SHARING_VIOLATION ||
            i == HOLD_TRIES)
            break;
        Sleep(HOLD_WAIT_MS);
    }
    if (base)
        r = dllcheck_mapped_path(pid, base, size, now, ARRAYSIZE(now));
    if (h == INVALID_HANDLE_VALUE)
        return r == DLLGUARD_MAP_GONE ? r : DLLGUARD_MAP_FAIL;
    /* Exact: both strings come from dllcheck_mapped_path. */
    if (r == DLLGUARD_MAP_OK && base && wcscmp(now, path) != 0)
        r = DLLGUARD_MAP_FAIL;
    if (r == DLLGUARD_MAP_OK && !unchanged_since(h, loaded))
        r = DLLGUARD_MAP_FAIL;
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

static const dllguard_os g_os = { dllcheck_writable, dllcheck_signer, dllcheck_sha256,
                                  dllcheck_mapped_path, dllcheck_hold, dllcheck_release };

const dllguard_os *dllcheck_os(void)
{
    return &g_os;
}
