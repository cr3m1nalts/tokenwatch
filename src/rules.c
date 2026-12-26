#include "rules.h"

#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "paths.h"

#define MAX_RULES 16
#define MAX_DECOYS 64
#define MAX_EXTRA_GLOBAL 16
#define SYSTEM_PID 4
#define LIST_CCH 8192 /* longest ';' list a rules.ini key may hold (list_edit writes up to it) */

static const wchar_t *const BROWSER_LEAVES[] = {
    L"Cookies", L"Login Data", L"Web Data", L"Local State", L"Login Data For Account",
    /* SQLite's side files hold recent rows too. */
    L"Cookies-journal", L"Login Data-journal", L"Web Data-journal",
    L"Login Data For Account-journal", NULL };
static const wchar_t *const FIREFOX_LEAVES[] = {
    L"cookies.sqlite", L"logins.json", L"key4.db", L"cookies.sqlite-wal", L"key4.db-journal",
    NULL };
static const wchar_t *const STEAM_LEAVES[] = {
    L"loginusers.vdf", L"config.vdf", NULL };

/* Menu paths must be rechecked against the current apps before release (plan 4.5.1). */
static const rule_guide GUIDE_BROWSER = {
    L"Tarayıcı",
    L"Tarayıcıda kayıtlı tüm şifreleri çalınmış sayın. Önce e-posta hesabınızın, sonra diğer "
    L"hesaplarınızın şifresini değiştirin ve tüm cihazlardan çıkış yapın. "
    L"Google: Hesap → Güvenlik → Cihazlarınız. Microsoft: Hesap → Güvenlik → Her yerden çıkış yap." };
static const rule_guide GUIDE_DISCORD = {
    L"Discord",
    L"Şifrenizi değiştirin (bu, tüm oturum token'larını geçersiz kılar), ardından "
    L"Ayarlar → Cihazlar bölümünden tanımadığınız cihazları çıkarın." };
static const rule_guide GUIDE_TELEGRAM = {
    L"Telegram", L"Ayarlar → Cihazlar → Diğer tüm oturumları sonlandır." };
static const rule_guide GUIDE_STEAM = {
    L"Steam", L"Steam Guard → Diğer tüm cihazların yetkisini kaldır, ardından şifrenizi değiştirin." };

/* Shown first on every YÜKSEK alert: a stealer takes its whole list in seconds (plan M7.7). */
static const rule_guide GUIDE_ALL = {
    L"Önce: bu bilgisayardaki tüm oturumları çalınmış sayın",
    L"Stealer'lar listelerindeki her şeyi saniyeler içinde toplar; tek bir uyarı, hepsinin "
    L"alındığı anlamına gelir. Sırayla: önce e-posta, sonra tarayıcı hesapları, Discord, Telegram, "
    L"Steam, Epic ve diğer oyun başlatıcıları. Kripto cüzdanı varsa fonları yeni bir cüzdana taşıyın." };

static const rule_guide GUIDE_GENERIC = {
    L"Diğer uygulama",
    L"Bu uygulamada açık tüm oturumları kapatın ve şifrenizi değiştirin." };

static const rule_guide *const ALL_GUIDES[] = {
    &GUIDE_BROWSER, &GUIDE_DISCORD, &GUIDE_TELEGRAM, &GUIDE_STEAM };

typedef struct {
    const wchar_t *name;
    const rule_guide *guide;
    const wchar_t *prefix;
    const wchar_t *const *leaves;
    const wchar_t *allow[RULE_MAX_ALLOW];
    const wchar_t *exclude[RULE_MAX_EXCLUDE];
    const wchar_t *signers[RULE_MAX_SIGNER]; /* DNs as dllcheck_signer prints them */
    BOOL descendant_dup_ok; /* see rule.descendant_dup_ok; off unless set here */
    const wchar_t *pins[RULE_MAX_SIGNER]; /* see rule.pins */
    struct { const wchar_t *exe, *pin; BOOL orta; } pinned[RULE_MAX_PINNED]; /* see rule_pinned_exe */
    BOOL deleted_dll_orta; /* see rule.deleted_dll_orta; off unless set here */
} rule_template;

static const rule_template DEFAULT_RULES[] = {
    { L"chrome", &GUIDE_BROWSER, L"%LOCALAPPDATA%\\Google\\Chrome\\User Data", BROWSER_LEAVES,
      { L"%ProgramFiles%\\Google\\Chrome\\Application",
        L"%ProgramFiles(x86)%\\Google\\Chrome\\Application",
        /* Installed for one user only, without admin rights: the pin vouches there. */
        L"%LOCALAPPDATA%\\Google\\Chrome\\Application" },
      { NULL }, { NULL }, FALSE, { L"CN=Google LLC, O=Google LLC" } },
    { L"edge", &GUIDE_BROWSER, L"%LOCALAPPDATA%\\Microsoft\\Edge\\User Data", BROWSER_LEAVES,
      /* No EdgeWebView: WebView2 keeps each host app's data, not the Edge profile, and as an
         owner every WebView2 host opening its own child raised "tanıtıcı kopyalama". */
      { L"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application",
        L"%ProgramFiles(x86)%\\Microsoft\\EdgeUpdate" } },
    { L"brave", &GUIDE_BROWSER, L"%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data",
      BROWSER_LEAVES,
      { L"%ProgramFiles%\\BraveSoftware\\Brave-Browser\\Application",
        L"%ProgramFiles(x86)%\\BraveSoftware\\Brave-Browser\\Application",
        L"%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\Application" }, { NULL },
      /* Google-signed component DLLs (chrome_screen_ai.dll, Widevine) under User Data. */
      { L"OID.1.3.6.1.4.1.311.60.2.1.3=US, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, "
        L"OID.2.5.4.15=Private Organization, SERIALNUMBER=3582691, C=US, S=California, "
        L"L=Mountain View, O=Google LLC, CN=Google LLC" },
      FALSE, { L"CN=\"Brave Software, Inc.\", O=\"Brave Software, Inc.\"" },
      /* Office Click-to-Run read Brave's "Local State" (2026-12 run). Still told, as ORTA:
         no reason for it to read a browser profile is known. */
      { { L"%CommonProgramFiles%\\microsoft shared\\ClickToRun\\OfficeC2RClient.exe",
          L"CN=Microsoft Corporation, O=Microsoft Corporation", TRUE } } },
    { L"firefox", &GUIDE_BROWSER, L"%APPDATA%\\Mozilla\\Firefox\\Profiles", FIREFOX_LEAVES,
      { L"%ProgramFiles%\\Mozilla Firefox", L"%ProgramFiles(x86)%\\Mozilla Firefox",
        L"%LOCALAPPDATA%\\Mozilla Firefox" },
      { NULL }, { NULL }, FALSE, { L"CN=Mozilla Corporation, O=Mozilla Corporation" } },
    { L"discord", &GUIDE_DISCORD, L"%APPDATA%\\discord\\Local Storage\\leveldb", NULL,
      { L"%LOCALAPPDATA%\\Discord" }, { NULL }, { NULL }, FALSE,
      /* User-writable folder: any signed exe dropped there would pass without a pin. */
      { L"CN=Discord Inc., O=Discord Inc." } },
    { L"telegram", &GUIDE_TELEGRAM, L"%APPDATA%\\Telegram Desktop\\tdata", NULL,
      { L"%APPDATA%\\Telegram Desktop" }, { NULL }, { NULL }, FALSE,
      { L"CN=Telegram FZ-LLC, O=Telegram FZ-LLC" } },
    { L"steam", &GUIDE_STEAM, L"%ProgramFiles(x86)%\\Steam\\config", STEAM_LEAVES,
      /* steamservice.exe lives in Common Files (seen duplicating steam.exe handles, M7 run). */
      { L"%ProgramFiles(x86)%\\Steam", L"%ProgramFiles(x86)%\\Common Files\\Steam" },
      /* Games under steamapps are not Steam itself: their exes get no free pass. */
      { L"%ProgramFiles(x86)%\\Steam\\steamapps" },
      /* Valve's older certificate (winh264.dll, CSERHelper.dll) and NVIDIA's (GfnRuntimeSdk.dll),
         measured with dllcheck_signer on a Steam install. */
      { L"C=US, S=WA, L=Bellevue, O=Valve, CN=Valve",
        L"C=US, S=California, L=Santa Clara, O=Nvidia Corporation, OU=IT-MIS, CN=Nvidia Corporation" },
      /* Steam starts its own games (steam.exe -> launcher -> game), and every game takes
         steam.exe handles. Browsers and chat apps open downloaded files: never set there. */
      TRUE,
      /* Users may write the Steam folder: without a pin any signed exe copied there passes.
         Measured on steam.exe and most of bin\; gldriverquery*.exe and WriteMiniDump.exe
         still carry the older Valve certificate. */
      { L"CN=Valve Corp., O=Valve Corp.", L"CN=Valve, O=Valve" },
      /* NVIDIA's container service read config.vdf (2026-12 run). Signer measured on the exe:
         NVIDIA in capitals, unlike the GfnRuntimeSdk.dll signer above. */
      { { L"%ProgramFiles%\\NVIDIA Corporation\\NvContainer\\nvcontainer.exe",
          L"CN=NVIDIA Corporation, O=NVIDIA Corporation" } },
      /* Steam's hardwareupdater.exe (PyInstaller) unpacks DLLs to Temp\_MEI* and deletes on exit. */
      TRUE },
};

/* Global allow list: (directory, exe names). Directories are admin-writable only. */
static const wchar_t *const DEFENDER_EXES[] = { L"MsMpEng.exe", NULL };
static const wchar_t *const SEARCH_EXES[] = { L"SearchIndexer.exe", L"SearchProtocolHost.exe", NULL };

typedef struct {
    const wchar_t *dir;
    const wchar_t *const *exes;
    BOOL direct; /* exe must sit directly in dir, not in a subfolder */
} global_template;

/* exes == NULL: any exe under dir. Only admin-writable folders belong here; for System32
   use direct, since some subfolders (spool\drivers\color) are user-writable. */
static const global_template GLOBAL_ALLOW[] = {
    { L"%ProgramData%\\Microsoft\\Windows Defender\\Platform", DEFENDER_EXES },
    { L"%SystemRoot%\\System32", SEARCH_EXES, TRUE },
    /* Seen in the M6 30-minute run: NortonSvc/NortonUI read Edge "Local State" and
       "Login Data" (password manager / browser protection). */
    { L"%ProgramFiles%\\Norton", NULL },
};

/* Extra allow list for foreign access to protected processes only (M7a). Exact paths:
   some System32 subfolders (spool\drivers\color) are user-writable. */
static const wchar_t *const PROC_ACCESS_EXES[] = {
    L"%SystemRoot%\\System32\\csrss.exe", L"%SystemRoot%\\System32\\lsass.exe",
    L"%SystemRoot%\\System32\\services.exe", L"%SystemRoot%\\System32\\svchost.exe",
    L"%SystemRoot%\\System32\\taskmgr.exe",
    /* Seen in the M7 test run: WMI and the shell read process memory for status. */
    L"%SystemRoot%\\System32\\wbem\\WmiPrvSE.exe", L"%SystemRoot%\\explorer.exe",
    /* Software Protection service: duplicated an msedge.exe handle in the M7 30-minute run. */
    L"%SystemRoot%\\System32\\sppsvc.exe",
    /* Shell Infrastructure Host: read msedge.exe memory in the 2026-11-30 run. */
    L"%SystemRoot%\\System32\\sihost.exe",
    /* AMD External Events: opened steam.exe with full access on a game start (2026-12-01). */
    L"%SystemRoot%\\System32\\atieah64.exe",
    /* Windows Error Reporting reads a crashing or hung app's memory to make its report. */
    L"%SystemRoot%\\System32\\WerFault.exe", L"%SystemRoot%\\System32\\wermgr.exe",
    L"%SystemRoot%\\System32\\perfmon.exe", L"%SystemRoot%\\System32\\resmon.exe" };
/* Installed driver packages (admin-only; the folder name changes with every driver
   version, so no exact path): AMD's atieclxx.exe opens game processes with full access. */
static const wchar_t DRIVER_STORE[] = L"%SystemRoot%\\System32\\DriverStore\\FileRepository";
static wchar_t g_driver_store[MAX_PATH];

static rule g_rules[MAX_RULES];
static int g_rule_count;
static rule g_decoy_rule;
static rule g_raw_rule;
static rule g_lost_rule;
static wchar_t g_proc_access[ARRAYSIZE(PROC_ACCESS_EXES)][MAX_PATH];
static wchar_t g_conhost[MAX_PATH];
/* Admin-writable install roots for trusted memory readers. %SystemRoot% is left out:
   a signed tool (procdump) could be dropped into user-writable Windows\Temp. */
/* Admin-only install folders; SystemApps holds the shell hosts (SearchHost, StartMenu...). */
static const wchar_t *const TRUSTED_READER_DIRS[] = { L"%ProgramFiles%", L"%ProgramFiles(x86)%",
                                                      L"%SystemRoot%\\SystemApps" };
static wchar_t g_reader_dirs[ARRAYSIZE(TRUSTED_READER_DIRS)][MAX_PATH];
static wchar_t g_decoys[MAX_DECOYS][MAX_PATH];
static int g_decoy_count;
static wchar_t g_global_dirs[ARRAYSIZE(GLOBAL_ALLOW)][MAX_PATH];
static wchar_t g_extra_global[MAX_EXTRA_GLOBAL][MAX_PATH]; /* from rules.ini [global] */
static int g_extra_global_count;
static BOOL g_raw_disk; /* rules.ini [global] raw_disk=1 */
static tw_lang g_lang;  /* rules.ini [global] lang= */
static DWORD g_self_pid;
static rules_sig_check g_sig_check;
static wchar_t g_ini[MAX_PATH];
/* Readers (ETW thread) share it, the runtime writers below take it exclusively. Startup and
   test hooks (rules_init, rules_clear, rules_add*, rules_load_ini) run before any reader. */
static SRWLOCK g_lock = SRWLOCK_INIT;

static BOOL expand(const wchar_t *tmpl, wchar_t *out)
{
    if (!paths_expand_vars(tmpl, out, MAX_PATH))
        return FALSE;
    paths_normalize(out);
    return TRUE;
}

void rules_clear(void)
{
    ZeroMemory(g_rules, sizeof(g_rules));
    g_rule_count = 0;
    g_decoy_count = 0;
    ZeroMemory(&g_decoy_rule, sizeof(g_decoy_rule));
    g_decoy_rule.name = L"tuzak";
    g_decoy_rule.is_decoy = TRUE;
    ZeroMemory(&g_raw_rule, sizeof(g_raw_rule));
    g_raw_rule.name = L"ham disk";
    ZeroMemory(&g_lost_rule, sizeof(g_lost_rule));
    g_lost_rule.name = L"olay kaybı";
    g_extra_global_count = 0;
    g_raw_disk = FALSE;
    g_lang = LANG_UNSET;
    if (!g_self_pid)
        g_self_pid = GetCurrentProcessId();
}

void rules_set_self_pid(DWORD pid)
{
    g_self_pid = pid;
}

void rules_set_signature_check(rules_sig_check fn)
{
    g_sig_check = fn;
}

/* ---- rules.ini --------------------------------------------------------- */

static BOOL is_absolute(const wchar_t *p)
{
    return ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
           p[1] == L':' && p[2] == L'\\';
}

static wchar_t *trim(wchar_t *s)
{
    wchar_t *end;
    while (*s == L' ' || *s == L'\t')
        s++;
    end = s + wcslen(s);
    while (end > s && (end[-1] == L' ' || end[-1] == L'\t'))
        *--end = L'\0';
    return s;
}

/* Splits s in place on ';'. Returns the number of non-empty parts. */
static int split_list(wchar_t *s, wchar_t **parts, int max)
{
    int n = 0;
    wchar_t *ctx = NULL, *tok;
    for (tok = wcstok_s(s, L";", &ctx); tok && n < max; tok = wcstok_s(NULL, L";", &ctx)) {
        tok = trim(tok);
        if (*tok)
            parts[n++] = tok;
    }
    return n;
}

/* GetPrivateProfileStringW that never hands back a cut value: a cut allow= can end on a
   shorter folder, a cut pin= has fewer RDNs. Too long: buf empty, FALSE, logged. */
static BOOL ini_read(const wchar_t *section, const wchar_t *key, wchar_t *buf, DWORD cch,
                     const wchar_t *path)
{
    if (GetPrivateProfileStringW(section, key, L"", buf, cch, path) < cch - 1)
        return TRUE;
    buf[0] = L'\0';
    fwprintf(stderr, L"rules.ini [%ls]: %ls çok uzun, yok sayıldı\n", section, key);
    return FALSE;
}

static BOOL expand_absolute(const wchar_t *tmpl, wchar_t *out, const wchar_t *section)
{
    if (!expand(tmpl, out) || !is_absolute(out)) {
        fwprintf(stderr, L"rules.ini [%ls]: geçersiz yol: %ls\n", section, tmpl);
        return FALSE;
    }
    return TRUE;
}

/* Reads the ';' list key of a rules.ini section into dst (expanded, absolute). FALSE if an
   entry was left out. */
static BOOL add_path_list(wchar_t (*dst)[MAX_PATH], int *count, int max, const wchar_t *key,
                          const wchar_t *section, const wchar_t *path)
{
    wchar_t buf[LIST_CCH];
    wchar_t *parts[RULE_MAX_ALLOW + 1];
    int i, n;
    BOOL all;
    all = ini_read(section, key, buf, ARRAYSIZE(buf), path);
    n = split_list(buf, parts, ARRAYSIZE(parts));
    for (i = 0; i < n; i++) {
        if (*count >= max) {
            fwprintf(stderr, L"rules.ini [%ls]: en fazla %d %ls\n", section, max, key);
            return FALSE;
        }
        if (expand_absolute(parts[i], dst[*count], section))
            (*count)++;
        else
            all = FALSE;
    }
    return all;
}

/* signer= (exact subject DNs) or pin= key, ';'-separated. */
static void add_signer_list(wchar_t (*dst)[256], int *count, const wchar_t *key,
                            const wchar_t *section, const wchar_t *path)
{
    wchar_t buf[LIST_CCH];
    wchar_t *parts[RULE_MAX_SIGNER + 1];
    int i, n;
    ini_read(section, key, buf, ARRAYSIZE(buf), path);
    n = split_list(buf, parts, RULE_MAX_SIGNER + 1);
    for (i = 0; i < n; i++) {
        if (*count >= RULE_MAX_SIGNER) {
            fwprintf(stderr, L"rules.ini [%ls]: en fazla %d %ls\n", section, RULE_MAX_SIGNER, key);
            return;
        }
        if (!paths_copy(dst[*count], 256, parts[i]))
            fwprintf(stderr, L"rules.ini [%ls]: %ls çok uzun, atlandı\n", section, key);
        else
            (*count)++;
    }
}

static const wchar_t *rdn_next(const wchar_t *s, size_t *len, const wchar_t **next);

/* TRUE if pin contains at least one non-empty RDN (same rule as pin_matches). */
static BOOL pin_has_rdn(const wchar_t *pin)
{
    size_t n;
    while (*pin) {
        (void)rdn_next(pin, &n, &pin);
        if (n)
            return TRUE;
        if (*pin)
            pin++;
    }
    return FALSE;
}

/* pinned= key: ';'-separated "path|pin" entries; appended after built-in ones with orta=FALSE. */
static void add_pinned_list(rule *r, const wchar_t *section, const wchar_t *path)
{
    wchar_t buf[LIST_CCH];
    wchar_t *parts[64];
    int i, n;
    if (!ini_read(section, L"pinned", buf, ARRAYSIZE(buf), path))
        return;
    n = split_list(buf, parts, ARRAYSIZE(parts));
    for (i = 0; i < n; i++) {
        wchar_t *bar = wcschr(parts[i], L'|'), *exe_part, *pin_part;
        wchar_t norm[MAX_PATH];
        if (!bar || wcschr(bar + 1, L'|')) {
            fwprintf(stderr, L"rules.ini [%ls]: geçersiz pinned girdisi: %ls\n", section, parts[i]);
            continue;
        }
        *bar = L'\0';
        exe_part = trim(parts[i]);
        pin_part = trim(bar + 1);
        if (!is_absolute(exe_part) || wcschr(exe_part, L'%') ||
            !paths_copy(norm, MAX_PATH, exe_part) || !pin_has_rdn(pin_part) ||
            wcslen(pin_part) >= ARRAYSIZE(r->pinned[0].pin_buf)) {
            fwprintf(stderr, L"rules.ini [%ls]: geçersiz pinned girdisi: %ls\n", section, exe_part);
            continue;
        }
        paths_normalize(norm);
        if (r->pinned_count >= RULE_MAX_PINNED) {
            fwprintf(stderr, L"rules.ini [%ls]: en fazla %d pinned\n", section, RULE_MAX_PINNED);
            return;
        }
        {
            rule_pinned_exe *pe = &r->pinned[r->pinned_count];
            paths_copy(pe->exe, MAX_PATH, norm);
            paths_copy(pe->pin_buf, ARRAYSIZE(pe->pin_buf), pin_part);
            pe->pin = pe->pin_buf;
            pe->orta = FALSE;
            r->pinned_count++;
        }
    }
}

static void add_allow_list(rule *r, const wchar_t *section, const wchar_t *path)
{
    static const wchar_t *const KEYS[] = { L"signer", L"pin", L"allow", L"exclude", L"pinned" };
    wchar_t buf[LIST_CCH];
    size_t i;
    /* All or none: without a cut exclude= or pin= the rest would allow more than written. */
    for (i = 0; i < ARRAYSIZE(KEYS); i++)
        if (!ini_read(section, KEYS[i], buf, ARRAYSIZE(buf), path)) {
            fwprintf(stderr, L"rules.ini [%ls]: izinler uygulanmadı\n", section);
            return;
        }
    if (!add_path_list(r->exclude, &r->exclude_count, RULE_MAX_EXCLUDE, L"exclude", section, path)) {
        fwprintf(stderr, L"rules.ini [%ls]: izinler uygulanmadı\n", section);
        return;
    }
    add_signer_list(r->signers, &r->signer_count, L"signer", section, path);
    add_signer_list(r->pins, &r->pin_count, L"pin", section, path);
    add_path_list(r->allow, &r->allow_count, RULE_MAX_ALLOW, L"allow", section, path);
    add_pinned_list(r, section, path);
}

static rule *find_rule(const wchar_t *name)
{
    int i;
    for (i = 0; i < g_rule_count; i++)
        if (paths_equal(g_rules[i].name, name))
            return &g_rules[i];
    return NULL;
}

static void add_alias(rule *r, const wchar_t *path)
{
    int i;
    /* A drive root would make every file of the drive the rule's. */
    if (r->alias_count >= RULE_MAX_ALIAS || wcslen(path) <= 3 || paths_equal(path, r->prefix))
        return;
    for (i = 0; i < r->alias_count; i++)
        if (paths_equal(path, r->alias[i]))
            return;
    paths_copy(r->alias[r->alias_count++], MAX_PATH, path);
}

/* Sets r's prefix and aliases from tmpl. FALSE if the folder exists nowhere. */
static BOOL set_prefix(rule *r, const wchar_t *tmpl)
{
    wchar_t at[2][MAX_PATH], real[2][MAX_PATH];
    int i, n = 0;
    /* AppData may be redirected to a share or too long a path; the profile's own still counts. */
    if (expand(tmpl, at[0]) && is_absolute(at[0]))
        n++;
    if (paths_expand_profile(tmpl, at[n], MAX_PATH)) {
        paths_normalize(at[n]);
        n += is_absolute(at[n]);
    }
    for (i = 0; i < n; i++)
        if (!r->prefix[0] && GetFileAttributesW(at[i]) != INVALID_FILE_ATTRIBUTES)
            paths_copy(r->prefix, MAX_PATH, at[i]);
    if (!r->prefix[0])
        return FALSE;
    for (i = 0; i < n; i++) {
        add_alias(r, at[i]);
        if (paths_final_path(at[i], FILE_FLAG_BACKUP_SEMANTICS, real[i], MAX_PATH))
            add_alias(r, real[i]);
    }
    return TRUE;
}

static BOOL apply_rule_section(const wchar_t *section, const wchar_t *name, const wchar_t *path)
{
    wchar_t prefix[MAX_PATH];
    wchar_t *parts[RULE_MAX_LEAVES + 1];
    rule *r;
    int i, n;

    if (!*name || find_rule(name) || g_rule_count >= MAX_RULES) {
        fwprintf(stderr, L"rules.ini [%ls]: ad boş, tekrar eden ya da kural sınırı dolu\n", section);
        return FALSE;
    }
    if (!ini_read(section, L"prefix", prefix, MAX_PATH, path))
        return FALSE;
    r = &g_rules[g_rule_count];
    ZeroMemory(r, sizeof(*r));
    if (!set_prefix(r, prefix)) {
        fwprintf(stderr, L"rules.ini [%ls]: klasör yok ya da geçersiz yol, atlandı: %ls\n", section, prefix);
        return FALSE;
    }
    if (!paths_copy(r->name_buf, ARRAYSIZE(r->name_buf), name))
        return FALSE;
    r->name = r->name_buf;
    r->guide = &GUIDE_GENERIC;

    /* Too long: empty, so every file under prefix is watched (more, never fewer). */
    ini_read(section, L"leaves", r->leaf_buf, ARRAYSIZE(r->leaf_buf), path);
    n = split_list(r->leaf_buf, parts, ARRAYSIZE(parts));
    if (n > RULE_MAX_LEAVES)
        fwprintf(stderr, L"rules.ini [%ls]: leaves en fazla %d ad; klasördeki her dosya izlenecek\n",
                 section, RULE_MAX_LEAVES);
    if (n == 0 || n > RULE_MAX_LEAVES || (n == 1 && wcscmp(parts[0], L"*") == 0)) {
        r->leaves = NULL; /* every file under prefix */
    } else {
        for (i = 0; i < n; i++)
            r->leaf_ptrs[i] = parts[i];
        r->leaf_ptrs[n] = NULL;
        r->leaves = r->leaf_ptrs;
    }
    add_allow_list(r, section, path);
    r->own_allow = r->allow_count;
    g_rule_count++;
    return TRUE;
}

BOOL rules_valid_sha256(const wchar_t *hex)
{
    int i;
    if (!hex)
        return FALSE;
    for (i = 0; i < RULE_SHA256_CCH - 1; i++)
        if (!((hex[i] >= L'0' && hex[i] <= L'9') || (hex[i] >= L'a' && hex[i] <= L'f')))
            return FALSE;
    return hex[i] == L'\0';
}

static BOOL dll_known(const rule *r, const wchar_t *sha256)
{
    int i;
    for (i = 0; i < r->dll_ok_count; i++)
        if (wcscmp(r->dll_ok[i], sha256) == 0)
            return TRUE;
    return FALSE;
}

static void apply_dll_section(rule *r, const wchar_t *section, const wchar_t *path)
{
    wchar_t buf[LIST_CCH];
    wchar_t *parts[RULE_MAX_DLL + 1];
    int i, n;
    ini_read(section, L"sha256", buf, ARRAYSIZE(buf), path);
    n = split_list(buf, parts, RULE_MAX_DLL + 1);
    for (i = 0; i < n; i++) {
        if (!rules_valid_sha256(parts[i])) {
            fwprintf(stderr, L"rules.ini [%ls]: geçersiz özet: %ls\n", section, parts[i]);
        } else if (dll_known(r, parts[i])) {
            continue;
        } else if (r->dll_ok_count >= RULE_MAX_DLL) {
            fwprintf(stderr, L"rules.ini [%ls]: en fazla %d özet\n", section, RULE_MAX_DLL);
            return;
        } else {
            wcscpy_s(r->dll_ok[r->dll_ok_count++], RULE_SHA256_CCH, parts[i]);
        }
    }
}

static BOOL apply_global_section(const wchar_t *section, const wchar_t *path)
{
    wchar_t buf[LIST_CCH];
    wchar_t *parts[MAX_EXTRA_GLOBAL];
    int i, n;
    ini_read(section, L"allow", buf, ARRAYSIZE(buf), path);
    n = split_list(buf, parts, MAX_EXTRA_GLOBAL);
    for (i = 0; i < n && g_extra_global_count < MAX_EXTRA_GLOBAL; i++)
        if (expand_absolute(parts[i], g_extra_global[g_extra_global_count], section))
            g_extra_global_count++;
    /* Off by default: in the M7 run dozens of short-lived processes opened the volume
       and the Create event carries no access mask to tell queries from reads. */
    g_raw_disk = GetPrivateProfileIntW(section, L"raw_disk", 0, path) != 0;
    ini_read(section, L"lang", buf, ARRAYSIZE(buf), path);
    g_lang = lang_parse(buf);
    return n > 0 || g_raw_disk;
}

int rules_load_ini(const wchar_t *path)
{
    wchar_t names[LIST_CCH];
    const wchar_t *sec;
    int applied = 0;
    DWORD got;

    g_lang = LANG_UNSET;
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES)
        return 0;
    got = GetPrivateProfileSectionNamesW(names, ARRAYSIZE(names), path);
    if (!got)
        return 0;
    if (got >= ARRAYSIZE(names) - 2) /* cut: the last name may be partial, the tail is lost */
        fwprintf(stderr, L"rules.ini: bölüm listesi çok uzun, sondaki bölümler okunmadı\n");
    for (sec = names; *sec; sec += wcslen(sec) + 1) {
        if (_wcsnicmp(sec, L"rule ", 5) == 0) {
            applied += apply_rule_section(sec, sec + 5, path);
        } else if (_wcsnicmp(sec, L"allow ", 6) == 0) {
            rule *r = find_rule(sec + 6);
            if (r) {
                add_allow_list(r, sec, path);
                applied++;
            } else {
                fwprintf(stderr, L"rules.ini [%ls]: böyle etkin bir kural yok\n", sec);
            }
        } else if (_wcsnicmp(sec, L"dll ", 4) == 0) {
            rule *r = find_rule(sec + 4);
            if (r) {
                apply_dll_section(r, sec, path);
                applied++;
            } else {
                fwprintf(stderr, L"rules.ini [%ls]: böyle etkin bir kural yok\n", sec);
            }
        } else if (_wcsicmp(sec, L"global") == 0) {
            applied += apply_global_section(sec, path);
        } else if (_wcsicmp(sec, L"rule-off") == 0) {
            /* handled after the loop */
        } else {
            fwprintf(stderr, L"rules.ini: bilinmeyen bölüm [%ls]\n", sec);
        }
    }
    /* After all sections, so [rule-off] may precede the rules it names. */
    {
        wchar_t buf[LIST_CCH];
        wchar_t *parts[MAX_RULES];
        int i, n;
        ini_read(L"rule-off", L"names", buf, ARRAYSIZE(buf), path);
        n = split_list(buf, parts, MAX_RULES);
        for (i = 0; i < n; i++) {
            rule *r = find_rule(parts[i]);
            if (r)
                r->disabled = TRUE;
        }
        applied += n > 0;
    }
    return applied;
}

void rules_add(const wchar_t *name, const wchar_t *prefix, const wchar_t *const *leaves,
               const wchar_t *allow)
{
    rule *r;
    if (g_rule_count >= MAX_RULES)
        return;
    r = &g_rules[g_rule_count];
    ZeroMemory(r, sizeof(*r));
    r->name = name;
    r->leaves = leaves;
    if (!paths_copy(r->prefix, MAX_PATH, prefix))
        return;
    paths_normalize(r->prefix);
    if (allow && paths_copy(r->allow[0], MAX_PATH, allow)) {
        paths_normalize(r->allow[0]);
        r->allow_count = r->own_allow = 1;
    }
    g_rule_count++;
}

void rules_add_pinned(const wchar_t *exe, const wchar_t *pin, BOOL orta)
{
    rule *r = g_rule_count ? &g_rules[g_rule_count - 1] : NULL;
    if (!r || r->pinned_count >= RULE_MAX_PINNED ||
        !paths_copy(r->pinned[r->pinned_count].exe, MAX_PATH, exe))
        return;
    paths_normalize(r->pinned[r->pinned_count].exe);
    r->pinned[r->pinned_count].pin = pin;
    r->pinned[r->pinned_count++].orta = orta;
}

void rules_set_deleted_dll_orta(BOOL on)
{
    if (g_rule_count)
        g_rules[g_rule_count - 1].deleted_dll_orta = on != FALSE;
}

void rules_add_decoy(const wchar_t *path)
{
    if (g_decoy_count >= MAX_DECOYS || !paths_copy(g_decoys[g_decoy_count], MAX_PATH, path))
        return;
    paths_normalize(g_decoys[g_decoy_count]);
    g_decoy_count++;
}

/* rules.ini and decoys.txt steer detection, so only files that no one but SYSTEM, admins and
   TrustedInstaller can write are applied. A non-admin could plant one in
   %ProgramData%\TokenWatch before the first run (the folder is re-secured, its files are not).
   The file is moved aside so the next save starts clean.
   shortcut: the warning goes only to the log, raise an alert once alerts start before rules. */
static BOOL config_trusted(const wchar_t *path)
{
    wchar_t aside[MAX_PATH], dir[MAX_PATH], *slash;
    DWORD granted, dir_granted;

    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES)
        return TRUE; /* nothing to load */
    /* The folder must be locked down first (main.c does it before rules_init), or a file
       could be swapped in between this check and the load. */
    if (!paths_copy(dir, MAX_PATH, path) || !(slash = wcsrchr(dir, L'\\')))
        return FALSE;
    *slash = L'\0';
    if (!paths_untrusted_rights(dir, &dir_granted) ||
        (dir_granted & (PATHS_WRITE_MASK | FILE_DELETE_CHILD))) {
        fwprintf(stderr, L"uyarı: %ls yönetici olmayanlarca yazılabiliyor, kurallar yüklenmedi\n", dir);
        return FALSE;
    }
    if (!paths_untrusted_rights(path, &granted)) {
        fwprintf(stderr, L"uyarı: %ls izinleri okunamadı, yüklenmedi\n", path);
        return FALSE; /* cannot tell: neither load nor move a file that may be the user's */
    }
    if (!(granted & PATHS_WRITE_MASK))
        return TRUE;
    if (!paths_format(aside, MAX_PATH, L"%ls.guvenilmez", path) ||
        !MoveFileExW(path, aside, MOVEFILE_REPLACE_EXISTING))
        fwprintf(stderr, L"uyarı: %ls kenara taşınamadı (%lu)\n", path, GetLastError());
    fwprintf(stderr, L"uyarı: %ls yönetici olmayan biri tarafından yazılabiliyor, yüklenmedi\n", path);
    return FALSE;
}

static BOOL decoys_trusted(void)
{
    wchar_t manifest[MAX_PATH];
    return expand(L"%ProgramData%\\TokenWatch\\decoys.txt", manifest) && config_trusted(manifest);
}

/* trusted: config_trusted(manifest) already ran (it is slow; callers run it outside g_lock). */
static void load_decoys(BOOL trusted)
{
    wchar_t manifest[MAX_PATH];
    char line[MAX_PATH * 3];
    FILE *f;

    if (!trusted || !expand(L"%ProgramData%\\TokenWatch\\decoys.txt", manifest))
        return;
    if (_wfopen_s(&f, manifest, L"rb") || !f)
        return;
    while (fgets(line, sizeof(line), f)) {
        wchar_t wide[MAX_PATH];
        size_t n = strcspn(line, "\r\n");
        line[n] = '\0';
        if (n == 0)
            continue;
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, line, -1, wide, MAX_PATH))
            rules_add_decoy(wide);
    }
    fclose(f);
}

/* Adds tmpl to the built-in allow folders of r unless it expands to one already there. */
static void add_allow_dir(rule *r, const wchar_t *tmpl,
                          BOOL (*expander)(const wchar_t *, wchar_t *, size_t))
{
    wchar_t dir[MAX_PATH];
    int i;
    if (r->allow_count >= RULE_MAX_ALLOW || !expander(tmpl, dir, MAX_PATH))
        return;
    paths_normalize(dir);
    for (i = 0; i < r->allow_count; i++)
        if (paths_equal(r->allow[i], dir))
            return;
    paths_copy(r->allow[r->allow_count++], MAX_PATH, dir);
}

BOOL rules_appdata_redirected(void)
{
    static const wchar_t *const VARS[] = { L"%APPDATA%", L"%LOCALAPPDATA%" };
    wchar_t now[MAX_PATH], def[MAX_PATH];
    size_t i;
    for (i = 0; i < ARRAYSIZE(VARS); i++)
        if (expand(VARS[i], now) && paths_expand_profile(VARS[i], def, MAX_PATH) &&
            !paths_equal(now, def))
            return TRUE;
    return FALSE;
}

void rules_init(void)
{
    size_t i;
    int j;

    rules_clear();
    for (i = 0; i < ARRAYSIZE(PROC_ACCESS_EXES); i++)
        if (!expand(PROC_ACCESS_EXES[i], g_proc_access[i]))
            g_proc_access[i][0] = L'\0';
    if (!expand(DRIVER_STORE, g_driver_store))
        g_driver_store[0] = L'\0';
    for (i = 0; i < ARRAYSIZE(TRUSTED_READER_DIRS); i++)
        if (!expand(TRUSTED_READER_DIRS[i], g_reader_dirs[i]))
            g_reader_dirs[i][0] = L'\0';
    for (i = 0; i < ARRAYSIZE(GLOBAL_ALLOW); i++)
        if (!expand(GLOBAL_ALLOW[i].dir, g_global_dirs[i]))
            g_global_dirs[i][0] = L'\0';

    for (i = 0; i < ARRAYSIZE(DEFAULT_RULES); i++) {
        const rule_template *t = &DEFAULT_RULES[i];
        rule *r = &g_rules[g_rule_count];
        ZeroMemory(r, sizeof(*r));
        if (!set_prefix(r, t->prefix))
            continue; /* not installed: skip silently */
        r->name = t->name;
        r->guide = t->guide;
        r->leaves = t->leaves;
        r->descendant_dup_ok = t->descendant_dup_ok;
        r->deleted_dll_orta = t->deleted_dll_orta;
        for (j = 0; j < RULE_MAX_ALLOW && t->allow[j]; j++) {
            add_allow_dir(r, t->allow[j], paths_expand_vars);
            add_allow_dir(r, t->allow[j], paths_expand_profile);
        }
        r->own_allow = r->allow_count;
        for (j = 0; j < RULE_MAX_EXCLUDE && t->exclude[j]; j++)
            if (expand(t->exclude[j], r->exclude[r->exclude_count]))
                r->exclude_count++;
        for (j = 0; j < RULE_MAX_SIGNER && t->signers[j]; j++)
            if (paths_copy(r->signers[r->signer_count], ARRAYSIZE(r->signers[0]), t->signers[j]))
                r->signer_count++;
        for (j = 0; j < RULE_MAX_SIGNER && t->pins[j]; j++)
            if (paths_copy(r->pins[r->pin_count], ARRAYSIZE(r->pins[0]), t->pins[j]))
                r->pin_count++;
        for (j = 0; j < RULE_MAX_PINNED && t->pinned[j].exe; j++)
            if (expand(t->pinned[j].exe, r->pinned[r->pinned_count].exe)) {
                r->pinned[r->pinned_count].pin = t->pinned[j].pin;
                r->pinned[r->pinned_count++].orta = t->pinned[j].orta;
            }
        g_rule_count++;
    }
    {
        wchar_t ini[MAX_PATH];
        if (expand(L"%ProgramData%\\TokenWatch\\rules.ini", ini)) {
            BOOL trusted = config_trusted(ini);
            /* An untrusted file that could not be moved aside is never edited or listed. */
            if (trusted || GetFileAttributesW(ini) == INVALID_FILE_ATTRIBUTES)
                rules_set_ini_path(ini);
            if (trusted && rules_load_ini(ini) > 0)
                wprintf(L"rules.ini uygulandı: %ls\n", ini);
        }
    }
    load_decoys(decoys_trusted());
}

const rule_guide *rules_guide(const rule *r)
{
    return r->guide;
}

const rule_guide *rules_general_guide(void) { return &GUIDE_ALL; }

int rules_all_guides(const rule_guide **out, int max)
{
    int i, n = 0;
    for (i = 0; i < (int)ARRAYSIZE(ALL_GUIDES) && n < max; i++)
        out[n++] = ALL_GUIDES[i];
    return n;
}

int rules_count(void) { return g_rule_count; }
const rule *rules_get(int i) { return &g_rules[i]; }
int rules_decoy_count(void) { return g_decoy_count; }

void rules_reload_decoys(void)
{
    BOOL trusted = decoys_trusted();
    AcquireSRWLockExclusive(&g_lock);
    g_decoy_count = 0;
    load_decoys(trusted);
    ReleaseSRWLockExclusive(&g_lock);
}

/* r's folder names: the prefix, then the aliases. NULL past the end. */
static const wchar_t *folder_at(const rule *r, int i)
{
    return i == 0 ? r->prefix : i <= r->alias_count ? r->alias[i - 1] : NULL;
}

/* skip: characters of the folder names to leave out (2: the drive, for shadow copies). */
static BOOL holds(const rule *r, const wchar_t *path, int skip)
{
    const wchar_t *dir;
    int i;
    for (i = 0; !r->disabled && (dir = folder_at(r, i)) != NULL; i++)
        if (paths_match(path, dir + skip, r->leaves))
            return TRUE;
    return FALSE;
}

const rule *rules_match(const wchar_t *path)
{
    int i;
    const rule *found = NULL;
    AcquireSRWLockShared(&g_lock);
    for (i = 0; i < g_decoy_count && !found; i++)
        if (paths_equal(path, g_decoys[i]))
            found = &g_decoy_rule;
    for (i = 0; i < g_rule_count && !found; i++)
        if (holds(&g_rules[i], path, 0))
            found = &g_rules[i];
    ReleaseSRWLockShared(&g_lock);
    return found;
}

/* Folder levels from dir down to path, or -1 if path is not under dir. */
static int levels_below(const wchar_t *dir, const wchar_t *path)
{
    const wchar_t *p;
    int n = 0;
    if (!paths_under_dir(path, dir))
        return -1;
    for (p = path + wcslen(dir); *p; p++)
        n += *p == L'\\';
    return n;
}

/* TRUE if dir is path or one of its two nearest parent folders. Higher ones (AppData\Local,
   the profile) are opened all the time and cannot be renamed while in use. */
static BOOL near_parent(const wchar_t *dir, const wchar_t *path)
{
    int up = levels_below(dir, path);
    return up >= 0 && up <= 2;
}

const rule *rules_match_dir(const wchar_t *dir, int max_below)
{
    const wchar_t *f;
    int i, k, below;
    const rule *found = NULL;
    AcquireSRWLockShared(&g_lock);
    for (i = 0; i < g_decoy_count && !found; i++)
        if (near_parent(dir, g_decoys[i]) && !paths_equal(dir, g_decoys[i]))
            found = &g_decoy_rule;
    for (i = 0; i < g_rule_count && !found; i++)
        for (k = 0; !g_rules[i].disabled && !found && (f = folder_at(&g_rules[i], k)) != NULL; k++)
            if (((below = levels_below(f, dir)) >= 0 && (max_below < 0 || below <= max_below)) ||
                near_parent(dir, f))
                found = &g_rules[i];
    ReleaseSRWLockShared(&g_lock);
    return found;
}

BOOL rules_dir_relevant(const wchar_t *dir)
{
    const wchar_t *f;
    int i, k;
    BOOL found = FALSE;
    AcquireSRWLockShared(&g_lock);
    for (i = 0; i < g_decoy_count && !found; i++)
        found = paths_under_dir(g_decoys[i], dir);
    for (i = 0; i < g_rule_count && !found; i++)
        for (k = 0; !found && (f = folder_at(&g_rules[i], k)) != NULL; k++)
            found = paths_under_dir(f, dir) || paths_under_dir(dir, f);
    ReleaseSRWLockShared(&g_lock);
    return found;
}

const rule *rules_match_shadow(const wchar_t *rest)
{
    int i;
    const rule *found = NULL;
    AcquireSRWLockShared(&g_lock);
    /* Rule paths are "X:\..."; compare without the drive letter. */
    for (i = 0; i < g_decoy_count && !found; i++)
        if (paths_equal(rest, g_decoys[i] + 2))
            found = &g_decoy_rule;
    for (i = 0; i < g_rule_count && !found; i++)
        if (holds(&g_rules[i], rest, 2))
            found = &g_rules[i];
    ReleaseSRWLockShared(&g_lock);
    return found;
}

static BOOL excluded(const rule *r, const wchar_t *exe)
{
    int i;
    for (i = 0; i < r->exclude_count; i++)
        if (paths_under_dir(exe, r->exclude[i]))
            return TRUE;
    return FALSE;
}

/* An allow entry that itself lies under an exclude prefix is an explicit user/built-in choice
   and beats the exclude; the exclude only removes the implicit coverage of its parent entry. */
static BOOL excluded_for(const rule *r, const wchar_t *exe, const wchar_t *allow_entry)
{
    return excluded(r, exe) && !excluded(r, allow_entry);
}

/* Caller holds g_lock. */
static const rule *owner_locked(const wchar_t *exe)
{
    int i, j;
    if (!exe)
        return NULL;
    for (i = 0; i < g_rule_count; i++)
        if (!g_rules[i].disabled)
            for (j = 0; j < g_rules[i].own_allow; j++)
                if (paths_under_dir(exe, g_rules[i].allow[j]) &&
                    !excluded_for(&g_rules[i], exe, g_rules[i].allow[j]))
                    return &g_rules[i];
    return NULL;
}

const rule *rules_owner(const wchar_t *exe)
{
    const rule *r;
    AcquireSRWLockShared(&g_lock);
    r = owner_locked(exe);
    ReleaseSRWLockShared(&g_lock);
    return r;
}

const rule *rules_raw_disk(void)
{
    return &g_raw_rule;
}

const rule *rules_etw_lost(void)
{
    return &g_lost_rule;
}

BOOL rules_raw_disk_enabled(void)
{
    BOOL on;
    AcquireSRWLockShared(&g_lock);
    on = g_raw_disk;
    ReleaseSRWLockShared(&g_lock);
    return on;
}

static BOOL globally_allowed(DWORD pid, const wchar_t *exe)
{
    size_t i;
    if (pid == SYSTEM_PID || pid == g_self_pid)
        return TRUE;
    if (!exe)
        return FALSE;
    for (i = 0; i < ARRAYSIZE(GLOBAL_ALLOW); i++)
        if (g_global_dirs[i][0] && paths_match(exe, g_global_dirs[i], GLOBAL_ALLOW[i].exes) &&
            (!GLOBAL_ALLOW[i].direct || !wcschr(exe + wcslen(g_global_dirs[i]) + 1, L'\\')))
            return TRUE;
    /* rules.ini entries: an exact exe path or a folder. */
    for (i = 0; i < (size_t)g_extra_global_count; i++)
        if (paths_under_dir(exe, g_extra_global[i]))
            return TRUE;
    return FALSE;
}

enum { DENIED, ALLOWED, ALLOWED_IF_SIGNED };

/* Caller holds g_lock. The signature check is left to the caller: it can be slow and must
   not run under the lock. A per-rule entry is an exact exe or a folder. */
static int allowed_locked(const rule *r, DWORD pid, const wchar_t *exe)
{
    int i;
    if (globally_allowed(pid, exe))
        return ALLOWED;
    if (!exe)
        return DENIED;
    for (i = 0; i < r->allow_count; i++)
        if (paths_under_dir(exe, r->allow[i]) && !excluded_for(r, exe, r->allow[i]))
            return ALLOWED_IF_SIGNED;
    return DENIED;
}

/* Next RDN of a DN at s: leading spaces skipped, ends at a ',' outside double quotes. */
/* *next: the comma after the RDN, or the end. Spaces around the RDN are not part of it. */
static const wchar_t *rdn_next(const wchar_t *s, size_t *len, const wchar_t **next)
{
    const wchar_t *e;
    BOOL quoted = FALSE;
    while (*s == L' ')
        s++;
    for (e = s; *e && (quoted || *e != L','); e++)
        if (*e == L'"')
            quoted = !quoted;
    *next = e;
    while (e > s && e[-1] == L' ')
        e--;
    *len = (size_t)(e - s);
    return s;
}

static BOOL dn_has_rdn(const wchar_t *dn, const wchar_t *rdn, size_t len)
{
    const wchar_t *s;
    size_t n;
    while (*dn) {
        s = rdn_next(dn, &n, &dn);
        if (n == len && wcsncmp(s, rdn, len) == 0)
            return TRUE;
        if (*dn)
            dn++;
    }
    return FALSE;
}

/* Every RDN of pin is an RDN of dn (exact, case-sensitive). A pin with no RDN never matches. */
static BOOL pin_matches(const wchar_t *pin, const wchar_t *dn)
{
    const wchar_t *s;
    size_t n;
    int found = 0;
    while (*pin) {
        s = rdn_next(pin, &n, &pin);
        if (n) {
            if (!dn_has_rdn(dn, s, n))
                return FALSE;
            found++;
        }
        if (*pin)
            pin++;
    }
    return found > 0;
}

/* r: the rule whose pins the signer must match, or NULL for none. pin_or_admin: in a
   user-writable folder only a matching pin will do (no pins or no r: refused). */
static BOOL signed_ok(const rule *r, DWORD pid, const wchar_t *exe, BOOL pin_or_admin)
{
    const wchar_t *dn = NULL;
    BOOL ok;
    int i;
    if (!g_sig_check)
        return TRUE;
    if (!g_sig_check(pid, exe, FALSE, &dn))
        return FALSE;
    if (!dn)
        return TRUE;
    if (!r)
        return !pin_or_admin;
    AcquireSRWLockShared(&g_lock);
    ok = r->pin_count == 0 && !pin_or_admin;
    for (i = 0; i < r->pin_count && !ok; i++)
        ok = pin_matches(r->pins[i], dn);
    ReleaseSRWLockShared(&g_lock);
    return ok;
}

BOOL rules_pin_ok(const rule *r, const wchar_t *dn)
{
    int i;
    BOOL ok = FALSE;
    if (!r || !dn || !dn[0])
        return FALSE;
    AcquireSRWLockShared(&g_lock);
    for (i = 0; i < r->pin_count && !ok; i++)
        ok = pin_matches(r->pins[i], dn);
    ReleaseSRWLockShared(&g_lock);
    return ok;
}

static BOOL from_user(const rule_pinned_exe *pe)
{
    return pe->pin == pe->pin_buf;
}

/* Unlike signed_ok, fails without a checker or a DN: the pin is the whole point. */
static BOOL pinned_signed(DWORD pid, const wchar_t *exe, const wchar_t *pin)
{
    const wchar_t *dn = NULL;
    return g_sig_check && g_sig_check(pid, exe, TRUE, &dn) && dn && pin_matches(pin, dn);
}

/* TRUE if a pinned entry (ORTA or not) of r for exactly exe holds. An exe may have several:
   the user allowed it again after its signer changed. */
static BOOL pinned_ok(const rule *r, DWORD pid, const wchar_t *exe, BOOL orta, BOOL user_only)
{
    /* Copies: rules_unallow may move entries while a signature is checked outside the lock. */
    wchar_t pins[RULE_MAX_PINNED][ARRAYSIZE(r->pinned[0].pin_buf)];
    int i, n = 0;
    BOOL ok = FALSE;
    AcquireSRWLockShared(&g_lock);
    for (i = 0; exe && i < r->pinned_count; i++) {
        const rule_pinned_exe *pe = &r->pinned[i];
        if (!pe->orta == !orta && (!user_only || from_user(pe)) && paths_equal(exe, pe->exe) &&
            paths_copy(pins[n], ARRAYSIZE(pins[n]), pe->pin))
            n++;
    }
    ReleaseSRWLockShared(&g_lock);
    for (i = 0; i < n && !ok; i++)
        ok = pinned_signed(pid, exe, pins[i]);
    return ok;
}

static BOOL allowed(const rule *r, DWORD pid, const wchar_t *exe, BOOL user_pins_only)
{
    int v;
    AcquireSRWLockShared(&g_lock);
    v = allowed_locked(r, pid, exe);
    ReleaseSRWLockShared(&g_lock);
    return v == ALLOWED || (v == ALLOWED_IF_SIGNED && signed_ok(r, pid, exe, FALSE)) ||
           pinned_ok(r, pid, exe, FALSE, user_pins_only);
}

BOOL rules_allowed(const rule *r, DWORD pid, const wchar_t *exe)
{
    return allowed(r, pid, exe, FALSE);
}

BOOL rules_orta_reader(const rule *r, DWORD pid, const wchar_t *exe)
{
    return pinned_ok(r, pid, exe, TRUE, FALSE);
}

BOOL rules_proc_access_allowed(const rule *r, DWORD pid, const wchar_t *exe)
{
    size_t i;
    if (allowed(r, pid, exe, TRUE))
        return TRUE;
    for (i = 0; exe && i < ARRAYSIZE(g_proc_access); i++)
        if (g_proc_access[i][0] && paths_equal(exe, g_proc_access[i]))
            return TRUE;
    return exe && g_driver_store[0] && paths_under_dir(exe, g_driver_store) &&
           signed_ok(NULL, pid, exe, FALSE);
}

BOOL rules_is_console_host(const wchar_t *exe)
{
    /* ETW thread (and tests) only, so the lazy fill needs no lock. */
    if (!g_conhost[0] && !expand(L"%SystemRoot%\\System32\\conhost.exe", g_conhost))
        g_conhost[0] = L'\0';
    return exe && g_conhost[0] && paths_equal(exe, g_conhost);
}

BOOL rules_trusted_reader(DWORD pid, const wchar_t *exe)
{
    size_t i;
    const rule *owner;
    BOOL placed;
    if (!exe)
        return FALSE;
    /* A protected app's own exe (Discord, Steam...), or anything under Program Files. */
    AcquireSRWLockShared(&g_lock);
    owner = owner_locked(exe);
    ReleaseSRWLockShared(&g_lock);
    placed = owner != NULL;
    for (i = 0; !placed && i < ARRAYSIZE(g_reader_dirs); i++)
        placed = g_reader_dirs[i][0] && paths_under_dir(exe, g_reader_dirs[i]);
    /* A signed exe in a folder users can write (Steam's, a Program Files subfolder an
       installer left open) may be any copied binary: only its owner's pin vouches there. */
    return placed && signed_ok(owner, pid, exe, TRUE);
}

/* ---- Runtime changes ------------------------------------------------------- */

#define MAX_LIST_PARTS 128

void rules_set_ini_path(const wchar_t *path)
{
    AcquireSRWLockExclusive(&g_lock);
    if (!paths_copy(g_ini, MAX_PATH, path))
        g_ini[0] = L'\0';
    ReleaseSRWLockExclusive(&g_lock);
}

int rules_builtin_count(void)
{
    return (int)ARRAYSIZE(DEFAULT_RULES);
}

const wchar_t *rules_builtin_name(int i)
{
    return i >= 0 && i < (int)ARRAYSIZE(DEFAULT_RULES) ? DEFAULT_RULES[i].name : NULL;
}

static BOOL has_non_ascii(const wchar_t *s)
{
    for (; *s; s++)
        if (*s > 0x7F)
            return TRUE;
    return FALSE;
}

/* Makes sure g_ini can take writes of the given strings. A missing or empty file is created
   as UTF-16LE (BOM); an existing ANSI file stays ANSI, so non-ASCII text is refused rather
   than silently turned into '?'. Caller holds the exclusive lock. */
static DWORD ini_prepare(const wchar_t *a, const wchar_t *b)
{
    static const BYTE BOM[2] = { 0xFF, 0xFE };
    BYTE head[2] = { 0, 0 };
    DWORD got = 0, put;
    HANDLE h;
    BOOL empty = FALSE;

    if (!g_ini[0])
        return ERROR_PATH_NOT_FOUND;
    h = CreateFileW(g_ini, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        BOOL ok = ReadFile(h, head, 2, &got, NULL);
        CloseHandle(h);
        if (!ok)
            return GetLastError();
        empty = got == 0;
        if (!empty) {
            if (got == 2 && head[0] == BOM[0] && head[1] == BOM[1])
                return ERROR_SUCCESS;
            return has_non_ascii(a) || (b && has_non_ascii(b)) ? ERROR_NO_UNICODE_TRANSLATION
                                                               : ERROR_SUCCESS;
        }
    } else if (GetLastError() != ERROR_FILE_NOT_FOUND) {
        return GetLastError();
    }
    h = CreateFileW(g_ini, GENERIC_WRITE, 0, NULL, empty ? OPEN_EXISTING : CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return GetLastError();
    if (!WriteFile(h, BOM, 2, &put, NULL) || put != 2) {
        DWORD e = GetLastError();
        CloseHandle(h);
        return e ? e : ERROR_WRITE_FAULT;
    }
    CloseHandle(h);
    paths_own_by_admins(g_ini); /* else config_trusted would refuse it (fails in unelevated tests) */
    return ERROR_SUCCESS;
}

/* Stored entries may hold %VAR%; memory holds them expanded. */
static BOOL same_entry(const wchar_t *a, const wchar_t *b)
{
    wchar_t na[MAX_PATH], nb[MAX_PATH];
    if (!expand(a, na) && !paths_copy(na, MAX_PATH, a))
        return paths_equal(a, b);
    if (!expand(b, nb) && !paths_copy(nb, MAX_PATH, b))
        return paths_equal(a, b);
    paths_normalize(na);
    paths_normalize(nb);
    return paths_equal(na, nb);
}

/* No ';' (list separator) and no control character: a line break would start new keys or
   sections in rules.ini (a signer DN is the certificate's, not ours). */
static BOOL ini_safe(const wchar_t *s)
{
    for (; *s; s++)
        if (*s == L';' || *s < 0x20)
            return FALSE;
    return TRUE;
}

/* Adds item to / removes every copy of it from the ';' list section/key in rules.ini.
   Caller holds the exclusive lock. Nothing is written when the list would not change;
   *changed (optional) tells whether it did. A list too long to be read back whole is never
   rewritten (ERROR_BUFFER_OVERFLOW): that would drop its tail. */
static DWORD list_edit(const wchar_t *section, const wchar_t *key, const wchar_t *item, BOOL add,
                       BOOL *changed)
{
    wchar_t buf[LIST_CCH], joined[LIST_CCH];
    wchar_t *parts[MAX_LIST_PARTS + 1];
    int i, k, n, found = 0;
    size_t len = 0;
    DWORD e;

    if (changed)
        *changed = FALSE;
    if (!ini_safe(item) || !ini_safe(section))
        return ERROR_INVALID_PARAMETER;
    if (!add && (!g_ini[0] || GetFileAttributesW(g_ini) == INVALID_FILE_ATTRIBUTES))
        return ERROR_SUCCESS;
    e = ini_prepare(section, item);
    if (e != ERROR_SUCCESS)
        return e;
    if (GetPrivateProfileStringW(section, key, L"", buf, LIST_CCH, g_ini) >= LIST_CCH - 1)
        return ERROR_BUFFER_OVERFLOW;
    n = split_list(buf, parts, MAX_LIST_PARTS + 1);
    if (n > MAX_LIST_PARTS)
        return ERROR_BUFFER_OVERFLOW;
    for (i = k = 0; i < n; i++) {
        if (same_entry(parts[i], item))
            found++;
        else
            parts[k++] = parts[i];
    }
    if (add ? found > 0 : found == 0)
        return ERROR_SUCCESS;
    if (add) {
        if (n >= MAX_LIST_PARTS)
            return ERROR_INSUFFICIENT_BUFFER;
        parts[n++] = (wchar_t *)item;
    } else {
        n = k;
    }
    joined[0] = L'\0';
    for (i = 0; i < n; i++) {
        size_t l = wcslen(parts[i]);
        if (len + l + 2 > LIST_CCH)
            return ERROR_INSUFFICIENT_BUFFER;
        if (i)
            joined[len++] = L';';
        memcpy(joined + len, parts[i], l * sizeof(wchar_t));
        len += l;
        joined[len] = L'\0';
    }
    e = ini_prepare(joined, NULL);
    if (e != ERROR_SUCCESS)
        return e;
    if (!WritePrivateProfileStringW(section, key, n ? joined : NULL, g_ini))
        return GetLastError();
    if (!n) { /* drop the section too once nothing (no key, no comment) is left in it */
        wchar_t rest[4];
        if (GetPrivateProfileSectionW(section, rest, ARRAYSIZE(rest), g_ini) == 0)
            WritePrivateProfileStringW(section, NULL, NULL, g_ini);
    }
    if (changed)
        *changed = TRUE;
    return ERROR_SUCCESS;
}

/* No list/field separators (|, ;), no % expansion, and no control characters. */
static BOOL pinned_safe(const wchar_t *s)
{
    for (; *s; s++)
        if (*s == L'|' || *s == L';' || *s == L'%' || *s < 0x20)
            return FALSE;
    return TRUE;
}

/* Extracts the CN= and O= RDNs from signer verbatim and joins them as "<CN>, <O>". */
static BOOL build_pin(const wchar_t *signer, wchar_t *out, size_t cch)
{
    const wchar_t *p = signer, *cn = NULL, *o = NULL;
    size_t cn_len = 0, o_len = 0;

    if (!signer || !signer[0])
        return FALSE;
    while (*p) {
        size_t n = 0;
        const wchar_t *s = rdn_next(p, &n, &p);
        if (!cn && n > 3 && wcsncmp(s, L"CN=", 3) == 0) {
            cn = s;
            cn_len = n;
        } else if (!o && n > 2 && wcsncmp(s, L"O=", 2) == 0) {
            o = s;
            o_len = n;
        }
        if (*p)
            p++;
    }
    if (!cn || !o || cn_len + 2 + o_len >= cch)
        return FALSE;
    wmemcpy(out, cn, cn_len);
    out[cn_len] = L',';
    out[cn_len + 1] = L' ';
    wmemcpy(out + cn_len + 2, o, o_len);
    out[cn_len + 2 + o_len] = L'\0';
    return pinned_safe(out) && pin_matches(out, signer);
}

DWORD rules_allow_app(const wchar_t *rule_name, const wchar_t *exe, const wchar_t *signer,
                      BOOL admin_only)
{
    wchar_t path[MAX_PATH], section[80], pin[256], entry[MAX_PATH + 256 + 2];
    rule *r;
    int i;
    DWORD e;

    /* ';' and '|' separate list/pinned fields on reload; '%' triggers var expansion. */
    if (!rule_name || !exe || !is_absolute(exe) || !pinned_safe(exe) ||
        !paths_copy(path, MAX_PATH, exe) || !paths_format(section, ARRAYSIZE(section), L"allow %ls", rule_name))
        return ERROR_INVALID_PARAMETER;
    paths_normalize(path);

    if (!admin_only) {
        if (!build_pin(signer, pin, ARRAYSIZE(pin)) ||
            !paths_format(entry, ARRAYSIZE(entry), L"%ls|%ls", path, pin))
            return ERROR_INVALID_PARAMETER;
    }

    AcquireSRWLockExclusive(&g_lock);
    r = find_rule(rule_name);
    if (!r) {
        e = ERROR_NOT_FOUND;
    } else if (admin_only) {
        BOOL known = FALSE;
        for (i = 0; i < r->allow_count; i++)
            known = known || paths_equal(r->allow[i], path);
        if (known) {
            e = ERROR_SUCCESS; /* already allowed (rules.ini entry or built-in dir): write nothing,
                                  so a later unallow cannot drop a built-in allow */
        } else if (r->allow_count >= RULE_MAX_ALLOW) {
            e = ERROR_INSUFFICIENT_BUFFER;
        } else {
            e = list_edit(section, L"allow", path, TRUE, NULL);
            if (e == ERROR_SUCCESS)
                paths_copy(r->allow[r->allow_count++], MAX_PATH, path);
        }
    } else {
        BOOL known = FALSE;
        for (i = 0; i < r->pinned_count; i++)
            if (!r->pinned[i].orta && paths_equal(r->pinned[i].exe, path) &&
                r->pinned[i].pin && wcscmp(r->pinned[i].pin, pin) == 0)
                known = TRUE;
        if (known) {
            e = ERROR_SUCCESS;
        } else if (r->pinned_count >= RULE_MAX_PINNED) {
            e = ERROR_INSUFFICIENT_BUFFER;
        } else {
            e = list_edit(section, L"pinned", entry, TRUE, NULL);
            if (e == ERROR_SUCCESS) {
                rule_pinned_exe *pe = &r->pinned[r->pinned_count];
                paths_copy(pe->exe, MAX_PATH, path);
                paths_copy(pe->pin_buf, ARRAYSIZE(pe->pin_buf), pin);
                pe->pin = pe->pin_buf;
                pe->orta = FALSE;
                r->pinned_count++;
            }
        }
    }
    ReleaseSRWLockExclusive(&g_lock);
    return e;
}

DWORD rules_allow_dll(const wchar_t *rule_name, const wchar_t *sha256)
{
    wchar_t section[80];
    rule *r;
    DWORD e;

    if (!rule_name || !rules_valid_sha256(sha256) ||
        !paths_format(section, ARRAYSIZE(section), L"dll %ls", rule_name))
        return ERROR_INVALID_PARAMETER;

    AcquireSRWLockExclusive(&g_lock);
    r = find_rule(rule_name);
    if (!r)
        e = ERROR_NOT_FOUND;
    else if (dll_known(r, sha256))
        e = ERROR_SUCCESS;
    else if (r->dll_ok_count >= RULE_MAX_DLL)
        e = ERROR_INSUFFICIENT_BUFFER;
    else if ((e = list_edit(section, L"sha256", sha256, TRUE, NULL)) == ERROR_SUCCESS)
        wcscpy_s(r->dll_ok[r->dll_ok_count++], RULE_SHA256_CCH, sha256);
    ReleaseSRWLockExclusive(&g_lock);
    return e;
}

DWORD rules_allow_signer(const wchar_t *rule_name, const wchar_t *dn)
{
    wchar_t section[80];
    rule *r;
    int i;
    DWORD e;

    if (!rule_name || !dn || !dn[0] || !ini_safe(dn) ||
        wcslen(dn) >= ARRAYSIZE(g_rules[0].signers[0]) ||
        !paths_format(section, ARRAYSIZE(section), L"allow %ls", rule_name))
        return ERROR_INVALID_PARAMETER;

    AcquireSRWLockExclusive(&g_lock);
    r = find_rule(rule_name);
    for (i = 0; r && i < r->signer_count && wcscmp(r->signers[i], dn) != 0; i++)
        ;
    if (!r)
        e = ERROR_NOT_FOUND;
    else if (i < r->signer_count)
        e = ERROR_SUCCESS;
    else if (r->signer_count >= RULE_MAX_SIGNER)
        e = ERROR_INSUFFICIENT_BUFFER;
    else if ((e = list_edit(section, L"signer", dn, TRUE, NULL)) == ERROR_SUCCESS)
        wcscpy_s(r->signers[r->signer_count++], ARRAYSIZE(r->signers[0]), dn);
    ReleaseSRWLockExclusive(&g_lock);
    return e;
}

BOOL rules_signer_trusted(const rule *r, const wchar_t *dn)
{
    int i;
    BOOL ok = FALSE;
    if (!r || !dn || !dn[0])
        return FALSE;
    AcquireSRWLockShared(&g_lock);
    for (i = 0; i < r->signer_count && !ok; i++)
        ok = r->signers[i][0] && wcscmp(r->signers[i], dn) == 0;
    ReleaseSRWLockShared(&g_lock);
    return ok;
}

BOOL rules_dll_allowed(const rule *r, const wchar_t *sha256)
{
    BOOL ok;
    if (!r || !sha256)
        return FALSE;
    AcquireSRWLockShared(&g_lock);
    ok = dll_known(r, sha256);
    ReleaseSRWLockShared(&g_lock);
    return ok;
}

/* The exe part of a rules.ini "exe|pin" entry. FALSE if it is none. */
static BOOL pinned_entry_exe(const wchar_t *entry, wchar_t *exe)
{
    const wchar_t *bar = wcschr(entry, L'|');
    size_t n = bar ? (size_t)(bar - entry) : 0;
    if (!n || n >= MAX_PATH)
        return FALSE;
    wmemcpy(exe, entry, n);
    exe[n] = L'\0';
    while (n && (exe[n - 1] == L' ' || exe[n - 1] == L'\t'))
        exe[--n] = L'\0';
    return n > 0;
}

/* Removes every pinned= entry for path, whatever its pin. Caller holds the exclusive lock. */
static DWORD unpin_locked(const wchar_t *section, rule *r, const wchar_t *path, BOOL *removed)
{
    wchar_t buf[LIST_CCH], exe[MAX_PATH];
    wchar_t *parts[MAX_LIST_PARTS];
    int i, k, n;
    DWORD e;
    if (!g_ini[0] || GetFileAttributesW(g_ini) == INVALID_FILE_ATTRIBUTES)
        return ERROR_SUCCESS;
    if (GetPrivateProfileStringW(section, L"pinned", L"", buf, LIST_CCH, g_ini) >= LIST_CCH - 1)
        return ERROR_BUFFER_OVERFLOW;
    n = split_list(buf, parts, MAX_LIST_PARTS);
    for (i = 0; i < n; i++) {
        BOOL gone;
        if (!pinned_entry_exe(parts[i], exe) || !same_entry(exe, path))
            continue;
        e = list_edit(section, L"pinned", parts[i], FALSE, &gone);
        if (e != ERROR_SUCCESS)
            return e;
        *removed = *removed || gone;
    }
    for (i = k = 0; r && i < r->pinned_count; i++) {
        if (from_user(&r->pinned[i]) && same_entry(r->pinned[i].exe, path))
            continue;
        if (k != i) {
            BOOL user = from_user(&r->pinned[i]);
            r->pinned[k] = r->pinned[i];
            if (user)
                r->pinned[k].pin = r->pinned[k].pin_buf;
        }
        k++;
    }
    if (r)
        r->pinned_count = k;
    return ERROR_SUCCESS;
}

DWORD rules_unallow(const wchar_t *rule_name, const wchar_t *exe)
{
    wchar_t path[MAX_PATH], section[80] = L"";
    wchar_t (*list)[MAX_PATH];
    int *count;
    rule *r = NULL;
    int i, own;
    BOOL removed;
    DWORD e;

    if (!exe || !paths_copy(path, MAX_PATH, exe) ||
        (rule_name && !paths_format(section, ARRAYSIZE(section), L"allow %ls", rule_name)))
        return ERROR_INVALID_PARAMETER;
    paths_normalize(path);

    AcquireSRWLockExclusive(&g_lock);
    if (rule_name) {
        /* No loaded rule for an [allow X] whose app is not installed: the entry still goes
           from the file, there is just nothing in memory. */
        r = find_rule(rule_name);
        list = r ? r->allow : NULL;
        count = r ? &r->allow_count : NULL;
    } else {
        list = g_extra_global;
        count = &g_extra_global_count;
    }
    own = r ? r->own_allow : 0; /* the app's own folders are no [allow X] entries */
    e = list_edit(rule_name ? section : L"global", L"allow", path, FALSE, &removed);
    if (e == ERROR_SUCCESS && rule_name)
        e = unpin_locked(section, r, path, &removed);
    if (e == ERROR_SUCCESS && !removed)
        e = ERROR_NOT_FOUND; /* not a rules.ini entry (e.g. built-in dir): memory stays */
    if (removed && list) {
        int k = own;
        for (i = own; i < *count; i++) /* every copy; path may still hold %VAR% */
            if (!same_entry(list[i], path)) {
                if (k != i)
                    wmemcpy(list[k], list[i], MAX_PATH);
                k++;
            }
        *count = k;
    }
    ReleaseSRWLockExclusive(&g_lock);
    return e;
}

int rules_user_allows(rules_user_allow *out, int max)
{
    wchar_t names[4096], buf[LIST_CCH];
    wchar_t *parts[MAX_LIST_PARTS];
    const wchar_t *sec;
    int total = 0;

    if (!g_ini[0] || GetFileAttributesW(g_ini) == INVALID_FILE_ATTRIBUTES ||
        !GetPrivateProfileSectionNamesW(names, ARRAYSIZE(names), g_ini))
        return 0;
    for (sec = names; *sec; sec += wcslen(sec) + 1) {
        const wchar_t *rname;
        int i, n;
        if (_wcsnicmp(sec, L"allow ", 6) == 0)
            rname = sec + 6;
        else if (_wcsicmp(sec, L"global") == 0)
            rname = L"";
        else
            continue;
        GetPrivateProfileStringW(sec, L"allow", L"", buf, LIST_CCH, g_ini);
        n = split_list(buf, parts, MAX_LIST_PARTS);
        for (i = 0; i < n && total < max; i++) {
            if (!paths_copy(out[total].rule, ARRAYSIZE(out[total].rule), rname) ||
                !paths_copy(out[total].path, MAX_PATH, parts[i]))
                continue;
            total++;
        }
        if (!rname[0])
            continue;
        GetPrivateProfileStringW(sec, L"pinned", L"", buf, LIST_CCH, g_ini);
        n = split_list(buf, parts, MAX_LIST_PARTS);
        for (i = 0; i < n && total < max; i++)
            if (paths_copy(out[total].rule, ARRAYSIZE(out[total].rule), rname) &&
                pinned_entry_exe(parts[i], out[total].path))
                total++;
    }
    return total;
}

DWORD rules_set_enabled(const wchar_t *name, BOOL on)
{
    rule *r;
    int i;
    BOOL known;
    DWORD e;

    if (!name)
        return ERROR_INVALID_PARAMETER;
    AcquireSRWLockExclusive(&g_lock);
    r = find_rule(name);
    known = r != NULL;
    for (i = 0; !known && i < rules_builtin_count(); i++)
        known = paths_equal(name, DEFAULT_RULES[i].name);
    e = known ? list_edit(L"rule-off", L"names", name, !on, NULL) : ERROR_NOT_FOUND;
    if (e == ERROR_SUCCESS && r)
        r->disabled = !on;
    ReleaseSRWLockExclusive(&g_lock);
    return e;
}

DWORD rules_set_raw_disk(BOOL on)
{
    DWORD e;
    AcquireSRWLockExclusive(&g_lock);
    e = ini_prepare(L"global", NULL);
    if (e == ERROR_SUCCESS && !WritePrivateProfileStringW(L"global", L"raw_disk",
                                                          on ? L"1" : L"0", g_ini))
        e = GetLastError();
    if (e == ERROR_SUCCESS)
        g_raw_disk = on != FALSE;
    ReleaseSRWLockExclusive(&g_lock);
    return e;
}

tw_lang rules_lang(void)
{
    return g_lang;
}

BOOL rules_set_lang(tw_lang l)
{
    BOOL ok;
    if (l != LANG_TR && l != LANG_EN)
        return FALSE;
    AcquireSRWLockExclusive(&g_lock);
    ok = ini_prepare(L"global", NULL) == ERROR_SUCCESS &&
         WritePrivateProfileStringW(L"global", L"lang", lang_code(l), g_ini);
    if (ok)
        g_lang = l;
    ReleaseSRWLockExclusive(&g_lock);
    return ok;
}
