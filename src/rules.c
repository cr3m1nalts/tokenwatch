#include "rules.h"

#include <stdio.h>
#include <string.h>
#include <wchar.h>

#include "paths.h"

#define MAX_RULES 16
#define MAX_DECOYS 64
#define SYSTEM_PID 4

static const wchar_t *const BROWSER_LEAVES[] = {
    L"Cookies", L"Login Data", L"Web Data", L"Local State", NULL };
static const wchar_t *const FIREFOX_LEAVES[] = {
    L"cookies.sqlite", L"logins.json", L"key4.db", NULL };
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

static const rule_guide *const ALL_GUIDES[] = {
    &GUIDE_BROWSER, &GUIDE_DISCORD, &GUIDE_TELEGRAM, &GUIDE_STEAM };

typedef struct {
    const wchar_t *name;
    const rule_guide *guide;
    const wchar_t *prefix;
    const wchar_t *const *leaves;
    const wchar_t *allow[RULE_MAX_ALLOW];
} rule_template;

static const rule_template DEFAULT_RULES[] = {
    { L"chrome", &GUIDE_BROWSER, L"%LOCALAPPDATA%\\Google\\Chrome\\User Data", BROWSER_LEAVES,
      { L"%ProgramFiles%\\Google\\Chrome\\Application" } },
    { L"edge", &GUIDE_BROWSER, L"%LOCALAPPDATA%\\Microsoft\\Edge\\User Data", BROWSER_LEAVES,
      { L"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application",
        L"%ProgramFiles(x86)%\\Microsoft\\EdgeWebView",
        L"%ProgramFiles(x86)%\\Microsoft\\EdgeUpdate" } },
    { L"brave", &GUIDE_BROWSER, L"%LOCALAPPDATA%\\BraveSoftware\\Brave-Browser\\User Data",
      BROWSER_LEAVES, { L"%ProgramFiles%\\BraveSoftware\\Brave-Browser\\Application" } },
    { L"firefox", &GUIDE_BROWSER, L"%APPDATA%\\Mozilla\\Firefox\\Profiles", FIREFOX_LEAVES,
      { L"%ProgramFiles%\\Mozilla Firefox" } },
    { L"discord", &GUIDE_DISCORD, L"%APPDATA%\\discord\\Local Storage\\leveldb", NULL,
      { L"%LOCALAPPDATA%\\Discord" } },
    { L"telegram", &GUIDE_TELEGRAM, L"%APPDATA%\\Telegram Desktop\\tdata", NULL,
      { L"%APPDATA%\\Telegram Desktop" } },
    { L"steam", &GUIDE_STEAM, L"%ProgramFiles(x86)%\\Steam\\config", STEAM_LEAVES,
      { L"%ProgramFiles(x86)%\\Steam" } },
};

/* Global allow list: (directory, exe names). Directories are admin-writable only. */
static const wchar_t *const DEFENDER_EXES[] = { L"MsMpEng.exe", NULL };
static const wchar_t *const SEARCH_EXES[] = { L"SearchIndexer.exe", L"SearchProtocolHost.exe", NULL };

typedef struct {
    const wchar_t *dir;
    const wchar_t *const *exes;
} global_template;

static const global_template GLOBAL_ALLOW[] = {
    { L"%ProgramData%\\Microsoft\\Windows Defender\\Platform", DEFENDER_EXES },
    { L"%SystemRoot%\\System32", SEARCH_EXES },
};

static rule g_rules[MAX_RULES];
static int g_rule_count;
static rule g_decoy_rule;
static wchar_t g_decoys[MAX_DECOYS][MAX_PATH];
static int g_decoy_count;
static wchar_t g_global_dirs[ARRAYSIZE(GLOBAL_ALLOW)][MAX_PATH];
static DWORD g_self_pid;

static BOOL expand(const wchar_t *tmpl, wchar_t *out)
{
    DWORD n = ExpandEnvironmentStringsW(tmpl, out, MAX_PATH);
    if (n == 0 || n > MAX_PATH || wcschr(out, L'%'))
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
    if (!g_self_pid)
        g_self_pid = GetCurrentProcessId();
}

void rules_set_self_pid(DWORD pid)
{
    g_self_pid = pid;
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
        r->allow_count = 1;
    }
    g_rule_count++;
}

void rules_add_decoy(const wchar_t *path)
{
    if (g_decoy_count >= MAX_DECOYS || !paths_copy(g_decoys[g_decoy_count], MAX_PATH, path))
        return;
    paths_normalize(g_decoys[g_decoy_count]);
    g_decoy_count++;
}

static void load_decoys(void)
{
    wchar_t manifest[MAX_PATH];
    char line[MAX_PATH * 3];
    FILE *f;

    if (!expand(L"%ProgramData%\\TokenWatch\\decoys.txt", manifest))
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

void rules_init(void)
{
    size_t i;
    int j;

    rules_clear();
    for (i = 0; i < ARRAYSIZE(GLOBAL_ALLOW); i++)
        if (!expand(GLOBAL_ALLOW[i].dir, g_global_dirs[i]))
            g_global_dirs[i][0] = L'\0';

    for (i = 0; i < ARRAYSIZE(DEFAULT_RULES); i++) {
        const rule_template *t = &DEFAULT_RULES[i];
        rule *r = &g_rules[g_rule_count];
        ZeroMemory(r, sizeof(*r));
        if (!expand(t->prefix, r->prefix) ||
            GetFileAttributesW(r->prefix) == INVALID_FILE_ATTRIBUTES)
            continue; /* not installed: skip silently */
        r->name = t->name;
        r->guide = t->guide;
        r->leaves = t->leaves;
        for (j = 0; j < RULE_MAX_ALLOW && t->allow[j]; j++)
            if (expand(t->allow[j], r->allow[r->allow_count]))
                r->allow_count++;
        g_rule_count++;
    }
    load_decoys();
}

const rule_guide *rules_guide(const rule *r)
{
    return r->guide;
}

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

const rule *rules_match(const wchar_t *path)
{
    int i;
    for (i = 0; i < g_decoy_count; i++)
        if (paths_equal(path, g_decoys[i]))
            return &g_decoy_rule;
    for (i = 0; i < g_rule_count; i++)
        if (paths_match(path, g_rules[i].prefix, g_rules[i].leaves))
            return &g_rules[i];
    return NULL;
}

static BOOL globally_allowed(DWORD pid, const wchar_t *exe)
{
    size_t i;
    if (pid == SYSTEM_PID || pid == g_self_pid)
        return TRUE;
    if (!exe)
        return FALSE;
    for (i = 0; i < ARRAYSIZE(GLOBAL_ALLOW); i++)
        if (g_global_dirs[i][0] && paths_match(exe, g_global_dirs[i], GLOBAL_ALLOW[i].exes))
            return TRUE;
    return FALSE;
}

BOOL rules_allowed(const rule *r, DWORD pid, const wchar_t *exe)
{
    int i;
    if (globally_allowed(pid, exe))
        return TRUE;
    if (!exe)
        return FALSE;
    for (i = 0; i < r->allow_count; i++)
        if (paths_match(exe, r->allow[i], NULL))
            return TRUE;
    return FALSE;
}
