#ifndef TW_RULES_H
#define TW_RULES_H

/* Protected paths and allow-list table, environment variable expansion. */

#include <windows.h>

#include "lang.h"

#define RULE_MAX_ALLOW 16
#define RULE_MAX_ALIAS 3
#define RULE_MAX_LEAVES 16
#define RULE_MAX_EXCLUDE 4
#define RULE_MAX_DLL 32
#define RULE_MAX_SIGNER 8
#define RULE_MAX_PINNED 10
#define RULE_SHA256_CCH 65 /* 64 lowercase hex + NUL */

/* One exact exe path whose signer must match pin (CN and O, as rule.pins) in any folder,
   admin-only ones too: a name alone could be anyone's. */
typedef struct {
    wchar_t exe[MAX_PATH]; /* expanded, normalized */
    const wchar_t *pin;
    wchar_t pin_buf[256]; /* storage for entries from rules.ini / rules_allow_app */
    BOOL orta; /* FALSE: may touch the rule's files; TRUE: its reads alert ORTA, not YÜKSEK */
} rule_pinned_exe;

/* Response steps shown after a high severity alert (window detail pane and console). */
typedef struct {
    str_id title;
    str_id text;
} rule_guide;

typedef struct {
    const wchar_t *name;
    const rule_guide *guide;              /* NULL for the decoy rule */
    wchar_t prefix[MAX_PATH];             /* expanded, normalized; empty for the decoy rule */
    /* Other names of the same folder: its place when AppData is not redirected, and where a
       junction or symlink on the way leads (events carry the real path). */
    wchar_t alias[RULE_MAX_ALIAS][MAX_PATH];
    int alias_count;
    const wchar_t *const *leaves;         /* NULL-terminated; NULL = every file */
    wchar_t allow[RULE_MAX_ALLOW][MAX_PATH]; /* expanded allowed exe directory prefixes */
    int allow_count;
    /* The first own_allow entries are the app itself (built-in or [rule X]): an exact exe
       among them is a protected app. Later ones ([allow X]) only get access. */
    int own_allow;
    wchar_t exclude[RULE_MAX_EXCLUDE][MAX_PATH]; /* exes under these never belong to the rule */
    int exclude_count;
    wchar_t dll_ok[RULE_MAX_DLL][RULE_SHA256_CCH]; /* user-approved DLL digests */
    int dll_ok_count;
    wchar_t signers[RULE_MAX_SIGNER][256]; /* extra DLL signers trusted for this rule's processes (exact DN) */
    int signer_count;
    /* Signer pins for allowed exes in user-writable folders (rules.ini pin=): the exe's
       signer DN must contain every RDN of one pin ("CN=Discord Inc., O=Discord Inc.").
       CN and O only: the full DN changes on certificate renewal. Empty = any valid signature. */
    wchar_t pins[RULE_MAX_SIGNER][256];
    int pin_count;
    /* Built-in ones (measured false alarms) come first and cover files only; the user's own
       (pinned=, pin == pin_buf) cover the rule's processes too. */
    rule_pinned_exe pinned[RULE_MAX_PINNED];
    int pinned_count;
    /* A process this app started (or its starter...) taking its handles is ORTA, not
       YÜKSEK. Only for apps that start their own programs (a game launcher), never for one
       that opens downloaded or received files (browsers, chat apps). */
    BOOL descendant_dup_ok;
    /* Set only for Steam's built-in rule (PyInstaller helper that deletes its unpacked
       DLLs on exit); never from rules.ini. */
    BOOL deleted_dll_orta;
    BOOL is_decoy;
    BOOL disabled;                        /* rules.ini [rule-off]; skipped by matching */
    /* Storage for rules defined in rules.ini. */
    wchar_t name_buf[64];
    wchar_t leaf_buf[512];
    const wchar_t *leaf_ptrs[RULE_MAX_LEAVES + 1];
} rule;

/* Expands the built-in table, drops rules whose prefix does not exist, applies
   %ProgramData%\TokenWatch\rules.ini, loads decoy paths from decoys.txt. */
void rules_init(void);

/* Applies an INI file (format in README). Returns the number of sections applied;
   problems are printed to stderr. Callable after rules_init or rules_clear. */
int rules_load_ini(const wchar_t *path);

/* Test hooks: start from an empty table, then add entries. */
void rules_clear(void);
void rules_add(const wchar_t *name, const wchar_t *prefix, const wchar_t *const *leaves,
               const wchar_t *allow);
void rules_add_decoy(const wchar_t *path);
/* Adds a pinned exe entry (see rule_pinned_exe) to the last rule added. */
void rules_add_pinned(const wchar_t *exe, const wchar_t *pin, BOOL orta);
/* Test hook: sets deleted_dll_orta on the last rule added. */
void rules_set_deleted_dll_orta(BOOL on);

/* TRUE if AppData or LocalAppData is redirected (HKCU "User Shell Folders"). Rules then watch
   both places. A user may have moved it; malware may have, to blind a path-based tool. */
BOOL rules_appdata_redirected(void);

int rules_count(void);
const rule *rules_get(int i);
int rules_decoy_count(void);
/* Re-reads decoys.txt after the Status page installed or removed the decoys. */
void rules_reload_decoys(void);

/* Rule protecting path, or NULL. path must be a normalized DOS path. */
const rule *rules_match(const wchar_t *path);

/* Rule whose files a folder holds: the folder is a rule's prefix, lies under it (at most
   max_below levels; < 0 for any depth), or is up to two levels above it or above a decoy.
   Moving such a folder hides the files from rules_match. dir: normalized DOS path. */
const rule *rules_match_dir(const wchar_t *dir, int max_below);

/* TRUE if a protected file, or a folder near one, could lie in dir: dir is above or under a
   rule's folder (any depth, disabled rules too) or above a decoy. dir: normalized DOS path. */
BOOL rules_dir_relevant(const wchar_t *dir);

/* Rule for a path inside a shadow copy, given without the volume ("\Users\..."). */
const rule *rules_match_shadow(const wchar_t *rest);

/* Rule whose allowed exe prefixes contain exe ("protected process"), or NULL. */
const rule *rules_owner(const wchar_t *exe);

/* Pseudo rule for raw volume/disk opens (no guide). */
const rule *rules_raw_disk(void);

/* Pseudo rule for ETW event loss alerts (no guide). */
const rule *rules_etw_lost(void);

/* A rule name as stored (rule.name, events.jsonl) for display: the pseudo rules in the current
   language, any other name unchanged. */
const wchar_t *rules_display_name(const wchar_t *stored_rule_name);

/* Raw disk alerts are off unless rules.ini has [global] raw_disk=1. */
BOOL rules_raw_disk_enabled(void);

/* TRUE if the process may touch files of r: global allow list, or r's own allow prefixes
   with a valid signature matching r's pins (when a checker is set), or one of r's pinned
   exes (not ORTA) whose signer matches its pin (never without a checker). exe may be NULL. */
BOOL rules_allowed(const rule *r, DWORD pid, const wchar_t *exe);

/* TRUE if exe is one of r's ORTA pinned exes and its signer matches the entry's pin. */
BOOL rules_orta_reader(const rule *r, DWORD pid, const wchar_t *exe);

/* rules_allowed (without the built-in pinned exes: those are for files only) plus System32 processes
   that routinely open others (csrss, lsass, services, svchost, taskmgr). For foreign
   access to protected processes only. */
BOOL rules_proc_access_allowed(const rule *r, DWORD pid, const wchar_t *exe);

/* TRUE if exe is %SystemRoot%\System32\conhost.exe (admin-only path). */
BOOL rules_is_console_host(const wchar_t *exe);

/* TRUE if a pure memory read by exe needs no alert: a signed exe of a protected app, or a
   signed exe under Program Files, in a folder only admins can write; in a user-writable one
   only a protected app's exe whose signer matches its pins. Stealers usually run from
   AppData, Downloads or Temp. */
BOOL rules_trusted_reader(DWORD pid, const wchar_t *exe);

/* Signature checker for per-rule allowed exes: their folders (Discord, Telegram) are
   user-writable. NULL (default) disables the check, e.g. in unit tests. */
/* pid: the process running exe (0 when only the file is asked about). On TRUE, *dn is the
   signer subject DN (dllcheck_signer format) when exe sits in a user-writable folder, so the
   rule's pins are checked; NULL when the folder is admin-only (only an admin could plant a
   file there) or for pid 0. any_folder: the DN is wanted in an admin-only folder too (a
   pinned exe entry). The string must stay valid for the program's life. */
typedef BOOL (*rules_sig_check)(DWORD pid, const wchar_t *exe, BOOL any_folder,
                                const wchar_t **dn);
void rules_set_signature_check(rules_sig_check fn);

/* Response guide of r, or NULL (decoy). */
const rule_guide *rules_guide(const rule *r);

/* The "assume everything was stolen" step, shown before the rule guides on every YÜKSEK alert. */
const rule_guide *rules_general_guide(void);

/* Every distinct guide, for decoy hits. Returns the count written to out. */
int rules_all_guides(const rule_guide **out, int max);

/* Process id of this tool (global allow list). Defaults to GetCurrentProcessId(). */
void rules_set_self_pid(DWORD pid);

/* ---- Runtime changes (UI thread) ---------------------------------------------------
   Readers (rules_match, rules_allowed, ...) take a shared lock, the writers below an
   exclusive one, so the ETW thread may keep reading. Writers also update rules.ini.
   Return ERROR_SUCCESS or: ERROR_NOT_FOUND (no such rule), ERROR_NO_UNICODE_TRANSLATION
   (rules.ini is ANSI and the value is not ASCII), ERROR_INSUFFICIENT_BUFFER (list full),
   ERROR_BUFFER_OVERFLOW (a rules.ini list too long to rewrite safely; edit it by hand),
   otherwise GetLastError() of the failed write. */

/* rules.ini location. rules_init sets it; rules_clear keeps it. */
void rules_set_ini_path(const wchar_t *path);

/* Lets exe touch the files and processes of rule_name: [allow <rule_name>] allow= when admin_only is TRUE,
   or pinned=<exe>|<CN, O pin> when admin_only is FALSE (requires a verified signer with CN and O). */
DWORD rules_allow_app(const wchar_t *rule_name, const wchar_t *exe, const wchar_t *signer,
                      BOOL admin_only);

/* Exactly 64 lowercase hex digits. Uppercase is invalid: writer and reader both use lowercase. */
BOOL rules_valid_sha256(const wchar_t *hex);

/* Approves a DLL by content: adds sha256 to [dll <rule_name>] sha256= and to memory. Same
   returns as rules_allow_app, plus ERROR_INVALID_PARAMETER for a bad digest. */
DWORD rules_allow_dll(const wchar_t *rule_name, const wchar_t *sha256);

/* Trusts every DLL signed by dn for rule_name's processes: adds it to [allow <rule_name>]
   signer= and to memory. Same returns as rules_allow_dll; ERROR_INVALID_PARAMETER for an
   empty dn or one with ';' (the list separator). */
DWORD rules_allow_signer(const wchar_t *rule_name, const wchar_t *dn);

/* TRUE if dn (the dllcheck_signer subject string) equals, in full and case-sensitively, one of
   r's extra trusted DLL signers (rules.ini signer=). An empty dn never matches. */
BOOL rules_signer_trusted(const rule *r, const wchar_t *dn);

/* TRUE if dn matches one of r's signer pins (every RDN of the pin is in dn); FALSE if none. */
BOOL rules_pin_ok(const rule *r, const wchar_t *dn);

/* TRUE if sha256 (lowercase hex) is approved for r. */
BOOL rules_dll_allowed(const rule *r, const wchar_t *sha256);

/* Removes every copy of such an entry (allow= and pinned=, whatever its pin) from rules.ini
   and memory. rule_name NULL = [global]
   allow=. Works for an [allow X] whose rule is not loaded (file only). ERROR_NOT_FOUND when
   rules.ini has no such entry. */
DWORD rules_unallow(const wchar_t *rule_name, const wchar_t *exe);

/* rules.ini allow= entries, as written, and the exes of pinned= entries. rule[0] == 0: global. Returns the count. */
typedef struct {
    wchar_t rule[64];
    wchar_t path[MAX_PATH];
} rules_user_allow;
int rules_user_allows(rules_user_allow *out, int max);

/* Switches a rule off/on ([rule-off] names=). Built-in names not installed are accepted. */
DWORD rules_set_enabled(const wchar_t *name, BOOL on);

/* [global] raw_disk= */
DWORD rules_set_raw_disk(BOOL on);
/* Only [global] lang= of path (NULL: the default rules.ini), before anything is loaded.
   LANG_UNSET if missing, unknown or unreadable. The read waits as long as another process holds
   a lock on the file: secure the default folder first (paths_ensure_private_dir). admin_only:
   LANG_UNSET without opening the content if a non-admin has any right on the file. */
tw_lang rules_read_lang(const wchar_t *path, BOOL admin_only);
/* [global] lang= as last loaded or set; LANG_UNSET if missing or unknown (not chosen yet). */
tw_lang rules_lang(void);
/* Saves [global] lang=. FALSE for LANG_UNSET or if the write failed. */
BOOL rules_set_lang(tw_lang l);

/* Built-in rule names, installed or not. */
int rules_builtin_count(void);
const wchar_t *rules_builtin_name(int i);

#endif
