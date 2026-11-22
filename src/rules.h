#ifndef TW_RULES_H
#define TW_RULES_H

/* Protected paths and allow-list table, environment variable expansion. */

#include <windows.h>

#define RULE_MAX_ALLOW 8
#define RULE_MAX_LEAVES 16

/* Response steps shown after a high severity alert (guide page and console). */
typedef struct {
    const wchar_t *title;
    const wchar_t *text;
} rule_guide;

typedef struct {
    const wchar_t *name;
    const rule_guide *guide;              /* NULL for the decoy rule */
    wchar_t prefix[MAX_PATH];             /* expanded, normalized; empty for the decoy rule */
    const wchar_t *const *leaves;         /* NULL-terminated; NULL = every file */
    wchar_t allow[RULE_MAX_ALLOW][MAX_PATH]; /* expanded allowed exe directory prefixes */
    int allow_count;
    BOOL is_decoy;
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

int rules_count(void);
const rule *rules_get(int i);
int rules_decoy_count(void);

/* Rule protecting path, or NULL. path must be a normalized DOS path. */
const rule *rules_match(const wchar_t *path);

/* Rule for a path inside a shadow copy, given without the volume ("\Users\..."). */
const rule *rules_match_shadow(const wchar_t *rest);

/* Rule whose allowed exe prefixes contain exe ("protected process"), or NULL. */
const rule *rules_owner(const wchar_t *exe);

/* Pseudo rule for raw volume/disk opens (no guide). */
const rule *rules_raw_disk(void);

/* Raw disk alerts are off unless rules.ini has [global] raw_disk=1. */
BOOL rules_raw_disk_enabled(void);

/* TRUE if the process may touch files of r: global allow list, or r's own allow prefixes
   with a valid signature (when a checker is set). exe may be NULL when unknown. */
BOOL rules_allowed(const rule *r, DWORD pid, const wchar_t *exe);

/* rules_allowed plus System32 processes that routinely open others (csrss, lsass,
   services, svchost, taskmgr). For foreign access to protected processes only. */
BOOL rules_proc_access_allowed(const rule *r, DWORD pid, const wchar_t *exe);

/* TRUE if a pure memory read by exe needs no alert: a signed exe of a protected app, or a
   signed exe under Program Files. Stealers usually run from AppData, Downloads or Temp. */
BOOL rules_trusted_reader(const wchar_t *exe);

/* Signature checker for per-rule allowed exes: their folders (Discord, Telegram) are
   user-writable. NULL (default) disables the check, e.g. in unit tests. */
typedef BOOL (*rules_sig_check)(const wchar_t *exe);
void rules_set_signature_check(rules_sig_check fn);

/* Response guide of r, or NULL (decoy). */
const rule_guide *rules_guide(const rule *r);

/* Every distinct guide, for decoy hits. Returns the count written to out. */
int rules_all_guides(const rule_guide **out, int max);

/* Process id of this tool (global allow list). Defaults to GetCurrentProcessId(). */
void rules_set_self_pid(DWORD pid);

#endif
