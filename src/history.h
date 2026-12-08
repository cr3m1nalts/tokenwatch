#ifndef TW_HISTORY_H
#define TW_HISTORY_H

/* Reader for events.jsonl, the alert log written by write_jsonl in alert.c. */

#include <windows.h>

typedef struct {
    FILETIME when;              /* UTC */
    wchar_t sev[16];
    wchar_t action[64];
    wchar_t rule[64];
    wchar_t file[MAX_PATH * 2];
    DWORD pid;
    wchar_t exe[MAX_PATH];
} history_entry;

/* Parses one UTF-8 line (no newline). FALSE for malformed, oversized or incomplete lines;
   out is only meaningful on TRUE. */
BOOL history_parse_line(const char *utf8, history_entry *out);

/* Loads the last max valid lines of the file at path, newest first (out[0] is the newest).
   Returns the count; 0 if the file is missing or empty. Broken lines are skipped. With
   high_only, only YÜKSEK lines count, so a flood of ORTA lines cannot push them out. */
int history_load(const wchar_t *path, history_entry *out, int max, BOOL high_only);

#endif
