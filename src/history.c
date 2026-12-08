#include "history.h"
#include "detect.h"
#include "paths.h"

#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define MAX_LINE_BYTES 8192
/* shortcut: reads the tail of the file up to this size; a 1000-line window is far smaller */
#define MAX_READ_BYTES (16 * 1024 * 1024)

enum { F_ZAMAN = 1, F_SEV = 2, F_ACTION = 4, F_RULE = 8, F_FILE = 16, F_PID = 32, F_EXE = 64, F_ALL = 127 };

/* Parses a JSON string at *p (on the opening quote) into dst (cch wchar). Advances *p past
   the closing quote. FALSE on bad syntax or if the value does not fit. */
static BOOL parse_string(const wchar_t **p, wchar_t *dst, size_t cch)
{
    const wchar_t *s = *p;
    size_t n = 0;
    if (*s != L'"') return FALSE;
    s++;
    for (;;) {
        wchar_t c = *s;
        if (c == 0) return FALSE;
        s++;
        if (c == L'"') break;
        if (c == L'\\') {
            c = *s;
            if (c == 0) return FALSE;
            s++;
            switch (c) {
            case L'"': case L'\\': case L'/': break;
            case L'n': c = L'\n'; break;
            case L'r': c = L'\r'; break;
            case L't': c = L'\t'; break;
            case L'b': c = L'\b'; break;
            case L'f': c = L'\f'; break;
            case L'u': {
                int i;
                unsigned v = 0;
                for (i = 0; i < 4; i++) {
                    wchar_t h = s[i];
                    if (h >= L'0' && h <= L'9') v = v * 16 + (unsigned)(h - L'0');
                    else if (h >= L'a' && h <= L'f') v = v * 16 + (unsigned)(h - L'a' + 10);
                    else if (h >= L'A' && h <= L'F') v = v * 16 + (unsigned)(h - L'A' + 10);
                    else return FALSE;
                }
                s += 4;
                c = (wchar_t)v;
                break;
            }
            default: return FALSE;
            }
        }
        if (n + 1 >= cch) return FALSE;
        dst[n++] = c;
    }
    dst[n] = 0;
    *p = s;
    return TRUE;
}

static const wchar_t *skip_ws(const wchar_t *s)
{
    while (*s == L' ' || *s == L'\t') s++;
    return s;
}

static BOOL digits(const wchar_t *s, int n, unsigned *v)
{
    int i;
    *v = 0;
    for (i = 0; i < n; i++) {
        if (s[i] < L'0' || s[i] > L'9') return FALSE;
        *v = *v * 10 + (unsigned)(s[i] - L'0');
    }
    return TRUE;
}

/* YYYY-MM-DDTHH:MM:SS.mmmZ (UTC) */
static BOOL parse_time(const wchar_t *s, FILETIME *ft)
{
    unsigned y, mo, d, h, mi, sec, ms;
    SYSTEMTIME st;
    ULARGE_INTEGER u;
    if (wcslen(s) != 24) return FALSE;
    if (s[4] != L'-' || s[7] != L'-' || s[10] != L'T' || s[13] != L':' || s[16] != L':' ||
        s[19] != L'.' || s[23] != L'Z') return FALSE;
    if (!digits(s, 4, &y) || !digits(s + 5, 2, &mo) || !digits(s + 8, 2, &d) ||
        !digits(s + 11, 2, &h) || !digits(s + 14, 2, &mi) || !digits(s + 17, 2, &sec) ||
        !digits(s + 20, 3, &ms)) return FALSE;
    ZeroMemory(&st, sizeof(st));
    st.wYear = (WORD)y; st.wMonth = (WORD)mo; st.wDay = (WORD)d;
    st.wHour = (WORD)h; st.wMinute = (WORD)mi; st.wSecond = (WORD)sec;
    if (!SystemTimeToFileTime(&st, ft)) return FALSE;
    u.LowPart = ft->dwLowDateTime;
    u.HighPart = ft->dwHighDateTime;
    u.QuadPart += (ULONGLONG)ms * 10000;
    ft->dwLowDateTime = u.LowPart;
    ft->dwHighDateTime = u.HighPart;
    return TRUE;
}

static BOOL parse_wide(const wchar_t *s, history_entry *out)
{
    wchar_t key[16], tmp[MAX_PATH * 2], tstr[32];
    unsigned seen = 0;

    s = skip_ws(s);
    if (*s != L'{') return FALSE;
    s = skip_ws(s + 1);
    ZeroMemory(out, sizeof(*out));
    for (;;) {
        wchar_t *dst = tmp;
        size_t cch = _countof(tmp);
        unsigned bit = 0;

        if (!parse_string(&s, key, _countof(key))) return FALSE;
        s = skip_ws(s);
        if (*s != L':') return FALSE;
        s = skip_ws(s + 1);

        if (wcscmp(key, L"pid") == 0) {
            unsigned long long v = 0;
            int nd = 0;
            while (*s >= L'0' && *s <= L'9') {
                v = v * 10 + (unsigned)(*s - L'0');
                if (++nd > 10 || v > 0xFFFFFFFFull) return FALSE;
                s++;
            }
            if (nd == 0) return FALSE;
            out->pid = (DWORD)v;
            seen |= F_PID;
        } else {
            if (wcscmp(key, L"zaman") == 0) { dst = tstr; cch = _countof(tstr); bit = F_ZAMAN; }
            else if (wcscmp(key, L"önem") == 0) { dst = out->sev; cch = _countof(out->sev); bit = F_SEV; }
            else if (wcscmp(key, L"eylem") == 0) { dst = out->action; cch = _countof(out->action); bit = F_ACTION; }
            else if (wcscmp(key, L"kural") == 0) { dst = out->rule; cch = _countof(out->rule); bit = F_RULE; }
            else if (wcscmp(key, L"dosya") == 0) { dst = out->file; cch = _countof(out->file); bit = F_FILE; }
            else if (wcscmp(key, L"exe") == 0) { dst = out->exe; cch = _countof(out->exe); bit = F_EXE; }
            /* unknown key: parsed into tmp and ignored, so new fields do not break old readers */
            if (!parse_string(&s, dst, cch)) return FALSE;
            if (bit == F_ZAMAN && !parse_time(tstr, &out->when)) return FALSE;
            seen |= bit;
        }

        s = skip_ws(s);
        if (*s == L',') { s = skip_ws(s + 1); continue; }
        if (*s == L'}') break;
        return FALSE;
    }
    return seen == F_ALL;
}

BOOL history_parse_line(const char *utf8, history_entry *out)
{
    wchar_t wide[MAX_LINE_BYTES];
    size_t len = strlen(utf8);
    int n;
    if (len == 0 || len >= MAX_LINE_BYTES) return FALSE;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, (int)len, wide, MAX_LINE_BYTES - 1);
    if (n <= 0) return FALSE;
    wide[n] = 0;
    return parse_wide(wide, out);
}

int history_load(const wchar_t *path, history_entry *out, int max, BOOL high_only)
{
    HANDLE h;
    LARGE_INTEGER size;
    char *buf, *end, *line;
    DWORD got = 0, want;
    int count = 0;

    if (max <= 0) return 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0) { CloseHandle(h); return 0; }
    want = size.QuadPart > MAX_READ_BYTES ? MAX_READ_BYTES : (DWORD)size.QuadPart;
    if (size.QuadPart > MAX_READ_BYTES) {
        LARGE_INTEGER off;
        off.QuadPart = size.QuadPart - MAX_READ_BYTES;
        if (!SetFilePointerEx(h, off, NULL, FILE_BEGIN)) { CloseHandle(h); return 0; }
    }
    buf = (char *)HeapAlloc(GetProcessHeap(), 0, (SIZE_T)want + 1);
    if (!buf) { CloseHandle(h); return 0; }
    if (!ReadFile(h, buf, want, &got, NULL)) got = 0;
    CloseHandle(h);
    buf[got] = 0;

    /* Walk lines from the end. A partial first line (tail read) simply fails to parse. */
    end = buf + got;
    while (end > buf && count < max) {
        char *nl = end;
        while (nl > buf && nl[-1] != '\n') nl--;
        line = nl;
        if (end > line && end[-1] == '\r') end--;
        *end = 0;
        if (history_parse_line(line, &out[count]) &&
            (!high_only || wcscmp(out[count].sev, severity_name(SEV_YUKSEK)) == 0))
            count++;
        end = nl > buf ? nl - 1 : buf;
    }
    HeapFree(GetProcessHeap(), 0, buf);
    return count;
}
