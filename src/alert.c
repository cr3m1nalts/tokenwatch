#include "alert.h"

#include <shellapi.h>
#include <stdio.h>
#include <wchar.h>

#include "paths.h"

#define QUEUE_MAX 256
#define HIGH_HISTORY 32
#define WM_TRAY (WM_APP + 1)
#define TRAY_ID 1

typedef struct {
    FILETIME when;
    severity sev;
    const wchar_t *action;
    const rule *rule;
    DWORD pid;
    wchar_t exe[MAX_PATH];
    wchar_t file[MAX_PATH * 2];
} alert_rec;

/* Queue: filled by the ETW thread, drained by the main thread. */
static CRITICAL_SECTION g_lock;
static HANDLE g_queue_event;
static alert_rec g_queue[QUEUE_MAX];
static int g_head, g_len;
static LONG g_dropped;

/* Main thread only. */
static wchar_t g_dir[MAX_PATH];
static wchar_t g_jsonl[MAX_PATH];
static wchar_t g_guide[MAX_PATH];
static alert_rec g_high[HIGH_HISTORY];
static int g_high_count;
static HWND g_wnd;
static NOTIFYICONDATAW g_nid;
static BOOL g_tray;

/* ---- escaping ---------------------------------------------------------- */

static BOOL append(wchar_t *out, size_t cch, size_t *n, const wchar_t *s)
{
    size_t len = wcslen(s);
    if (*n + len >= cch)
        return FALSE;
    wmemcpy(out + *n, s, len);
    *n += len;
    out[*n] = L'\0';
    return TRUE;
}

BOOL alert_escape_html(const wchar_t *in, wchar_t *out, size_t cch)
{
    size_t n = 0;
    wchar_t one[2] = { 0, 0 };
    if (cch == 0)
        return FALSE;
    out[0] = L'\0';
    for (; *in; in++) {
        const wchar_t *rep;
        switch (*in) {
        case L'&': rep = L"&amp;"; break;
        case L'<': rep = L"&lt;"; break;
        case L'>': rep = L"&gt;"; break;
        case L'"': rep = L"&quot;"; break;
        case L'\'': rep = L"&#39;"; break;
        default: one[0] = *in; rep = one; break;
        }
        if (!append(out, cch, &n, rep))
            return FALSE;
    }
    return TRUE;
}

BOOL alert_escape_json(const wchar_t *in, wchar_t *out, size_t cch)
{
    size_t n = 0;
    wchar_t tmp[8];
    if (cch == 0)
        return FALSE;
    out[0] = L'\0';
    for (; *in; in++) {
        const wchar_t *rep = tmp;
        if (*in == L'"')
            rep = L"\\\"";
        else if (*in == L'\\')
            rep = L"\\\\";
        else if (*in < 0x20)
            swprintf_s(tmp, ARRAYSIZE(tmp), L"\\u%04x", (unsigned)*in);
        else {
            tmp[0] = *in;
            tmp[1] = L'\0';
        }
        if (!append(out, cch, &n, rep))
            return FALSE;
    }
    return TRUE;
}

/* ---- output helpers ---------------------------------------------------- */

static void put(FILE *f, const wchar_t *s)
{
    char buf[4096];
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, buf, sizeof(buf), NULL, NULL);
    if (n > 1)
        fwrite(buf, 1, (size_t)n - 1, f);
}

static void put_html(FILE *f, const wchar_t *s)
{
    wchar_t esc[MAX_PATH * 12];
    put(f, alert_escape_html(s, esc, ARRAYSIZE(esc)) ? esc : L"(çok uzun)");
}

static const wchar_t *exe_or_unknown(const alert_rec *a)
{
    return a->exe[0] ? a->exe : L"<bilinmiyor>";
}

static const wchar_t *base_name(const wchar_t *path)
{
    const wchar_t *s = wcsrchr(path, L'\\');
    return s ? s + 1 : path;
}

static void format_local(const FILETIME *ft, wchar_t *out, size_t cch)
{
    FILETIME local;
    SYSTEMTIME st;
    FileTimeToLocalFileTime(ft, &local);
    FileTimeToSystemTime(&local, &st);
    swprintf_s(out, cch, L"%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay,
               st.wHour, st.wMinute, st.wSecond);
}

/* ---- queue ------------------------------------------------------------- */

HANDLE alert_queue_event(void)
{
    return g_queue_event;
}

void alert_emit(const decision *d, DWORD pid, const wchar_t *exe)
{
    alert_rec *a;
    EnterCriticalSection(&g_lock);
    if (g_len == QUEUE_MAX) {
        LeaveCriticalSection(&g_lock);
        InterlockedIncrement(&g_dropped);
        return;
    }
    a = &g_queue[(g_head + g_len) % QUEUE_MAX];
    g_len++;
    GetSystemTimeAsFileTime(&a->when);
    a->sev = d->sev;
    a->action = d->action;
    a->rule = d->rule;
    a->pid = pid;
    if (!exe || !paths_copy(a->exe, ARRAYSIZE(a->exe), exe))
        a->exe[0] = L'\0';
    if (!d->path || !paths_copy(a->file, ARRAYSIZE(a->file), d->path))
        a->file[0] = L'\0';
    LeaveCriticalSection(&g_lock);
    SetEvent(g_queue_event);
}

static BOOL dequeue(alert_rec *out)
{
    BOOL ok = FALSE;
    EnterCriticalSection(&g_lock);
    if (g_len > 0) {
        *out = g_queue[g_head];
        g_head = (g_head + 1) % QUEUE_MAX;
        g_len--;
        ok = TRUE;
    }
    LeaveCriticalSection(&g_lock);
    return ok;
}

/* ---- sinks ------------------------------------------------------------- */

static void write_jsonl(const alert_rec *a)
{
    wchar_t line[MAX_PATH * 8], file[MAX_PATH * 4], exe[MAX_PATH * 2];
    SYSTEMTIME st;
    FILE *f;

    FileTimeToSystemTime(&a->when, &st);
    if (!alert_escape_json(a->file, file, ARRAYSIZE(file)) ||
        !alert_escape_json(exe_or_unknown(a), exe, ARRAYSIZE(exe)))
        return;
    if (!paths_format(line, ARRAYSIZE(line),
                   L"{\"zaman\":\"%04u-%02u-%02uT%02u:%02u:%02u.%03uZ\",\"önem\":\"%ls\","
                   L"\"eylem\":\"%ls\",\"kural\":\"%ls\",\"dosya\":\"%ls\",\"pid\":%lu,\"exe\":\"%ls\"}\n",
                   st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond,
                   st.wMilliseconds, severity_name(a->sev), a->action, a->rule->name, file,
                   a->pid, exe))
        return;
    if (_wfopen_s(&f, g_jsonl, L"ab") || !f) {
        fwprintf(stderr, L"uyarı: kayıt yazılamadı: %ls\n", g_jsonl);
        return;
    }
    put(f, line);
    fclose(f);
}

static void print_console(const alert_rec *a)
{
    wprintf(L"[%ls] %ls  %ls (pid %lu) -> %ls: %ls\n", severity_name(a->sev), a->action,
            exe_or_unknown(a), a->pid, a->rule->name, a->file);
}

/* Guides for the affected rules, deduplicated. A decoy hit means a stealer is
   probably present, so every guide applies. */
static int affected_guides(const rule_guide **out, int max)
{
    int i, j, n = 0;
    for (i = 0; i < g_high_count; i++)
        if (g_high[i].rule->is_decoy)
            return rules_all_guides(out, max);
    for (i = 0; i < g_high_count && n < max; i++) {
        const rule_guide *g = rules_guide(g_high[i].rule);
        BOOL seen = FALSE;
        if (!g)
            continue;
        for (j = 0; j < n; j++)
            if (out[j] == g)
                seen = TRUE;
        if (!seen)
            out[n++] = g;
    }
    return n;
}

static void print_guide_console(const alert_rec *a)
{
    const rule_guide *gs[16];
    int i, n;
    if (a->rule->is_decoy) {
        wprintf(L"  Gerçek veri çalınmadı ama makinede büyük olasılıkla stealer var. Hepsini uygulayın:\n");
        n = rules_all_guides(gs, ARRAYSIZE(gs));
    } else {
        gs[0] = rules_guide(a->rule);
        n = gs[0] ? 1 : 0;
    }
    for (i = 0; i < n; i++)
        wprintf(L"  - %ls: %ls\n", gs[i]->title, gs[i]->text);
    wprintf(L"  Rehber: %ls\n", g_guide);
}

static const char GUIDE_STYLE[] =
    "body{font-family:system-ui,Segoe UI,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;"
    "line-height:1.5;color:#1b1b1f;background:#fafafa}"
    "h1{font-size:1.5em}h2{font-size:1.15em;margin-top:1.6em}"
    ".warn{background:#fff4e5;border-left:4px solid #e67700;padding:12px 16px}"
    "table{border-collapse:collapse;width:100%;font-size:.92em}"
    "td,th{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}"
    "code{word-break:break-all}.high{color:#c92a2a;font-weight:600}"
    "@media(prefers-color-scheme:dark){body{background:#17171a;color:#e8e8ea}"
    ".warn{background:#3a2a12}td,th{border-color:#333}}";

static void write_guide_page(void)
{
    const rule_guide *gs[16];
    wchar_t when[32];
    FILE *f;
    int i, j, n;
    BOOL decoy = FALSE;

    if (_wfopen_s(&f, g_guide, L"wb") || !f) {
        fwprintf(stderr, L"uyarı: rehber yazılamadı: %ls\n", g_guide);
        return;
    }
    fputs("<!doctype html><html lang=\"tr\"><head><meta charset=\"utf-8\">"
          "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
          "<title>TokenWatch uyarısı</title><style>", f);
    fputs(GUIDE_STYLE, f);
    fputs("</style></head><body><h1>TokenWatch: şüpheli erişim</h1>"
          "<p class=\"warn\"><strong>Bu adımları mümkünse başka bir cihazdan (telefon) yapın.</strong> "
          "Bu bilgisayardaki zararlı hâlâ çalışıyor olabilir ve yeni oturumunuzu da çalabilir.</p>"
          "<h2>Ne oldu</h2><table><tr><th>Zaman</th><th>Önem</th><th>Eylem</th><th>Süreç</th>"
          "<th>Dosya</th></tr>", f);
    for (i = g_high_count - 1; i >= 0; i--) {
        const alert_rec *a = &g_high[i];
        if (a->rule->is_decoy)
            decoy = TRUE;
        format_local(&a->when, when, ARRAYSIZE(when));
        put(f, L"<tr><td>");
        put(f, when);
        put(f, L"</td><td class=\"high\">");
        put(f, severity_name(a->sev));
        put(f, L"</td><td>");
        put(f, a->action);
        put(f, L"</td><td><code>");
        put_html(f, exe_or_unknown(a));
        put(f, L"</code></td><td><code>");
        put_html(f, a->file);
        put(f, L"</code> (");
        put_html(f, a->rule->name);
        put(f, L")</td></tr>");
    }
    put(f, L"</table><h2>Ne yapmalı</h2>");
    if (decoy)
        put(f, L"<p>Bir tuzak dosyaya erişildi. Gerçek veri çalınmadı ama makinede büyük olasılıkla "
               L"bilgi çalan bir zararlı var: aşağıdakilerin hepsini uygulayın.</p>");
    n = affected_guides(gs, ARRAYSIZE(gs));
    put(f, L"<ol>");
    for (i = 0; i < n; i++) {
        put(f, L"<li><strong>");
        put_html(f, gs[i]->title);
        put(f, L":</strong> ");
        put_html(f, gs[i]->text);
        put(f, L"</li>");
    }
    put(f, L"</ol><h2>Şüpheli program</h2><ul>");
    for (i = 0; i < g_high_count; i++) {
        BOOL dup = FALSE;
        for (j = 0; j < i; j++)
            if (paths_equal(g_high[j].exe, g_high[i].exe))
                dup = TRUE;
        if (dup)
            continue;
        put(f, L"<li><code>");
        put_html(f, exe_or_unknown(&g_high[i]));
        put(f, L"</code></li>");
    }
    put(f, L"</ul><p>Bu dosyayı silmeden önce antivirüsle tam tarama yapın.</p></body></html>\n");
    fclose(f);
}

/* Opens the guide through explorer.exe so the browser runs with the user's normal
   rights, not this tool's elevated token. */
static void open_guide(void)
{
    if (GetFileAttributesW(g_guide) != INVALID_FILE_ATTRIBUTES)
        ShellExecuteW(NULL, L"open", L"explorer.exe", g_guide, NULL, SW_SHOWNORMAL);
}

static void show_balloon(const alert_rec *a)
{
    if (!g_tray)
        return;
    g_nid.uFlags = NIF_INFO;
    g_nid.dwInfoFlags = NIIF_WARNING;
    wcscpy_s(g_nid.szInfoTitle, ARRAYSIZE(g_nid.szInfoTitle), L"TokenWatch — şüpheli erişim");
    /* Truncation is fine for the balloon text. */
    paths_format(g_nid.szInfo, ARRAYSIZE(g_nid.szInfo), L"%ls, %ls verisini %ls. Ne yapmalı için tıklayın.",
               a->exe[0] ? base_name(a->exe) : L"Bilinmeyen süreç", a->rule->name, a->action);
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

void alert_drain(void)
{
    alert_rec a;
    LONG dropped = InterlockedExchange(&g_dropped, 0);
    if (dropped)
        fwprintf(stderr, L"uyarı: kuyruk doldu, %ld uyarı kayboldu\n", dropped);

    while (dequeue(&a)) {
        print_console(&a);
        write_jsonl(&a);
        if (a.sev != SEV_YUKSEK)
            continue;
        if (g_high_count == HIGH_HISTORY) {
            MoveMemory(g_high, g_high + 1, sizeof(g_high[0]) * (HIGH_HISTORY - 1));
            g_high_count--;
        }
        g_high[g_high_count++] = a;
        write_guide_page();
        print_guide_console(&a);
        show_balloon(&a);
    }
    fflush(stdout);
}

/* ---- tray -------------------------------------------------------------- */

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_TRAY) {
        UINT ev = LOWORD(lp);
        if (ev == NIN_BALLOONUSERCLICK || ev == NIN_SELECT || ev == NIN_KEYSELECT)
            open_guide();
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void init_tray(void)
{
    WNDCLASSW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TokenWatchTray";
    if (!RegisterClassW(&wc))
        return;
    g_wnd = CreateWindowExW(0, wc.lpszClassName, L"TokenWatch", 0, 0, 0, 0, 0, NULL, NULL,
                            wc.hInstance, NULL);
    if (!g_wnd)
        return;

    ZeroMemory(&g_nid, sizeof(g_nid));
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_wnd;
    g_nid.uID = TRAY_ID;
    g_nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    g_nid.uCallbackMessage = WM_TRAY;
    g_nid.hIcon = LoadIconW(NULL, IDI_SHIELD);
    wcscpy_s(g_nid.szTip, ARRAYSIZE(g_nid.szTip), L"TokenWatch izliyor");
    if (!Shell_NotifyIconW(NIM_ADD, &g_nid))
        return;
    g_nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &g_nid);
    g_tray = TRUE;
}

BOOL alert_init(void)
{
    if (!ExpandEnvironmentStringsW(L"%ProgramData%\\TokenWatch", g_dir, MAX_PATH))
        return FALSE;
    if (!paths_ensure_private_dir(g_dir))
        return FALSE;
    if (!paths_format(g_jsonl, MAX_PATH, L"%ls\\events.jsonl", g_dir) ||
        !paths_format(g_guide, MAX_PATH, L"%ls\\son-uyari.html", g_dir))
        return FALSE;

    InitializeCriticalSection(&g_lock);
    g_queue_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!g_queue_event)
        return FALSE;
    init_tray();
    if (!g_tray)
        fwprintf(stderr, L"uyarı: tepsi simgesi eklenemedi; balon gösterilmeyecek\n");
    return TRUE;
}

void alert_shutdown(void)
{
    if (g_tray) {
        g_nid.uFlags = 0;
        Shell_NotifyIconW(NIM_DELETE, &g_nid);
        g_tray = FALSE;
    }
    if (g_wnd) {
        DestroyWindow(g_wnd);
        g_wnd = NULL;
    }
}
