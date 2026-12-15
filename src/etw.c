#include "etw.h"

#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <tdh.h>
#include <wchar.h>

#define SESSION_NAME L"TokenWatchSession"
#ifndef EVENT_TRACE_USE_MS_FLUSH_TIMER
#define EVENT_TRACE_USE_MS_FLUSH_TIMER 0x00000010 /* FlushTimer in ms; missing from SDK headers */
#endif

/* {EDD08927-9CC4-4E65-B970-C2560FB5C289} */
const GUID KERNEL_FILE_PROVIDER =
    { 0xedd08927, 0x9cc4, 0x4e65, { 0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89 } };
/* {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} */
const GUID KERNEL_PROCESS_PROVIDER =
    { 0x22fb2cd6, 0x0e7b, 0x422b, { 0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16 } };
/* {E02A841C-75A3-4FA7-AFC8-AE09CF9B7F23} */
const GUID KERNEL_AUDIT_API_PROVIDER =
    { 0xe02a841c, 0x75a3, 0x4fa7, { 0xaf, 0xc8, 0xae, 0x09, 0xcf, 0x9b, 0x7f, 0x23 } };

typedef struct {
    EVENT_TRACE_PROPERTIES props;
    wchar_t name[64];
} session_props;

static TRACEHANDLE g_session;
static BOOL g_audit;
static BOOL g_audit_disabled; /* --no-audit */
static TRACEHANDLE g_trace = INVALID_PROCESSTRACE_HANDLE;
static HANDLE g_thread;
static etw_callback g_cb;
static void *g_ctx;

static void init_props(session_props *p)
{
    ZeroMemory(p, sizeof(*p));
    p->props.Wnode.BufferSize = sizeof(*p);
    p->props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->props.Wnode.ClientContext = 1; /* QPC timestamps */
    /* Default flush is once a second: decoy alerts came 0.16-1.8 s late (median 1.06 s).
       At 100 ms: 0.02-0.30 s (median 0.18 s), measured 2026-11-30. */
    p->props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_USE_MS_FLUSH_TIMER;
    p->props.FlushTimer = 100;
    /* Room for short bursts (game installs, AV scans) so they don't raise a loss alert.
       Nonpaged pool, allocated only as needed: at most 64 x 128 KB = 8 MB. A sustained
       flood still outruns the consumer thread; check_lost alerts on that. */
    p->props.BufferSize = 128;
    p->props.MaximumBuffers = 64;
    p->props.LoggerNameOffset = offsetof(session_props, name);
}

static void stop_session_by_name(void)
{
    session_props p;
    init_props(&p);
    ControlTraceW(0, SESSION_NAME, &p.props, EVENT_TRACE_CONTROL_STOP);
}

static VOID WINAPI on_event(PEVENT_RECORD rec)
{
    g_cb(rec, g_ctx);
}

static DWORD WINAPI trace_thread(LPVOID arg)
{
    (void)arg;
    return ProcessTrace(&g_trace, 1, NULL, NULL);
}

/* Enables provider with an event ID filter: only the listed IDs reach the session. */
#define MAX_FILTER_IDS 8
static ULONG enable_filtered(const GUID *provider, ULONGLONG keywords, const USHORT *ids,
                             USHORT count)
{
    BYTE buf[offsetof(EVENT_FILTER_EVENT_ID, Events) + MAX_FILTER_IDS * sizeof(USHORT)];
    EVENT_FILTER_EVENT_ID *f = (EVENT_FILTER_EVENT_ID *)buf;
    EVENT_FILTER_DESCRIPTOR desc;
    ENABLE_TRACE_PARAMETERS params;

    if (count > MAX_FILTER_IDS)
        return ERROR_INVALID_PARAMETER;
    ZeroMemory(buf, sizeof(buf));
    f->FilterIn = TRUE;
    f->Count = count;
    CopyMemory(f->Events, ids, count * sizeof(USHORT));

    desc.Ptr = (ULONGLONG)(ULONG_PTR)buf;
    desc.Size = (ULONG)(offsetof(EVENT_FILTER_EVENT_ID, Events) + count * sizeof(USHORT));
    desc.Type = EVENT_FILTER_TYPE_EVENT_ID;

    ZeroMemory(&params, sizeof(params));
    params.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    params.EnableFilterDesc = &desc;
    params.FilterDescCount = 1;

    return EnableTraceEx2(g_session, provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                          TRACE_LEVEL_INFORMATION, keywords, 0, 0, &params);
}

/* Close (14) is only published under the broad FILEIO keyword, which also carries
   writes, queries, renames and more. The filter keeps just 12, 14 and 15. */
static ULONG enable_kernel_file(void)
{
    static const USHORT ids[] = { KF_EVENT_CREATE, KF_EVENT_CLOSE, KF_EVENT_READ,
                                  KF_EVENT_RENAME_PATH, KF_EVENT_SETLINK_PATH };
    C_ASSERT(ARRAYSIZE(ids) <= MAX_FILTER_IDS);
    return enable_filtered(&KERNEL_FILE_PROVIDER,
                           KF_KEYWORD_CREATE | KF_KEYWORD_READ | KF_KEYWORD_FILEIO |
                               KF_KEYWORD_RENAME_SETLINK_PATH,
                           ids, ARRAYSIZE(ids));
}

DWORD etw_start(etw_callback cb, void *ctx)
{
    session_props p;
    EVENT_TRACE_LOGFILEW log;
    ULONG rc;

    g_cb = cb;
    g_ctx = ctx;

    /* A crash leaves the session running; reclaim it. */
    stop_session_by_name();

    init_props(&p);
    rc = StartTraceW(&g_session, SESSION_NAME, &p.props);
    if (rc != ERROR_SUCCESS) {
        g_session = 0;
        return rc;
    }

    rc = enable_kernel_file();
    if (rc != ERROR_SUCCESS)
        goto fail;
    {
        /* The image keyword also carries unloads (6): keep start, stop and load only. */
        static const USHORT kp_ids[] = { KP_EVENT_PROCESS_START, KP_EVENT_PROCESS_STOP,
                                         KP_EVENT_IMAGE_LOAD };
        rc = enable_filtered(&KERNEL_PROCESS_PROVIDER, KP_KEYWORD_PROCESS | KP_KEYWORD_IMAGE,
                             kp_ids, ARRAYSIZE(kp_ids));
    }
    if (rc != ERROR_SUCCESS)
        goto fail;
    {
        static const USHORT audit_ids[] = { KA_EVENT_OPEN_PROCESS };
        /* M7a is optional: without it file monitoring still works. */
        g_audit = !g_audit_disabled && enable_filtered(&KERNEL_AUDIT_API_PROVIDER, 0, audit_ids,
                                                       ARRAYSIZE(audit_ids)) == ERROR_SUCCESS;
        if (!g_audit && !g_audit_disabled)
            fwprintf(stderr, L"uyarı: süreç erişim izleme açılamadı; enjeksiyon tespiti kapalı\n");
    }

    ZeroMemory(&log, sizeof(log));
    log.LoggerName = SESSION_NAME;
    log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback = on_event;
    g_trace = OpenTraceW(&log);
    if (g_trace == INVALID_PROCESSTRACE_HANDLE) {
        rc = GetLastError();
        goto fail;
    }

    g_thread = CreateThread(NULL, 0, trace_thread, NULL, 0, NULL);
    if (!g_thread) {
        rc = GetLastError();
        goto fail;
    }
    return ERROR_SUCCESS;

fail:
    etw_stop();
    return rc;
}

void etw_disable_audit(void)
{
    g_audit_disabled = TRUE;
}

BOOL etw_audit_enabled(void)
{
    return g_audit;
}

HANDLE etw_thread(void)
{
    return g_thread;
}

/* Order matters: stop session -> close trace -> wait for ProcessTrace to return. */
void etw_stop(void)
{
    if (g_session) {
        session_props p;
        init_props(&p);
        ControlTraceW(g_session, NULL, &p.props, EVENT_TRACE_CONTROL_STOP);
        g_session = 0;
    }
    if (g_trace != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(g_trace);
        g_trace = INVALID_PROCESSTRACE_HANDLE;
    }
    if (g_thread) {
        WaitForSingleObject(g_thread, INFINITE);
        CloseHandle(g_thread);
        g_thread = NULL;
    }
}

static void init_desc(PROPERTY_DATA_DESCRIPTOR *d, const wchar_t *name)
{
    d->PropertyName = (ULONGLONG)(ULONG_PTR)name;
    d->ArrayIndex = ULONG_MAX;
    d->Reserved = 0;
}

/* Offset of a fixed-size top-level field, computed once per (provider, id, version, name)
   with TdhGetEventInformation, so hot events (Read) avoid a TDH call each time. */
#define OFFSET_CACHE_MAX 32

typedef struct {
    GUID provider;
    USHORT id;
    UCHAR version;
    const wchar_t *name; /* compared by pointer: callers pass literals */
    int offset;          /* -1: not resolvable */
    int size;
} offset_entry;

static offset_entry g_offsets[OFFSET_CACHE_MAX];
static int g_offset_count;

static int intype_size(USHORT intype, int ptr_size)
{
    switch (intype) {
    case TDH_INTYPE_INT8: case TDH_INTYPE_UINT8: return 1;
    case TDH_INTYPE_INT16: case TDH_INTYPE_UINT16: return 2;
    case TDH_INTYPE_INT32: case TDH_INTYPE_UINT32: case TDH_INTYPE_HEXINT32: return 4;
    case TDH_INTYPE_INT64: case TDH_INTYPE_UINT64: case TDH_INTYPE_HEXINT64:
    case TDH_INTYPE_FILETIME: return 8;
    case TDH_INTYPE_POINTER: case TDH_INTYPE_SIZET: return ptr_size;
    default: return -1;
    }
}

#define SIZE_WSTR (-2) /* null-terminated UTF-16 string, rest of the payload */

static void resolve_offset(PEVENT_RECORD rec, offset_entry *e)
{
    BYTE stack_buf[4096];
    TRACE_EVENT_INFO *info = (TRACE_EVENT_INFO *)stack_buf;
    ULONG size = sizeof(stack_buf);
    int ptr_size = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;
    int offset = 0;
    ULONG i;

    e->offset = -1;
    if (TdhGetEventInformation(rec, 0, NULL, info, &size) != ERROR_SUCCESS)
        return;
    for (i = 0; i < info->TopLevelPropertyCount; i++) {
        const EVENT_PROPERTY_INFO *p = &info->EventPropertyInfoArray[i];
        const wchar_t *pname = (const wchar_t *)(stack_buf + p->NameOffset);
        USHORT intype = p->nonStructType.InType;
        int sz;
        if (p->Flags & (PropertyStruct | PropertyParamLength | PropertyParamCount))
            return;
        if (wcscmp(pname, e->name) == 0) {
            sz = intype == TDH_INTYPE_UNICODESTRING ? SIZE_WSTR : intype_size(intype, ptr_size);
            if (sz != -1) {
                e->offset = offset;
                e->size = sz;
            }
            return;
        }
        sz = intype_size(intype, ptr_size);
        if (sz < 0)
            return; /* variable-size field before the target: fall back to TDH */
        offset += sz;
    }
}

static offset_entry *cached_offset(PEVENT_RECORD rec, const wchar_t *name)
{
    const EVENT_DESCRIPTOR *d = &rec->EventHeader.EventDescriptor;
    offset_entry *e;
    int i;

    for (i = 0; i < g_offset_count; i++) {
        e = &g_offsets[i];
        if (e->id == d->Id && e->version == d->Version && e->name == name &&
            IsEqualGUID(&e->provider, &rec->EventHeader.ProviderId))
            return e;
    }
    if (g_offset_count >= OFFSET_CACHE_MAX)
        return NULL;
    e = &g_offsets[g_offset_count++];
    e->provider = rec->EventHeader.ProviderId;
    e->id = d->Id;
    e->version = d->Version;
    e->name = name;
    resolve_offset(rec, e);
    return e;
}

BOOL etw_get_fixed(PEVENT_RECORD rec, const wchar_t *name, ULONG64 *out)
{
    offset_entry *e = cached_offset(rec, name);
    if (!e || e->offset < 0 || e->size <= 0 || e->offset + e->size > rec->UserDataLength)
        return FALSE;
    *out = 0;
    CopyMemory(out, (const BYTE *)rec->UserData + e->offset, e->size);
    return TRUE;
}

BOOL etw_get_u32(PEVENT_RECORD rec, const wchar_t *name, DWORD *out)
{
    PROPERTY_DATA_DESCRIPTOR d;
    init_desc(&d, name);
    return TdhGetProperty(rec, 0, NULL, 1, &d, sizeof(*out), (PBYTE)out) == ERROR_SUCCESS;
}

/* Copies a UTF-16 string that starts at a known offset; the payload may be unaligned. */
static BOOL copy_wstr_at(PEVENT_RECORD rec, int offset, wchar_t *buf, size_t cch)
{
    const BYTE *p = (const BYTE *)rec->UserData + offset;
    size_t avail = (rec->UserDataLength - (size_t)offset) / sizeof(wchar_t);
    size_t i;
    for (i = 0; i < avail; i++) {
        wchar_t c;
        if (i + 1 >= cch)
            return FALSE;
        CopyMemory(&c, p + i * sizeof(wchar_t), sizeof(c));
        buf[i] = c;
        if (c == L'\0')
            return TRUE;
    }
    if (i >= cch)
        return FALSE;
    buf[i] = L'\0'; /* unterminated at end of payload */
    return TRUE;
}

BOOL etw_get_wstr(PEVENT_RECORD rec, const wchar_t *name, wchar_t *buf, size_t cch)
{
    PROPERTY_DATA_DESCRIPTOR d;
    ULONG size = 0;
    offset_entry *e = cached_offset(rec, name);

    if (cch == 0)
        return FALSE;
    if (e && e->offset >= 0 && e->size == SIZE_WSTR && e->offset <= rec->UserDataLength)
        return copy_wstr_at(rec, e->offset, buf, cch);

    init_desc(&d, name);
    if (TdhGetPropertySize(rec, 0, NULL, 1, &d, &size) != ERROR_SUCCESS)
        return FALSE;
    if (size > (cch - 1) * sizeof(wchar_t))
        return FALSE;
    if (TdhGetProperty(rec, 0, NULL, 1, &d, size, (PBYTE)buf) != ERROR_SUCCESS)
        return FALSE;
    buf[size / sizeof(wchar_t)] = L'\0';
    return TRUE;
}

BOOL etw_lost(ULONG *events, ULONG *buffers)
{
    session_props p;
    if (!g_session)
        return FALSE;
    init_props(&p);
    if (ControlTraceW(g_session, NULL, &p.props, EVENT_TRACE_CONTROL_QUERY) != ERROR_SUCCESS)
        return FALSE;
    *events = p.props.EventsLost;
    *buffers = p.props.RealTimeBuffersLost;
    return TRUE;
}
