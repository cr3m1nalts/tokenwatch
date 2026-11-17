#include "etw.h"

#include <limits.h>
#include <stddef.h>
#include <tdh.h>

#define SESSION_NAME L"TokenWatchSession"

/* {EDD08927-9CC4-4E65-B970-C2560FB5C289} */
const GUID KERNEL_FILE_PROVIDER =
    { 0xedd08927, 0x9cc4, 0x4e65, { 0xb9, 0x70, 0xc2, 0x56, 0x0f, 0xb5, 0xc2, 0x89 } };
/* {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} */
const GUID KERNEL_PROCESS_PROVIDER =
    { 0x22fb2cd6, 0x0e7b, 0x422b, { 0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16 } };

typedef struct {
    EVENT_TRACE_PROPERTIES props;
    wchar_t name[64];
} session_props;

static TRACEHANDLE g_session;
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
    p->props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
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

    rc = EnableTraceEx2(g_session, &KERNEL_FILE_PROVIDER, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                        TRACE_LEVEL_INFORMATION, KF_KEYWORD_CREATE, 0, 0, NULL);
    if (rc != ERROR_SUCCESS)
        goto fail;
    rc = EnableTraceEx2(g_session, &KERNEL_PROCESS_PROVIDER, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                        TRACE_LEVEL_INFORMATION, KP_KEYWORD_PROCESS, 0, 0, NULL);
    if (rc != ERROR_SUCCESS)
        goto fail;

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

BOOL etw_get_u32(PEVENT_RECORD rec, const wchar_t *name, DWORD *out)
{
    PROPERTY_DATA_DESCRIPTOR d;
    init_desc(&d, name);
    return TdhGetProperty(rec, 0, NULL, 1, &d, sizeof(*out), (PBYTE)out) == ERROR_SUCCESS;
}

BOOL etw_get_wstr(PEVENT_RECORD rec, const wchar_t *name, wchar_t *buf, size_t cch)
{
    PROPERTY_DATA_DESCRIPTOR d;
    ULONG size = 0;

    init_desc(&d, name);

    if (cch == 0 || TdhGetPropertySize(rec, 0, NULL, 1, &d, &size) != ERROR_SUCCESS)
        return FALSE;
    if (size > (cch - 1) * sizeof(wchar_t))
        return FALSE;
    if (TdhGetProperty(rec, 0, NULL, 1, &d, size, (PBYTE)buf) != ERROR_SUCCESS)
        return FALSE;
    buf[size / sizeof(wchar_t)] = L'\0';
    return TRUE;
}
