#define COBJMACROS
#include "autostart.h"

#include <objbase.h>
#include <oleauto.h>
#include <taskschd.h>
#include <wchar.h>

#include "dllcheck.h"
#include "paths.h"

#define TASK_NAME L"TokenWatch"
#define E_NO_TASK HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)

BOOL autostart_gate(BOOL checked, BOOL writable)
{
    return checked && !writable;
}

/* A task action path without its quotes, into p[MAX_PATH]. */
static BOOL unquote(const wchar_t *action, wchar_t *p)
{
    size_t n;

    if (!action)
        return FALSE;
    n = wcslen(action);
    if (n >= 2 && action[0] == L'"' && action[n - 1] == L'"') {
        if (n - 2 >= MAX_PATH)
            return FALSE;
        wmemcpy(p, action + 1, n - 2);
        p[n - 2] = 0;
        return TRUE;
    }
    return paths_copy(p, MAX_PATH, action);
}

BOOL autostart_same_path(const wchar_t *action, const wchar_t *exe)
{
    wchar_t p[MAX_PATH];
    return exe && unquote(action, p) && paths_equal(p, exe);
}

BOOL autostart_final_path(const wchar_t *path, wchar_t *out, size_t cch)
{
    wchar_t buf[MAX_PATH + 8];
    DWORD n;
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;
    n = GetFinalPathNameByHandleW(h, buf, ARRAYSIZE(buf), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(h);
    if (n == 0 || n >= ARRAYSIZE(buf)) {
        if (n)
            SetLastError(ERROR_FILENAME_EXCED_RANGE);
        return FALSE;
    }
    /* A local drive letter only; a share comes back as \\?\UNC\... */
    if (wcsncmp(buf, L"\\\\?\\", 4) != 0 || !iswalpha(buf[4]) || buf[5] != L':' || buf[6] != L'\\') {
        SetLastError(ERROR_BAD_PATHNAME);
        return FALSE;
    }
    return paths_copy(out, cch, buf + 4);
}

BOOL autostart_self(wchar_t *exe, size_t cch)
{
    wchar_t mod[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, mod, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        if (n)
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    /* Started through a junction or SUBST drive: the task gets the real path. */
    return autostart_final_path(mod, exe, cch);
}

BOOL autostart_exe_safe(const wchar_t *exe)
{
    wchar_t final[MAX_PATH], p[MAX_PATH], root[4] = L"C:\\", *s;
    BOOL writable = TRUE, checked;
    DWORD attr;

    /* Task Scheduler expands %VAR% in the action from the user's environment. A path that
       is not already final (junction, SUBST, 8.3 name, share) could resolve elsewhere later. */
    if (!exe || wcschr(exe, L'%') || !autostart_final_path(exe, final, MAX_PATH) ||
        !paths_equal(final, exe) || !paths_copy(p, MAX_PATH, exe))
        return FALSE;
    root[0] = exe[0];
    if (GetDriveTypeW(root) != DRIVE_FIXED)
        return FALSE;
    /* No link anywhere on the way: its owner could retarget it after this check. */
    for (;;) {
        attr = GetFileAttributesW(p);
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_REPARSE_POINT))
            return FALSE;
        s = wcsrchr(p, L'\\');
        if (!s || s == p + 2)
            break; /* the drive root is next: not a link */
        *s = 0;
    }
    /* Uncached: a folder loosened since it was first seen this run must count. */
    checked = dllcheck_writable_fresh(exe, &writable); /* before reading writable */
    return autostart_gate(checked, writable);
}

typedef struct {
    BOOL uninit;
    ITaskService *svc;
    ITaskFolder *root;
} session;

static void close_root(session *s)
{
    if (s->root)
        ITaskFolder_Release(s->root);
    if (s->svc)
        ITaskService_Release(s->svc);
    if (s->uninit)
        CoUninitialize();
    ZeroMemory(s, sizeof(*s));
}

static HRESULT open_root(session *s)
{
    VARIANT empty;
    BSTR slash;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    ZeroMemory(s, sizeof(*s));
    if (SUCCEEDED(hr))
        s->uninit = TRUE;
    else if (hr != RPC_E_CHANGED_MODE) /* already initialized as MTA: usable as is */
        return hr;
    VariantInit(&empty);
    hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskService, (void **)&s->svc);
    if (SUCCEEDED(hr))
        hr = ITaskService_Connect(s->svc, empty, empty, empty, empty);
    if (SUCCEEDED(hr)) {
        slash = SysAllocString(L"\\");
        hr = slash ? ITaskService_GetFolder(s->svc, slash, &s->root) : E_OUTOFMEMORY;
        SysFreeString(slash);
    }
    if (FAILED(hr))
        close_root(s);
    return hr;
}

/* Reads \TokenWatch: *exists, *enabled and, when it has exactly one exec action, that
   action's path (*path, else NULL; caller frees). */
static HRESULT read_task(BOOL *exists, VARIANT_BOOL *enabled, BSTR *path)
{
    session s = { 0 };
    IRegisteredTask *task = NULL;
    ITaskDefinition *def = NULL;
    IActionCollection *acts = NULL;
    IAction *act = NULL;
    IExecAction *ex = NULL;
    BSTR name = NULL;
    LONG count = 0;
    HRESULT hr = open_root(&s);

    *exists = FALSE;
    *enabled = VARIANT_FALSE;
    *path = NULL;
    if (FAILED(hr))
        return hr;
    name = SysAllocString(TASK_NAME);
    hr = name ? ITaskFolder_GetTask(s.root, name, &task) : E_OUTOFMEMORY;
    if (hr == E_NO_TASK) {
        hr = S_OK;
    } else if (SUCCEEDED(hr)) {
        *exists = TRUE;
        hr = IRegisteredTask_get_Enabled(task, enabled);
        if (SUCCEEDED(hr))
            hr = IRegisteredTask_get_Definition(task, &def);
        if (SUCCEEDED(hr))
            hr = ITaskDefinition_get_Actions(def, &acts);
        if (SUCCEEDED(hr))
            hr = IActionCollection_get_Count(acts, &count);
        if (SUCCEEDED(hr) && count == 1)
            hr = IActionCollection_get_Item(acts, 1, &act);
        if (SUCCEEDED(hr) && act)
            hr = IAction_QueryInterface(act, &IID_IExecAction, (void **)&ex);
        if (SUCCEEDED(hr) && ex)
            hr = IExecAction_get_Path(ex, path);
    }
    SysFreeString(name);
    if (ex)
        IExecAction_Release(ex);
    if (act)
        IAction_Release(act);
    if (acts)
        IActionCollection_Release(acts);
    if (def)
        ITaskDefinition_Release(def);
    if (task)
        IRegisteredTask_Release(task);
    close_root(&s);
    if (FAILED(hr)) {
        SysFreeString(*path);
        *path = NULL;
    }
    return hr;
}

HRESULT autostart_query(const wchar_t *exe, BOOL *on)
{
    BOOL exists;
    VARIANT_BOOL enabled;
    BSTR path;
    HRESULT hr = read_task(&exists, &enabled, &path);
    *on = SUCCEEDED(hr) && exists && enabled && autostart_same_path(path, exe);
    SysFreeString(path);
    return hr;
}

HRESULT autostart_check_task(BOOL *exists, BOOL *safe)
{
    wchar_t p[MAX_PATH];
    VARIANT_BOOL enabled;
    BSTR path;
    HRESULT hr = read_task(exists, &enabled, &path);
    /* Enabled or not: whoever can enable it later would run what it names. */
    *safe = SUCCEEDED(hr) && (!*exists || (unquote(path, p) && autostart_exe_safe(p)));
    SysFreeString(path);
    return hr;
}

/* "DOMAIN\name" of the process token's user: the elevated token has the same user SID. */
static BSTR current_user(void)
{
    HANDLE tok;
    BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    wchar_t name[256], dom[256], full[520];
    DWORD n = 0, nn = ARRAYSIZE(name), dn = ARRAYSIZE(dom);
    SID_NAME_USE use;
    BOOL ok;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
        return NULL;
    ok = GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &n) &&
         LookupAccountSidW(NULL, ((TOKEN_USER *)buf)->User.Sid, name, &nn, dom, &dn, &use) &&
         paths_format(full, ARRAYSIZE(full), L"%ls\\%ls", dom, name);
    CloseHandle(tok);
    return ok ? SysAllocString(full) : NULL;
}

HRESULT autostart_enable(const wchar_t *exe)
{
    session s = { 0 };
    ITaskDefinition *def = NULL;
    IPrincipal *pr = NULL;
    ITaskSettings *st = NULL;
    ITriggerCollection *trs = NULL;
    ITrigger *tr = NULL;
    ILogonTrigger *lt = NULL;
    IActionCollection *acts = NULL;
    IAction *act = NULL;
    IExecAction *ex = NULL;
    IRegisteredTask *reg = NULL;
    BSTR user = NULL, name = NULL, limit = NULL, path = NULL;
    VARIANT empty, sddl;
    wchar_t quoted[MAX_PATH + 2];
    HRESULT hr;

    if (!autostart_exe_safe(exe))
        return AUTOSTART_E_UNSAFE;
    if (!paths_format(quoted, ARRAYSIZE(quoted), L"\"%ls\"", exe))
        return HRESULT_FROM_WIN32(ERROR_FILENAME_EXCED_RANGE);
    user = current_user();
    if (!user)
        return HRESULT_FROM_WIN32(GetLastError() ? GetLastError() : ERROR_NONE_MAPPED);
    name = SysAllocString(TASK_NAME);
    limit = SysAllocString(L"PT0S"); /* no time limit */
    path = SysAllocString(quoted);
    hr = name && limit && path ? open_root(&s) : E_OUTOFMEMORY;
    if (FAILED(hr)) {
        SysFreeString(path);
        SysFreeString(limit);
        SysFreeString(name);
        SysFreeString(user);
        return hr;
    }
    VariantInit(&empty);
    VariantInit(&sddl);
    /* Admin-only: a non-admin may have made \TokenWatch first (Users can create tasks in the
       root folder) and keeps full control of it if it is only updated. Delete, then create. */
    sddl.vt = VT_BSTR;
    sddl.bstrVal = SysAllocString(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");
    hr = sddl.bstrVal ? ITaskFolder_DeleteTask(s.root, name, 0) : E_OUTOFMEMORY;
    if (hr == E_NO_TASK)
        hr = S_OK;
    if (SUCCEEDED(hr))
        hr = ITaskService_NewTask(s.svc, 0, &def);

    if (SUCCEEDED(hr))
        hr = ITaskDefinition_get_Principal(def, &pr);
    if (SUCCEEDED(hr))
        hr = IPrincipal_put_UserId(pr, user);
    if (SUCCEEDED(hr))
        hr = IPrincipal_put_LogonType(pr, TASK_LOGON_INTERACTIVE_TOKEN);
    if (SUCCEEDED(hr))
        hr = IPrincipal_put_RunLevel(pr, TASK_RUNLEVEL_HIGHEST);

    if (SUCCEEDED(hr))
        hr = ITaskDefinition_get_Settings(def, &st);
    if (SUCCEEDED(hr))
        hr = ITaskSettings_put_ExecutionTimeLimit(st, limit);
    if (SUCCEEDED(hr))
        hr = ITaskSettings_put_DisallowStartIfOnBatteries(st, VARIANT_FALSE);
    if (SUCCEEDED(hr))
        hr = ITaskSettings_put_StopIfGoingOnBatteries(st, VARIANT_FALSE);
    if (SUCCEEDED(hr))
        hr = ITaskSettings_put_MultipleInstances(st, TASK_INSTANCES_IGNORE_NEW);
    /* The task default is 7 (below normal): the ETW consumer would fall behind under load. */
    if (SUCCEEDED(hr))
        hr = ITaskSettings_put_Priority(st, 4);

    if (SUCCEEDED(hr))
        hr = ITaskDefinition_get_Triggers(def, &trs);
    if (SUCCEEDED(hr))
        hr = ITriggerCollection_Create(trs, TASK_TRIGGER_LOGON, &tr);
    if (SUCCEEDED(hr))
        hr = ITrigger_QueryInterface(tr, &IID_ILogonTrigger, (void **)&lt);
    if (SUCCEEDED(hr))
        hr = ILogonTrigger_put_UserId(lt, user);

    if (SUCCEEDED(hr))
        hr = ITaskDefinition_get_Actions(def, &acts);
    if (SUCCEEDED(hr))
        hr = IActionCollection_Create(acts, TASK_ACTION_EXEC, &act);
    if (SUCCEEDED(hr))
        hr = IAction_QueryInterface(act, &IID_IExecAction, (void **)&ex);
    if (SUCCEEDED(hr))
        hr = IExecAction_put_Path(ex, path);

    if (SUCCEEDED(hr))
        hr = ITaskFolder_RegisterTaskDefinition(s.root, name, def, TASK_CREATE, empty, empty,
                                                TASK_LOGON_INTERACTIVE_TOKEN, sddl, &reg);
    VariantClear(&sddl);
    SysFreeString(path);
    SysFreeString(limit);
    SysFreeString(name);
    SysFreeString(user);
    if (reg)
        IRegisteredTask_Release(reg);
    if (ex)
        IExecAction_Release(ex);
    if (act)
        IAction_Release(act);
    if (acts)
        IActionCollection_Release(acts);
    if (lt)
        ILogonTrigger_Release(lt);
    if (tr)
        ITrigger_Release(tr);
    if (trs)
        ITriggerCollection_Release(trs);
    if (st)
        ITaskSettings_Release(st);
    if (pr)
        IPrincipal_Release(pr);
    if (def)
        ITaskDefinition_Release(def);
    close_root(&s);
    return hr;
}

HRESULT autostart_disable(void)
{
    session s = { 0 };
    BSTR name;
    HRESULT hr = open_root(&s);

    if (FAILED(hr))
        return hr;
    name = SysAllocString(TASK_NAME);
    hr = name ? ITaskFolder_DeleteTask(s.root, name, 0) : E_OUTOFMEMORY;
    if (hr == E_NO_TASK)
        hr = S_OK;
    SysFreeString(name);
    close_root(&s);
    return hr;
}
