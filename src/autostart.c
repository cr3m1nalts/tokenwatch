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

BOOL autostart_same_path(const wchar_t *action, const wchar_t *exe)
{
    wchar_t p[MAX_PATH];
    size_t n;

    if (!action || !exe)
        return FALSE;
    n = wcslen(action);
    if (n >= 2 && action[0] == L'"' && action[n - 1] == L'"') {
        if (n - 2 >= MAX_PATH)
            return FALSE;
        wmemcpy(p, action + 1, n - 2);
        p[n - 2] = 0;
    } else if (!paths_copy(p, MAX_PATH, action)) {
        return FALSE;
    }
    return paths_equal(p, exe);
}

BOOL autostart_self(wchar_t *exe, size_t cch)
{
    DWORD n = GetModuleFileNameW(NULL, exe, (DWORD)cch);
    if (n == 0 || n >= cch) {
        if (n)
            SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    return TRUE;
}

BOOL autostart_exe_safe(const wchar_t *exe)
{
    BOOL writable = TRUE;
    BOOL checked = dllcheck_writable(exe, &writable); /* before reading writable */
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

HRESULT autostart_query(const wchar_t *exe, BOOL *on)
{
    session s = { 0 };
    IRegisteredTask *task = NULL;
    ITaskDefinition *def = NULL;
    IActionCollection *acts = NULL;
    IAction *act = NULL;
    IExecAction *ex = NULL;
    BSTR name = NULL, path = NULL;
    VARIANT_BOOL enabled = VARIANT_FALSE;
    LONG count = 0;
    HRESULT hr = open_root(&s);

    *on = FALSE;
    if (FAILED(hr))
        return hr;
    name = SysAllocString(TASK_NAME);
    hr = name ? ITaskFolder_GetTask(s.root, name, &task) : E_OUTOFMEMORY;
    if (hr == E_NO_TASK) {
        hr = S_OK;
    } else if (SUCCEEDED(hr)) {
        hr = IRegisteredTask_get_Enabled(task, &enabled);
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
            hr = IExecAction_get_Path(ex, &path);
        *on = SUCCEEDED(hr) && enabled && autostart_same_path(path, exe);
    }
    SysFreeString(path);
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
    VARIANT empty;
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
        hr = ITaskFolder_RegisterTaskDefinition(s.root, name, def, TASK_CREATE_OR_UPDATE, empty, empty,
                                                TASK_LOGON_INTERACTIVE_TOKEN, empty, &reg);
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
