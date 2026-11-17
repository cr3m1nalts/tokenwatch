#include "alert.h"

#include <stdio.h>

void alert_emit(const decision *d, DWORD pid, const wchar_t *exe, const wchar_t *path)
{
    wprintf(L"[%ls] %ls  %ls (pid %lu) -> %ls: %ls\n", severity_name(d->sev), d->action,
            exe ? exe : L"<bilinmiyor>", pid, d->rule->name, path);
    fflush(stdout);
}
