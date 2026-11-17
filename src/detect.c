#include "detect.h"

decision detect_event(const tw_event *ev)
{
    decision d = { SEV_NONE, NULL, NULL };
    const rule *r;

    if (ev->type != EV_CREATE || ev->is_directory || !ev->path)
        return d;
    r = rules_match(ev->path);
    if (!r || rules_allowed(r, ev->pid, ev->exe))
        return d;

    d.rule = r;
    d.action = L"açtı";
    /* Decoys have no legitimate reader: even an open is high severity. */
    d.sev = r->is_decoy ? SEV_YUKSEK : SEV_ORTA;
    return d;
}

const wchar_t *severity_name(severity s)
{
    switch (s) {
    case SEV_YUKSEK: return L"YÜKSEK";
    case SEV_ORTA: return L"ORTA";
    default: return L"YOK";
    }
}
