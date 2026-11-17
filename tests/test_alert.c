#include <stdio.h>
#include <wchar.h>

#include "../src/alert.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

int main(void)
{
    wchar_t out[256];

    CHECK(alert_escape_html(L"C:\\x\\<b>.exe & \"q\" 'a'", out, ARRAYSIZE(out)));
    CHECK(wcscmp(out, L"C:\\x\\&lt;b&gt;.exe &amp; &quot;q&quot; &#39;a&#39;") == 0);
    CHECK(!alert_escape_html(L"<<<<", out, 8));

    CHECK(alert_escape_json(L"C:\\a\"b\n", out, ARRAYSIZE(out)));
    CHECK(wcscmp(out, L"C:\\\\a\\\"b\\u000a") == 0);
    CHECK(alert_escape_json(L"çğü", out, ARRAYSIZE(out)));
    CHECK(wcscmp(out, L"çğü") == 0);
    CHECK(!alert_escape_json(L"\\\\\\", out, 4));

    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_alert: all passed\n");
    return 0;
}
