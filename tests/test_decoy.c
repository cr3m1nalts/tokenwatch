#include <stdio.h>
#include <wchar.h>

#include "../src/decoy.h"

static int g_failed;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_failed++;                                                 \
        }                                                               \
    } while (0)

#define AD L"C:\\Users\\a\\AppData\\Roaming"
#define ETH AD L"\\Ethereum\\keystore\\UTC--2021-03-14T09-12-45.000000000Z--"

int main(void)
{
    CHECK(decoy_is_known_path(AD L"\\Exodus\\exodus.wallet\\seed.seco", AD));
    CHECK(decoy_is_known_path(AD L"\\opera software\\opera stable\\login data", AD));
    CHECK(decoy_is_known_path(ETH L"0123456789abcdef0123456789abcdef01234567", AD));

    /* A tampered manifest must not make the elevated tool delete other files. */
    CHECK(!decoy_is_known_path(L"C:\\Windows\\System32\\config\\SAM", AD));
    CHECK(!decoy_is_known_path(AD L"\\Exodus\\exodus.wallet\\..\\..\\important.txt", AD));
    CHECK(!decoy_is_known_path(AD L"\\Exodus\\exodus.wallet\\other.seco", AD));
    CHECK(!decoy_is_known_path(AD L"\\Exodus\\exodus.wallet\\sub\\seed.seco", AD));
    CHECK(!decoy_is_known_path(ETH L"0123", AD));
    CHECK(!decoy_is_known_path(ETH L"0123456789abcdef0123456789abcdef0123456\\", AD));
    CHECK(!decoy_is_known_path(ETH L"0123456789ABCDEF0123456789abcdef01234567", AD));
    CHECK(!decoy_is_known_path(L"C:\\Users\\b\\AppData\\Roaming\\Exodus\\exodus.wallet\\seed.seco", AD));

    if (g_failed) {
        printf("%d check(s) failed\n", g_failed);
        return 1;
    }
    printf("test_decoy: all passed\n");
    return 0;
}
