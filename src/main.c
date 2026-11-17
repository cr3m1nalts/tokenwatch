#include <stdio.h>
#include <wchar.h>

#include "alert.h"
#include "decoy.h"
#include "detect.h"
#include "etw.h"
#include "paths.h"
#include "proc.h"
#include "procguard.h"
#include "rules.h"

static void print_usage(void)
{
    fwprintf(stderr, L"usage: tokenwatch [--version]\n");
}

int wmain(int argc, wchar_t **argv)
{
    if (argc == 2 && wcscmp(argv[1], L"--version") == 0) {
        wprintf(L"tokenwatch %ls\n", TW_VERSION);
        return 0;
    }
    print_usage();
    return 2;
}
