/* Test DLL for M7.5: does nothing and is deliberately unsigned, so TokenWatch must flag it. */
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}
