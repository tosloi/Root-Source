#include <Windows.h>
// Owned test fixture. Test code never invokes this function while modifying it.
extern "C" __declspec(dllexport) __declspec(noinline) DWORD RootPassiveFixture() {
    return GetCurrentProcessId()+31;
}
