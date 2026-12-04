#include <Windows.h>
extern "C" __declspec(dllexport) int RootOwnedDependency(){return 1;}
BOOL WINAPI DllMain(HINSTANCE,DWORD,LPVOID){return TRUE;}
