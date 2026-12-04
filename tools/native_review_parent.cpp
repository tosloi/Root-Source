#include <Windows.h>
extern "C" __declspec(dllimport) int RootOwnedDependency();
extern "C" __declspec(dllexport) int RootOwnedParent(){return RootOwnedDependency();}
BOOL WINAPI DllMain(HINSTANCE,DWORD,LPVOID){return TRUE;}
