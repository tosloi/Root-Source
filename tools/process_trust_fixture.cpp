#include <Windows.h>
// An inert owned DLL used only by the signed-host collector test. No process
// access, hooks, injection, network activity or file modifications.
extern "C" __declspec(dllexport) void CALLBACK RootOwnedFixture(HWND,HINSTANCE,LPSTR,int){Sleep(60000);}
