#include <Windows.h>
extern "C" __declspec(dllexport) long JNI_OnLoad(void*,void*){return 0x10008;}
BOOL WINAPI DllMain(HINSTANCE,DWORD,LPVOID){return TRUE;}
