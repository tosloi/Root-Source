// Laboratory agent: two ordinary alertable threads in an owned test JVM only.
#include <Windows.h>
#include <fstream>
static DWORD WINAPI WaitForOwnedTest(void*){for(;;)SleepEx(INFINITE,TRUE);}
extern "C" __declspec(dllexport) int Agent_OnLoad(void*,char* options,void*){
 if(!options||!*options)return -1;
 DWORD first{},second{};HANDLE a=CreateThread(nullptr,0,WaitForOwnedTest,nullptr,0,&first),b=CreateThread(nullptr,0,WaitForOwnedTest,nullptr,0,&second);
 if(!a||!b){if(a)CloseHandle(a);if(b)CloseHandle(b);return -1;}CloseHandle(a);CloseHandle(b);
 std::ofstream record(options,std::ios::trunc);record<<GetCurrentProcessId()<<" "<<first<<" "<<second<<"\n";record.flush();return record?0:-1;
}
