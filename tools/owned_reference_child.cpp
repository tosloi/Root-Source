// Owned inert memory-data fixture. No network, JVM, injection or code execution from buffers.
#include <Windows.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <cstring>
int wmain(int argc,wchar_t** argv){
 if(argc!=3)return 2;std::ifstream stream(std::filesystem::path(argv[1]),std::ios::binary);std::string data{std::istreambuf_iterator<char>(stream),{}};if(data.empty()||data.size()>65536)return 3;
 constexpr size_t offset=24*1024*1024,size=32*1024*1024;
 auto* memory=static_cast<char*>(VirtualAlloc(reinterpret_cast<void*>(0x10000000),size,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE));if(!memory)return 4;
 memcpy(memory+offset,data.data(),data.size());SecureZeroMemory(data.data(),data.size());
 {std::ofstream ready{std::filesystem::path(argv[2])};ready<<GetCurrentProcessId();if(!ready)return 5;}
 Sleep(120000);VirtualFree(memory,0,MEM_RELEASE);return 0;
}
