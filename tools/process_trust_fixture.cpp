#include <Windows.h>
// An inert owned DLL used only by the signed-host collector test. No process
// access, hooks, injection, network activity or file modifications.
extern "C" __declspec(dllexport) void CALLBACK RootOwnedFixture(HWND,HINSTANCE,LPSTR,int){Sleep(60000);}

#include "../src/scanner/ImageCodeEvidence.hpp"
#include <fstream>
#include <filesystem>
// Owned test only: map a signed library without running its entry point, then
// change private copy-on-write bytes that this helper never executes.
static void MutateOwnedImage(LPSTR ready,bool smallPatch){
    wchar_t system[32768]{};GetSystemDirectoryW(system,32768);const auto path=std::filesystem::path(system)/L"d3dcompiler_47.dll";
    const auto module=LoadLibraryExW(path.c_str(),nullptr,DONT_RESOLVE_DLL_REFERENCES);size_t patched=0;
    if(module){std::ifstream file(path,std::ios::binary);std::vector<unsigned char> bytes((std::istreambuf_iterator<char>(file)),{});
        const auto plan=scanner::PlanImageCode(std::move(bytes),reinterpret_cast<uintptr_t>(module));
        if(plan.error.empty())for(const auto& range:plan.ranges){for(auto page:scanner::ImageSamplePages((range.size+4095)/4096,2)){
            const size_t offset=page*4096,count=(std::min)(size_t(4096),size_t(range.size)-offset);const auto rva=range.rva+offset;
            if(count<256||scanner::ImageChunkHasLoaderSlots(plan,static_cast<uint32_t>(rva),count))continue;
            auto at=reinterpret_cast<unsigned char*>(module)+rva;DWORD old{};
            if(!VirtualProtect(at,count,PAGE_EXECUTE_WRITECOPY,&old))continue;
            for(size_t i=0;i<(smallPatch?6:count/2);++i)at[i]^=0x5a;
            VirtualProtect(at,count,PAGE_EXECUTE_READ,&old);if(++patched==2)break;
        }if(patched==2)break;}
    }
    {std::string name=ready;const auto first=name.find('"'),last=name.rfind('"');if(first!=name.npos&&last>first)name=name.substr(first+1,last-first-1);std::ofstream out(name);out<<patched;}Sleep(60000);
}

extern "C" __declspec(dllexport) void CALLBACK RootOwnedStomp(HWND,HINSTANCE,LPSTR ready,int){MutateOwnedImage(ready,false);}
extern "C" __declspec(dllexport) void CALLBACK RootOwnedTinyPatch(HWND,HINSTANCE,LPSTR ready,int){MutateOwnedImage(ready,true);}

extern "C" __declspec(dllexport) void CALLBACK RootOwnedEntryRedirect(HWND,HINSTANCE,LPSTR ready,int){
    auto base=reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));auto dos=reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    auto nt=reinterpret_cast<IMAGE_NT_HEADERS64*>(base+dos->e_lfanew);void* unused=nullptr;
    for(size_t i=0;i<64&&!unused;++i){const auto at=(reinterpret_cast<uintptr_t>(base)+0x1000000+i*0x100000+0xffff)&~uintptr_t(0xffff);unused=VirtualAlloc(reinterpret_cast<void*>(at),4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);}
    bool changed=false;if(unused&&reinterpret_cast<uintptr_t>(unused)>reinterpret_cast<uintptr_t>(base)&&reinterpret_cast<uintptr_t>(unused)-reinterpret_cast<uintptr_t>(base)<UINT32_MAX){
        *static_cast<unsigned char*>(unused)=0xc3;DWORD protection{};
        if(VirtualProtect(unused,4096,PAGE_EXECUTE_READ,&protection)&&VirtualProtect(&nt->OptionalHeader.AddressOfEntryPoint,sizeof(DWORD),PAGE_WRITECOPY,&protection)){
            nt->OptionalHeader.AddressOfEntryPoint=static_cast<DWORD>(reinterpret_cast<uintptr_t>(unused)-reinterpret_cast<uintptr_t>(base));VirtualProtect(&nt->OptionalHeader.AddressOfEntryPoint,sizeof(DWORD),protection,&protection);changed=true;
        }
    }
    {std::string name=ready;const auto first=name.find('"'),last=name.rfind('"');if(first!=name.npos&&last>first)name=name.substr(first+1,last-first-1);std::ofstream out(name);out<<changed;}Sleep(60000);
}

#include <winternl.h>
extern "C" __declspec(dllexport) void CALLBACK RootOwnedModuleIdentity(HWND,HINSTANCE,LPSTR ready,int){
    HMODULE self{};GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS|GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>(&RootOwnedModuleIdentity),&self);
    wchar_t system[32768]{};GetSystemDirectoryW(system,32768);const std::wstring claimed=std::wstring(system)+L"\\version.dll";
    auto* copy=static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(),0,(claimed.size()+1)*sizeof(wchar_t)));bool changed=false;
    if(copy){memcpy(copy,claimed.c_str(),(claimed.size()+1)*sizeof(wchar_t));auto* peb=NtCurrentTeb()->ProcessEnvironmentBlock;
        auto* head=&peb->Ldr->InMemoryOrderModuleList;size_t count=0;
        for(auto* link=head->Flink;link!=head&&++count<=128;link=link->Flink){auto* entry=CONTAINING_RECORD(link,LDR_DATA_TABLE_ENTRY,InMemoryOrderLinks);
            if(entry->DllBase==self){entry->FullDllName.Buffer=copy;entry->FullDllName.Length=static_cast<USHORT>(claimed.size()*sizeof(wchar_t));entry->FullDllName.MaximumLength=entry->FullDllName.Length+sizeof(wchar_t);changed=true;break;}}
    }
    {std::string name=ready;const auto first=name.find('"'),last=name.rfind('"');if(first!=name.npos&&last>first)name=name.substr(first+1,last-first-1);std::ofstream out(name);out<<changed;}Sleep(60000);
}
