#include "scanner/DllForensics.hpp"
#include "scanner/DllBackingIdentity.hpp"
#include <Windows.h>
#include <winternl.h>
#include <filesystem>
#include <iostream>
#include <cstring>
#include <stdexcept>
int main(int argc,char** argv){try{
 const bool baseline=argc==2&&std::string(argv[1])=="--baseline";const bool filenameBaseline=argc==2&&std::string(argv[1])=="--filename-baseline";unsigned checks=0;
 auto expect=[&](bool ok,const char* label){++checks;if(!ok)throw std::runtime_error(label);};
 wchar_t exe[32768]{};expect(GetModuleFileNameW(nullptr,exe,32768)>0,"test image path");
 expect(!scanner::IsDeclaredDllImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr))),"ordinary main image outside DLL identity scope");
 expect(!scanner::IsDeclaredDllImage(GetCurrentProcess(),0),"null image unavailable");
 auto source=std::filesystem::path(exe).parent_path()/L"DllIdentityFixture.dll";
 wchar_t temp[32768]{};expect(GetTempPathW(32768,temp)>0,"temporary root");
 for(const auto extension:{L".dll",L".exe",L".bin"}){
 auto folder=std::filesystem::path(temp)/(L"RootOwnedDllIdentity-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64())+extension);
 expect(std::filesystem::create_directory(folder),"fresh owned directory");
 struct Files{std::filesystem::path p;~Files(){std::error_code ec;for(const auto& name:{L"actual.dll",L"alias.dll",L"other.dll",L"actual.exe",L"alias.exe",L"other.exe",L"actual.bin",L"alias.bin",L"other.bin"})std::filesystem::remove(p/name,ec);std::filesystem::remove(p,ec);}}files{folder};
 auto actual=folder/(std::wstring(L"actual")+extension),alias=folder/(std::wstring(L"alias")+extension),other=folder/(std::wstring(L"other")+extension);
 expect(std::filesystem::copy_file(source,actual),"owned fixture copied");expect(std::filesystem::copy_file(source,other),"distinct file copied");
 expect(CreateHardLinkW(alias.c_str(),actual.c_str(),nullptr)!=FALSE,"same-file hard link");
 struct Library{HMODULE h;~Library(){if(h)FreeLibrary(h);}}library{LoadLibraryW(actual.c_str())};expect(library.h!=nullptr,"owned fixture loaded normally");
 expect(scanner::IsDeclaredDllImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(library.h)),"header declares DLL independent of filename");
 using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));
 PROCESS_BASIC_INFORMATION basic{};ULONG returned{};expect(query&&query(GetCurrentProcess(),0,&basic,sizeof(basic),&returned)>=0,"owned process PEB");
 auto head=&basic.PebBaseAddress->Ldr->InMemoryOrderModuleList;LDR_DATA_TABLE_ENTRY* entry{};
 for(auto it=head->Flink;it!=head;it=it->Flink){auto candidate=CONTAINING_RECORD(it,LDR_DATA_TABLE_ENTRY,InMemoryOrderLinks);if(candidate->DllBase==library.h){entry=candidate;break;}}
 expect(entry!=nullptr,"owned DLL loader entry");
 struct Restore{UNICODE_STRING* p;UNICODE_STRING old;~Restore(){*p=old;}}restore{&entry->FullDllName,entry->FullDllName};
 auto review=[&](const std::filesystem::path& path){std::wstring spelling=path.wstring();UNICODE_STRING changed{};changed.Buffer=spelling.data();changed.Length=static_cast<USHORT>(spelling.size()*2);changed.MaximumLength=changed.Length;entry->FullDllName=changed;
  scanner::ScanSummary summary;std::atomic<bool> stop=false;scanner::RunDllForensics(GetCurrentProcess(),GetCurrentProcessId(),{},summary,stop);entry->FullDllName=restore.old;
  size_t matches=0;for(const auto& d:summary.detections)if(d.message=="Loaded DLL backing file differs from loader path (review)"&&d.baseAddress==reinterpret_cast<uintptr_t>(library.h)){
   ++matches;expect(d.severity==scanner::Severity::Suspicious,"identity observation is review, not cheat verdict");expect(d.evidence.find("does not prove")!=std::string::npos,"evidence limits retained");
  }return matches;
 };
 expect(review(actual)==0,"ordinary owned DLL has no mismatch");expect(review(alias)==0,"hard-link spelling is same file identity");expect(review(folder/L"missing.dll")==0,"missing identity unavailable, not mismatch");
 const bool expectMiss=baseline||(filenameBaseline&&std::wstring(extension)==L".exe");
 const auto found=review(other);expect(found==(expectMiss?0:1),expectMiss?"baseline misses distinct backing identity":"distinct backing identity recorded once");
 std::wcout<<L"CASE "<<extension<<L" identity reviews "<<found<<L"; ordinary/alias/missing controls zero\n";
 }
 std::cout<<((baseline||filenameBaseline)?"BASELINE MISS ":"PASS ")<<checks<<" owned unsigned DLL backing identity, ordinary/hard-link/missing controls; no main image, external process or system file modified\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
