#include "scanner/MainImageChecks.hpp"
#include <winternl.h>
#include <cstring>
#include <iostream>
#include <stdexcept>
int main(){try{
    using namespace scanner;unsigned count=0;auto expect=[&](bool ok,const char* label){++count;if(!ok)throw std::runtime_error(label);};
    expect(!MainImagePathMismatch(L"\\Device\\Volume\\javaw.exe",L"\\Device\\Volume\\JAVAW.EXE",true,true),"case-only identity benign");
    expect(MainImagePathMismatch(L"\\Device\\Volume\\javaw.exe",L"\\Device\\Volume\\other.exe",true,true),"exact native-path mismatch");
    expect(!MainImagePathMismatch(L"\\Device\\Volume\\javaw.exe",L"",true,true),"missing mapping unavailable");
    expect(!MainImagePathMismatch(L"C:\\javaw.exe",L"\\Device\\Volume\\javaw.exe",true,true),"different path namespaces not compared");
    expect(!MainImagePathMismatch(L"\\Device\\Volume\\javaw.exe",L"\\Device\\Volume\\other.exe",false,true),"race rejected");
    expect(!MainImagePathMismatch(L"\\Device\\Volume\\javaw.exe",L"\\Device\\Volume\\other.exe",true,false),"non-image path rejected");
    std::atomic<bool> stop=true;ScanSummary empty;ReviewMainImageIdentity(GetCurrentProcess(),empty,stop);expect(empty.notes.empty(),"early cancellation");stop=false;
    ScanSummary baseline;ReviewMainImageIdentity(GetCurrentProcess(),baseline,stop);expect(baseline.detections.empty()&&!baseline.notes.empty(),"owned executable baseline");
    using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));
    PROCESS_BASIC_INFORMATION info{};ULONG returned{};expect(query&&query(GetCurrentProcess(),0,&info,sizeof(info),&returned)>=0,"owned fixture PEB");
    struct Region{BYTE* p;~Region(){if(p)VirtualFree(p,0,MEM_RELEASE);}}image{static_cast<BYTE*>(VirtualAlloc(nullptr,0x3000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE))};expect(image.p!=nullptr,"inert PE allocation");
    IMAGE_DOS_HEADER dos{};dos.e_magic=IMAGE_DOS_SIGNATURE;dos.e_lfanew=0x100;memcpy(image.p,&dos,sizeof(dos));
    IMAGE_NT_HEADERS64 nt{};nt.Signature=IMAGE_NT_SIGNATURE;nt.FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;nt.FileHeader.NumberOfSections=2;nt.FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);
    nt.OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;nt.OptionalHeader.SizeOfImage=0x3000;nt.OptionalHeader.SizeOfHeaders=0x1000;memcpy(image.p+0x100,&nt,sizeof(nt));
    IMAGE_SECTION_HEADER sections[2]{};sections[0].VirtualAddress=0x1000;sections[0].Misc.VirtualSize=0x1000;sections[0].Characteristics=IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_EXECUTE;
    sections[1].VirtualAddress=0x2000;sections[1].Misc.VirtualSize=0x1000;sections[1].Characteristics=IMAGE_SCN_MEM_READ;memcpy(image.p+0x100+sizeof(nt),sections,sizeof(sections));
    DWORD old{};expect(VirtualProtect(image.p+0x1000,0x1000,PAGE_EXECUTE_READ,&old)!=FALSE,"inert executable section");
    auto field=reinterpret_cast<uintptr_t*>(reinterpret_cast<BYTE*>(info.PebBaseAddress)+0x10);
    struct Restore{uintptr_t* field;uintptr_t old;~Restore(){*field=old;}}restore{field,*field};
    // Disposable test process only: change metadata, never execute the image.
    *field=reinterpret_cast<uintptr_t>(image.p);ScanSummary replaced;ReviewMainImageIdentity(GetCurrentProcess(),replaced,stop);*field=restore.old;
    expect(replaced.detections.size()==1,"private main-image replacement observed");
    expect(replaced.detections[0].message.starts_with("Main executable image identity"),"new mechanism identity");expect(replaced.detections[0].severity==Severity::Suspicious,"review severity");
    expect(replaced.detections[0].address==reinterpret_cast<uintptr_t>(image.p),"base evidence");
    ScanSummary restored;ReviewMainImageIdentity(GetCurrentProcess(),restored,stop);expect(restored.detections.empty(),"restored baseline");
    std::cout<<"PASS "<<count<<" main-image identity checks; owned process metadata restored, no payload executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}}
