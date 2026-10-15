#include "scanner/MainImageChecks.hpp"
#include "scanner/ImageCodeEvidence.hpp"
#include "scanner/ExecutionReview.hpp"
#include <fstream>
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
    struct Shared {HANDLE section{};void* view{};~Shared(){if(view)UnmapViewOfFile(view);if(section)CloseHandle(section);}}shared;
    shared.section=CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_EXECUTE_READWRITE,0,0x3000,nullptr);
    expect(shared.section!=nullptr,"owned section-backed replacement fixture");
    shared.view=MapViewOfFile(shared.section,FILE_MAP_READ|FILE_MAP_WRITE|FILE_MAP_EXECUTE,0,0,0x3000);expect(shared.view!=nullptr,"owned replacement section view");
    memcpy(shared.view,image.p,0x3000);expect(VirtualProtect(static_cast<BYTE*>(shared.view)+0x1000,0x1000,PAGE_EXECUTE_READ,&old)!=FALSE,"section code protection");
    *field=reinterpret_cast<uintptr_t>(shared.view);ScanSummary sectionReplaced;ReviewMainImageIdentity(GetCurrentProcess(),sectionReplaced,stop);*field=restore.old;
    expect(sectionReplaced.detections.size()==1,"MEM_MAPPED main-image replacement observed");
    // Map a real signed Windows executable as inert data in this disposable
    // test process. Copy-on-write changes affect only this owned view; no
    // system file or live application's original code is modified/executed.
    wchar_t system[32768]{};expect(GetSystemDirectoryW(system,32768)!=0,"system fixture directory");const std::wstring signedFile=std::wstring(system)+L"\\cmd.exe";
    struct FileImage {HANDLE file{INVALID_HANDLE_VALUE},section{};void* view{};~FileImage(){if(view)UnmapViewOfFile(view);if(section)CloseHandle(section);if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);}}fileImage;
    fileImage.file=CreateFileW(signedFile.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0,nullptr);expect(fileImage.file!=INVALID_HANDLE_VALUE,"signed disk fixture opened read-only");
    fileImage.section=CreateFileMappingW(fileImage.file,nullptr,PAGE_READONLY|SEC_IMAGE,0,0,nullptr);expect(fileImage.section!=nullptr,"inert image section created");
    fileImage.view=MapViewOfFile(fileImage.section,FILE_MAP_READ,0,0,0);expect(fileImage.view!=nullptr,"inert signed-file view mapped");
    const auto mappedBase=reinterpret_cast<uintptr_t>(fileImage.view);std::ifstream disk(signedFile,std::ios::binary);std::vector<unsigned char> diskBytes((std::istreambuf_iterator<char>(disk)),{});
    auto plan=PlanImageCode(std::move(diskBytes),mappedBase);expect(plan.error.empty(),"real signed executable relocation plan supported");
    ScanSummary codeBaseline;ReviewMainImageCodeAt(GetCurrentProcess(),mappedBase,signedFile,codeBaseline,stop);expect(codeBaseline.detections.empty(),"unmodified mapped executable not reported");
    size_t patched=0;for(const auto& range:plan.ranges){for(auto page:ImageSamplePages((range.size+4095)/4096,8)){
        const size_t offset=page*4096,length=(std::min)(size_t(4096),size_t(range.size)-offset);const auto rva=range.rva+offset;if(length<256||ImageChunkHasLoaderSlots(plan,static_cast<uint32_t>(rva),length))continue;
        auto at=static_cast<BYTE*>(fileImage.view)+rva;expect(VirtualProtect(at,length,PAGE_EXECUTE_WRITECOPY,&old)!=FALSE,"owned copy-on-write code protection");for(size_t i=0;i<length/2;++i)at[i]^=0x5a;
        expect(VirtualProtect(at,length,PAGE_EXECUTE_READ,&old)!=FALSE,"owned changed code made read-only");if(++patched==2)break;
    }if(patched==2)break;}
    expect(patched==2,"two independently sampled inert code chunks changed");ScanSummary stomped;ReviewMainImageCodeAt(GetCurrentProcess(),mappedBase,signedFile,stomped,stop);
    expect(stomped.detections.size()==1&&stomped.detections[0].severity==Severity::Suspicious,"stable image-backed code overwrite detected without changing disk file");
    expect(ReviewExecutableSignature(signedFile)==FileSignatureState::Signed,"original disk executable remains independently signed after owned view changes");
    std::cout<<"PASS "<<count<<" main-image identity checks; owned process metadata restored, no payload executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}}
