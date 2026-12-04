#include "scanner/PeSieveReview.hpp"
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#include "protection/ProtectedString.hpp"
#endif
#include "report/PublicFinding.hpp"
#include <Windows.h>
#include <peconv/root_local_file.h>
#include <peconv/exports_mapper.h>
#include <vector>
#include <cstring>
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <filesystem>
namespace {
int checks{};
void Check(bool ok,const char* name) {++checks;if(!ok)throw std::runtime_error(name);}
bool HasImage(const scanner::ScanSummary& s,void* base) {
    return std::any_of(s.detections.begin(),s.detections.end(),[&](const auto& d){return
        d.message=="Unlisted executable image (review)" && d.baseAddress==uintptr_t(base);});
}
}
int main() {
    try {
#ifdef ROOT_USE_VMP
        if(!protection::Initialize()||!protection::Healthy())throw std::runtime_error("protected fixture integrity unavailable");
        struct StopProtection {~StopProtection(){protection::Shutdown();}} stopProtection;
        auto ownedString=ROOT_STRING("Root string ownership fixture");
        Check(ownedString.size()==29,"SDK string ownership marker");
#endif
        // JVM C++ exports can exceed MAX_PATH. A long unrelated name must not
        // remove subsequent Java exports from the import-target lookup.
        std::vector<unsigned char> image(16384);
        auto* dosTest=reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
        dosTest->e_magic=IMAGE_DOS_SIGNATURE;dosTest->e_lfanew=128;
        auto* ntTest=reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data()+128);
        ntTest->Signature=IMAGE_NT_SIGNATURE;ntTest->FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;
        ntTest->FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);
        ntTest->OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;
        ntTest->OptionalHeader.SizeOfImage=DWORD(image.size());ntTest->OptionalHeader.NumberOfRvaAndSizes=16;
        ntTest->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]={512,4096};
        auto* exports=reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(image.data()+512);
        exports->Base=1;exports->NumberOfFunctions=2;exports->NumberOfNames=2;
        exports->AddressOfFunctions=768;exports->AddressOfNames=800;exports->AddressOfNameOrdinals=816;
        auto* funcs=reinterpret_cast<DWORD*>(image.data()+768);funcs[0]=8192;funcs[1]=8208;
        auto* names=reinterpret_cast<DWORD*>(image.data()+800);names[0]=900;names[1]=1600;
        auto* ordinals=reinterpret_cast<WORD*>(image.data()+816);ordinals[0]=0;ordinals[1]=1;
        const std::string longName(560,'A');std::memcpy(image.data()+900,longName.c_str(),561);
        std::memcpy(image.data()+1600,"RootOwnedExport",16);
        peconv::ExportsMapper mapper;
        mapper.add_to_lookup("root-owned.dll",reinterpret_cast<HMODULE>(image.data()),image.size(),0x10000000);
        auto* mapped=mapper.find_exports_by_va(0x10000000+8208);
        Check(mapped&&std::any_of(mapped->begin(),mapped->end(),[](const auto& f){return f.funcName=="RootOwnedExport";}),"long C++ export preserves later named import target");
        std::atomic<bool> cancel{true};scanner::ScanSummary stopped;
        scanner::ReviewNativeMemory(GetCurrentProcess(),stopped,cancel);
        Check(stopped.detections.empty()&&stopped.activity.empty(),"cancel before engine access");
        Check(peconv::root_open_local_file("\\\\server\\share\\x.dll")==INVALID_HANDLE_VALUE,"network path rejected without opening");
        Check(peconv::root_open_local_file("relative.dll")==INVALID_HANDLE_VALUE,"relative backing path rejected");
        Check(peconv::root_open_local_file(nullptr)==INVALID_HANDLE_VALUE,"null backing path rejected");
        char executable[32768]{};GetModuleFileNameA(nullptr,executable,DWORD(sizeof(executable)));
        const auto local=peconv::root_open_local_file(executable);
        Check(local!=INVALID_HANDLE_VALUE,"fixed local backing file readable");
        if(local!=INVALID_HANDLE_VALUE)CloseHandle(local);
        cancel=false;scanner::ScanSummary missing;
        scanner::ReviewNativeMemory(nullptr,missing,cancel);
        Check(missing.detections.empty()&&missing.activity.size()==1&&missing.activity[0].status=="unavailable","invalid handle is coverage gap");
        scanner::ScanSummary baseline;
        scanner::ReviewNativeMemory(GetCurrentProcess(),baseline,cancel);
        Check(!baseline.activity.empty()&&baseline.activity[0].status!="unavailable","ordinary process scanned");
        for(const auto& d:baseline.detections)std::cout<<"BASELINE "<<d.message<<"\n";
        std::filesystem::path fixturePath=std::filesystem::path(executable).parent_path()/"PeSieveFixture.dll";
        HMODULE fixture=LoadLibraryW(fixturePath.c_str());Check(fixture!=nullptr,"own native fixture loaded");
        struct Unload {HMODULE p;~Unload(){if(p)FreeLibrary(p);}} unload{fixture};
        auto* fixtureBase=reinterpret_cast<unsigned char*>(fixture);
        auto* fixtureDos=reinterpret_cast<IMAGE_DOS_HEADER*>(fixtureBase);
        auto* fixtureNt=reinterpret_cast<IMAGE_NT_HEADERS64*>(fixtureBase+fixtureDos->e_lfanew);
        auto* imports=reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(fixtureBase+
            fixtureNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        ULONG_PTR* ownSlot=nullptr;
        for(size_t index=0;index<128&&imports[index].Name;++index) {
            auto* names=reinterpret_cast<IMAGE_THUNK_DATA64*>(fixtureBase+imports[index].OriginalFirstThunk);
            auto* slots=reinterpret_cast<IMAGE_THUNK_DATA64*>(fixtureBase+imports[index].FirstThunk);
            for(size_t at=0;at<1024&&names[at].u1.AddressOfData;++at) {
                if(IMAGE_SNAP_BY_ORDINAL64(names[at].u1.Ordinal))continue;
                auto* entry=reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(fixtureBase+names[at].u1.AddressOfData);
                if(std::strcmp(reinterpret_cast<char*>(entry->Name),"GetCurrentProcessId")==0)
                    ownSlot=reinterpret_cast<ULONG_PTR*>(&slots[at].u1.Function);
            }
        }
        Check(ownSlot!=nullptr,"owned fixture import located");
        scanner::ScanSummary fixtureBaseline;scanner::ReviewNativeMemory(GetCurrentProcess(),fixtureBaseline,cancel);
        auto flagged=[&](const scanner::ScanSummary& s,const char* category) {
            return std::any_of(s.detections.begin(),s.detections.end(),[&](const auto& d){return
                d.baseAddress==uintptr_t(fixture)&&d.message==category;});
        };
        Check(!flagged(fixtureBaseline,"Native import hooks (review)")&&!flagged(fixtureBaseline,"Native code modifications (review)"),"ordinary DLL baseline");
        DWORD importProtection{};Check(VirtualProtect(ownSlot,sizeof(*ownSlot),PAGE_READWRITE,&importProtection)!=0,"own IAT writable for fixture");
        const auto originalSlot=*ownSlot;
        *ownSlot=reinterpret_cast<ULONG_PTR>(GetProcAddress(fixture,"RootPassiveFixture"));
        DWORD ignoredProtection{};VirtualProtect(ownSlot,sizeof(*ownSlot),importProtection,&ignoredProtection);
        scanner::ScanSummary importReview;scanner::ReviewNativeMemory(GetCurrentProcess(),importReview,cancel);
        VirtualProtect(ownSlot,sizeof(*ownSlot),PAGE_READWRITE,&ignoredProtection);*ownSlot=originalSlot;
        VirtualProtect(ownSlot,sizeof(*ownSlot),importProtection,&ignoredProtection);
        Check(flagged(importReview,"Native import hooks (review)"),"changed owned import found twice");
        auto* ownCode=reinterpret_cast<unsigned char*>(GetProcAddress(fixture,"RootPassiveFixture"));
        Check(ownCode!=nullptr,"owned code fixture located");
        const auto originalByte=*ownCode;DWORD codeProtection{};
        Check(VirtualProtect(ownCode,1,PAGE_EXECUTE_READWRITE,&codeProtection)!=0,"own code writable for fixture");
        *ownCode=0xc3;VirtualProtect(ownCode,1,codeProtection,&ignoredProtection);FlushInstructionCache(GetCurrentProcess(),ownCode,1);
        scanner::ScanSummary codeReview;scanner::ReviewNativeMemory(GetCurrentProcess(),codeReview,cancel);
        VirtualProtect(ownCode,1,PAGE_EXECUTE_READWRITE,&ignoredProtection);*ownCode=originalByte;
        VirtualProtect(ownCode,1,codeProtection,&ignoredProtection);FlushInstructionCache(GetCurrentProcess(),ownCode,1);
        Check(flagged(codeReview,"Native code modifications (review)"),"changed owned DLL code found twice");
        auto source=reinterpret_cast<unsigned char*>(GetModuleHandleW(L"kernel32.dll"));
        auto dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(source);
        auto nt=reinterpret_cast<const IMAGE_NT_HEADERS*>(source+dos->e_lfanew);
        const size_t size=nt->OptionalHeader.SizeOfImage;
        auto copy=static_cast<unsigned char*>(VirtualAlloc(nullptr,size,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE));
        Check(copy!=nullptr,"own inert private image allocation");
        struct Release {void* p;~Release(){VirtualFree(p,0,MEM_RELEASE);}} release{copy};
        for(size_t offset=0;offset<size;offset+=4096) {
            SIZE_T read{};ReadProcessMemory(GetCurrentProcess(),source+offset,copy+offset,(std::min)(size-offset,size_t(4096)),&read);
        }
        DWORD previous{};Check(VirtualProtect(copy,size,PAGE_EXECUTE_READ,&previous)!=0,"inert copied image executable page protection");
        // Nothing in the copied image is ever called. No target process is modified.
        scanner::ScanSummary observed;
        scanner::ReviewNativeMemory(GetCurrentProcess(),observed,cancel);
        Check(HasImage(observed,copy),"executable PE artifact found twice");
        for(const auto& d:observed.detections) {
            Check(d.severity==scanner::Severity::Suspicious,"upstream indicators are review observations");
            const auto publicItem=report::DescribeFinding(d,d.message);
            Check(publicItem.explanation.find("0x")==std::string::npos&&publicItem.explanation.find("PE-sieve")==std::string::npos,"curated public wording");
        }
        Check(VirtualProtect(copy,size,PAGE_READWRITE,&previous)!=0,"remove executable permission");
        scanner::ScanSummary data;
        scanner::ReviewNativeMemory(GetCurrentProcess(),data,cancel);
        Check(!HasImage(data,copy),"data-only PE copy is not injection finding");
#ifdef ROOT_USE_VMP
        Check(protection::VerifyNow(),"protected native fixture retains executable integrity");
#endif
        std::cout<<"PASS "<<checks<<" passive engine integration checks\n";
    }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}
}
