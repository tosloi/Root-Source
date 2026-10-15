#include "scanner/MainImageChecks.hpp"
#include "scanner/MappingChecks.hpp"
#include <winternl.h>
#include <psapi.h>
#include <sstream>
namespace scanner {
bool MainImagePathMismatch(std::wstring expected,std::wstring mapped,bool stable,bool imageBacked){
    if(!stable||!imageBacked||expected.empty()||mapped.empty()||!expected.starts_with(L"\\Device\\")||!mapped.starts_with(L"\\Device\\"))return false;
    return _wcsicmp(expected.c_str(),mapped.c_str())!=0;
}
void ReviewMainImageIdentity(HANDLE process,ScanSummary& s,const std::atomic<bool>& cancel,bool compareCode){
    if(cancel.load())return;
    auto birth=[](HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:uint64_t{};};
    auto read=[&](uintptr_t a,void* dst,size_t size){SIZE_T got{};return a&&ReadProcessMemory(process,reinterpret_cast<void*>(a),dst,size,&got)&&got==size;};
    auto utf8=[](const std::wstring& value){int n=WideCharToMultiByte(CP_UTF8,0,value.data(),int(value.size()),nullptr,0,nullptr,nullptr);std::string out(n,0);if(n)WideCharToMultiByte(CP_UTF8,0,value.data(),int(value.size()),out.data(),n,nullptr,nullptr);return out;};
    auto hex=[](uintptr_t value){std::ostringstream out;out<<"0x"<<std::hex<<value;return out.str();};
    const auto created=birth(process);BOOL wow{};
    using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));
    PROCESS_BASIC_INFORMATION basic{};ULONG returned{};uintptr_t base{};
    if(!created||!IsWow64Process(process,&wow)||wow||!query||query(process,0,&basic,sizeof(basic),&returned)<0||
       !read(reinterpret_cast<uintptr_t>(basic.PebBaseAddress)+0x10,&base,sizeof(base))||!base){s.notes.push_back("Main-image identity review unavailable: x64 PEB/process identity cannot be read.");return;}
    std::vector<wchar_t> expected(32768),source(32768),mapped(32768);DWORD expectedLength=32768,sourceLength=32768;
    const bool haveExpected=QueryFullProcessImageNameW(process,1,expected.data(),&expectedLength)!=FALSE;
    QueryFullProcessImageNameW(process,0,source.data(),&sourceLength);
    MEMORY_BASIC_INFORMATION page{},again{};uintptr_t repeated{};
    if(VirtualQueryEx(process,reinterpret_cast<void*>(base),&page,sizeof(page))!=sizeof(page)){s.notes.push_back("Main-image base mapping unavailable.");return;}
    DWORD mappedLength=GetMappedFileNameW(process,reinterpret_cast<void*>(base),mapped.data(),32768);
    const bool stable=read(reinterpret_cast<uintptr_t>(basic.PebBaseAddress)+0x10,&repeated,sizeof(repeated))&&repeated==base&&birth(process)==created&&
        VirtualQueryEx(process,reinterpret_cast<void*>(base),&again,sizeof(again))==sizeof(again)&&page.AllocationBase==again.AllocationBase&&page.State==again.State&&page.Type==again.Type&&page.Protect==again.Protect;
    if(!stable){s.notes.push_back("Main-image identity changed during collection; no finding emitted.");return;}
    std::string reason;
    if(page.State==MEM_COMMIT&&(page.Type==MEM_PRIVATE||page.Type==MEM_MAPPED)){
        MappedImageEvidence layout{},repeatLayout{};
        if(InspectMappedImage(process,base,layout)&&InspectMappedImage(process,base,repeatLayout)&&layout.allocation==repeatLayout.allocation&&layout.imageSize==repeatLayout.imageSize)
            reason="The stable PEB main-image base "+hex(base)+" points to a structured executable PE in non-image memory (MEM_PRIVATE or MEM_MAPPED), rather than an image-backed mapping.";
        else s.notes.push_back("Main-image base is private memory but a stable structured executable image was not validated; retained as coverage context.");
    }else if(MainImagePathMismatch(haveExpected?std::wstring(expected.data(),expectedLength):std::wstring{},mappedLength?std::wstring(mapped.data(),mappedLength):std::wstring{},stable,page.Type==MEM_IMAGE)){
        std::vector<wchar_t> repeatedName(32768);DWORD length=GetMappedFileNameW(process,reinterpret_cast<void*>(base),repeatedName.data(),32768);
        std::vector<wchar_t> repeatedExpected(32768);DWORD eLength=32768;
        if(length==mappedLength&&_wcsicmp(repeatedName.data(),mapped.data())==0&&QueryFullProcessImageNameW(process,1,repeatedExpected.data(),&eLength)&&eLength==expectedLength&&_wcsicmp(repeatedExpected.data(),expected.data())==0)
            reason="Kernel-recorded native process image '"+utf8(std::wstring(expected.data(),expectedLength))+"' differs from the stable backing image at the PEB main-image base: '"+utf8(std::wstring(mapped.data(),mappedLength))+"'.";
    }
    if(!reason.empty()){
        Detection d;d.message="Main executable image identity differs from live mapping (review)";d.severity=Severity::Suspicious;d.hits=1;d.address=d.baseAddress=base;d.sourceFile=utf8(source.data());
        d.evidence=reason+" Process creation ticks "+std::to_string(created)+" and PEB base/mapping were rechecked. This supports review of main-image replacement/PEB manipulation; it does not identify a writer or prove a cheat. Custom loaders, legitimate instrumentation or rename/lifetime behavior may need investigation.";s.detections.push_back(std::move(d));
    }
    if(compareCode&&reason.empty()&&page.Type==MEM_IMAGE&&source[0])ReviewMainImageCodeAt(process,base,source.data(),s,cancel);
    s.notes.push_back("Main-image identity review completed for the selected x64 process. Missing backing paths, unstructured private code and images restored before this snapshot remain gaps; no event logging was required.");
}
}
