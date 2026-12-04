#include "scanner/RemoteThreadChecks.hpp"
#include "scanner/RemoteThreadEvidence.hpp"
#include "scanner/ContextObservations.hpp"
#include "scanner/InjectionEvidence.hpp"
#include <winevt.h>
#include <charconv>
#include <chrono>
#include <sstream>
#include <set>
#include <vector>
#pragma comment(lib,"wevtapi.lib")

namespace scanner {
namespace {
struct Event { EVT_HANDLE h{}; ~Event(){if(h)EvtClose(h);} };
struct Handle { HANDLE h{}; ~Handle(){if(h)CloseHandle(h);} };
uint64_t Time(FILETIME t){return (uint64_t(t.dwHighDateTime)<<32)|t.dwLowDateTime;}
std::string Utf8(const wchar_t* s) {
    if(!s)return {};
    int size=WideCharToMultiByte(CP_UTF8,0,s,-1,nullptr,0,nullptr,nullptr);
    if(size<=0)return {};
    std::string out(size,'\0');WideCharToMultiByte(CP_UTF8,0,s,-1,out.data(),size,nullptr,nullptr);out.pop_back();return out;
}
std::string String(const EVT_VARIANT& v){return v.Type==EvtVarTypeString?Utf8(v.StringVal):std::string{};}
uint64_t Number(const EVT_VARIANT& v,int base=10) {
    if(v.Type==EvtVarTypeUInt32)return v.UInt32Val;
    if(v.Type==EvtVarTypeUInt64)return v.UInt64Val;
    auto s=String(v);if(base==16&&s.starts_with("0x"))s.erase(0,2);
    uint64_t result{};auto [p,ec]=std::from_chars(s.data(),s.data()+s.size(),result,base);
    return ec==std::errc{}&&p==s.data()+s.size()?result:0;
}
std::string Hex(uintptr_t address){std::ostringstream s;s<<"0x"<<std::hex<<address;return s.str();}
bool ExecutablePrivatePe(HANDLE process,uintptr_t start,uintptr_t& allocation) {
    MEMORY_BASIC_INFORMATION region{};
    if(!start||VirtualQueryEx(process,reinterpret_cast<void*>(start),&region,sizeof(region))!=sizeof(region))return false;
    if(region.State!=MEM_COMMIT||region.Type!=MEM_PRIVATE||(region.Protect&PAGE_GUARD)||
       !(region.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY)))return false;
    allocation=reinterpret_cast<uintptr_t>(region.AllocationBase);
    if(!allocation||start<allocation)return false;
    BYTE header[4096]{};SIZE_T read{};
    if(!ReadProcessMemory(process,reinterpret_cast<void*>(allocation),header,sizeof(header),&read)||read<sizeof(IMAGE_DOS_HEADER))return false;
    const auto* dos=reinterpret_cast<const IMAGE_DOS_HEADER*>(header);
    if(dos->e_magic!=IMAGE_DOS_SIGNATURE||dos->e_lfanew<0||size_t(dos->e_lfanew)>read-sizeof(IMAGE_NT_HEADERS64))return false;
    const auto* nt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(header+dos->e_lfanew);
    if(nt->Signature!=IMAGE_NT_SIGNATURE||nt->OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||
       nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||nt->FileHeader.SizeOfOptionalHeader<sizeof(IMAGE_OPTIONAL_HEADER64)||
       !nt->FileHeader.NumberOfSections||nt->FileHeader.NumberOfSections>96||start-allocation>=nt->OptionalHeader.SizeOfImage)return false;
    size_t sectionOffset=size_t(dos->e_lfanew)+sizeof(DWORD)+sizeof(IMAGE_FILE_HEADER)+nt->FileHeader.SizeOfOptionalHeader;
    size_t sectionBytes=size_t(nt->FileHeader.NumberOfSections)*sizeof(IMAGE_SECTION_HEADER);
    if(sectionOffset>read||sectionBytes>read-sectionOffset)return false;
    auto sections=reinterpret_cast<const IMAGE_SECTION_HEADER*>(header+sectionOffset);
    const auto rva=start-allocation;
    for(unsigned i=0;i<nt->FileHeader.NumberOfSections;++i) {
        const auto& s=sections[i];
        if((s.Characteristics&IMAGE_SCN_MEM_EXECUTE)&&rva>=s.VirtualAddress&&rva-s.VirtualAddress<s.Misc.VirtualSize)return true;
    }
    return false;
}
}

__declspec(noinline) void CheckRemoteThreadEvents(HANDLE process,uint32_t pid,ScanSummary& summary,const std::atomic<bool>& cancel) {
    if(cancel.load())return;
    FILETIME created{},exit{},kernel{},user{};
    wchar_t image[32768]{};DWORD length=32768;
    if(!GetProcessTimes(process,&created,&exit,&kernel,&user)||!QueryFullProcessImageNameW(process,0,image,&length)) {
        summary.notes.push_back("Remote-thread correlation unavailable: target identity could not be verified.");return;
    }
    const auto selectedImage=Utf8(image);
    const auto query=L"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=8] and EventData[Data[@Name='TargetProcessId']='"+std::to_wstring(pid)+L"']]";
    Event events{EvtQuery(nullptr,L"Microsoft-Windows-Sysmon/Operational",query.c_str(),EvtQueryChannelPath|EvtQueryReverseDirection)};
    if(!events.h) {
        summary.notes.push_back("Remote-thread event correlation unavailable (Sysmon channel, Windows error "+std::to_string(GetLastError())+"). No logging was installed or enabled; missing telemetry is not a clean result.");return;
    }
    const wchar_t* fields[]={L"Event/EventData/Data[@Name='TargetProcessId']",L"Event/EventData/Data[@Name='SourceProcessId']",
        L"Event/EventData/Data[@Name='TargetImage']",L"Event/EventData/Data[@Name='SourceImage']",
        L"Event/EventData/Data[@Name='NewThreadId']",L"Event/EventData/Data[@Name='StartAddress']",
        L"Event/System/TimeCreated/@SystemTime",L"Event/System/EventRecordID"};
    Event context{EvtCreateRenderContext(8,fields,EvtRenderContextValues)};
    if(!context.h){summary.notes.push_back("Remote-thread event metadata unavailable; correlation incomplete.");return;}
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    size_t examined=0,unverified=0;std::set<uint64_t> seen;
    while(examined<256&&!cancel.load()&&std::chrono::steady_clock::now()<deadline) {
        EVT_HANDLE raw{};DWORD count=0;
        if(!EvtNext(events.h,1,&raw,250,0,&count)) {
            if(GetLastError()!=ERROR_NO_MORE_ITEMS)summary.notes.push_back("Remote-thread event reading interrupted; coverage incomplete.");
            break;
        }
        Event event{raw};++examined;DWORD bytes=0,properties=0;
        EvtRender(context.h,event.h,EvtRenderEventValues,0,nullptr,&bytes,&properties);
        if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!bytes||bytes>65536){++unverified;continue;}
        std::vector<uint64_t> storage((bytes+7)/8);
        if(!EvtRender(context.h,event.h,EvtRenderEventValues,bytes,storage.data(),&bytes,&properties)||properties!=8){++unverified;continue;}
        auto v=reinterpret_cast<EVT_VARIANT*>(storage.data());
        if(v[6].Type!=EvtVarTypeFileTime){++unverified;continue;}
        auto eventTime=v[6].FileTimeVal;
        if(eventTime<Time(created))continue;
        const auto tid=Number(v[4]);if(!tid||tid>MAXDWORD){++unverified;continue;}
        Handle thread{OpenThread(THREAD_QUERY_LIMITED_INFORMATION,FALSE,static_cast<DWORD>(tid))};
        FILETIME threadCreated{};
        if(!thread.h||!GetThreadTimes(thread.h,&threadCreated,&exit,&kernel,&user)){++unverified;continue;}
        const auto targetPid=Number(v[0]),sourcePid=Number(v[1]);
        if(targetPid>MAXDWORD||sourcePid>MAXDWORD){++unverified;continue;}
        RemoteThreadEvidence evidence{pid,static_cast<uint32_t>(targetPid),static_cast<uint32_t>(sourcePid),
            GetProcessIdOfThread(thread.h),Time(created),eventTime,Time(threadCreated),selectedImage,String(v[2]),true};
        if(!CorrelatedRemoteThread(evidence)){++unverified;continue;}
        const auto address=static_cast<uintptr_t>(Number(v[5],16));uintptr_t allocation{};
        if(!ExecutablePrivatePe(process,address,allocation))continue;
        const auto record=Number(v[7]);if(!record||!seen.insert(record).second)continue;
        Detection d;
        d.message="Correlated remote thread in private executable PE (review)";
        d.severity=Severity::Suspicious;d.hits=1;d.address=address;d.baseAddress=allocation;
        d.sourceFile=String(v[3]);
        SYSTEMTIME utc{};FILETIME eventFt{DWORD(eventTime),DWORD(eventTime>>32)};
        if(FileTimeToSystemTime(&eventFt,&utc)) {
            char timestamp[40]{};snprintf(timestamp,sizeof(timestamp),"%04u-%02u-%02u %02u:%02u:%02u UTC",utc.wYear,utc.wMonth,utc.wDay,utc.wHour,utc.wMinute,utc.wSecond);d.timestamp=timestamp;
        }
        d.evidence="Sysmon event 8 / record "+std::to_string(record)+" records source PID "+std::to_string(sourcePid)+
            " creating thread "+std::to_string(tid)+" in selected Java PID "+std::to_string(pid)+
            ". Target image and current process/thread lifetimes match. Recorded start "+Hex(address)+
            " currently lies in an executable section of a PE in private memory at "+Hex(allocation)+
            ". Review required: this does not identify a cheat or prove a download, a Win+R launch, or that a payload was never on disk.";
        summary.detections.push_back(std::move(d));
    }
    if(examined==256||std::chrono::steady_clock::now()>=deadline)summary.notes.push_back("Remote-thread correlation reached its event/time limit; coverage incomplete.");
    summary.notes.push_back("Remote-thread correlation: inspected "+std::to_string(examined)+" target events; "+std::to_string(unverified)+
        " could not be verified. Requires existing Sysmon remote-thread logging and a matching live thread. Other injection mechanisms and ended threads are not covered by this check.");
}

__declspec(noinline) void CheckProcessAccessEvents(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel) {
    if(cancel.load())return;
    FILETIME created{},exit{},kernel{},user{};
    wchar_t image[32768]{}; DWORD imageLength=32768;
    if(!GetProcessTimes(process,&created,&exit,&kernel,&user)||!QueryFullProcessImageNameW(process,0,image,&imageLength)) {
        summary.notes.push_back("Process-access review unavailable: selected process identity could not be verified.");return;
    }
    const auto selectedImage=Utf8(image);
    
    const auto query=L"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=10] and EventData[Data[@Name='TargetProcessId']='"+std::to_wstring(pid)+L"']]";
    Event events{EvtQuery(nullptr,L"Microsoft-Windows-Sysmon/Operational",query.c_str(),EvtQueryChannelPath|EvtQueryReverseDirection)};
    if(!events.h) {
        summary.notes.push_back("Process-access telemetry unavailable (Windows error "+std::to_string(GetLastError())+"); missing logging is not a clean result.");return;
    }
    
    const wchar_t* fields[]={L"Event/EventData/Data[@Name='TargetProcessId']",L"Event/EventData/Data[@Name='SourceProcessId']",
        L"Event/EventData/Data[@Name='TargetImage']",L"Event/EventData/Data[@Name='SourceImage']",
        L"Event/EventData/Data[@Name='GrantedAccess']",L"Event/EventData/Data[@Name='CallTrace']",
        L"Event/System/TimeCreated/@SystemTime",L"Event/System/EventRecordID"};
    Event context{EvtCreateRenderContext(8,fields,EvtRenderContextValues)};
    if(!context.h) {summary.notes.push_back("Process-access event metadata unavailable; coverage incomplete.");return;}
    
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    size_t examined=0,unreadable=0;bool interrupted=false;std::set<uint64_t> seen;
    while(examined<256&&!cancel.load()&&std::chrono::steady_clock::now()<deadline) {
        EVT_HANDLE raw{};DWORD count=0;
        if(!EvtNext(events.h,1,&raw,250,0,&count)) {interrupted=GetLastError()!=ERROR_NO_MORE_ITEMS;break;}
        Event event{raw};++examined;DWORD bytes=0,properties=0;
        EvtRender(context.h,event.h,EvtRenderEventValues,0,nullptr,&bytes,&properties);
        if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!bytes||bytes>65536) {++unreadable;continue;}
        std::vector<uint64_t> storage((bytes+7)/8);
        if(!EvtRender(context.h,event.h,EvtRenderEventValues,bytes,storage.data(),&bytes,&properties)||properties!=8) {++unreadable;continue;}
        auto v=reinterpret_cast<EVT_VARIANT*>(storage.data());
        if(v[6].Type!=EvtVarTypeFileTime) {++unreadable;continue;}
        auto eventTime=v[6].FileTimeVal;
        if(eventTime<Time(created)) continue;
        
        const auto record=Number(v[7]);if(!record||!seen.insert(record).second) continue;
        const auto sourcePid=Number(v[1]);
        const auto access=Number(v[4], 16);
        std::string sourceImage=String(v[3]);
        if(Number(v[0])!=pid||!sourcePid||sourcePid==pid||sourcePid>MAXDWORD||sourceImage.empty()||
           EvidenceLower(String(v[2]))!=EvidenceLower(selectedImage)) continue;
        // Do not trust Windows/Program Files by location: legitimate signed
        // build tools can perform these accesses. Capability alone stays context.
        // Check for PROCESS_VM_WRITE (0x20) and PROCESS_VM_OPERATION (0x08)
        bool suspiciousAccess = ((access & 0x20) && (access & 0x08));
        bool allAccess = ((access & 0x1F0FFF) == 0x1F0FFF);
        
        if (suspiciousAccess || allAccess) {
            RecordContextObservation(summary,"Sysmon event 10 / record "+std::to_string(record)+
                " records "+sourceImage+" (PID "+std::to_string(sourcePid)+") opening selected Java PID "+
                std::to_string(pid)+" with access "+Hex(access)+
                ". Image and current target lifetime match; rights do not prove a write, APC or thread hijack");
        }
    }
    summary.notes.push_back("Process-access review inspected "+std::to_string(examined)+" events; "+std::to_string(unreadable)+" unreadable. Handle rights are context, not proof of execution.");
    if(interrupted||unreadable||examined==256||cancel.load()||std::chrono::steady_clock::now()>=deadline)
        summary.notes.push_back("Process-access coverage incomplete: reading failed, records were unreadable, or a collection limit/cancellation was reached.");
}
}
