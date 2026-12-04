#include "scanner/RemoteThreadChecks.hpp"
#include "scanner/InjectionEvidence.hpp"
#include <winevt.h>
#include <chrono>
#include <charconv>
#include <set>
#pragma comment(lib,"wevtapi.lib")
namespace scanner {
namespace {
struct EventHandle { EVT_HANDLE h{}; ~EventHandle(){if(h) EvtClose(h);} };
std::string Text(const wchar_t* s) {
    if(!s) return {};
    const int n=WideCharToMultiByte(CP_UTF8,0,s,-1,nullptr,0,nullptr,nullptr);
    if(n<=1) return {};
    std::string out(n,'\0'); WideCharToMultiByte(CP_UTF8,0,s,-1,out.data(),n,nullptr,nullptr); out.pop_back(); return out;
}
std::string Text(const EVT_VARIANT& v) { return v.Type==EvtVarTypeString?Text(v.StringVal):std::string{}; }
uint64_t Numeric(const EVT_VARIANT& v, int base=10) {
    if(v.Type==EvtVarTypeUInt16) return v.UInt16Val;
    if(v.Type==EvtVarTypeUInt32) return v.UInt32Val;
    if(v.Type==EvtVarTypeUInt64) return v.UInt64Val;
    auto s=Text(v); if(base==16&&(s.starts_with("0x")||s.starts_with("0X"))) s.erase(0,2);
    uint64_t value{}; const auto [p,ec]=std::from_chars(s.data(),s.data()+s.size(),value,base);
    return ec==std::errc{}&&p==s.data()+s.size()?value:0;
}
uint64_t Ticks(FILETIME ft) { return (uint64_t(ft.dwHighDateTime)<<32)|ft.dwLowDateTime; }
std::string Timestamp(uint64_t time) {
    FILETIME ft{DWORD(time),DWORD(time>>32)}; SYSTEMTIME utc{};
    if(!FileTimeToSystemTime(&ft,&utc)) return {};
    char buf[40]{}; snprintf(buf,sizeof(buf),"%04u-%02u-%02u %02u:%02u:%02u UTC",utc.wYear,utc.wMonth,utc.wDay,utc.wHour,utc.wMinute,utc.wSecond); return buf;
}
class Reader {
public:
    ScanSummary& summary; const std::atomic<bool>& cancel;
    EventHandle context;
    std::vector<InjectionEvent> events;
    size_t examined{}, skipped{}; bool limited{};
    std::chrono::steady_clock::time_point deadline=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    Reader(ScanSummary& s,const std::atomic<bool>& c):summary(s),cancel(c) {
        const wchar_t* fields[]={L"Event/System/EventID",L"Event/System/TimeCreated/@SystemTime",L"Event/System/EventRecordID",
            L"Event/EventData/Data[@Name='ProcessId']",L"Event/EventData/Data[@Name='ProcessGuid']",L"Event/EventData/Data[@Name='ParentProcessGuid']",
            L"Event/EventData/Data[@Name='Image']",L"Event/EventData/Data[@Name='SourceProcessId']",L"Event/EventData/Data[@Name='SourceProcessGUID']",
            L"Event/EventData/Data[@Name='SourceImage']",L"Event/EventData/Data[@Name='TargetProcessId']",L"Event/EventData/Data[@Name='TargetProcessGUID']",
            L"Event/EventData/Data[@Name='TargetImage']",L"Event/EventData/Data[@Name='GrantedAccess']",L"Event/EventData/Data[@Name='SourceIp']",
            L"Event/EventData/Data[@Name='DestinationIp']",L"Event/EventData/Data[@Name='DestinationPort']",L"Event/EventData/Data[@Name='StartAddress']",
            L"Event/EventData/Data[@Name='StartModule']",L"Event/EventData/Data[@Name='Type']",
            L"Event/EventData/Data[@Name='SourceProcessGuid']",L"Event/EventData/Data[@Name='TargetProcessGuid']",L"Event/EventData/Data[@Name='PipeName']"};
        context.h=EvtCreateRenderContext(23,fields,EvtRenderContextValues);
    }
    bool Done() {
        if(cancel.load()) return true;
        if(examined>=4096||std::chrono::steady_clock::now()>=deadline) { limited=true; return true; }
        return false;
    }
    bool Read(const std::wstring& query, size_t cap) {
        if(!context.h || Done()) return false;
        EventHandle handle{EvtQuery(nullptr,L"Microsoft-Windows-Sysmon/Operational",query.c_str(),EvtQueryChannelPath|EvtQueryReverseDirection)};
        if(!handle.h) {
            summary.notes.push_back("Injection chain event query unavailable (Windows error "+std::to_string(GetLastError())+"). Missing telemetry is not a clean result."); return false;
        }
        size_t count=0;
        for(;count<cap&&!Done();++count) {
            EVT_HANDLE raw{}; DWORD returned{};
            if(!EvtNext(handle.h,1,&raw,100,0,&returned)) {
                if(GetLastError()!=ERROR_NO_MORE_ITEMS) limited=true;
                break;
            }
            EventHandle event{raw}; ++examined; DWORD bytes{},properties{};
            EvtRender(context.h,event.h,EvtRenderEventValues,0,nullptr,&bytes,&properties);
            if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!bytes||bytes>256*1024) {++skipped;continue;}
            std::vector<uint64_t> storage((bytes+7)/8);
            if(!EvtRender(context.h,event.h,EvtRenderEventValues,bytes,storage.data(),&bytes,&properties)||properties!=23) {++skipped;continue;}
            const auto* v=reinterpret_cast<const EVT_VARIANT*>(storage.data());
            if(v[1].Type!=EvtVarTypeFileTime) {++skipped;continue;}
            if(Numeric(v[3])>MAXDWORD||Numeric(v[7])>MAXDWORD||Numeric(v[10])>MAXDWORD) {++skipped;continue;}
            InjectionEvent e; e.id=static_cast<uint32_t>(Numeric(v[0])); e.time=v[1].FileTimeVal; e.record=Numeric(v[2]);
            e.pid=static_cast<uint32_t>(Numeric(v[3])); e.guid=Text(v[4]); e.parentGuid=Text(v[5]); e.image=Text(v[6]);
            e.sourcePid=static_cast<uint32_t>(Numeric(v[7])); e.sourceGuid=Text(v[8]); e.sourceImage=Text(v[9]);
            e.targetPid=static_cast<uint32_t>(Numeric(v[10])); e.targetGuid=Text(v[11]); e.targetImage=Text(v[12]); e.access=Numeric(v[13],16);
            e.sourceIp=Text(v[14]); e.destinationIp=Text(v[15]); e.destinationPort=Text(v[16]); e.startAddress=Text(v[17]); e.startModule=Text(v[18]); e.tamperType=Text(v[19]);e.pipeName=Text(v[22]);
            // Sysmon uses different GUID field capitalization for events 8 and 10.
            if(e.sourceGuid.empty()) e.sourceGuid=Text(v[20]); if(e.targetGuid.empty()) e.targetGuid=Text(v[21]);
            events.push_back(std::move(e));
        }
        if(count==cap) limited=true;
        return true;
    }
};
}
__declspec(noinline) void CheckInjectionChainEvents(HANDLE process,uint32_t pid,ScanSummary& summary,const std::atomic<bool>& cancel) {
    if(cancel.load()) return;
    FILETIME born{},exit{},kernel{},user{},now{}; wchar_t image[32768]{}; DWORD size=32768;
    if(!GetProcessTimes(process,&born,&exit,&kernel,&user)||!QueryFullProcessImageNameW(process,0,image,&size)) {
        summary.notes.push_back("Injection chain review unavailable: selected process identity cannot be read.");return;
    }
    GetSystemTimeAsFileTime(&now);
    Reader reader(summary,cancel);
    if(!reader.context.h) {summary.notes.push_back("Injection chain event render context unavailable.");return;}
    // Anchor the selected process to its creation event, even for a long-running JVM.
    if(!reader.Read(L"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=1] and EventData[Data[@Name='ProcessId']='"+std::to_wstring(pid)+L"']]",64)) return;
    reader.Read(L"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and TimeCreated[timediff(@SystemTime)<=86400000] and (EventID=8 or EventID=10 or EventID=25)] and EventData[Data[@Name='TargetProcessId']='"+std::to_wstring(pid)+L"' or Data[@Name='ProcessId']='"+std::to_wstring(pid)+L"']]",512);
    reader.Read(L"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=18 and TimeCreated[timediff(@SystemTime)<=86400000]] and EventData[Data[@Name='ProcessId']='"+std::to_wstring(pid)+L"']]",128);
    std::vector<std::string> pending;
    for(const auto& e:reader.events) if((e.id==8||e.id==10)&&e.time>=Ticks(born)&&ValidProcessGuid(e.sourceGuid)) pending.push_back(e.sourceGuid);
    std::set<std::string> queried;
    for(size_t i=0;i<pending.size()&&!reader.Done();++i) {
        const auto guid=pending[i]; if(!ValidProcessGuid(guid)||!queried.insert(EvidenceLower(guid)).second) continue;
        if(queried.size()>32) {reader.limited=true;break;}
        std::wstring wide(guid.begin(),guid.end());
        const auto before=reader.events.size();
        reader.Read(L"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=1] and EventData[Data[@Name='ProcessGuid']='"+wide+L"']]",8);
        reader.Read(L"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=3 and TimeCreated[timediff(@SystemTime)<=86400000]] and EventData[Data[@Name='ProcessGuid']='"+wide+L"']]",128);
        reader.Read(L"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=17 and TimeCreated[timediff(@SystemTime)<=86400000]] and EventData[Data[@Name='ProcessGuid']='"+wide+L"']]",64);
        for(size_t j=before;j<reader.events.size();++j) {
            const auto& e=reader.events[j];
            if(e.id==1&&ValidProcessGuid(e.parentGuid)) pending.push_back(e.parentGuid);
        }
    }
    const auto chains=CorrelateInjectionEvents(reader.events,pid,Text(image),Ticks(born),Ticks(now));
    for(const auto& chain:chains) {
        const auto& a=chain.action; Detection d; d.severity=Severity::Suspicious; d.hits=1; d.timestamp=Timestamp(a.time);
        d.sourceFile=a.id==25?a.image:a.sourceImage;
        if(a.id==25) {
            d.message="Selected Java process image tampering (recorded)";
            d.evidence="Sysmon event 25 / record "+std::to_string(a.record)+" reports '"+a.tamperType+"' for selected Java PID "+std::to_string(pid)+". Process GUID, image and current process lifetime match. Review this recorded behavior; no cheat family is identified.";
        } else {
            if(chain.hasPipe)d.message=a.id==8?"External thread creation and Java pipe telemetry (review)":"Java process access and matching pipe telemetry (review)";
            else d.message=a.id==8?(chain.hasBuilder?"MSBuild chain created a thread in Java (review)":(chain.hasNetwork?"Loopback-connected process created a thread in Java (review)":"External process created a thread in Java (review)")):"MSBuild loopback chain opened Java for memory writes (review)";
            d.evidence="Sysmon event "+std::to_string(a.id)+" / record "+std::to_string(a.record)+" links source PID "+std::to_string(a.sourcePid)+" to selected Java PID "+std::to_string(pid)+". Target process creation, image, lifetime and GUID match.";
            if(a.id==8) d.evidence+=" Recorded thread start: "+a.startAddress+"; recorded module: "+(a.startModule.empty()?"not resolved":a.startModule)+". The thread need not still exist.";
            else d.evidence+=" Granted rights include VM_WRITE and VM_OPERATION. Rights alone do not prove a write, APC execution or thread hijacking.";
            if(chain.hasBuilder) d.evidence+=" MSBuild ancestry is recorded by process creation event "+std::to_string(chain.builder.record)+" ("+chain.builder.image+").";
            if(chain.hasNetwork) d.evidence+=" Network event "+std::to_string(chain.network.record)+" records loopback "+chain.network.sourceIp+" -> "+chain.network.destinationIp+":"+chain.network.destinationPort+" in the same process lineage within two minutes before this action.";
            if(chain.hasPipe)d.evidence+=" Pipe creation event 17 / record "+std::to_string(chain.pipeCreated.record)+
                " identifies the same source process GUID before this action, and pipe connection event 18 / record "+std::to_string(chain.pipeConnected.record)+
                " identifies the selected Java process GUID afterward, within two-minute bounds and with an exact pipe-name match (name omitted). "
                "A name can be reused across pipe instances; pipe object identity, protocol contents and agent loading are not established. No PID was inferred from a pipe suffix.";
            d.evidence+=" This is behavioral evidence for review, not proof of a cheat, encrypted payload, PNG download, or fileless execution.";
        }
        summary.detections.push_back(std::move(d));
    }
    summary.notes.push_back("Injection chain review: "+std::to_string(reader.examined)+" events inspected, "+std::to_string(reader.skipped)+" unreadable; "+std::to_string(chains.size())+" correlated observations. Uses existing Sysmon events 1/3/8/10/17/18/25, target GUID anchoring and a 24-hour action window. Missing/disabled logging or missing process creation records leave gaps; no telemetry was installed or enabled.");
    if(reader.limited||cancel.load()) summary.notes.push_back("Injection chain review reached an event/time/query limit or was cancelled; coverage is incomplete.");
}
}
