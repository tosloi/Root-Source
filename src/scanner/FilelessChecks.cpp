#include "scanner/ContextObservations.hpp"
#include "scanner/FilelessChecks.hpp"
#include "scanner/ScriptBlockFragments.hpp"
#include <Windows.h>
#include <winevt.h>
#include <vector>
#include <charconv>
#include <chrono>
#pragma comment(lib,"wevtapi.lib")
namespace scanner {
namespace {
struct EventHandle { EVT_HANDLE h{}; ~EventHandle(){if(h)EvtClose(h);} };
std::string Utf8(const wchar_t* s) {
    if(!s)return {};
    int n=WideCharToMultiByte(CP_UTF8,0,s,-1,nullptr,0,nullptr,nullptr);
    if(n<1)return {};
    std::string out(n,'\0');WideCharToMultiByte(CP_UTF8,0,s,-1,out.data(),n,nullptr,nullptr);out.pop_back();return out;
}
uint32_t Number(const EVT_VARIANT& v){
    if(v.Type==EvtVarTypeUInt32)return v.UInt32Val;
    if(v.Type==EvtVarTypeUInt16)return v.UInt16Val;
    if(v.Type==EvtVarTypeInt32&&v.Int32Val>0)return static_cast<uint32_t>(v.Int32Val);
    if(v.Type==EvtVarTypeString&&v.StringVal){auto text=Utf8(v.StringVal);uint32_t value{};
        const auto parsed=std::from_chars(text.data(),text.data()+text.size(),value);if(parsed.ec==std::errc{}&&parsed.ptr==text.data()+text.size())return value;}
    return 0;
}
}
__declspec(noinline) void CheckFilelessEvents(ScanSummary& summary,const std::atomic<bool>& cancel) {
    const wchar_t* fields[]={L"Event/System/EventRecordID",L"Event/System/TimeCreated/@SystemTime",L"Event/System/EventID",
        L"Event/System/Execution/@ProcessID",L"Event/System/Computer",L"Event/EventData/Data[@Name='ScriptBlockId']",
        L"Event/EventData/Data[@Name='MessageNumber']",L"Event/EventData/Data[@Name='MessageTotal']",L"Event/EventData/Data[@Name='ScriptBlockText']"};
    EventHandle context{EvtCreateRenderContext(9,fields,EvtRenderContextValues)};
    if(!context.h){summary.notes.push_back("PowerShell event metadata unavailable; fileless event check incomplete.");return;}
    size_t examined=0,skipped=0;
    ScriptBlockFragments fragments;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);bool limited=false;
    for(const auto* channel:{L"Microsoft-Windows-PowerShell/Operational",L"PowerShellCore/Operational",L"Windows PowerShell"}) {
        if(cancel.load())break;
        const wchar_t* query=L"*[System[TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 86400000] and (EventID=4103 or EventID=4104 or EventID=400 or EventID=800)]]";
        EventHandle events{EvtQuery(nullptr,channel,query,EvtQueryChannelPath|EvtQueryReverseDirection)};
        if(!events.h){summary.notes.push_back("Fileless check: "+Utf8(channel)+" unavailable (Windows error "+std::to_string(GetLastError())+"); no clean verdict.");continue;}
        size_t count=0;
        for(;count<500&&!cancel.load();++count) {
            if(std::chrono::steady_clock::now()>=deadline){limited=true;break;}
            EVT_HANDLE raw{};DWORD returned=0;
            if(!EvtNext(events.h,1,&raw,100,0,&returned)) {
                const auto error=GetLastError();
                if(error!=ERROR_NO_MORE_ITEMS)summary.notes.push_back("PowerShell event reading interrupted (Windows error "+std::to_string(error)+").");
                break;
            }
            EventHandle event{raw};DWORD bytes=0,properties=0;
            EvtRender(nullptr,event.h,EvtRenderEventXml,0,nullptr,&bytes,&properties);
            if(GetLastError()!=ERROR_INSUFFICIENT_BUFFER||bytes>1024*1024){++skipped;continue;}
            std::vector<wchar_t> xml((bytes+sizeof(wchar_t)-1)/sizeof(wchar_t));
            if(!EvtRender(nullptr,event.h,EvtRenderEventXml,bytes,xml.data(),&bytes,&properties)){++skipped;continue;}
            ++examined;
            DWORD needed=0;EvtRender(context.h,event.h,EvtRenderEventValues,0,nullptr,&needed,&properties);
            if(!needed||needed>2*1024*1024){++skipped;continue;}
            std::vector<unsigned long long> storage((needed+7)/8);
            if(!EvtRender(context.h,event.h,EvtRenderEventValues,needed,storage.data(),&needed,&properties)||properties!=9){++skipped;continue;}
            auto values=reinterpret_cast<EVT_VARIANT*>(storage.data());
            std::string record=values[0].Type==EvtVarTypeUInt64?std::to_string(values[0].UInt64Val):"unavailable";
            if(Number(values[2])==4104){
                if(values[0].Type!=EvtVarTypeUInt64||values[1].Type!=EvtVarTypeFileTime||values[4].Type!=EvtVarTypeString||
                   values[5].Type!=EvtVarTypeString||values[8].Type!=EvtVarTypeString){++skipped;continue;}
                fragments.Add({Utf8(channel),Utf8(values[4].StringVal),Utf8(values[5].StringVal),Utf8(values[8].StringVal),
                    Number(values[3]),Number(values[6]),Number(values[7]),values[1].FileTimeVal,values[0].UInt64Val});
                continue;
            }
            std::string xmlStr = Utf8(xml.data());
            std::string payload = xmlStr;
            size_t dataStart = xmlStr.find("<EventData");
            if (dataStart != std::string::npos) {
                size_t contentStart = xmlStr.find('>', dataStart);
                size_t dataEnd = xmlStr.find("</EventData>", dataStart);
                if (contentStart != std::string::npos && dataEnd != std::string::npos && dataEnd > contentStart) {
                    payload = xmlStr.substr(contentStart + 1, dataEnd - contentStart - 1);
                }
            } else {
                size_t sysEnd = xmlStr.find("</System>");
                if (sysEnd != std::string::npos && sysEnd + 9 < xmlStr.size()) {
                    payload = xmlStr.substr(sysEnd + 9);
                }
            }
            const auto indicator=FilelessIndicator(payload);
            if(indicator.empty())continue;
            RecordContextObservation(summary,"PowerShell event "+Utf8(channel)+" / record "+record+
                ": "+indicator+". Last 24 hours; system-wide text indicator with no established link to Java PID "+
                std::to_string(summary.pid)+". Text presence does not prove execution; raw scripts are not included");
        }
        if(count==500)summary.notes.push_back("Fileless event check reached the 500-event limit for "+Utf8(channel)+"; coverage is incomplete.");
    }
    const auto complete=fragments.Complete();size_t matched=0;
    for(const auto& block:complete){if(cancel.load())break;const auto indicator=FilelessIndicator(block.text);if(indicator.empty())continue;++matched;
        RecordContextObservation(summary,"PowerShell complete script-block text / "+block.channel+" / records "+std::to_string(block.firstRecord)+".."+
            std::to_string(block.lastRecord)+" / source PID "+std::to_string(block.pid)+" / "+std::to_string(block.parts)+" ordered parts: "+indicator+
            ". Host, source PID, script-block GUID, part counts and five-minute event span agree. All required parts were present; conflicting duplicates were rejected. "
            "These are logged text capabilities, not proof of invocation, successful injection or a link to selected Java PID "+std::to_string(summary.pid)+". Raw scripts are omitted");}
    summary.notes.push_back("Fileless review: inspected "+std::to_string(examined)+" PowerShell events in the last 24 hours; skipped "+std::to_string(skipped)+
        " unreadable/oversized events. Reassembled "+std::to_string(complete.size())+" complete script blocks, "+std::to_string(matched)+" with capability combinations; "+
        std::to_string(fragments.Incomplete())+" incomplete/conflicting groups, "+std::to_string(fragments.rejected)+" rejected fragments, "+std::to_string(fragments.limited)+
        " byte/group limits"+(limited?"; five-second event budget reached":"")+". Bounds: 500 events per channel, 128 groups, 256 parts, 2 MiB per block and 8 MiB total. "
        "Windows PowerShell and PowerShellCore logs are covered when available. Disabled logging, missing parts, CMS-protected content and older activity remain gaps. No scripts executed, physical-memory driver or full RAM dump used.");
}
}
