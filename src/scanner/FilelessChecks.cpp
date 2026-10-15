#include "scanner/ContextObservations.hpp"
#include "scanner/FilelessChecks.hpp"
#include <Windows.h>
#include <winevt.h>
#include <vector>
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
}
void CheckFilelessEvents(ScanSummary& summary,const std::atomic<bool>& cancel) {
    const wchar_t* fields[]={L"Event/System/EventRecordID",L"Event/System/TimeCreated/@SystemTime"};
    EventHandle context{EvtCreateRenderContext(2,fields,EvtRenderContextValues)};
    if(!context.h){summary.notes.push_back("PowerShell event metadata unavailable; fileless event check incomplete.");return;}
    size_t examined=0,skipped=0;
    for(const auto* channel:{L"Microsoft-Windows-PowerShell/Operational",L"Windows PowerShell"}) {
        if(cancel.load())break;
        const wchar_t* query=L"*[System[TimeCreated[timediff(@SystemTime) <= 86400000] and (EventID=4103 or EventID=4104 or EventID=400 or EventID=800)]]";
        EventHandle events{EvtQuery(nullptr,channel,query,EvtQueryChannelPath|EvtQueryReverseDirection)};
        if(!events.h){summary.notes.push_back("Fileless check: "+Utf8(channel)+" unavailable (Windows error "+std::to_string(GetLastError())+"); no clean verdict.");continue;}
        size_t count=0;
        for(;count<500&&!cancel.load();++count) {
            EVT_HANDLE raw{};DWORD returned=0;
            if(!EvtNext(events.h,1,&raw,1000,0,&returned)) {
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
            DWORD needed=0;
            EvtRender(context.h,event.h,EvtRenderEventValues,0,nullptr,&needed,&properties);
            std::string record="unavailable";
            if(needed && needed<=65536) {
                std::vector<unsigned long long> storage((needed+7)/8);
                if(EvtRender(context.h,event.h,EvtRenderEventValues,needed,storage.data(),&needed,&properties)) {
                    auto values=reinterpret_cast<EVT_VARIANT*>(storage.data());
                    if(properties>=1 && values[0].Type==EvtVarTypeUInt64)record=std::to_string(values[0].UInt64Val);
                }
            }

            RecordContextObservation(summary,"PowerShell event "+Utf8(channel)+" / record "+record+
                ": "+indicator+". Last 24 hours; system-wide text indicator with no established link to Java PID "+
                std::to_string(summary.pid)+". Text presence does not prove execution; raw scripts are not included");
        }
        if(count==500)summary.notes.push_back("Fileless event check reached the 500-event limit for "+Utf8(channel)+"; coverage is incomplete.");
    }
    summary.notes.push_back("Fileless review: inspected "+std::to_string(examined)+" PowerShell events in the last 24 hours; skipped "+std::to_string(skipped)+" unreadable/oversized events. Only available logs are covered; disabled logging, split scripts and historical activity may be missed. No physical-memory driver or full RAM dump is used.");
}
}
