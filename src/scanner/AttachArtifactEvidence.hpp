#pragma once
#include "scanner/ContextObservations.hpp"
#include <limits>
#include <string_view>
namespace scanner {
inline uint32_t ParseAttachArtifactPid(std::wstring_view name,std::wstring_view prefix){
    if(!name.starts_with(prefix)||name.size()==prefix.size())return 0;
    uint32_t pid{};
    for(const auto c:name.substr(prefix.size())){
        if(c<L'0'||c>L'9')return 0;
        const uint32_t digit=c-L'0';
        if(pid>((std::numeric_limits<uint32_t>::max)()-digit)/10)return 0;
        pid=pid*10+digit;
    }
    return pid;
}
inline bool AttachLifetimeMatches(uint64_t currentBirth,uint64_t observedBirth){
    return currentBirth&&currentBirth==observedBirth;
}
inline void RecordAttachArtifactContext(ScanSummary& summary,uint32_t pid,const std::vector<std::string>& history){
    if(!pid||history.empty())return;
    std::string detail;
    for(const auto& item:history){if(detail.size()+item.size()>4096)break;detail+=(detail.empty()?"":"; ")+item;}
    RecordContextObservation(summary,"Attach-request-style filename/observer record seen while PID "+std::to_string(pid)+
        " had the current creation identity: "+detail+
        ". A request filename, pipe name or observer record does not identify the pipe owner/client, establish a successful attach, show an agent load, or attribute nearby class bytes to that request. Debuggers and diagnostics may use attach services");
}
}
