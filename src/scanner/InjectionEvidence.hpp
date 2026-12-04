#pragma once
#include <algorithm>
#include <charconv>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace scanner {
inline std::string EvidenceLower(std::string s) {
    for (auto& c : s) { if(c >= 'A' && c <= 'Z') c += 32; if(c == '/') c = '\\'; }
    return s;
}
inline bool IsLoopbackText(std::string s) {
    s = EvidenceLower(s);
    if(s == "::1" || s == "0:0:0:0:0:0:0:1") return true;
    if(s.starts_with("::ffff:")) s.erase(0, 7);
    unsigned parts[4]{}; size_t offset=0;
    for(int i=0;i<4;++i) {
        const auto end=s.find('.',offset);
        if((i<3 && end==std::string::npos)||(i==3 && end!=std::string::npos)) return false;
        const auto length=(end==std::string::npos?s.size():end)-offset;
        if(!length || length>3) return false;
        const auto [p,ec]=std::from_chars(s.data()+offset,s.data()+offset+length,parts[i]);
        if(ec!=std::errc{}||p!=s.data()+offset+length||parts[i]>255) return false;
        offset+=length+1;
    }
    return parts[0]==127;
}
inline bool ValidProcessGuid(const std::string& guid) {
    if(guid.size()!=38 || guid.front()!='{' || guid.back()!='}') return false;
    bool nonzero=false;
    for(size_t i=1;i<37;++i) {
        if(i==9||i==14||i==19||i==24) { if(guid[i]!='-') return false; continue; }
        const char c=guid[i];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F'))) return false;
        nonzero |= c!='0';
    }
    return nonzero;
}
struct InjectionEvent {
    uint32_t id{}, pid{}, sourcePid{}, targetPid{};
    uint64_t time{}, record{}, access{};
    std::string guid, parentGuid, sourceGuid, targetGuid, image, sourceImage, targetImage;
    std::string sourceIp, destinationIp, destinationPort, startAddress, startModule, tamperType, pipeName;
};
struct InjectionChain {
    InjectionEvent action, network, builder, pipeCreated, pipeConnected;
    bool hasNetwork{}, hasBuilder{}, hasPipe{};
};
inline bool CorrelatedLiveStager(uint32_t selectedPid,uint32_t sourcePid,uint64_t observedCreated,
        uint64_t currentCreated,uint64_t access,bool sameTargetObject) {
    return selectedPid&&sourcePid&&selectedPid!=sourcePid&&observedCreated&&observedCreated==currentCreated&&
        sameTargetObject&&(access&0x28)==0x28;
}
// All times are FILETIME ticks. Process GUIDs prevent reused PIDs from joining unrelated events.
__declspec(noinline) inline std::vector<InjectionChain> CorrelateInjectionEvents(const std::vector<InjectionEvent>& events,
        uint32_t pid, const std::string& image, uint64_t born, uint64_t now) {
    std::vector<InjectionChain> result;
    if(!pid||image.empty()||!born||born>now) return result;
    std::string targetGuid;
    std::map<std::string,const InjectionEvent*> creates;
    for(const auto& e:events) {
        if(e.id!=1||!ValidProcessGuid(e.guid)||!e.time||e.time>now) continue;
        creates[EvidenceLower(e.guid)]=&e;
        const auto delta=e.time>born?e.time-born:born-e.time;
        if(e.pid==pid&&EvidenceLower(e.image)==EvidenceLower(image)&&delta<=2ULL*10000000) {
            if(!targetGuid.empty() && targetGuid!=EvidenceLower(e.guid)) return {}; // ambiguous identity
            targetGuid=EvidenceLower(e.guid);
        }
    }
    if(targetGuid.empty()) return result;
    std::set<std::string> emitted;
    for(const auto& action:events) {
        if(!action.record||action.time<born||action.time>now) continue;
        if(action.id==25) {
            if(action.pid==pid&&EvidenceLower(action.guid)==targetGuid&&EvidenceLower(action.image)==EvidenceLower(image)
                && !action.tamperType.empty() && emitted.insert("tamper").second) result.push_back({action});
            continue;
        }
        if((action.id!=8&&action.id!=10)||action.targetPid!=pid||!action.sourcePid||action.sourcePid==pid||
           EvidenceLower(action.targetGuid)!=targetGuid||EvidenceLower(action.targetImage)!=EvidenceLower(image)||
           !ValidProcessGuid(action.sourceGuid)||action.sourceImage.empty()) continue;
        if(action.id==10 && (action.access&0x28)!=0x28) continue;
        InjectionChain chain; chain.action=action;
        std::set<std::string> lineage;
        auto guid=EvidenceLower(action.sourceGuid);
        uint64_t childTime=action.time;
        for(int depth=0;depth<5&&ValidProcessGuid(guid)&&lineage.insert(guid).second;++depth) {
            const auto found=creates.find(guid);
            if(found==creates.end()) break;
            const auto& create=*found->second;
            if(create.time>childTime) { lineage.erase(guid); break; }
            if(depth==0 && (create.pid!=action.sourcePid || EvidenceLower(create.image)!=EvidenceLower(action.sourceImage))) {
                lineage.clear(); break;
            }
            auto path=EvidenceLower(create.image);
            if(path.ends_with("\\msbuild.exe") || path=="msbuild.exe") { chain.builder=create; chain.hasBuilder=true; }
            childTime=create.time;
            guid=EvidenceLower(create.parentGuid);
        }
        if(lineage.empty() || !creates.count(EvidenceLower(action.sourceGuid))) continue;
        for(const auto& network:events) {
            if(network.id!=3||!network.record||!lineage.count(EvidenceLower(network.guid))||network.time>action.time||
               action.time-network.time>120ULL*10000000 || network.time>now ||
               !IsLoopbackText(network.sourceIp)||!IsLoopbackText(network.destinationIp)) continue;
            auto created=creates.find(EvidenceLower(network.guid));
            if(created==creates.end()||created->second->time>network.time||created->second->pid!=network.pid||
               EvidenceLower(created->second->image)!=EvidenceLower(network.image)) continue;
            chain.network=network; chain.hasNetwork=true; break;
        }
        // Named pipes have arbitrary/random suffixes. Attribute recorded endpoint
        // activity by process GUID, never by parsing a PID out of the name.
        std::map<std::string,const InjectionEvent*> pipeCreators;
        for(const auto& event:events){
            if(event.id!=17||!event.record||event.pid!=action.sourcePid||event.time>action.time||
               event.time<creates.at(EvidenceLower(action.sourceGuid))->time||action.time-event.time>120ULL*10000000||
               EvidenceLower(event.guid)!=EvidenceLower(action.sourceGuid)||EvidenceLower(event.image)!=EvidenceLower(action.sourceImage)||
               event.pipeName.empty()||event.pipeName.size()>512)continue;
            const auto key=EvidenceLower(event.pipeName);
            if(!pipeCreators.contains(key)||pipeCreators[key]->time<event.time)pipeCreators[key]=&event;
        }
        for(const auto& event:events){
            if(event.id!=18||!event.record||event.pid!=pid||event.time<action.time||event.time>now||
               event.time-action.time>120ULL*10000000||EvidenceLower(event.guid)!=targetGuid||
               EvidenceLower(event.image)!=EvidenceLower(image)||event.pipeName.empty()||event.pipeName.size()>512)continue;
            const auto created=pipeCreators.find(EvidenceLower(event.pipeName));if(created==pipeCreators.end())continue;
            chain.pipeCreated=*created->second;chain.pipeConnected=event;chain.hasPipe=true;break;
        }
        // An access right is capability, not proof of a write/APC/hijack.
        // Require a build + network chain for access-only observations.
        if(action.id==10 && !(chain.hasBuilder&&chain.hasNetwork)&&!chain.hasPipe) continue;
        // Event 8 records cross-process thread creation independently of how
        // a payload was obtained. Source creation identity is required above.
        if(emitted.insert(EvidenceLower(action.sourceGuid)+":"+std::to_string(action.id)).second) result.push_back(chain);
    }
    return result;
}
}
