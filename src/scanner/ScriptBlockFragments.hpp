#pragma once
#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <vector>
namespace scanner {
struct ScriptBlockFragment {
    std::string channel,computer,id,text;
    uint32_t pid{},number{},total{};
    uint64_t time{},record{};
};
struct ReassembledScriptBlock {
    std::string id,text,channel;
    uint32_t pid{},parts{};
    uint64_t firstRecord{},lastRecord{};
};
class ScriptBlockFragments {
    struct Group {
        std::string id,channel;uint32_t pid{},total{};uint64_t earliest{},latest{},firstRecord{},lastRecord{};
        std::map<uint32_t,std::string> parts;size_t bytes{};bool conflict{};
    };
    std::map<std::string,Group> groups;
    size_t bytes{};
    static bool Guid(std::string& id){
        if(id.size()!=36)return false;
        for(size_t i=0;i<id.size();++i){char& c=id[i];if(i==8||i==13||i==18||i==23){if(c!='-')return false;}
            else {if(c>='A'&&c<='F')c+=32;if(!((c>='a'&&c<='f')||(c>='0'&&c<='9')))return false;}}
        return true;
    }
public:
    size_t rejected{},limited{};
    void Add(ScriptBlockFragment f){
        if(!Guid(f.id)||!f.pid||!f.time||!f.record||f.channel.empty()||f.channel.size()>128||f.computer.empty()||f.computer.size()>256||
           !f.number||!f.total||f.total>256||f.number>f.total||f.text.size()>2*1024*1024){++rejected;return;}
        // Lengths prevent computer/channel delimiters from aliasing identities.
        auto key=std::to_string(f.channel.size())+":"+f.channel+std::to_string(f.computer.size())+":"+f.computer+":"+std::to_string(f.pid)+":"+f.id;
        if(!groups.contains(key)&&groups.size()>=128){++limited;return;}
        auto& g=groups[key];
        if(!g.total){g.id=f.id;g.channel=f.channel;g.pid=f.pid;g.total=f.total;g.earliest=g.latest=f.time;g.firstRecord=g.lastRecord=f.record;}
        g.earliest=std::min(g.earliest,f.time);g.latest=std::max(g.latest,f.time);
        g.firstRecord=std::min(g.firstRecord,f.record);g.lastRecord=std::max(g.lastRecord,f.record);
        if(g.total!=f.total||g.latest-g.earliest>5ull*60*10000000){g.conflict=true;++rejected;return;}
        if(auto found=g.parts.find(f.number);found!=g.parts.end()){
            if(found->second!=f.text){g.conflict=true;++rejected;}return;
        }
        if(f.text.size()>2*1024*1024-g.bytes||f.text.size()>8*1024*1024-bytes){g.conflict=true;++limited;return;}
        g.bytes+=f.text.size();bytes+=f.text.size();g.parts.emplace(f.number,std::move(f.text));
    }
    std::vector<ReassembledScriptBlock> Complete()const{
        std::vector<ReassembledScriptBlock> result;
        for(const auto& [key,g]:groups){
            if(g.conflict||g.parts.size()!=g.total)continue;
            std::string text;text.reserve(g.bytes);for(const auto& [number,part]:g.parts)text+=part;
            result.push_back({g.id,std::move(text),g.channel,g.pid,g.total,g.firstRecord,g.lastRecord});
        }return result;
    }
    size_t Incomplete()const{size_t count=0;for(const auto& [key,g]:groups)count+=g.conflict||g.parts.size()!=g.total;return count;}
};
}
