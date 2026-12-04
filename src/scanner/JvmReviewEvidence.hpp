#pragma once
#include <array>
#include <algorithm>
#include <cstdint>
#include <cwchar>
#include <string>
#include <string_view>
#include <vector>
#include "scanner/JavaOptionSyntax.hpp"
namespace scanner {
struct StartupAgent { std::wstring kind,path; bool file{}; };
__declspec(noinline) inline std::vector<StartupAgent> StartupAgents(const std::vector<std::wstring>& args) {
    std::vector<StartupAgent> out;
    for(size_t i=0;i<args.size();++i){const auto& arg=args[i];
        if(arg==L"-jar"||arg==L"-m"||arg==L"--module"||arg==L"--"||arg.starts_with(L"--module="))break;
        if(JavaOptionTakesValue(arg)){if(i+1<args.size())++i;continue;}
        if(arg.starts_with(L"-Xrun")&&arg.size()>5){
            auto value=arg.substr(5);value.resize(value.find_first_of(L":=")==value.npos?value.size():value.find_first_of(L":="));
            if(!value.empty())out.push_back({L"xrun",value,false});
        }
        for(const auto& prefix:{L"-javaagent:",L"-agentpath:",L"-agentlib:"}) {
            std::wstring p(prefix);
            if(!arg.starts_with(p))continue;
            auto value=arg.substr(p.size());value=value.substr(0,value.find(L'='));
            if(!value.empty())out.push_back({p.substr(1,p.size()-2),value,p!=L"-agentlib:"});
        }
    }
    return out;
}
// Candidate recognition is deliberately separate from any finding. All four
// reserved entries must be zero; the stable prefix must be mostly JVM code.
template<class InCode> bool JniTableCandidate(const std::array<uintptr_t,233>& q,InCode inCode) {
    if(q[0]||q[1]||q[2]||q[3]||!inCode(q[4]))return false;
    unsigned inside=0,nonnull=0;
    for(size_t i=4;i<q.size();++i){inside+=inCode(q[i]);nonnull+=q[i]!=0;}
    return inside>=220&&nonnull==229;
}
inline bool ReviewJniDestination(size_t slot,bool stable,bool executable,bool privateMemory,bool imageMemory) {
    // HotSpot may generate these fast field accessors outside jvm.dll.
    return slot>=4&&slot<233&&!(slot>=96&&slot<=103)&&stable&&executable&&(privateMemory||imageMemory);
}
inline bool InterestingObject(std::wstring name) {
    std::transform(name.begin(),name.end(),name.begin(),[](wchar_t c){return c>=L'A'&&c<=L'Z'?c+32:c;});
    return name.find(L"{c0ld-")!=name.npos||name.find(L"doomsday")!=name.npos||name.find(L"_mmapevent_")!=name.npos;
}
inline bool ExperimentalNamespace(std::string_view name) {
    if(name.size()<17||name.size()>200||!name.starts_with("net/minecraft_"))return false;
    return std::all_of(name.begin(),name.end(),[](unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='/'||c=='_'||c=='$';});
}
inline bool HistoryPathMatches(std::wstring resource,std::wstring path) {
    auto lower=[](std::wstring& s){std::transform(s.begin(),s.end(),s.begin(),[](wchar_t c){return c>=L'A'&&c<=L'Z'?c+32:c;});};
    lower(resource);lower(path);
    if(path.empty())return false;
    // Only exact resources, never substring matches against unrelated files.
    for(const auto& prefix:{L"file:_",L"containerfile:_"})if(resource.starts_with(prefix))resource.erase(0,wcslen(prefix));
    return resource==path;
}
}
