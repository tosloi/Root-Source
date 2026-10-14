#pragma once
#include "scanner/JournalChecks.hpp"
#include <algorithm>
namespace scanner {
inline bool ValidUnloadTraceDimensions(uint32_t count,uint32_t stride,size_t minimum) {
    return count>0&&count<=512&&stride>=minimum&&stride<=1024&&uint64_t(count)*stride<=512*1024;
}
inline bool UnloadDeletionCandidate(std::string name,const UsnJournalRecord& record,uint64_t started,uint64_t now) {
    auto normalize=[](std::string s) {for(auto& c:s) {if(c>='A'&&c<='Z')c+=32;if(c=='/')c='\\';} auto pos=s.find_last_of('\\');return pos==s.npos?s:s.substr(pos+1);};
    name=normalize(name);
    return !name.empty()&&name.size()<32&&started&&record.isDeleted&&record.timestamp>=started&&record.timestamp<=now&&name==normalize(record.fileName);
}
}
