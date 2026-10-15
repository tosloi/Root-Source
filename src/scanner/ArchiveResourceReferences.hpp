#pragma once
#include <string>
#include <string_view>
#include <vector>
namespace scanner {
// Candidate selection only. Both root-relative ClassLoader resources and
// package-relative Class resources are possible; no receiver/use is inferred.
inline std::vector<std::string> ArchiveResourceReferenceCandidates(std::string_view literal,std::string_view internalClass){
    if(literal.empty()||literal.size()>4096||literal.find('\0')!=literal.npos)return {};
    const bool absolute=literal.front()=='/';
    if(absolute)literal.remove_prefix(1);
    if(literal.empty())return {};
    std::vector<std::string> candidates{std::string(literal)};
    const auto slash=internalClass.find_last_of('/');
    if(!absolute&&slash!=internalClass.npos&&slash+1<=4096-literal.size())
        candidates.push_back(std::string(internalClass.substr(0,slash+1))+std::string(literal));
    return candidates;
}
}
