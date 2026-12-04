#pragma once
#include <array>
#include <cstddef>
#include <string_view>
namespace scanner {
// Exact parsed-class identities from a statically reviewed supplied sample.
// All three distinct roles must occur in one archive. No name/API-only match.
struct ReviewedCombatCohort {
    struct Identity {size_t bytes;std::string_view sha256;};
    inline static constexpr std::array<Identity,3> identities{{
        {5918,"25a389d1a93177eb77c9e02224bb7651bd98eb4967430f3ae23f32b77c8519fd"},
        {8044,"fc40c1bab325dc4279ab8ae83c36ea9fb7e7209e56c39911f9aa3462951f5383"},
        {2040,"2bac16791966e1a18221943a25929a6423f979eb5a23c2a49fe9894c0464b1f5"},
    }};
    unsigned matched{};
    static bool CandidateSize(size_t bytes){for(const auto& i:identities)if(i.bytes==bytes)return true;return false;}
    void Observe(size_t bytes,std::string_view hash){for(size_t i=0;i<identities.size();++i)if(bytes==identities[i].bytes&&hash==identities[i].sha256)matched|=1u<<i;}
    bool Complete()const{return matched==7;}
};
}
