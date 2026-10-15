#pragma once
#include "scanner/EmbeddedPayload.hpp"
#include <functional>
#include <set>
namespace scanner {
struct PePngPayload {EmbeddedPayloadFinding payload;size_t resourceOffset{},resourceSize{};};
struct PePngResourceResult {
    bool native{},complete{true};size_t leaves{},images{},decodedBytes{};
    std::vector<PePngPayload> findings;
    std::string reason;
};
// Resolve image RVAs only through bounded header/section-backed FILE bytes.
// Never interpret RVAs as offsets or walk native pointers in the scanner.
inline PePngResourceResult InspectPePngResources(std::string_view bytes,const std::atomic<bool>& cancel){
    PePngResourceResult result;const auto host=ValidateEmbeddedPe(bytes);if(!host)return result;result.native=true;
    const size_t nt=PayloadLe(bytes,0x3c,4),op=nt+24,optional=PayloadLe(bytes,nt+20,2),count=PayloadLe(bytes,nt+6,2),table=op+optional;
    const bool pe64=PayloadLe(bytes,op,2)==0x20b;const size_t directories=pe64?112:96;
    if(optional<directories+24||PayloadLe(bytes,op+(pe64?108:92),4)<3)return result;
    const size_t rootRva=PayloadLe(bytes,op+directories+16,4),rootSize=PayloadLe(bytes,op+directories+20,4);
    if(!rootRva&&!rootSize)return result;
    auto raw=[&](size_t rva,size_t length)->size_t{
        if(rva>UINT32_MAX||length>UINT32_MAX-rva)return bytes.npos;
        const size_t headers=PayloadLe(bytes,op+60,4);
        if(rva<headers&&length<=headers-rva&&rva<=bytes.size()&&length<=bytes.size()-rva)return rva;
        for(size_t i=0;i<count;++i){size_t s=table+i*40,va=PayloadLe(bytes,s+12,4),size=PayloadLe(bytes,s+16,4),offset=PayloadLe(bytes,s+20,4);
            if(rva>=va&&rva-va<=size&&length<=size-(rva-va)&&offset<=bytes.size()&&rva-va<=bytes.size()-offset&&length<=bytes.size()-offset-(rva-va))return offset+(rva-va);
        }return bytes.npos;
    };
    const auto root=raw(rootRva,rootSize);
    if(root==bytes.npos||rootSize<16){result.complete=false;result.reason="resource directory not file-backed";return result;}
    std::set<size_t> seen;size_t entries=0,budget=32*1024*1024;const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);
    auto active=[&](){if(cancel.load()||std::chrono::steady_clock::now()>=deadline){result.complete=false;result.reason="resource time/cancellation bound";return false;}return true;};
    auto inRoot=[&](size_t at,size_t length){return at<=rootSize&&length<=rootSize-at;};
    std::function<void(size_t,unsigned)> walk=[&](size_t at,unsigned depth){
        if(!active())return;
        if(depth>4||seen.size()>=128||!seen.insert(at).second){result.complete=false;result.reason="resource depth/cycle/directory bound";return;}
        if(!inRoot(at,16)){result.complete=false;result.reason="resource directory header out of bounds";return;}
        size_t n=PayloadLe(bytes,root+at+12,2)+PayloadLe(bytes,root+at+14,2);
        if(n>512-entries||!inRoot(at+16,n*8)){result.complete=false;result.reason="resource entry count/bounds";return;}entries+=n;
        for(size_t i=0;i<n&&active();++i){
            const auto next=PayloadLe(bytes,root+at+16+i*8+4,4);const size_t offset=next&0x7fffffffu;
            if(next&0x80000000u){walk(offset,depth+1);continue;}
            if(result.leaves>=128||result.findings.size()>=32){result.complete=false;result.reason="resource leaf/result bound";return;}
            ++result.leaves;
            if(!inRoot(offset,16)){result.complete=false;result.reason="resource data entry outside directory";continue;}
            const size_t rva=PayloadLe(bytes,root+offset,4),size=PayloadLe(bytes,root+offset+4,4);const auto atFile=raw(rva,size);
            if(atFile==bytes.npos){result.complete=false;result.reason="resource data extent not file-backed";continue;}
            auto data=bytes.substr(atFile,size);if(!IsPngPayload(data))continue;
            if(result.images>=64||!budget){result.complete=false;result.reason="PNG resource count/byte bound";continue;}
            ++result.images;const auto inspected=InspectEmbeddedPayload(data,cancel,(std::min)(budget,size_t(8*1024*1024)));
            budget-=(std::min)(budget,inspected.decodedBytes);result.decodedBytes+=inspected.decodedBytes;
            if(!inspected.complete){result.complete=false;result.reason="PNG resource incomplete: "+inspected.reason;}
            for(const auto& finding:inspected.findings){if(result.findings.size()>=32){result.complete=false;result.reason="resource result bound";break;}result.findings.push_back({finding,atFile,size});}
        }
    };
    walk(0,0);return result;
}
}
