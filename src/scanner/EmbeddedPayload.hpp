#pragma once
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>
#include <miniz.h>
#include "scanner/PayloadBase64.hpp"

namespace scanner {
struct EmbeddedPe {
    size_t extent{};
    bool dll{};
    explicit operator bool()const{return extent!=0;}
};
inline uint32_t PayloadLe(std::string_view b,size_t p,unsigned n){
    uint32_t v{};for(unsigned i=0;i<n;++i)v|=uint32_t(static_cast<unsigned char>(b[p+i]))<<(8*i);return v;
}
inline uint32_t PayloadBe(std::string_view b,size_t p){
    uint32_t v{};for(unsigned i=0;i<4;++i)v=(v<<8)|static_cast<unsigned char>(b[p+i]);return v;
}
// Full bounded on-disk header/section layout, rather than MZ/PE text alone.
// This validates a native-file candidate, not loadability, intent or execution.
inline EmbeddedPe ValidateEmbeddedPe(std::string_view b){
    if(b.size()<64||b.substr(0,2)!="MZ")return {};
    size_t nt=PayloadLe(b,0x3c,4);
    if(nt<64||nt>b.size()||b.size()-nt<24||b.substr(nt,4)!=std::string_view("PE\0\0",4))return {};
    auto machine=PayloadLe(b,nt+4,2),sections=PayloadLe(b,nt+6,2),optional=PayloadLe(b,nt+20,2),flags=PayloadLe(b,nt+22,2);
    if(!sections||sections>96||!(flags&2)||optional>b.size()-nt-24)return {};
    size_t op=nt+24;auto magic=optional>=2?PayloadLe(b,op,2):0;
    if(!((machine==0x14c&&magic==0x10b&&optional>=96)||(machine==0x8664&&magic==0x20b&&optional>=112)))return {};
    size_t table=op+optional;if(sections>(b.size()-table)/40)return {};
    auto image=PayloadLe(b,op+56,4),headers=PayloadLe(b,op+60,4),entry=PayloadLe(b,op+16,4);
    if(!image||image>512*1024*1024||headers<table+sections*40||headers>b.size()||headers>image||entry>=image)return {};
    size_t extent=headers;bool executable=false,entryValid=entry==0;
    for(size_t i=0;i<sections;++i){size_t s=table+i*40;
        auto virtualSize=PayloadLe(b,s+8,4),rva=PayloadLe(b,s+12,4),rawSize=PayloadLe(b,s+16,4),raw=PayloadLe(b,s+20,4),kind=PayloadLe(b,s+36,4);
        uint64_t span=(std::max)(virtualSize,rawSize);
        if(rva>=image||span>uint64_t(image)-rva)return {};
        if(rawSize&&(raw<headers||raw>b.size()||rawSize>b.size()-raw))return {};
        if(rawSize)extent=(std::max)(extent,size_t(raw)+rawSize);
        if((kind&0x20000000)&&rawSize){executable=true;if(entry>=rva&&uint64_t(entry)-rva<span)entryValid=true;}
    }
    if(!executable||!entryValid)return {};
    return {extent,(flags&0x2000)!=0};
}

struct EmbeddedPayloadFinding {std::string route;size_t offset{},extent{};bool dll{};};
struct EmbeddedPayloadResult {
    bool png{},complete{true},limited{};
    size_t chunks{},decodedBytes{};
    std::vector<EmbeddedPayloadFinding> findings;
    std::string reason;
};
inline bool IsPngPayload(std::string_view b){return b.size()>=8&&b.substr(0,8)==std::string_view("\x89PNG\r\n\x1a\n",8);}

class EmbeddedPayloadInspector {
    const std::atomic<bool>& cancel;
    std::chrono::steady_clock::time_point deadline;
    size_t budget,scanBudget,candidates{};
    EmbeddedPayloadResult result;
    bool Active(){
        if(cancel.load()||std::chrono::steady_clock::now()>=deadline){result.limited=true;result.complete=false;result.reason="cancelled or time bound";return false;}
        return true;
    }
    bool Spend(size_t n){if(n>budget){result.limited=true;result.complete=false;result.reason="decode/reassembly byte bound";return false;}budget-=n;result.decodedBytes+=n;return Active();}
    void Scan(std::string_view b,const std::string& route){
        if(!Active())return;
        if(b.size()>scanBudget){result.limited=true;result.complete=false;result.reason="inspection byte bound";return;}scanBudget-=b.size();
        size_t at=0;
        while((at=b.find("MZ",at))!=b.npos){
            if(!Active())return;
            if(candidates++>=256||result.findings.size()>=16){result.limited=true;result.complete=false;result.reason="candidate/result bound";return;}
            auto pe=ValidateEmbeddedPe(b.substr(at));
            if(pe){result.findings.push_back({route,at,pe.extent,pe.dll});at+=pe.extent;}else ++at;
        }
    }
    std::string Inflate(std::string_view b){
        if(!Active()||!budget)return {};
        mz_stream stream{};if(mz_inflateInit(&stream)!=MZ_OK){result.complete=false;result.reason="zlib initialization unavailable";return {};}
        struct End{mz_stream* s;~End(){mz_inflateEnd(s);}}end{&stream};
        stream.next_in=reinterpret_cast<const unsigned char*>(b.data());stream.avail_in=static_cast<unsigned>(b.size());
        std::string output;unsigned char block[16384];
        for(;;){
            if(!Active())return {};
            stream.next_out=block;stream.avail_out=sizeof(block);auto status=mz_inflate(&stream,MZ_NO_FLUSH);
            size_t produced=sizeof(block)-stream.avail_out;
            if(!Spend(produced))return {};
            output.append(reinterpret_cast<char*>(block),produced);
            if(status==MZ_STREAM_END){if(stream.avail_in){result.complete=false;result.reason="zlib trailing data";return {};}return output;}
            if(status!=MZ_OK||(!produced&&!stream.avail_in)){result.complete=false;result.reason="invalid/truncated zlib stream";return {};}
        }
    }
    void Text(std::string_view b,const std::string& route){
        Scan(b,route);
        // Strict complete base64, with ASCII whitespace only. Arbitrary text is
        // not searched for guessed fragments and is never treated as code.
        if(b.size()<128)return;
        auto decoded=DecodePayloadBase64(b,cancel,budget,deadline);
        if(decoded.limited){result.limited=true;result.complete=false;result.reason="base64 byte/time/cancellation bound";return;}
        if(decoded.valid&&Spend(decoded.bytes.size()))Scan(decoded.bytes,route+" / base64");
    }
public:
    explicit EmbeddedPayloadInspector(const std::atomic<bool>& c,size_t bytes=16*1024*1024):cancel(c),deadline(std::chrono::steady_clock::now()+std::chrono::milliseconds(100)),budget(bytes),scanBudget(bytes*4){}
    EmbeddedPayloadResult Inspect(std::string_view b){
        if(!IsPngPayload(b))return result;result.png=true;
        if(b.size()>8*1024*1024){result.complete=false;result.limited=true;result.reason="PNG input bound";return result;}
        struct Chunk{std::string type;std::string_view data;};std::vector<Chunk> chunks;
        size_t at=8;bool end=false,idat=false;std::string compressedImage;
        for(;at<b.size()&&Active();){
            if(chunks.size()>=1024){result.limited=true;result.reason="PNG chunk count bound";break;}
            if(b.size()-at<12){result.reason="truncated PNG chunk";break;}
            size_t size=PayloadBe(b,at);if(size>b.size()-at-12){result.reason="PNG chunk length exceeds input";break;}
            auto type=b.substr(at+4,4),data=b.substr(at+8,size);
            if(!std::all_of(type.begin(),type.end(),[](char c){return (c>='A'&&c<='Z')||(c>='a'&&c<='z');})||type[2]<'A'||type[2]>'Z'){result.reason="invalid PNG chunk type";break;}
            const auto crc=mz_crc32(0,reinterpret_cast<const unsigned char*>(b.data()+at+4),size+4);
            if(crc!=PayloadBe(b,at+8+size)){result.reason="PNG chunk CRC mismatch";break;}
            if(chunks.empty()&&(type!="IHDR"||size!=13||!PayloadBe(data,0)||!PayloadBe(data,4))){result.reason="invalid PNG IHDR";break;}
            if(!chunks.empty()&&type=="IHDR"){result.reason="duplicate PNG IHDR";break;}
            chunks.push_back({std::string(type),data});at+=size+12;
            if(type=="IDAT")idat=true;
            if(type=="IEND"){if(size||!idat){result.reason="invalid PNG IEND or missing IDAT";break;}end=true;break;}
        }
        result.chunks=chunks.size();
        if(!end){result.complete=false;if(result.reason.empty())result.reason="PNG end unavailable";return result;}
        if(at<b.size())Scan(b.substr(at),"PNG trailing bytes after IEND");
        std::map<std::string,std::pair<std::string,size_t>> groups;
        std::string orderedAncillary,lastAncillaryType;size_t orderedPieces=0;bool mixedTypes=false,orderedComplete=true;
        for(const auto& chunk:chunks){
            if(!Active())break;auto type=std::string_view(chunk.type),data=chunk.data;
            if(type=="IDAT"){if(Spend(data.size()))compressedImage.append(data);continue;}
            if(type=="tEXt"||type=="zTXt"||type=="iTXt"){
                auto nul=data.find('\0');if(nul==data.npos||nul==0||nul>79){result.complete=false;result.reason="invalid PNG text keyword";continue;}
                auto text=data.substr(nul+1);bool compressed=false;
                if(type=="zTXt"){if(text.empty()||text[0]!=0){result.complete=false;result.reason="unsupported zTXt method";continue;}compressed=true;text.remove_prefix(1);}
                if(type=="iTXt"){
                    if(text.size()<2||static_cast<unsigned char>(text[0])>1||text[1]!=0){result.complete=false;result.reason="unsupported iTXt method";continue;}
                    compressed=text[0]==1;text.remove_prefix(2);bool fields=true;
                    for(int i=0;i<2;++i){auto zero=text.find('\0');if(zero==text.npos){fields=false;break;}text.remove_prefix(zero+1);}
                    if(!fields){result.complete=false;result.reason="truncated iTXt text fields";continue;}
                }
                if(compressed){auto expanded=Inflate(text);if(!expanded.empty())Text(expanded,"PNG "+chunk.type+" expanded text");}
                else Text(text,"PNG "+chunk.type+" text");
                continue;
            }
            // Concatenate only same-type unknown ancillary chunks in file order.
            // No directory-wide or arbitrary filename-based piece guessing.
            if(type[0]>='a'&&type[0]<='z'&&type!="iCCP"&&type!="eXIf"&&type!="acTL"&&type!="fcTL"&&type!="fdAT"){
                if(groups.size()>=32&&!groups.contains(chunk.type)){result.limited=true;result.complete=false;result.reason="ancillary group bound";continue;}
                if(Spend(data.size())){
                    auto& group=groups[chunk.type];group.first.append(data);++group.second;
                    if(orderedComplete&&Spend(data.size())){
                        orderedAncillary.append(data);++orderedPieces;
                        mixedTypes|=!lastAncillaryType.empty()&&lastAncillaryType!=chunk.type;lastAncillaryType=chunk.type;
                    }else orderedComplete=false;
                }
            }
        }
        for(const auto& [type,group]:groups){Text(group.first,"PNG ancillary "+type+(group.second>1?" reassembled chunks":" chunk"));}
        // File-order reassembly is only a static content hypothesis. Require a
        // complete native layout; ordinary chunk data/text does not become a finding.
        // Prefer the existing precise same-type route and avoid duplicate reports.
        if(result.findings.empty()&&orderedComplete&&mixedTypes&&orderedPieces>1)
            Text(orderedAncillary,"PNG mixed ancillary chunks in file order (static reassembly)");
        if(!compressedImage.empty()){auto expanded=Inflate(compressedImage);if(!expanded.empty())Scan(expanded,"PNG inflated IDAT stream");}
        return result;
    }
};
inline EmbeddedPayloadResult InspectEmbeddedPayload(std::string_view bytes,const std::atomic<bool>& cancel,size_t budget=16*1024*1024){return EmbeddedPayloadInspector(cancel,budget).Inspect(bytes);}
}
