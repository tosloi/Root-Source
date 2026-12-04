#include "scanner/EmbeddedPayload.hpp"
#include "scanner/PePngResources.hpp"
#include "scanner/ClrPayloadChunks.hpp"
#include "embedded_payload_fixtures.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
int main(int argc,char** argv){try{
    const auto seeds=payload_fixture::Cases();std::atomic<bool> cancel=false;uint32_t state=0x67f14d21;
    const auto build=std::filesystem::absolute(argv[0]).parent_path();std::ifstream file(build/"ClrPayloadCarrier.exe",std::ios::binary);
    if(!file)throw std::runtime_error("compiled CLR mutation seed missing");const std::string clrSeed((std::istreambuf_iterator<char>(file)),{});
    if(scanner::InspectClrPayloadChunks(clrSeed,cancel).findings.size()!=2)throw std::runtime_error("CLR seed does not reach reconstruction");
    std::ifstream concatFile(build/"ClrConcatCarrier.exe",std::ios::binary);if(!concatFile)throw std::runtime_error("compiled concatenation seed missing");
    const std::string concatSeed((std::istreambuf_iterator<char>(concatFile)),{});
    if(scanner::InspectClrPayloadChunks(concatSeed,cancel).findings.size()!=2)throw std::runtime_error("concat seed does not reach reconstruction");
    auto next=[&](){state^=state<<13;state^=state>>17;state^=state<<5;return state;};
    const auto begin=std::chrono::steady_clock::now();size_t found=0,partial=0;
    for(unsigned iteration=0;iteration<12000;++iteration){
        auto bytes=seeds[iteration%seeds.size()].second;
        switch(iteration%6){
            case 0:bytes.resize(next()%(bytes.size()+1));break;
            case 1:for(unsigned i=0;i<1+iteration%8;++i)bytes[next()%bytes.size()]=char(next());break;
            case 2:if(bytes.size()>16){auto at=next()%(bytes.size()-4);for(unsigned i=0;i<4;++i)bytes[at+i]=char(next());}break;
            case 3:bytes.append(next()%512,char(next()));break;
            case 4:bytes=payload_fixture::Png(payload_fixture::Chunk("ruSt",std::string(next()%4096,char(next()))));break;
            case 5:{auto text=std::string(next()%4096,char(next()));bytes=payload_fixture::Png(payload_fixture::Chunk("zTXt",std::string("test\0\0",6)+text));break;}
        }
        auto result=scanner::InspectEmbeddedPayload(bytes,cancel,65536);
        if(result.findings.size()>16||result.decodedBytes>65536)throw std::runtime_error("result or byte bound exceeded");
        if(result.limited&&result.complete)throw std::runtime_error("limited coverage marked complete");
        for(const auto& item:result.findings)if(!item.extent||item.extent>8*1024*1024)throw std::runtime_error("invalid recovered extent");
        found+=result.findings.size();partial+=!result.complete;
        // Exercise the standalone validator on arbitrary alignments and bytes.
        if(!bytes.empty())scanner::ValidateEmbeddedPe(std::string_view(bytes).substr(next()%bytes.size()));
        auto host=iteration%3==0?clrSeed:iteration%3==1?concatSeed:payload_fixture::HostResource(seeds[iteration%seeds.size()].second);
        switch(iteration%5){
            case 0:host.resize(next()%(host.size()+1));break;
            case 1:for(unsigned i=0;i<1+iteration%8;++i)host[next()%host.size()]=char(next());break;
            case 2:{auto at=next()%(host.size()-4);for(unsigned i=0;i<4;++i)host[at+i]=char(next());break;}
            case 3:host.append(next()%256,char(next()));break;
            case 4:if(host.size()>1024)for(unsigned i=0;i<4;++i)host[512+next()%(host.size()-512)]=char(next());break;
        }
        const auto resources=scanner::InspectPePngResources(host,cancel);const auto clr=scanner::InspectClrPayloadChunks(host,cancel);
        if(resources.findings.size()>32||clr.findings.size()>32)throw std::runtime_error("host result count bound exceeded");
        for(const auto& item:clr.findings)if(item.parts<1||item.parts>256||!item.method||!item.field||!item.payload.extent)throw std::runtime_error("CLR result identity bound");
        const auto base64=scanner::DecodePayloadBase64(bytes,cancel,4096);if(base64.bytes.size()>4096)throw std::runtime_error("Base64 output bound");
    }
    const auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count();
    std::cout<<"PASS 24000 deterministic PNG/PE/resource/CLR parser mutations plus bounded Base64 inputs; "<<found<<" PNG structural observations, "<<partial<<" incomplete PNG inputs; "<<elapsed<<" ms; no payload executed\n";
    return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
