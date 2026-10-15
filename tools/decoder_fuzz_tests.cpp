#include "scanner/JvmBytecode.hpp"
#include "scanner/JvmLiteralStrings.hpp"
#include "scanner/DetourEntry.hpp"
#include "scanner/ArchivePayloadEvidence.hpp"
#include <array>
#include <iostream>
#include <stdexcept>
#include <vector>
int main(){try{
    using namespace scanner;uint32_t random=0x726f6f74;size_t cases{};
    auto next=[&]{random^=random<<13;random^=random>>17;random^=random<<5;return random;};
    const std::array<std::vector<unsigned char>,6> seeds{{
        {0xb1},{0x01,0xb6,0,7,0x57,0xb1},{0xa7,0,6,0xb8,0,7,0xb1},
        {0xc4,0x84,0,2,0,1,0xb1},{0xab,0,0,0,0,0,0,12,0,0,0,0,0xb1},
        {0xbb,0,1,0x59,0xb7,0,2,0x12,3,0xb6,0,4,0x12,5,0xb6,0,4,0xb6,0,6,0xb0}}};
    std::map<uint32_t,std::string_view> classes{{1,"java/lang/StringBuilder"}},strings{{3,"TV"},{5,"o="}};
    std::map<uint32_t,JvmMethodReference> methods{{2,{"java/lang/StringBuilder","<init>","()V"}},{4,{"java/lang/StringBuilder","append","(Ljava/lang/String;)Ljava/lang/StringBuilder;"}},{6,{"java/lang/StringBuilder","toString","()Ljava/lang/String;"}}};
    if(AssembleJvmLiteralStrings(seeds.back(),DecodeJvmCode(seeds.back()),classes,strings,methods,4096,true).strings.size()!=1)throw std::runtime_error("typed literal seed unavailable");
    for(size_t iteration=0;iteration<12000;++iteration){
        std::vector<unsigned char> bytes;
        if(iteration%2){bytes=seeds[next()%seeds.size()];for(size_t n=0;n<1+iteration%4;++n)bytes[next()%bytes.size()]=static_cast<unsigned char>(next());}
        else{bytes.resize(next()%1024);for(auto& value:bytes)value=static_cast<unsigned char>(next());}
        std::vector<JvmCodeHandler> handlers;
        if(iteration%3==0)for(size_t n=0;n<next()%5;++n)handlers.push_back({next()%1025,next()%1025,next()%1025});
        const auto decoded=DecodeJvmCode(bytes,handlers);
        const auto literals=AssembleJvmLiteralStrings(bytes,decoded,classes,strings,methods,4096,iteration%2!=0);
        if(literals.workBytes>4096||literals.strings.size()>32)throw std::runtime_error("literal reconstruction work bound");
        for(const auto& literal:literals.strings)if(literal.pc>=bytes.size()||literal.parts<2||literal.parts>256||literal.text.size()>4096)throw std::runtime_error("literal reconstruction extent");
        if(decoded.valid)for(const auto& call:decoded.calls)
            if(call.pc>=bytes.size()||!call.constant)throw std::runtime_error("invalid decoded-call extent");
        const auto base=iteration%4?uintptr_t(next()):UINTPTR_MAX-(next()%32);
        const auto entry=DecodeDetourEntry(bytes,base);(void)entry;
        const std::string_view content(reinterpret_cast<const char*>(bytes.data()),bytes.size());
        const auto prefix=ClassifyArchivePrefix(content);const auto pe=HasBoundedPeSignature(content);(void)prefix;(void)pe;
        ++cases;
    }
    std::cout<<"PASS "<<cases<<" deterministic bounded byte/handler mutations across JVM, typed literal construction, entry-transfer and archive-prefix decoders; data only\n";
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
