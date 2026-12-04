#include "scanner/NativeBufferOps.hpp"
#include <algorithm>
#include <cstring>
namespace scanner::detail {
__declspec(noinline) size_t FindBufferCandidate(std::span<const unsigned char> bytes,size_t begin,size_t candidateEnd,
    std::initializer_list<std::initializer_list<int>> prefixes) {
    candidateEnd=std::min(candidateEnd,bytes.size());
    for(size_t offset=begin;offset<candidateEnd;++offset) {
        for(const auto& prefix:prefixes) {
            if(prefix.size()==0||prefix.size()>bytes.size()-offset)continue;
            size_t index=0;bool match=true;
            for(int value:prefix) {if(value>=0&&(value>255||bytes[offset+index]!=value)){match=false;break;}++index;}
            if(match)return offset;
        }
    }
    return NoBufferCandidate;
}
__declspec(noinline) size_t FindNonzeroByte(std::span<const unsigned char> bytes,size_t begin,size_t end) {
    end=std::min(end,bytes.size());
    for(size_t index=begin;index<end;++index)if(bytes[index])return index;
    return NoBufferCandidate;
}
__declspec(noinline) size_t FindU32AtLeast(std::span<const uint32_t> values,size_t begin,size_t end,uint32_t minimum) {
    end=std::min(end,values.size());
    for(size_t index=begin;index<end;++index)if(values[index]>=minimum)return index;
    return NoBufferCandidate;
}
__declspec(noinline) size_t FindZeroU64Prefix(std::span<const unsigned char> bytes,size_t begin,size_t candidateEnd,size_t zeroWords) {
    candidateEnd=std::min(candidateEnd,bytes.size());
    if(zeroWords>=bytes.size()/sizeof(uint64_t))return NoBufferCandidate;
    const size_t extent=(zeroWords+1)*sizeof(uint64_t);
    if(extent>bytes.size())return NoBufferCandidate;
    for(size_t offset=begin;offset<candidateEnd&&offset<=bytes.size()-extent;offset+=sizeof(uint64_t)) {
        uint64_t word{};bool match=true;
        for(size_t index=0;index<zeroWords;++index){memcpy(&word,bytes.data()+offset+index*sizeof(word),sizeof(word));if(word){match=false;break;}}
        if(!match)continue;
        memcpy(&word,bytes.data()+offset+zeroWords*sizeof(word),sizeof(word));if(word)return offset;
    }
    return NoBufferCandidate;
}
__declspec(noinline) size_t FindBufferText(std::string_view bytes,std::string_view needle,size_t begin) {
    return bytes.find(needle,begin);
}
}
