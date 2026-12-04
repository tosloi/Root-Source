#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <queue>
#include <string>
#include <vector>
#include <type_traits>

namespace scanner {
// Immutable after Build: shared by scanning workers. Offsets refer to original
// bytes, including the zero bytes in UTF-16LE, rather than normalized copies.
class SignatureMatcher {
    struct Node {
        std::array<int,256> next;
        int fail{};
        std::vector<std::pair<int,size_t>> output;
        Node() { next.fill(-1); }
    };
    std::vector<Node> nodes{1};
public:
    size_t maxLength{1};
    static unsigned char Fold(unsigned char c) { return c>='A' && c<='Z'?c+('a'-'A'):c; }
    __declspec(noinline) void Add(const std::string& pattern,int id) {
        if(pattern.empty()) return;
        maxLength=std::max(maxLength,pattern.size());
        int state=0;
        for(unsigned char byte:pattern) {
            byte=Fold(byte);
            if(nodes[state].next[byte]<0) {
                nodes[state].next[byte]=static_cast<int>(nodes.size());
                nodes.emplace_back();
            }
            state=nodes[state].next[byte];
        }
        nodes[state].output.emplace_back(id,pattern.size());
    }
    __declspec(noinline) void AddAsciiAndUtf16(const std::string& pattern,int id) {
        Add(pattern,id);
        std::string wide;
        for(size_t i=0;i<pattern.size();) {
            uint32_t cp=static_cast<unsigned char>(pattern[i++]);
            unsigned following=0;
            if(cp>=0xF0) {cp&=7;following=3;}
            else if(cp>=0xE0) {cp&=15;following=2;}
            else if(cp>=0xC0) {cp&=31;following=1;}
            while(following-- && i<pattern.size()) cp=(cp<<6)|(static_cast<unsigned char>(pattern[i++])&63);
            auto unit=[&](uint16_t value){wide+=static_cast<char>(value&255);wide+=static_cast<char>(value>>8);};
            if(cp<=0xFFFF) unit(static_cast<uint16_t>(cp));
            else {cp-=0x10000;unit(static_cast<uint16_t>(0xD800+(cp>>10)));unit(static_cast<uint16_t>(0xDC00+(cp&1023)));}
        }
        Add(wide,id);
    }
    __declspec(noinline) void Build() {
        std::queue<int> queue;
        for(int c=0;c<256;++c) {
            int next=nodes[0].next[c];
            if(next<0) nodes[0].next[c]=0; else queue.push(next);
        }
        while(!queue.empty()) {
            int state=queue.front();queue.pop();
            const auto inherited=nodes[nodes[state].fail].output;
            nodes[state].output.insert(nodes[state].output.end(),inherited.begin(),inherited.end());
            for(int c=0;c<256;++c) {
                int next=nodes[state].next[c];
                if(next<0) nodes[state].next[c]=nodes[nodes[state].fail].next[c];
                else {nodes[next].fail=nodes[nodes[state].fail].next[c];queue.push(next);}
            }
        }
    }
    template<class Callback> void Search(const std::string& data,size_t prefix,Callback hit) const {
        int state=0;
        for(size_t i=0;i<data.size();++i) {
            state=nodes[state].next[Fold(static_cast<unsigned char>(data[i]))];
            if(i<prefix) continue; // already counted in the preceding chunk
            for(auto [id,length]:nodes[state].output) {
                if constexpr(std::is_invocable_v<Callback,int,size_t,size_t>)hit(id,i+1-length,length);
                else hit(id,i+1-length);
            }
        }
    }
};
}
