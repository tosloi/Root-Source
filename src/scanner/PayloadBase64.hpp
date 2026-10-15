#pragma once
#include <atomic>
#include <chrono>
#include <string>
#include <string_view>
namespace scanner {
struct PayloadBase64 {bool valid{},limited{};std::string bytes;};
inline PayloadBase64 DecodePayloadBase64(std::string_view input,const std::atomic<bool>& cancel,size_t limit=8*1024*1024,
    std::chrono::steady_clock::time_point deadline=(std::chrono::steady_clock::time_point::max)()){
    PayloadBase64 result;if(input.size()>8*1024*1024){result.limited=true;return result;}
    auto active=[&](){return !cancel.load()&&std::chrono::steady_clock::now()<deadline;};
    if(!active()){result.limited=true;return result;}
    std::string text;text.reserve(input.size());
    auto digit=[](char c)->int{if(c>='A'&&c<='Z')return c-'A';if(c>='a'&&c<='z')return c-'a'+26;if(c>='0'&&c<='9')return c-'0'+52;if(c=='+')return 62;if(c=='/')return 63;return -1;};
    for(size_t i=0;i<input.size();++i){char c=input[i];if(i%16384==0&&!active()){result.limited=true;return result;}
        if(c==' '||c=='\r'||c=='\n'||c=='\t')continue;if(c!='='&&digit(c)<0)return result;text+=c;}
    if(text.empty()||text.size()%4)return result;
    const size_t size=text.size()/4*3-(text.back()=='=')-(text[text.size()-2]=='=');
    if(size>limit){result.limited=true;return result;}
    std::string bytes;bytes.reserve(size);
    for(size_t i=0;i<text.size();i+=4){
        if(i%16384==0&&!active()){result.limited=true;return result;}
        const int a=digit(text[i]),b=digit(text[i+1]);const bool p2=text[i+2]=='=',p3=text[i+3]=='=';
        const int c=p2?0:digit(text[i+2]),d=p3?0:digit(text[i+3]);
        if(a<0||b<0||c<0||d<0||(p2&&!p3)||((p2||p3)&&i+4!=text.size())||(p2&&(b&15))||(!p2&&p3&&(c&3)))return result;
        bytes+=char((a<<2)|(b>>4));if(!p2)bytes+=char((b<<4)|(c>>2));if(!p3)bytes+=char((c<<6)|d);
    }
    result.valid=true;result.bytes=std::move(bytes);return result;
}
}
