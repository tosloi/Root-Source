#pragma once
#include <string>
#include <string_view>
#include <cctype>
#include "scanner/InjectionEvidence.hpp"

namespace scanner {
// Text capability combination only. Never an execution or target attribution verdict.
__declspec(noinline) inline bool ReviewInlineJavaStagerText(std::string text){
        for(auto& c:text)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        auto has=[&](const char* s){return text.find(s)!=text.npos;};
        const bool task=has("<usingtask")&&(has("codetaskfactory")||has("roslyncodetaskfactory"));
        const bool code=has("<code")&&(has("language=\"cs\"")||has("language='cs'")||has("<![cdata["));
        const bool target=has("javaw")||has("minecraft");
        const bool acquire=has("downloaddata")||has("getbytearrayasync")||has("readasbytearrayasync")||has("frombase64string")||has("readallbytes");
        const bool write=has("writeprocessmemory")||has("ntwritevirtualmemory")||has("zwwritevirtualmemory")||has("ntmapviewofsection");
        const bool execute=has("createremotethread")||has("ntcreatethreadex")||has("rtlcreateuserthread")||has("queueuserapc")||has("ntqueueapcthread")||has("setthreadcontext");
        return task&&code&&target&&acquire&&write&&execute;
}
inline bool HasInlineJavaStagerIndicators(std::string_view bytes) {

    if(ReviewInlineJavaStagerText(std::string(bytes)))return true;
    for(size_t alignment=0;alignment<2;++alignment){std::string decoded;decoded.reserve(bytes.size()/2);for(size_t i=alignment;i+1<bytes.size();i+=2)decoded+=bytes[i+1]==0&&static_cast<unsigned char>(bytes[i])<128?bytes[i]:'\0';if(ReviewInlineJavaStagerText(std::move(decoded)))return true;}
    return false;
}
// Co-located staging indicators, not proof of execution or target attribution.
__declspec(noinline) inline bool ReviewLocalhostStagerText(std::string text){
        for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        auto has = [&](const char* token) { return text.find(token) != std::string::npos; };
        bool endpoint=false;
        for(const auto* scheme : {"http://", "https://"}) {
            size_t at=0;
            while((at=text.find(scheme,at))!=std::string::npos) {
                at+=std::char_traits<char>::length(scheme);
                const bool bracket=at<text.size()&&text[at]=='[';
                const auto first=at+(bracket?1:0);
                auto end=bracket?text.find(']',first):text.find_first_of(":/\\ \t\r\n\"'",first);
                const auto zero=text.find('\0',first);
                if(zero<end) end=zero;
                if(end==std::string::npos) end=text.size();
                const auto host=text.substr(first,end-first);
                if((!bracket|| (end<text.size()&&text[end]==']'))&&(host=="localhost"||IsLoopbackText(host))) endpoint=true;
            }
        }
        const bool transfer = has("downloaddata") || has("getbytearrayasync") || has("downloadstring") ||
            has("getstreamasync") || has("readasbytearrayasync") || has("winhttpreaddata") || has("internetreadfile");
        const bool remoteMemory = has("writeprocessmemory") || has("ntwritevirtualmemory") || has("zwwritevirtualmemory") ||
            (has("ntmapviewofsection") && (has("ntcreatethreadex") || has("queueuserapc") || has("setthreadcontext")));
        const bool target = has("javaw") || has("minecraft");
        return endpoint && transfer && remoteMemory && target;
}
inline bool HasLocalhostStagerIndicators(std::string_view bytes) {

    if (ReviewLocalhostStagerText(std::string(bytes))) return true;
    // .NET strings are UTF-16LE. Test both alignments without joining across
    // non-ASCII characters, which would manufacture marker text.
    for (size_t alignment = 0; alignment < 2; ++alignment) {
        std::string decoded;
        decoded.reserve(bytes.size() / 2);
        for (size_t i = alignment; i + 1 < bytes.size(); i += 2)
            decoded.push_back(bytes[i + 1] == 0 && static_cast<unsigned char>(bytes[i]) < 128 ? bytes[i] : '\0');
        if (ReviewLocalhostStagerText(std::move(decoded))) return true;
    }
    return false;
}
}
