#pragma once
#include "scanner/MemoryScanner.hpp"
#include "scanner/JavaOptionSyntax.hpp"
#include <string>
#include <vector>
namespace scanner {
// Operates on already ordered launcher tokens, never raw substring searches.
// These are current option declarations, not attested effective runtime state.
struct JavaArgumentReview {std::vector<Detection> findings;std::vector<std::string> notes;};
__declspec(noinline) inline JavaArgumentReview ReviewJavaArgumentPolicy(const std::vector<std::wstring>& words,const std::string& source,bool launcherOptions=true){
    JavaArgumentReview out;int verification=-1,localVerification=-1,attach=-1,dynamic=-1,self=-1;bool debug=false,legacyDebug=false;
    auto jdwp=[](const std::wstring& option,const std::wstring& prefix,wchar_t delimiter){
        return option==prefix||(option.starts_with(prefix)&&option.size()>prefix.size()&&option[prefix.size()]==delimiter);
    };
    for(size_t i=0;i<words.size();++i){const auto& word=words[i];
        if(word==L"-jar"||word==L"-m"||word==L"--module"||word==L"--"||word.starts_with(L"--module="))break;
        if(JavaOptionTakesValue(word)){if(i+1<words.size())++i;continue;}
        if(word==L"-noverify"||word==L"-Xverify:none"){verification=0;localVerification=0;}
        else if(word==L"-Xverify"||word==L"-Xverify:all"||(launcherOptions&&(word==L"-verify"||word==L"-Xfuture"))){verification=1;localVerification=1;}
        else if(word==L"-Xverify:remote"||(launcherOptions&&word==L"-verifyremote")){verification=1;localVerification=0;}
        else if(word==L"-XX:-BytecodeVerificationRemote")verification=0;
        else if(word==L"-XX:+BytecodeVerificationRemote")verification=1;
        else if(word==L"-XX:-BytecodeVerificationLocal")localVerification=0;
        else if(word==L"-XX:+BytecodeVerificationLocal")localVerification=1;
        else if(word==L"-XX:+DisableAttachMechanism")attach=0;
        else if(word==L"-XX:-DisableAttachMechanism")attach=1;
        else if(word==L"-XX:+EnableDynamicAgentLoading")dynamic=1;
        else if(word==L"-XX:-EnableDynamicAgentLoading")dynamic=0;
        else if(word==L"-Djdk.attach.allowAttachSelf=true")self=1;
        else if(word==L"-Djdk.attach.allowAttachSelf=false")self=0;
        else if(word==L"-Xdebug"||(launcherOptions&&word==L"-debug"))legacyDebug=true;
        if(jdwp(word,L"-agentlib:jdwp",L'=')||jdwp(word,L"-Xrunjdwp",L':'))debug=true;
        if(word.starts_with(L"-agentpath:")){
            auto path=word.substr(11);path.resize(path.find(L'=')==path.npos?path.size():path.find(L'='));
            auto slash=path.find_last_of(L"/\\");auto name=path.substr(slash==path.npos?0:slash+1);
            for(auto& c:name)if(c>=L'A'&&c<=L'Z')c+=32;
            if(name==L"jdwp.dll")debug=true;
        }
    }
    auto finding=[&](const char* message,const char* evidence){Detection d;d.message=message;d.severity=Severity::Warning;d.hits=1;
        d.evidence="Current Java option declaration from "+source+": "+evidence+
            " Raw options, addresses and application properties are omitted. Runtime acceptance, historical launch content and actual use are unverified; this does not establish injection or cheating.";
        out.findings.push_back(std::move(d));};
    if(debug)finding("Java debugging agent requested (review)","A JDWP library or legacy JDWP startup option was referenced. Debugging can inspect or change the JVM; ordinary development and diagnostics also use it.");
    if(verification==0&&localVerification!=1)finding("Java bytecode verification disabled in options (review)","The last recognized application-class verification selector in this source requests disabling it. Diagnostic selectors may require unlocking and vary by JVM version. This is a declaration, not a runtime flag read.");
    if(verification==0&&localVerification==1)out.notes.push_back("Context only: "+source+" declares local verification on and application-class verification off. HotSpot can force application verification back on in this combination; effective runtime state is unverified.");
    else if(localVerification==0&&verification!=0)out.notes.push_back("Context only: "+source+" declares local/bootstrap verification off. This is a normal HotSpot setting and does not establish disabled application-class verification.");
    if(legacyDebug&&!debug)out.notes.push_back("Context only: "+source+" contains -Xdebug without a recognized JDWP agent. This alone does not establish remote debugging.");
    if(attach!=-1||dynamic!=-1||self!=-1)out.notes.push_back("Context only: "+source+" declares attach policy (attach="+
        (attach<0?std::string("unspecified"):attach?"allowed":"disabled")+", dynamic agents="+
        (dynamic<0?std::string("unspecified"):dynamic?"allowed":"disabled")+", self-attach="+
        (self<0?std::string("unspecified"):self?"allowed":"disabled")+"). Last recognized selector within this source only; cross-source precedence and effective runtime state are unverified. Defaults vary by JVM. Permission or warning configuration does not prove an agent was loaded.");
    return out;
}
}
