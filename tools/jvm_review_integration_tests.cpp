#include "scanner/JvmReview.hpp"
#include "scanner/ModScanner.hpp"
#include <shellapi.h>
#include <iostream>
#include <stdexcept>
#include <algorithm>
int main(){try{
    auto require=[](bool ok,const char* message){if(!ok)throw std::runtime_error(message);};
    std::atomic<bool> cancel=true;scanner::ScanSummary stopped;
    scanner::ReviewJvmRuntime(GetCurrentProcess(),"javaw.exe -agentlib:jdwp=secret",stopped,cancel);
    scanner::ReviewSupportingHistory(stopped,cancel);
    require(stopped.notes.empty()&&stopped.detections.empty(),"cancelled checks must not produce evidence");
    cancel=false;scanner::ScanSummary result;
    HANDLE fixture=CreateEventW(nullptr,TRUE,FALSE,L"Local\\{C0LD-RootReviewBenignFixture}");
    require(fixture!=nullptr,"create inert event fixture");
    scanner::ReviewJvmRuntime(GetCurrentProcess(),"javaw.exe \"-javaagent:C:\\Program Files\\RootFixture.jar=DoNotExposeSecret\" -agentlib:jdwp=DoNotExposeSecret --username=-javaagent:fake",result,cancel);
    CloseHandle(fixture);
    require(result.detections.empty(),"agent options and object names alone must not create detections");
    bool agent=false,object=false,gap=false;
    for(const auto& note:result.notes){require(note.find("DoNotExposeSecret")==std::string::npos,"agent options leaked");agent|=note.find("RootFixture.jar")!=std::string::npos;object|=note.find("{C0LD-RootReviewBenignFixture}")!=std::string::npos;gap|=note.find("Named-object snapshot unavailable")!=std::string::npos||note.find("Named-object review unavailable")!=std::string::npos;}
    require(agent,"quoted startup agent not inventoried");require(object||gap,"target object neither observed nor explained by explicit coverage gap");
    auto paths=scanner::DiscoverModPaths("javaw.exe \"-javaagent:C:\\Root Fixture\\instrument.jar=secret\"");
    require(std::find(paths.begin(),paths.end(),std::filesystem::path(L"C:\\Root Fixture\\instrument.jar"))!=paths.end(),"startup agent omitted from archive inspection");
    wchar_t exe[32768]{};require(GetModuleFileNameW(nullptr,exe,32768)!=0,"self image path");
    scanner::ScanSummary fileReview;
    scanner::ReviewJvmRuntime(GetCurrentProcess(),"javaw.exe \"-agentpath:"+std::filesystem::path(exe).string()+"=secret\"",fileReview,cancel);
    bool hashed=false;for(const auto& note:fileReview.notes)hashed|=note.find("current SHA-256=")!=std::string::npos;
    require(hashed,"local agent file not hashed");require(fileReview.detections.empty(),"benign native-agent configuration promoted");
    scanner::ReviewSupportingHistory(fileReview,cancel);
    bool history=false;for(const auto& note:fileReview.notes)history|=note.find("Supporting history:")!=std::string::npos||note.find("Defender history unavailable")!=std::string::npos;
    require(history,"history coverage not reported");
    std::cout<<"PASS cancellation, quoted agent archive routing, option redaction, benign object context; named event "<<(object?"observed":"coverage unavailable")<<"\n";
    return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}}
