#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/ContextObservations.hpp"
#include "scanner/AttachArtifactEvidence.hpp"
#include "scanner/JournalRecordEvidence.hpp"
#include "scanner/ExecutionReview.hpp"
#include "scanner/ModuleIndicators.hpp"
#include "scanner/KnownClientEvidence.hpp"
#include "scanner/KnownModArchives.hpp"
#include "scanner/ReviewedCombatCohort.hpp"
#include "report/PublicFinding.hpp"
#include "scanner/StagerIndicators.hpp"
#include <stdexcept>
#include <iostream>
int main() {
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct StopProtection{~StopProtection(){protection::Shutdown();}} stopProtection;
 if(scanner::UserSignatures.size()!=1005)return 11;
#endif

    auto expect=[](bool ok){if(!ok)throw std::runtime_error("Context attribution regression");};
    {using Cohort=scanner::ReviewedCombatCohort;Cohort c;expect(!c.Complete());
     for(size_t i=0;i<2;++i){const auto& id=Cohort::identities[i];c.Observe(id.bytes,id.sha256);c.Observe(id.bytes,id.sha256);expect(!c.Complete());}
     const auto& last=Cohort::identities[2];c.Observe(last.bytes+1,last.sha256);expect(!c.Complete());
     c.Observe(last.bytes,std::string(64,'0'));expect(!c.Complete());c.Observe(last.bytes,last.sha256);expect(c.Complete());
     expect(!Cohort::CandidateSize(0));Cohort fake;fake.Observe(5918,"continuity");expect(!fake.Complete());}
    expect(scanner::ParseAttachArtifactPid(L".attach_pid42",L".attach_pid")==42);
    expect(scanner::ParseAttachArtifactPid(L".attach_pid4294967295",L".attach_pid")==0xffffffff);
    for(const auto* name:{L".attach_pid42junk",L".attach_pid4294967296",L".attach_pid",L".attach_pid-42",L".attach_pid0",L".ATTACH_PID42"})
        expect(!scanner::ParseAttachArtifactPid(name,L".attach_pid"));
    expect(scanner::AttachLifetimeMatches(100,100));
    expect(!scanner::AttachLifetimeMatches(100,101)&&!scanner::AttachLifetimeMatches(0,0)&&!scanner::AttachLifetimeMatches(100,0));
    scanner::ScanSummary namespaceContext;scanner::Detection nameOnly;nameOnly.message="Whoami ghost client: me/foksha/whoami/WhoamiClient";nameOnly.address=123;
    expect(scanner::RecordNameOnlyModMemory(namespaceContext,nameOnly));expect(namespaceContext.detections.empty()&&namespaceContext.notes.size()==1);
    nameOnly.sourceFile="C:/mods/example.jar";expect(!scanner::RecordNameOnlyModMemory(namespaceContext,nameOnly));
    nameOnly.sourceFile.clear();nameOnly.message="Unbacked executable PE image";expect(!scanner::RecordNameOnlyModMemory(namespaceContext,nameOnly));
    scanner::ScanSummary attachContext;
    scanner::RecordAttachArtifactContext(attachContext,42,{"live request filename"});
    expect(attachContext.detections.empty()&&attachContext.notes.size()==1);
    scanner::RecordAttachArtifactContext(attachContext,0,{"live request filename"});
    scanner::RecordAttachArtifactContext(attachContext,42,{});expect(attachContext.notes.size()==1);
    {
    scanner::ScanSummary journal;
    scanner::UsnJournalRecord record;
    record.fileName="ordinary-update.dll";record.extension=".dll";record.isDeleted=true;
    // Even a simultaneous memory finding cannot supply a missing file identity link.
    scanner::Detection memory;memory.message="Unbacked executable PE image";journal.detections.push_back(memory);
    scanner::RecordJournalContext(journal,42,record);
    expect(journal.notes.size()==1&&journal.detections.size()==1);
    record.extension=".attach_pid";record.fileName=".attach_pid42";
    scanner::RecordJournalContext(journal,42,record);expect(journal.notes.size()==2&&journal.detections.size()==1);
    for(const auto* name:{".attach_pid42suffix",".attach_pid4294967338",".attach_pid", ".attach_pid-42", ".attach_pid43"}) {
        record.fileName=name;scanner::RecordJournalContext(journal,42,record);
    }
    expect(journal.notes.size()==2&&journal.detections.size()==1);
    record.fileName=".attach_pid42";scanner::RecordJournalContext(journal,0,record);expect(journal.notes.size()==2);
    }
    scanner::Detection sparse;sparse.message="Obfuscated cheat string (delimited / sparse): scaffold";sparse.address=0x1234;
    expect(scanner::SparseMemoryTextOnly(sparse));sparse.evidence="independently validated evidence";expect(!scanner::SparseMemoryTextOnly(sparse));
    scanner::ScanSummary history;scanner::RecordRunHistoryText(history,"C:\\Users\\bloom\\RootScanner\\1");
    scanner::RecordRunHistoryText(history,"C:\\Fixture\\missing.exe",true);expect(history.detections.empty()&&history.notes.size()==2);
    scanner::Detection clientMarker;clientMarker.message="doomsdayclient";clientMarker.address=0x1234;clientMarker.hits=2;
    expect(scanner::RetainKnownClientMemoryObservation(clientMarker));
    expect(clientMarker.severity==scanner::Severity::Suspicious&&clientMarker.address==0x1234&&clientMarker.hits==2);
    expect(!scanner::RetainKnownClientMemoryObservation(clientMarker));
    clientMarker.message="doomsdayclient";clientMarker.address=0;
    expect(!scanner::RetainKnownClientMemoryObservation(clientMarker));
    clientMarker.address=1;clientMarker.message="C:/users/doomsdayclient/java.dll";
    expect(!scanner::RetainKnownClientMemoryObservation(clientMarker));
    expect(scanner::IsSuppliedDoomsdayArchive("bdcb9bd162125d9831878e8494046dfc9411a7625e4ca1772ba91b0f87aaae09"));
    expect(!scanner::IsSuppliedDoomsdayArchive("bdcb9bd162125d9831878e8494046dfc9411a7625e4ca1772ba91b0f87aaae00"));
    for(const auto& item:scanner::KnownModArchives){
        expect(scanner::FindKnownModArchive(item.sha256)==&item);
        auto upper=std::string(item.sha256);for(auto& c:upper)if(c>='a'&&c<='f')c-=32;
        expect(scanner::FindKnownModArchive(upper)==&item);
        auto changed=std::string(item.sha256);changed.back()=changed.back()=='0'?'1':'0';expect(!scanner::FindKnownModArchive(changed));
        expect(!scanner::FindKnownModArchive(item.name));
        scanner::Detection identity;identity.message=std::string(item.name)+" archive identified (review)";identity.evidence="private address 0x123456 "+std::string(item.sha256);
        const auto publicInfo=report::DescribeFinding(identity,identity.message);
        expect(publicInfo.name==std::string(item.name)+" archive (review)"&&publicInfo.explanation.find("does not establish")!=std::string::npos&&publicInfo.explanation.find(item.sha256)==std::string::npos);
    }
    expect(!scanner::FindKnownModArchive(std::string(63,'0'))&&!scanner::FindKnownModArchive(std::string(64,'z'))&&!scanner::FindKnownModArchive(std::string(65,'0')));
    expect(scanner::ModuleFilename("c:\\users\\ExampleUser\\temp\\liblame4j.dll")=="liblame4j.dll");
    expect(scanner::ModuleFilename("c:/users/cheat/inject/java.dll")=="java.dll");
    expect(scanner::ModuleFilename("bloomclient.dll")=="bloomclient.dll");
    const std::string stager = "http://localhost:49152/a.png DownloadData WriteProcessMemory javaw";
    expect(scanner::HasLocalhostStagerIndicators(stager));
    expect(scanner::HasLocalhostStagerIndicators("http://[::1]:51234/a GetByteArrayAsync NtWriteVirtualMemory Minecraft"));
    std::string wide;
    for (char c : stager) { wide += c; wide += '\0'; }
    expect(scanner::HasLocalhostStagerIndicators(wide));
    expect(scanner::HasLocalhostStagerIndicators("x" + wide));
    expect(!scanner::HasLocalhostStagerIndicators("http://localhost:27311/a.png DownloadData javaw"));
    expect(!scanner::HasLocalhostStagerIndicators("http://example.com/a.png DownloadData WriteProcessMemory javaw"));
    expect(!scanner::HasLocalhostStagerIndicators("http://localhost:27311/a.png DownloadData WriteProcessMemory"));
    expect(scanner::SpecificModuleIndicator("Java_sun_net_spi_DefaultProxySelector_getSystemProxy eauth reauthenticate keyauth entropy").empty());
    expect(scanner::SpecificModuleIndicator("notbloomclienthelper").empty());
    expect(scanner::SpecificModuleIndicator("bloommodulebridge") == "bloommodulebridge");
    expect(scanner::SpecificModuleIndicator("prefix/bloomclient/Class") == "bloomclient");
    expect(scanner::SpecificModuleIndicator("ravenclient") == "ravenclient");
    for(const std::string marker:{"vapeclient","dripclient","dreamclient","kuraclient","ravenbplus",
            "ravenclient","bloomclient","bloommodulebridge","unloadbloom","dragoniteclient",
            "desirable.cc"}){
        expect(scanner::SpecificModuleIndicator("/"+marker+"/") == std::string_view(marker));
        expect(scanner::SpecificModuleIndicator("x"+marker).empty());
        expect(scanner::SpecificModuleIndicator(marker+"x").empty());
        expect(scanner::SpecificModuleIndicator("_"+marker).empty());
        expect(scanner::SpecificModuleIndicator(marker+"_").empty());
    }
    expect(scanner::SpecificModuleIndicator("dragoniteclient.fun") == "dragoniteclient");
    using scanner::TcpObservation;
    TcpObservation java{2124,5,0x0100007f,100,0x0100007f,200};
    TcpObservation launcher{3333,5,0x0100007f,200,0x0100007f,100};
    expect(scanner::IsExactLoopbackPeer(2124,java,launcher));
    auto wrong=launcher;wrong.remotePort=999;expect(!scanner::IsExactLoopbackPeer(2124,java,wrong));
    wrong=launcher;wrong.localAddress=0x0200007f;expect(!scanner::IsExactLoopbackPeer(2124,java,wrong));
    wrong=launcher;wrong.state=2;expect(!scanner::IsExactLoopbackPeer(2124,java,wrong));
    wrong=launcher;wrong.pid=2124;expect(!scanner::IsExactLoopbackPeer(2124,java,wrong));
    expect(!scanner::IsExactLoopbackPeer(9999,java,launcher));
    wrong=java;wrong.localAddress=0x0100000a;expect(!scanner::IsExactLoopbackPeer(2124,wrong,launcher));
    scanner::Tcp6Observation v6java,v6peer;
    v6java.pid=2124;v6java.state=5;v6java.localAddress[15]=v6java.remoteAddress[15]=1;
    v6java.localPort=100;v6java.remotePort=200;v6peer=v6java;v6peer.pid=3333;v6peer.localPort=200;v6peer.remotePort=100;
    expect(scanner::IsExactLoopbackPeer6(2124,v6java,v6peer));
    v6peer.remoteScope=2;expect(!scanner::IsExactLoopbackPeer6(2124,v6java,v6peer));v6peer.remoteScope=0;
    v6peer.remotePort=300;expect(!scanner::IsExactLoopbackPeer6(2124,v6java,v6peer));
    std::array<unsigned char,16> mapped{};mapped[10]=mapped[11]=255;mapped[12]=127;mapped[15]=2;
    expect(scanner::IsLoopback6(mapped));mapped[12]=192;expect(!scanner::IsLoopback6(mapped));
    scanner::ScanSummary summary;
    scanner::ScanSummary unlisted;
    for(const auto* path:{"C:\\Windows\\System32\\unknown.dll","C:\\Program Files\\Java\\unknown.dll","C:\\Temp\\discord-helper.dll","unknown.dll"})
        scanner::RecordUnlistedImage(unlisted,0x10000,path,true,true);
    expect(unlisted.detections.size()==4);
    for(const auto& d:unlisted.detections)expect(d.severity==scanner::Severity::Suspicious);
    scanner::RecordUnlistedImage(unlisted,0x20000,"resource.dll",false,true);
    scanner::RecordUnlistedImage(unlisted,0x30000,"unstable.dll",true,false);
    expect(unlisted.detections.size()==4);
    for(const auto* name:{"Modrinth App.exe loopback connection","unknown.exe loopback connection","MSBuild.exe running","Unattributed PowerShell event"}) {
        scanner::RecordContextObservation(summary,name);scanner::RecordContextObservation(summary,name);
    }
    expect(summary.notes.size()==4);expect(summary.detections.empty());
    expect(summary.detectCount==0 && summary.suspiciousCount==0 && summary.warningCount==0);
    // Report 3934437: ordinary capture/audio/graphics modules must retain
    // inventory context without turning their paths into cheat findings.
    scanner::ScanSummary nativeSummary;
    for(const auto* path:{
        R"(C:\Program Files\TikTok LIVE Studio\1.37.2\resources\app\electron\sdk\lib\MediaSDK_V2\plugins\game_detour_64.dll)",
        R"(C:\Users\ExampleUser\AppData\Local\Temp\liblame4j-290c3436fe9f7c2b8e165ddcb5ad66ce\liblame4j.dll)",
        R"(C:\Users\ExampleUser\AppData\Roaming\.ogulniega\minecraft\versions\fabric-1.21.11-0.19.5\fabric-1.21.11-0.19.5-natives\shaderc.dll)",
        R"(C:\Users\test\Downloads\unknown.dll)"}) {
        scanner::RecordNativeModuleObservation(nativeSummary,path);
        scanner::RecordNativeModuleObservation(nativeSummary,path);
    }
    expect(nativeSummary.notes.size()==4 && nativeSummary.detections.empty());
    expect(nativeSummary.detectCount==0 && nativeSummary.suspiciousCount==0 && nativeSummary.warningCount==0);
    scanner::ScanSummary writers;writers.pid=200;
    auto record=[&](uint32_t owner,uint64_t first,uint64_t last,uint64_t target,uint64_t duplicate,uint32_t duplicatedPid,uint32_t rights){return scanner::RecordValidatedJavaWriter(writers,owner,first,last,target,duplicate,duplicatedPid,rights,"C:\\Fixture\\unsigned.exe");};
    expect(!record(200,1,1,2,2,200,0x28));
    expect(!record(300,1,3,2,2,200,0x28));
    expect(!record(300,1,1,2,3,200,0x28));
    expect(!record(300,1,1,2,2,201,0x28));
    expect(!record(300,1,1,2,2,200,0x10));
    expect(record(300,1,1,2,2,200,0x28));
    expect(!record(300,1,1,2,2,200,0x28));
    expect(writers.detections.empty()&&writers.notes.size()==1);
    scanner::ScanSummary reportRegression;reportRegression.pid=9988;
    expect(scanner::RecordValidatedJavaWriter(reportRegression,22312,134364651317672278ULL,134364651317672278ULL,
        134364651359893100ULL,134364651359893100ULL,9988,0x28,"C:\\Fixture\\Modrinth App.exe"));
    expect(reportRegression.detections.empty()&&reportRegression.notes.size()==1);
    expect(scanner::RecordValidatedJavaWriter(reportRegression,22313,1,1,2,2,9988,0x28,"C:\\Fixture\\unknown.exe"));
    expect(reportRegression.detections.empty()&&reportRegression.notes.size()==2);
    scanner::ScanSummary contextOnly;
    scanner::Detection observation;observation.message="Installation file location present (context)";
    observation.sourceFile="C:\\Fixture\\real\\installation.dat";
    scanner::RecordNonVerdictObservation(contextOnly,observation);
    expect(contextOnly.detections.empty()&&contextOnly.notes.size()==1);
#ifdef ROOT_TECHNICAL_REPORT
    expect(contextOnly.technicalObservations.size()==1);
    expect(contextOnly.technicalObservations.front().sourceFile==observation.sourceFile);
#endif
    scanner::RecordUnlistedImage(contextOnly,0x140000000,"C:\\Fixture\\unknown.dll",true,true);
    expect(contextOnly.detections.size()==1); // Independent image anomaly still reports.
    constexpr uint64_t hour=3600ULL*10000000,now=10*hour;
    expect(scanner::RecentExecution(now-hour,now));expect(scanner::RecentExecution(now-2*hour,now));
    expect(!scanner::RecentExecution(now-2*hour-1,now));expect(!scanner::RecentExecution(now+1,now));expect(!scanner::RecentExecution(0,now));
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 12;
#endif
    std::cout<<"PASS socket attribution, writer lifetime/rights validation, two-hour boundaries, benign context and deduplication\n";
}
