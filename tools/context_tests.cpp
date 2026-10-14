#include "scanner/ContextObservations.hpp"
#include "scanner/ModuleIndicators.hpp"
#include "scanner/KnownClientEvidence.hpp"
#include "scanner/StagerIndicators.hpp"
#include <stdexcept>
#include <iostream>
int main() {
    auto expect=[](bool ok){if(!ok)throw std::runtime_error("Context attribution regression");};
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
    expect(scanner::ModuleFilename("c:\\users\\king of bloom\\temp\\liblame4j.dll")=="liblame4j.dll");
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
        R"(C:\Users\kacpe\AppData\Local\Temp\liblame4j-290c3436fe9f7c2b8e165ddcb5ad66ce\liblame4j.dll)",
        R"(C:\Users\kacpe\AppData\Roaming\.ogulniega\minecraft\versions\fabric-1.21.11-0.19.5\fabric-1.21.11-0.19.5-natives\shaderc.dll)",
        R"(C:\Users\test\Downloads\unknown.dll)"}) {
        scanner::RecordNativeModuleObservation(nativeSummary,path);
        scanner::RecordNativeModuleObservation(nativeSummary,path);
    }
    expect(nativeSummary.notes.size()==4 && nativeSummary.detections.empty());
    expect(nativeSummary.detectCount==0 && nativeSummary.suspiciousCount==0 && nativeSummary.warningCount==0);
    std::cout<<"PASS exact socket attribution; wrong port/address/state/PID rejected; contextual observations produce no findings and are deduplicated\n";
}
