#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/InjectionEvidence.hpp"
#include "scanner/RemoteThreadEvidence.hpp"
#include "scanner/RemoteThreadChecks.hpp"
#include "scanner/StagerIndicators.hpp"
#include <iostream>
#include <stdexcept>
using namespace scanner;
static unsigned checks=0;
void expect(bool ok,const char* label) {++checks;if(!ok)throw std::runtime_error(label);}
int main(int argc,char**) {
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct StopProtection{~StopProtection(){protection::Shutdown();}} stopProtection;
 if(scanner::UserSignatures.size()!=1005)return 11;
#endif

    const std::string java="{11111111-1111-1111-1111-111111111111}", build="{22222222-2222-2222-2222-222222222222}",
        child="{33333333-3333-3333-3333-333333333333}", other="{44444444-4444-4444-4444-444444444444}";
    constexpr uint64_t second=10000000, born=1000*second, now=2000*second;
    const std::string image="C:\\Java\\bin\\javaw.exe";
    InjectionEvent j; j.id=1;j.pid=10;j.time=born;j.guid=java;j.image=image;j.record=1;
    InjectionEvent b; b.id=1;b.pid=20;b.time=born+second;b.guid=build;b.image="C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe";b.record=2;
    InjectionEvent c; c.id=1;c.pid=30;c.time=born+2*second;c.guid=child;c.parentGuid=build;c.image="C:\\Temp\\anything.exe";c.record=3;
    InjectionEvent n; n.id=3;n.pid=30;n.time=born+3*second;n.guid=child;n.image=c.image;n.sourceIp="127.22.1.1";n.destinationIp="127.0.0.1";n.destinationPort="65535";n.record=4;
    InjectionEvent a; a.id=8;a.time=born+4*second;a.sourcePid=30;a.sourceGuid=child;a.sourceImage=c.image;a.targetPid=10;a.targetGuid=java;a.targetImage=image;a.record=5;a.startAddress="0x12340000";
    std::vector<InjectionEvent> fixture{j,b,c,n,a};
    auto run=[&](const auto& events){return CorrelateInjectionEvents(events,10,image,born,now);};
    InjectionEvent pipeCreate;pipeCreate.id=17;pipeCreate.pid=c.pid;pipeCreate.guid=c.guid;pipeCreate.image=c.image;
    pipeCreate.time=born+3*second;pipeCreate.record=71;pipeCreate.pipeName="\\javatool-173440281";
    InjectionEvent pipeConnect;pipeConnect.id=18;pipeConnect.pid=j.pid;pipeConnect.guid=j.guid;pipeConnect.image=j.image;
    pipeConnect.time=born+5*second;pipeConnect.record=72;pipeConnect.pipeName=pipeCreate.pipeName;
    std::vector<InjectionEvent> pipeFixture{j,c,a,pipeCreate,pipeConnect};
    expect(run(pipeFixture).size()==1&&run(pipeFixture)[0].hasPipe,"random signed suffix joins by source/target process GUID");
    auto arbitraryPipe=pipeFixture;arbitraryPipe[3].pipeName=arbitraryPipe[4].pipeName="\\opaque-random-channel";
    expect(run(arbitraryPipe)[0].hasPipe,"no vendor pipe-name whitelist required");
    for(unsigned variation=0;variation<19;++variation){
        auto changed=pipeFixture;auto& created=changed[3];auto& connected=changed[4];
        switch(variation){
            case 0:created.pid=31;break;
            case 1:created.guid=other;break;
            case 2:created.image="C:\\other.exe";break;
            case 3:created.time=a.time+1;break;
            case 4:created.record=0;break;
            case 5:created.pipeName+="suffix";break;
            case 6:connected.pid=11;break;
            case 7:connected.guid=other;break;
            case 8:connected.image="C:\\other-java.exe";break;
            case 9:connected.time=a.time-1;break;
            case 10:connected.time=now+1;break;
            case 11:connected.time=a.time+121*second;break;
            case 12:connected.record=0;break;
            case 13:connected.pipeName.clear();break;
            case 14:created.pipeName=connected.pipeName=std::string(513,'x');break;
            case 15:created.time=c.time-1;break;
            case 16:created.id=18;break;
            case 17:connected.id=17;break;
            case 18:created.guid.clear();break;
        }
        const auto result=run(changed);
        expect(result.size()==1&&!result[0].hasPipe,"unattributed/unordered/mismatched pipe history cannot strengthen a thread event");
    }
    auto pipeAccess=pipeFixture;pipeAccess[2].id=10;pipeAccess[2].access=0x28;
    expect(run(pipeAccess).size()==1&&run(pipeAccess)[0].hasPipe,"write-capability and attributed pipe history independent of MSBuild");
    pipeAccess[2].access=0x10;expect(run(pipeAccess).empty(),"pipe history plus read-only access is not an injection review");
    auto noAction=pipeFixture;noAction.erase(noAction.begin()+2);
    expect(run(noAction).empty(),"pipe traffic alone is ordinary IPC");
    expect(run(fixture).size()==1,"MSBuild child network and remote thread");
    expect(run(fixture)[0].hasBuilder&&run(fixture)[0].hasNetwork,"chain captures both evidence groups");
    auto f=fixture;f.back().id=10;f.back().access=0x28;expect(run(f).size()==1,"write capability chain");
    f.back().access=0x10;expect(run(f).empty(),"read-only access is benign");
    f=fixture;f.pop_back();expect(run(f).empty(),"build and download alone are benign");
    f=fixture;f[3].destinationIp="::1";f[3].sourceIp="::1";expect(run(f).size()==1&&run(f)[0].hasNetwork,"IPv6 history");
    f=fixture;f.back().targetGuid=other;expect(run(f).empty(),"target PID reuse");
    f=fixture;f.back().targetImage="C:\\Modrinth App.exe";expect(run(f).empty(),"wrong target image");
    f=fixture;f.back().time=born-1;expect(run(f).empty(),"old artifact event");
    f=fixture;f.back().time=now+1;expect(run(f).empty(),"future event");
    f=fixture;f[0].time=born-10*second;expect(run(f).empty(),"wrong creation lifetime");
    f=fixture;f.erase(f.begin());expect(run(f).empty(),"missing process anchor");
    f=fixture;f[2].guid=other;expect(run(f).empty(),"source PID reuse");
    f=fixture;f[2].image="C:\\other.exe";expect(run(f).empty(),"source identity mismatch");
    f=fixture;f[1].time=now;expect(!run(f)[0].hasBuilder,"parent cannot be born after child");
    f=fixture;f.back().id=10;f.back().access=0x28;f[3].time=f.back().time+1;expect(run(f).empty(),"network must precede action");
    f[3].time=f.back().time-121*second;expect(run(f).empty(),"network time cutoff");
    f=fixture;f.back().id=10;f.back().access=0x28;f[3].destinationIp="8.8.8.8";expect(run(f).empty(),"unrelated network");
    f=fixture;f.back().id=10;f.back().access=0x28;f[3].guid=other;expect(run(f).empty(),"unrelated process socket");
    f=fixture;f[1].image="C:\\Program Files\\Modrinth App.exe";f.pop_back();expect(run(f).empty(),"launcher sockets no injection conclusion");
    f=fixture;f[1].image="C:\\Program Files\\MSBuild.exe";expect(run(f)[0].hasBuilder,"no Program Files blanket exclusion");
    f=fixture;f.push_back(a);expect(run(f).size()==1,"deduplicate repeated records");
    auto edge=c;edge.image="C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe";edge.parentGuid.clear();
    auto edgeAction=a;edgeAction.sourceImage=edge.image;
    expect(run(std::vector<InjectionEvent>{j,edge,edgeAction}).size()==1,"browser remote thread without build or network dependency");
    expect(run(std::vector<InjectionEvent>{j,edge}).empty(),"browser presence alone benign");
    expect(run(std::vector<InjectionEvent>{j,edgeAction}).empty(),"missing source creation identity rejected");
    edgeAction.id=10;edgeAction.access=0x28;
    expect(run(std::vector<InjectionEvent>{j,edge,edgeAction}).empty(),"browser write rights alone not injection");
    InjectionEvent tamper;tamper.id=25;tamper.pid=10;tamper.guid=java;tamper.image=image;tamper.time=born+second;tamper.tamperType="Image is replaced";tamper.record=6;
    expect(run(std::vector<InjectionEvent>{j,tamper}).size()==1,"target process tampering");
    tamper.guid=other;expect(run(std::vector<InjectionEvent>{j,tamper}).empty(),"tampering wrong lifetime");
    for(const auto* ip:{"127.0.0.1","127.99.44.12","::1","0:0:0:0:0:0:0:1","::ffff:127.0.0.1"}) expect(IsLoopbackText(ip),"valid loopback");
    for(const auto* ip:{"127.0.0.1.evil","127.0.0.999","127.1","192.168.0.1","::2","0.0.0.0"}) expect(!IsLoopbackText(ip),"invalid or nonloopback");
    expect(ValidProcessGuid(java),"GUID");expect(!ValidProcessGuid("{00000000-0000-0000-0000-000000000000}"),"zero GUID");
    for(const auto* endpoint:{"http://127.88.4.2/x","https://localhost/x","http://[::1]:65535/x","http://[::ffff:127.0.0.1]/x"})
        expect(HasLocalhostStagerIndicators(std::string(endpoint)+" ReadAsByteArrayAsync NtWriteVirtualMemory javaw"),"generic URL stager");
    expect(HasLocalhostStagerIndicators("http://localhost/a GetStreamAsync NtMapViewOfSection NtCreateThreadEx minecraft"),"section mapping indicators");
    expect(!HasLocalhostStagerIndicators("http://localhost.evil/x DownloadData WriteProcessMemory javaw"),"host suffix false positive");
    expect(!HasLocalhostStagerIndicators("http://localhost/x DownloadData AesManaged javaw"),"crypto is not injection");
    expect(!HasLocalhostStagerIndicators("http://localhost/x WriteProcessMemory javaw"),"no transfer");
    const std::string project="<Project><UsingTask TaskFactory=\"RoslynCodeTaskFactory\"><Task><Code Language=\"cs\"><![CDATA[ javaw GetByteArrayAsync WriteProcessMemory NtCreateThreadEx ]]></Code></Task></UsingTask></Project>";
    expect(HasInlineJavaStagerIndicators(project),"inline build native Java staging combination");
    auto embedded=project;embedded.replace(embedded.find("GetByteArrayAsync"),17,"FromBase64String");
    expect(HasInlineJavaStagerIndicators(embedded),"embedded stage without URL or PNG");
    for(const auto& token:{"javaw","WriteProcessMemory","NtCreateThreadEx","GetByteArrayAsync","<UsingTask"}){
        auto benign=project;benign.erase(benign.find(token),std::string(token).size());
        expect(!HasInlineJavaStagerIndicators(benign),"missing independent capability not sufficient");
    }
    expect(!HasInlineJavaStagerIndicators("hosting.exe 27311 preview.png jvmwork.dll Payload.Chunks Microsoft EdgeUpdate"),"names port and assets alone benign");
    std::string wide;for(char ch:project){wide+=ch;wide+='\0';}
    expect(HasInlineJavaStagerIndicators(wide),"UTF16 project");
    f=fixture;f[2].image="C:\\Users\\User\\AppData\\Local\\Microsoft\\EdgeUpdate\\hosting.exe";f[3].image=f[2].image;f[4].sourceImage=f[2].image;
    expect(run(f).size()==1&&run(f)[0].hasNetwork,"update folder must not suppress attributed actions");
    auto direct=b;auto directNet=n;directNet.guid=b.guid;directNet.pid=b.pid;directNet.image=b.image;
    auto directAction=a;directAction.sourceGuid=b.guid;directAction.sourcePid=b.pid;directAction.sourceImage=b.image;
    expect(run(std::vector<InjectionEvent>{j,direct,directNet,directAction}).size()==1,"direct MSBuild injection with independently hosted network endpoint");
    expect(CorrelatedLiveStager(10,70000,born,born,0x28,true),"live stager high PID");
    expect(!CorrelatedLiveStager(10,70000,born,born+1,0x28,true),"live stager recycled PID");
    expect(!CorrelatedLiveStager(10,70000,born,born,0x20,true),"write alone insufficient");
    expect(!CorrelatedLiveStager(10,70000,born,born,0x28,false),"wrong target object");
    expect(!CorrelatedLiveStager(10,10,born,born,0x28,true),"self access");
    // Pure evidence predicates; no thread, payload or remote-memory operation.
    RemoteThreadEvidence thread{10,10,20,10,born,born+second,born+second,image,image,true};
    expect(CorrelatedRemoteThread(thread),"attributed private PE thread evidence");
    auto normalized=thread;normalized.targetImage="c:/java/bin/JAVAW.EXE";
    expect(CorrelatedRemoteThread(normalized),"path separators and case preserve identity");
    auto boundary=thread;boundary.eventTime=boundary.threadCreated+2*second;
    expect(CorrelatedRemoteThread(boundary),"two-second boundary included");
    ++boundary.eventTime;
    expect(!CorrelatedRemoteThread(boundary),"outside two-second boundary excluded");
    boundary=thread;boundary.threadCreated=boundary.eventTime+2*second;
    expect(CorrelatedRemoteThread(boundary),"reverse two-second boundary included");
    ++boundary.threadCreated;
    expect(!CorrelatedRemoteThread(boundary),"reverse outside boundary excluded");
    for(unsigned variation=0;variation<12;++variation){
        auto changed=thread;
        switch(variation){
            case 0:changed.selectedPid=0;break;
            case 1:changed.targetPid=11;break;
            case 2:changed.liveThreadPid=11;break;
            case 3:changed.sourcePid=0;break;
            case 4:changed.sourcePid=10;break;
            case 5:changed.processCreated=0;break;
            case 6:changed.eventTime=born-1;break;
            case 7:changed.threadCreated=born-1;break;
            case 8:changed.executablePrivatePe=false;break;
            case 9:changed.selectedImage.clear();break;
            case 10:changed.targetImage.clear();break;
            case 11:changed.targetImage="C:\\Java\\bin\\other.exe";break;
        }
        expect(!CorrelatedRemoteThread(changed),"independent thread attribution guard required");
    }
    std::atomic<bool> cancelled{true};ScanSummary summary;
    CheckInjectionChainEvents(nullptr,0,summary,cancelled);expect(summary.notes.empty(),"early cancellation");
    if(argc>1) {
        cancelled=false;CheckInjectionChainEvents(GetCurrentProcess(),GetCurrentProcessId(),summary,cancelled);
        expect(summary.detections.empty(),"read-only current process probe");
        for(const auto& note:summary.notes)std::cout<<note<<'\n';
    }
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 12;
#endif
    std::cout<<"PASS "<<checks<<" injection chain and negative regressions\n";
}
