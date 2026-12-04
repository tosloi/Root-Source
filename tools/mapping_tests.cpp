#include "owned_protection_fixture.hpp"
#include "scanner/MappingChecks.hpp"
#include "scanner/UnloadEvidence.hpp"
#include <iostream>
#include <stdexcept>
#include <cstring>
using namespace scanner;
unsigned checks=0;
void expect(bool ok,const char* what){++checks;if(!ok)throw std::runtime_error(what);}
int main(){
    OwnedProtectionFixture protectionGuard;
    auto allocation=static_cast<unsigned char*>(VirtualAlloc(reinterpret_cast<void*>(0x10000000),256*1024,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    if(!allocation)allocation=static_cast<unsigned char*>(VirtualAlloc(nullptr,256*1024,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    expect(allocation!=nullptr,"fixture allocation");
    auto base=allocation+128*1024;auto dos=reinterpret_cast<IMAGE_DOS_HEADER*>(base);dos->e_magic=IMAGE_DOS_SIGNATURE;dos->e_lfanew=128;
    auto nt=reinterpret_cast<IMAGE_NT_HEADERS64*>(base+128);nt->Signature=IMAGE_NT_SIGNATURE;nt->FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);nt->FileHeader.NumberOfSections=3;nt->OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage=16384;nt->OptionalHeader.SizeOfHeaders=4096;
    auto sections=reinterpret_cast<IMAGE_SECTION_HEADER*>(base+128+sizeof(*nt));
    for(int i=0;i<3;++i){memcpy(sections[i].Name,i==0?".text":i==1?".rdata":".data",i==1?6:5);sections[i].VirtualAddress=(i+1)*4096;sections[i].Misc.VirtualSize=4096;sections[i].Characteristics=IMAGE_SCN_MEM_READ|(i==0?IMAGE_SCN_MEM_EXECUTE:0);}
    std::atomic<bool> cancel{false};
    const auto initialDataOnly=CaptureMappedImages(GetCurrentProcess(),cancel);
    DWORD old{};expect(VirtualProtect(base+4096,4096,PAGE_EXECUTE_READWRITE,&old),"fixture protection");
    MappedImageEvidence evidence;
    expect(InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"PE inside region beyond first 64 KB");
    expect(evidence.allocation==reinterpret_cast<uintptr_t>(allocation)&&!evidence.sectionOnly,"allocation differs from header base");
    const auto captured=CaptureMappedImages(GetCurrentProcess(),cancel);
    bool found=false;for(const auto& e:captured.images)if(e.base==reinterpret_cast<uintptr_t>(base))found=true;
    expect(found,"real memory walker finds deep page-aligned PE");
    ScanSummary late;
    ReviewMappedImages(GetCurrentProcess(),initialDataOnly,late,cancel);
    bool lateFound=false;
    for(const auto& d:late.detections)if(d.address==reinterpret_cast<uintptr_t>(base))
        lateFound=d.evidence.find("Final capture found")!=std::string::npos&&d.evidence.find("creation time is unknown")!=std::string::npos;
    expect(lateFound,"final pass finds candidate absent from initial inventory without claiming creation time");
    ScanSummary stable;ReviewMappedImages(GetCurrentProcess(),captured,stable,cancel);
    size_t stableHits=0;for(const auto& d:stable.detections)if(d.address==reinterpret_cast<uintptr_t>(base))++stableHits;
    expect(stableHits==1,"initial and final candidate deduplicated");
    ScanSummary threadEvidence;
    RecordThreadMemoryObservation(GetCurrentProcess(),123,reinterpret_cast<uintptr_t>(base+4096),ThreadObservationKind::Instruction,captured,threadEvidence);
    expect(threadEvidence.detections.size()==1&&threadEvidence.detections[0].severity==Severity::Suspicious,"thread pointer correlated with actual PE structure");
    ScanSummary rawStack;
    RecordThreadMemoryObservation(GetCurrentProcess(),123,reinterpret_cast<uintptr_t>(base+4096),ThreadObservationKind::StackWord,captured,rawStack);
    expect(rawStack.detections.empty()&&!rawStack.notes.empty(),"raw stack word never promoted to call frame");
    ScanSummary noLayout;auto emptyMappings=captured;emptyMappings.images.clear();
    RecordThreadMemoryObservation(GetCurrentProcess(),123,reinterpret_cast<uintptr_t>(base+4096),ThreadObservationKind::Instruction,emptyMappings,noLayout);
    expect(noLayout.detections.empty()&&!noLayout.notes.empty(),"private execution alone contextual");
    ScanSummary changedLifetime;auto wrongLifetime=captured;wrongLifetime.created++;
    RecordThreadMemoryObservation(GetCurrentProcess(),123,reinterpret_cast<uintptr_t>(base+4096),ThreadObservationKind::Instruction,wrongLifetime,changedLifetime);
    expect(changedLifetime.detections.empty()&&changedLifetime.notes.empty(),"thread evidence anchored to process lifetime");
    nt->FileHeader.NumberOfSections=65535;expect(!InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"malformed section count");nt->FileHeader.NumberOfSections=3;
    sections[1].VirtualAddress=0xfffff000;expect(!InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"overflowing section RVA");sections[1].VirtualAddress=8192;
    VirtualProtect(base+4096,4096,PAGE_READWRITE,&old);expect(!InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"data-only PE copy is benign");VirtualProtect(base+4096,4096,PAGE_EXECUTE_READWRITE,&old);
    sections[2].Misc.VirtualSize=8192;nt->OptionalHeader.SizeOfImage=20480;
    VirtualProtect(base+16384,4096,PAGE_NOACCESS,&old);
    expect(!InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"inaccessible section tail rejected");
    VirtualProtect(base+16384,4096,PAGE_READWRITE,&old);
    expect(InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"complete section extent accepted");
    sections[2].Misc.VirtualSize=4096;nt->OptionalHeader.SizeOfImage=16384;
    memset(base,0,64);expect(InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence)&&evidence.sectionOnly,"coherent wiped-prefix section table");
    VirtualProtect(base,16384,PAGE_EXECUTE_READWRITE,&old);expect(InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"RWX manual map layout");
    memset(base+128+sizeof(*nt),0,3*sizeof(IMAGE_SECTION_HEADER));expect(!InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"zero code cache not mapped PE");
    for(int i=0;i<7;++i)memcpy(base+i*16,"\x48\x83\xec\x28",4);expect(!InspectMappedImage(GetCurrentProcess(),reinterpret_cast<uintptr_t>(base),evidence),"ordinary native stubs benign");
    MappingSnapshot before=captured;before.images.clear();before.images.push_back({reinterpret_cast<uintptr_t>(base),reinterpret_cast<uintptr_t>(allocation),16384,false});
    VirtualProtect(base,4096,PAGE_NOACCESS,&old);ScanSummary inaccessible;ReviewMappedImages(GetCurrentProcess(),before,inaccessible,cancel);
    expect(inaccessible.detections.size()==1&&inaccessible.detections[0].message.find("removed")==std::string::npos,"inaccessibility is not cleanup");
    VirtualFree(allocation,0,MEM_RELEASE);ScanSummary removed;ReviewMappedImages(GetCurrentProcess(),before,removed,cancel);
    expect(removed.detections.size()==1&&removed.detections[0].message.find("removed during scan")!=std::string::npos,"capture retained after release");
    before.created++;ScanSummary reused;ReviewMappedImages(GetCurrentProcess(),before,reused,cancel);expect(reused.detections.empty(),"target lifetime mismatch");
    expect(ValidUnloadTraceDimensions(64,96,96),"unload size valid");expect(!ValidUnloadTraceDimensions(512,0xffffffff,96),"oversized unload stride");
    expect(!ValidUnloadTraceDimensions(0xffffffff,96,96),"unload count overflow");expect(!ValidUnloadTraceDimensions(64,8,96),"short stride");
    UsnJournalRecord rec;rec.fileName="C:\\Temp\\test.dll";rec.isDeleted=true;rec.timestamp=150;
    expect(UnloadDeletionCandidate("TEST.DLL",rec,100,200),"exact basename deletion");
    expect(!UnloadDeletionCandidate("est.dll",rec,100,200),"substring false positive");
    expect(!UnloadDeletionCandidate("test.dll",rec,151,200),"old deletion");
    expect(!UnloadDeletionCandidate("test.dll",rec,100,149),"future deletion");
    rec.isDeleted=false;expect(!UnloadDeletionCandidate("test.dll",rec,100,200),"rename not deletion");
    cancel=true;expect(CaptureMappedImages(GetCurrentProcess(),cancel).images.empty(),"cancel");
    protectionGuard.Verify();
    std::cout<<"PASS "<<checks<<" mapping/unload tests; inert bytes only, no code executed\n";
}
