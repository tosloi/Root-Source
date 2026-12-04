#include "scanner/MappingChecks.hpp"
#include "scanner/ContextObservations.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <set>
#include <sstream>
namespace scanner {
namespace {
bool Executable(DWORD protection) {return !(protection&PAGE_GUARD)&&(protection&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));}
bool Readable(DWORD protection) {return !(protection&(PAGE_GUARD|PAGE_NOACCESS))&&(protection&(PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));}
uint64_t Birth(HANDLE p) {FILETIME c{},e{},k{},u{};if(!GetProcessTimes(p,&c,&e,&k,&u))return 0;return (uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime;}
std::string Hex(uintptr_t p) {std::ostringstream s;s<<"0x"<<std::hex<<p;return s.str();}
bool Sections(HANDLE process,uintptr_t base,uintptr_t allocation,const IMAGE_SECTION_HEADER* sections,size_t count,uint32_t limit) {
    bool code=false,data=false;uint64_t end=0;
    for(size_t i=0;i<count;++i) {
        const auto& s=sections[i]; const uint64_t rva=s.VirtualAddress,size=s.Misc.VirtualSize;
        if(!rva||rva%4096||!size||rva<end||rva+size>limit||rva+size>UINTPTR_MAX-base)return false;
        end=rva+size;
        // Validate every region spanned by the section, not only its first page.
        bool allReadable=true;
        for(uintptr_t cursor=base+rva;cursor<base+rva+size;) {
            MEMORY_BASIC_INFORMATION m{};
            if(VirtualQueryEx(process,reinterpret_cast<void*>(cursor),&m,sizeof(m))!=sizeof(m)||m.State!=MEM_COMMIT||
               reinterpret_cast<uintptr_t>(m.AllocationBase)!=allocation)return false;
            if(s.Characteristics&IMAGE_SCN_MEM_EXECUTE){if(!Executable(m.Protect))return false;}
            else if(!Readable(m.Protect))return false;
            allReadable&=Readable(m.Protect);
            const auto next=reinterpret_cast<uintptr_t>(m.BaseAddress)+m.RegionSize;
            if(next<=cursor)return false;
            cursor=next;
        }
        if(s.Characteristics&IMAGE_SCN_MEM_EXECUTE)code=true;
        if((s.Characteristics&(IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_WRITE))&&allReadable)data=true;
    }
    return code&&data;
}
bool ReadMetadata(HANDLE process,uintptr_t address,void* destination,size_t length,uintptr_t allocation){
    if(length>UINTPTR_MAX-address)return false;
    for(uintptr_t cursor=address;cursor<address+length;){MEMORY_BASIC_INFORMATION page{};
        if(VirtualQueryEx(process,reinterpret_cast<void*>(cursor),&page,sizeof(page))!=sizeof(page)||page.State!=MEM_COMMIT||
           reinterpret_cast<uintptr_t>(page.AllocationBase)!=allocation||!Readable(page.Protect))return false;
        auto next=reinterpret_cast<uintptr_t>(page.BaseAddress)+page.RegionSize;if(next<=cursor)return false;cursor=next;
    }
    SIZE_T got{};return ReadProcessMemory(process,reinterpret_cast<void*>(address),destination,length,&got)&&got==length;
}
}
bool InspectMappedImage(HANDLE process,uintptr_t base,MappedImageEvidence& result) {
    MEMORY_BASIC_INFORMATION m{};
    if(VirtualQueryEx(process,reinterpret_cast<void*>(base),&m,sizeof(m))!=sizeof(m)||m.State!=MEM_COMMIT||
       (m.Type!=MEM_PRIVATE&&m.Type!=MEM_MAPPED)||!Readable(m.Protect))return false;
    const auto allocation=reinterpret_cast<uintptr_t>(m.AllocationBase);
    std::array<unsigned char,4096> bytes{};SIZE_T got{};
    if(!ReadProcessMemory(process,reinterpret_cast<void*>(base),bytes.data(),bytes.size(),&got)||got!=bytes.size())return false;
    IMAGE_DOS_HEADER dos{};memcpy(&dos,bytes.data(),sizeof(dos));
    if(dos.e_magic==IMAGE_DOS_SIGNATURE) {
        if(dos.e_lfanew<64||size_t(dos.e_lfanew)>65536-sizeof(IMAGE_NT_HEADERS64)||size_t(dos.e_lfanew)>UINTPTR_MAX-base)return false;
        IMAGE_NT_HEADERS64 nt{};
        if(!ReadMetadata(process,base+dos.e_lfanew,&nt,sizeof(nt),allocation))return false;
        if(nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||
           nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.FileHeader.SizeOfOptionalHeader!=sizeof(IMAGE_OPTIONAL_HEADER64)||
           nt.FileHeader.NumberOfSections<1||nt.FileHeader.NumberOfSections>96||nt.OptionalHeader.SizeOfImage>256*1024*1024||
           !nt.OptionalHeader.SizeOfHeaders||nt.OptionalHeader.SizeOfHeaders>nt.OptionalHeader.SizeOfImage)return false;
        const size_t at=size_t(dos.e_lfanew)+sizeof(nt),count=nt.FileHeader.NumberOfSections;
        if(at>65536||count>(65536-at)/sizeof(IMAGE_SECTION_HEADER)||at+count*sizeof(IMAGE_SECTION_HEADER)>nt.OptionalHeader.SizeOfHeaders||at>UINTPTR_MAX-base)return false;
        std::vector<IMAGE_SECTION_HEADER> sections(count);
        if(!ReadMetadata(process,base+at,sections.data(),count*sizeof(IMAGE_SECTION_HEADER),allocation))return false;
        if(!Sections(process,base,allocation,sections.data(),count,nt.OptionalHeader.SizeOfImage))return false;
        result={base,allocation,nt.OptionalHeader.SizeOfImage,false};return true;
    }
    // A zeroed prefix plus three coherent section records and live protections
    // is materially stronger than function prologues or section-name strings.
    if(!std::all_of(bytes.begin(),bytes.begin()+64,[](auto b){return b==0;}))return false;
    for(size_t at=64;at<=1024;at+=4) {
        std::array<IMAGE_SECTION_HEADER,3> sections{};memcpy(sections.data(),bytes.data()+at,sizeof(sections));
        // Names do not establish ownership or validity. Require the complete
        // ordered section layout and actual allocation/page permissions instead.
        if(Sections(process,base,allocation,sections.data(),3,256*1024*1024)) {
            result={base,allocation,sections[2].VirtualAddress+sections[2].Misc.VirtualSize,true};return true;
        }
    }
    return false;
}
MappingSnapshot CaptureMappedImages(HANDLE process,const std::atomic<bool>& cancel) {
    MappingSnapshot snapshot;snapshot.pid=GetProcessId(process);snapshot.created=Birth(process);
    if(!snapshot.pid||!snapshot.created||cancel.load())return snapshot;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    SYSTEM_INFO info{};GetSystemInfo(&info);
    uintptr_t cursor=reinterpret_cast<uintptr_t>(info.lpMinimumApplicationAddress),limit=reinterpret_cast<uintptr_t>(info.lpMaximumApplicationAddress);
    size_t pages=0;bool capped=false;
    std::vector<MEMORY_BASIC_INFORMATION> regions;
    std::set<uintptr_t> executableAllocations;
    // Inventory first: ordinary multi-gigabyte Java data heaps must not spend
    // the mapping budget before allocations with executable pages are reached.
    while(cursor<limit&&!cancel.load()) {
        if(std::chrono::steady_clock::now()>=deadline||regions.size()>=65536){capped=true;break;}
        MEMORY_BASIC_INFORMATION m{};
        if(VirtualQueryEx(process,reinterpret_cast<void*>(cursor),&m,sizeof(m))!=sizeof(m)){snapshot.notes.push_back("Mapping capture could not query the next memory region; coverage incomplete.");break;}
        const auto base=reinterpret_cast<uintptr_t>(m.BaseAddress),next=base+m.RegionSize;
        if(next<=cursor||next<base)break;
        cursor=next;
        if(m.State!=MEM_COMMIT||(m.Type!=MEM_PRIVATE&&m.Type!=MEM_MAPPED))continue;
        if(Executable(m.Protect))executableAllocations.insert(reinterpret_cast<uintptr_t>(m.AllocationBase));
        if(Readable(m.Protect))regions.push_back(m);
    }
    std::stable_sort(regions.begin(),regions.end(),[](const auto& a,const auto& b){return !Executable(a.Protect)&&Executable(b.Protect);});
    for(const auto& m:regions) {
        if(cancel.load()||std::chrono::steady_clock::now()>=deadline||pages>=32768||snapshot.images.size()>=128){capped=true;break;}
        if(!executableAllocations.count(reinterpret_cast<uintptr_t>(m.AllocationBase)))continue;
        const auto base=reinterpret_cast<uintptr_t>(m.BaseAddress),next=base+m.RegionSize;
        for(uintptr_t page=base;page<next&&next-page>=4096;page+=4096) {
            if(cancel.load()||std::chrono::steady_clock::now()>=deadline||pages>=32768||snapshot.images.size()>=128){capped=true;break;}
            ++pages;MappedImageEvidence evidence;
            if(InspectMappedImage(process,page,evidence))snapshot.images.push_back(evidence);
        }
    }
    snapshot.notes.push_back("Mapping capture inspected "+std::to_string(pages)+" pages; "+std::to_string(snapshot.images.size())+" PE layouts have corroborating live section permissions. Page-aligned headers only; 128 MB / 3-second budget.");
    if(capped||cancel.load())snapshot.notes.push_back("Mapping capture reached a limit or was cancelled; coverage incomplete.");
    return snapshot;
}
__declspec(noinline) void ReviewMappedImages(HANDLE process,const MappingSnapshot& before,ScanSummary& summary,const std::atomic<bool>& cancel) {
    summary.notes.insert(summary.notes.end(),before.notes.begin(),before.notes.end());
    if(cancel.load())return;
    if(!before.created||GetProcessId(process)!=before.pid||Birth(process)!=before.created||WaitForSingleObject(process,0)!=WAIT_TIMEOUT) {
        summary.notes.push_back("Mapping cleanup comparison unavailable: target identity/liveness changed.");return;
    }
    // Revisit the address space at the end: an initial inventory alone misses
    // candidates that appeared later or were outside its bounded read window.
    const auto after=CaptureMappedImages(process,cancel);
    for(const auto& note:after.notes)summary.notes.push_back("Final pass: "+note);
    if(cancel.load())return;
    if(after.pid!=before.pid||after.created!=before.created||WaitForSingleObject(process,0)!=WAIT_TIMEOUT) {
        summary.notes.push_back("Final mapping comparison unavailable: target identity/liveness changed.");return;
    }
    std::vector<MappedImageEvidence> images=before.images;
    std::set<std::pair<uintptr_t,uintptr_t>> initialAddresses,seen;
    for(const auto& image:before.images)initialAddresses.insert({image.base,image.allocation});
    seen=initialAddresses;
    for(const auto& image:after.images) {
        if(seen.insert({image.base,image.allocation}).second)images.push_back(image);
    }
    seen.clear();
    for(const auto& image:images) {
        if(cancel.load())break;
        if(!seen.insert({image.base,image.allocation}).second)continue;
        const bool early=initialAddresses.count({image.base,image.allocation})!=0;
        MEMORY_BASIC_INFORMATION first{},second{};
        const bool queried=VirtualQueryEx(process,reinterpret_cast<void*>(image.base),&first,sizeof(first))==sizeof(first);
        std::string change;
        if(queried&&first.State==MEM_FREE&&VirtualQueryEx(process,reinterpret_cast<void*>(image.base),&second,sizeof(second))==sizeof(second)&&second.State==MEM_FREE)
            change=" The previously captured mapping is now free in two consecutive queries. This is observed removal during the scan, not proof of self-destruction intent.";
        else if(!queried||first.State!=MEM_COMMIT||!Readable(first.Protect))
            change=" Current mapping contents are unavailable; disappearance or cleanup cannot be established.";
        else {
            MappedImageEvidence current;
            if(!InspectMappedImage(process,image.base,current))change=" The earlier PE layout no longer validates at this address. Changed or reused memory cannot establish self-destruction intent.";
        }
        Detection d;d.message=change.find("now free")!=std::string::npos?"Suspicious executable mapping removed during scan (review)":
            (image.sectionOnly?"Headerless PE section layout in private memory (review)":"Structured manual-map candidate (review)");
        d.severity=Severity::Suspicious;d.hits=1;d.address=image.base;d.baseAddress=image.allocation;
        d.sourceFile="Captured memory @ "+Hex(image.base);
        d.evidence=std::string(early?"Early capture found ":"Final capture found ")+std::string(image.sectionOnly?"a zeroed header prefix and three coherent PE sections":"validated x64 PE headers and section metadata")+
            " at "+Hex(image.base)+", allocation "+Hex(image.allocation)+". Executable and readable section extents matched committed pages in that allocation; execute-only code pages can qualify by protection metadata without reading their code bytes. A filename, section name or generic JVM code-cache heuristic was not used."+change+
            " No code was executed or modified by this check. Legitimate custom loaders are possible; review required.";
        if(!early)d.evidence+=" This candidate was not recorded in the initial bounded snapshot; its creation time is unknown.";
        summary.detections.push_back(std::move(d));
    }
}
__declspec(noinline) void RecordThreadMemoryObservation(HANDLE process,uint32_t tid,uintptr_t address,ThreadObservationKind kind,
        const MappingSnapshot& mappings,ScanSummary& summary){
    if(!address||!tid||GetProcessId(process)!=mappings.pid||Birth(process)!=mappings.created)return;
    MEMORY_BASIC_INFORMATION m{};
    if(VirtualQueryEx(process,reinterpret_cast<void*>(address),&m,sizeof(m))!=sizeof(m))return;
    const std::string origin=kind==ThreadObservationKind::Start?"recorded start address":
        kind==ThreadObservationKind::Instruction?"captured instruction pointer":"raw stack word";
    if(m.State==MEM_FREE){
        if(kind!=ThreadObservationKind::StackWord)RecordContextObservation(summary,"Thread "+std::to_string(tid)+" "+origin+" "+Hex(address)+
            " is currently in free memory. Post-capture changes cannot establish prior injection or intentional cleanup");
        return;
    }
    if(m.State!=MEM_COMMIT||(m.Type!=MEM_PRIVATE&&m.Type!=MEM_MAPPED)||!Executable(m.Protect))return;
    const auto allocation=reinterpret_cast<uintptr_t>(m.AllocationBase);
    for(const auto& candidate:mappings.images){
        if(candidate.allocation!=allocation||address<candidate.base||address-candidate.base>=candidate.imageSize)continue;
        MappedImageEvidence current;
        if(!InspectMappedImage(process,candidate.base,current)||current.allocation!=allocation||address-current.base>=current.imageSize)continue;
        if(kind==ThreadObservationKind::StackWord){
            RecordContextObservation(summary,"Thread "+std::to_string(tid)+" raw stack word "+Hex(address)+
                " points into a validated PE-shaped allocation. This is not an unwound frame or proof of execution; stack memory was read after resuming");
            return;
        }
        Detection d;d.message=kind==ThreadObservationKind::Start?"Thread start in structured private mapping (review)":"Thread context in structured private mapping (review)";
        d.severity=Severity::Suspicious;d.hits=1;d.address=address;d.baseAddress=allocation;d.sourceFile="Memory @ "+Hex(candidate.base);
        d.evidence="Thread "+std::to_string(tid)+" "+origin+" "+Hex(address)+
            " lies on an executable page in a private/mapped allocation with independently validated PE section structure at "+Hex(candidate.base)+
            ". The structure was rechecked after capture. This does not identify the writer or establish thread hijacking; legitimate custom native loaders remain possible.";
        summary.detections.push_back(std::move(d));return;
    }
    if(kind!=ThreadObservationKind::StackWord)RecordContextObservation(summary,"Thread "+std::to_string(tid)+" "+origin+" "+Hex(address)+
        " lies in private/mapped executable memory without a correlated PE layout in the bounded snapshot. JVM-generated/native runtime code is possible; this is not an injection verdict");
}

}
