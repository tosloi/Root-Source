#include "scanner/MainImageChecks.hpp"
#include "scanner/LocalArchiveRead.hpp"
#include "scanner/ImageCodeEvidence.hpp"
#include <psapi.h>
#include <chrono>
#include <array>
namespace scanner {
__declspec(noinline) void ReviewImageCodeAt(HANDLE process,uintptr_t base,const std::wstring& path,ScanSummary& summary,const std::atomic<bool>& cancel,bool dll){
    if(cancel.load()||path.size()<3||path[1]!=L':')return;
    std::vector<wchar_t> device(32768),mapped(32768);
    if(!QueryDosDeviceW(path.substr(0,2).c_str(),device.data(),32768)||!GetMappedFileNameW(process,reinterpret_cast<void*>(base),mapped.data(),32768)||
       _wcsicmp((std::wstring(device.data())+path.substr(2)).c_str(),mapped.data())!=0){summary.notes.push_back("Main-image code comparison unavailable: exact mapped file path not established.");return;}
    std::string bytes,reason;if(!ReadLocalArchive(path,32*1024*1024,bytes,reason,cancel)){summary.notes.push_back("Main-image code comparison unavailable: "+reason);return;}
    std::vector<unsigned char> data(bytes.begin(),bytes.end());const auto plan=PlanImageCode(std::move(data),base);
    if(!plan.error.empty()){summary.notes.push_back("Main-image code comparison unsupported: "+plan.error);return;}
    IMAGE_NT_HEADERS64 liveHeader{};SIZE_T headerRead{};
    if(base>UINTPTR_MAX-plan.ntOffset||!ReadProcessMemory(process,reinterpret_cast<void*>(base+plan.ntOffset),&liveHeader,sizeof(liveHeader),&headerRead)||headerRead!=sizeof(liveHeader)||
       liveHeader.Signature!=plan.nt.Signature||liveHeader.FileHeader.Machine!=plan.nt.FileHeader.Machine||liveHeader.FileHeader.TimeDateStamp!=plan.nt.FileHeader.TimeDateStamp||
       liveHeader.OptionalHeader.SizeOfImage!=plan.nt.OptionalHeader.SizeOfImage||liveHeader.OptionalHeader.CheckSum!=plan.nt.OptionalHeader.CheckSum){
        summary.notes.push_back("Image code comparison unavailable: live/disk header identity differs or cannot be read; a current-file update is not treated as code stomping.");return;
    }
    if(!dll&&liveHeader.OptionalHeader.AddressOfEntryPoint!=plan.nt.OptionalHeader.AddressOfEntryPoint&&
       liveHeader.OptionalHeader.AddressOfEntryPoint>=plan.nt.OptionalHeader.SizeOfImage&&base<=UINTPTR_MAX-liveHeader.OptionalHeader.AddressOfEntryPoint){
        const auto destination=base+liveHeader.OptionalHeader.AddressOfEntryPoint;MEMORY_BASIC_INFORMATION first{},last{};IMAGE_NT_HEADERS64 repeated{};
        std::array<unsigned char,64> one{},two{};SIZE_T got{};
        const auto executable=[](const MEMORY_BASIC_INFORMATION& m){const auto p=m.Protect&0xff;return m.State==MEM_COMMIT&&!(m.Protect&PAGE_GUARD)&&
            (p==PAGE_EXECUTE||p==PAGE_EXECUTE_READ||p==PAGE_EXECUTE_READWRITE||p==PAGE_EXECUTE_WRITECOPY);};
        if(VirtualQueryEx(process,reinterpret_cast<void*>(destination),&first,sizeof(first))==sizeof(first)&&executable(first)&&
           (first.Type==MEM_PRIVATE||first.Type==MEM_MAPPED)&&reinterpret_cast<uintptr_t>(first.AllocationBase)!=base&&
           ReadProcessMemory(process,reinterpret_cast<void*>(destination),one.data(),one.size(),&got)&&got==one.size()&&
           ReadProcessMemory(process,reinterpret_cast<void*>(base+plan.ntOffset),&repeated,sizeof(repeated),&got)&&got==sizeof(repeated)&&!memcmp(&liveHeader,&repeated,sizeof(repeated))&&
           ReadProcessMemory(process,reinterpret_cast<void*>(destination),two.data(),two.size(),&got)&&got==two.size()&&one==two&&
           VirtualQueryEx(process,reinterpret_cast<void*>(destination),&last,sizeof(last))==sizeof(last)&&first.AllocationBase==last.AllocationBase&&first.BaseAddress==last.BaseAddress&&
           first.RegionSize==last.RegionSize&&first.State==last.State&&first.Type==last.Type&&first.Protect==last.Protect){
            std::string again;if(ReadLocalArchive(path,32*1024*1024,again,reason,cancel)&&again==bytes&&!cancel.load()){
                Detection d;d.message="Main executable entry point redirects outside image (review)";d.severity=Severity::Suspicious;d.hits=1;d.address=destination;d.baseAddress=base;
                int n=WideCharToMultiByte(CP_UTF8,0,path.data(),int(path.size()),nullptr,0,nullptr,nullptr);d.sourceFile.resize(n);WideCharToMultiByte(CP_UTF8,0,path.data(),int(path.size()),d.sourceFile.data(),n,nullptr,nullptr);
                d.evidence="Live entry RVA "+std::to_string(liveHeader.OptionalHeader.AddressOfEntryPoint)+" differs from current disk RVA "+std::to_string(plan.nt.OptionalHeader.AddressOfEntryPoint)+
                    " and lies outside the file's declared image extent. It resolves to a different committed executable private/mapped allocation. Two matching header and destination-byte reads, destination mapping and current disk bytes were checked; machine, timestamp, checksum and image-size identity match. "
                    "This identifies a stable header redirection, not execution through that entry, process hollowing, an external writer or a cheat. Runtime instrumentation and custom loaders may also require review.";
                summary.detections.push_back(std::move(d));
            }
        }
    }
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(60);size_t checked=0,changed=0,gaps=0;
    for(const auto& range:plan.ranges)for(auto page:ImageSamplePages((range.size+4095)/4096,8)){
        if(cancel.load()||std::chrono::steady_clock::now()>=deadline||checked>=32)break;
        const size_t offset=page*4096,count=(std::min)(size_t(4096),size_t(range.size)-offset);const auto rva=range.rva+offset;
        if(count<256||ImageChunkHasLoaderSlots(plan,static_cast<uint32_t>(rva),count)||rva>UINTPTR_MAX-base)continue;
        MEMORY_BASIC_INFORMATION first{},last{};const auto address=base+rva;
        if(VirtualQueryEx(process,reinterpret_cast<void*>(address),&first,sizeof(first))!=sizeof(first)||first.State!=MEM_COMMIT||first.Type!=MEM_IMAGE||
           reinterpret_cast<uintptr_t>(first.AllocationBase)!=base||first.Protect&(PAGE_GUARD|PAGE_NOACCESS|PAGE_READWRITE|PAGE_EXECUTE_READWRITE)||
           !(first.Protect&(PAGE_EXECUTE_READ|PAGE_EXECUTE_WRITECOPY))){++gaps;continue;}
        std::vector<unsigned char> one(count),two(count);SIZE_T got{};
        if(!ReadProcessMemory(process,reinterpret_cast<void*>(address),one.data(),count,&got)||got!=count){++gaps;continue;}
        const auto expected=std::span<const unsigned char>(plan.expected).subspan(range.raw+offset,count);++checked;
        if(!SubstantialImageCodeChange(ImageCodeDifferences(expected,one),count))continue;
        if(!ReadProcessMemory(process,reinterpret_cast<void*>(address),two.data(),count,&got)||got!=count||one!=two||
           VirtualQueryEx(process,reinterpret_cast<void*>(address),&last,sizeof(last))!=sizeof(last)||first.AllocationBase!=last.AllocationBase||first.Protect!=last.Protect||first.Type!=last.Type||first.RegionSize!=last.RegionSize){++gaps;continue;}++changed;
    }
    if(changed>=2&&!cancel.load()){
        std::vector<wchar_t> repeat(32768);if(!GetMappedFileNameW(process,reinterpret_cast<void*>(base),repeat.data(),32768)||_wcsicmp(mapped.data(),repeat.data())!=0)return;
        std::string again;if(!ReadLocalArchive(path,32*1024*1024,again,reason,cancel)||again!=bytes)return;
        Detection d;d.message=dll?"Signed-host DLL code differs substantially from disk (review)":"Main executable code differs substantially from disk (review)";d.severity=Severity::Suspicious;d.hits=1;d.address=d.baseAddress=base;
        int n=WideCharToMultiByte(CP_UTF8,0,path.data(),int(path.size()),nullptr,0,nullptr,nullptr);d.sourceFile.resize(n);WideCharToMultiByte(CP_UTF8,0,path.data(),int(path.size()),d.sourceFile.data(),n,nullptr,nullptr);
        d.evidence=std::to_string(changed)+" independently reread code chunks have substantial stable differences from the current executable file after supported relocations were normalized. Exact image backing path and disk bytes were rechecked. Writable code and import slots were excluded. This can expose image-backed overwrite/stomping despite a valid disk signature; updates, instrumentation and other legitimate modifications still require review. It does not prove hollowing, a cheat or its writer.";summary.detections.push_back(std::move(d));
    }
    summary.notes.push_back(std::string(dll?"Loaded DLL code samples: ":"Main-image code samples: ")+std::to_string(checked)+" chunks, "+std::to_string(changed)+" substantial stable changes, "+std::to_string(gaps)+" unavailable observations; 32 MiB current-file/32-chunk/60 ms comparison bounds. Unsampled, writable, unsupported relocation/hybrid code and pre-snapshot restoration remain gaps.");
}
void ReviewMainImageCodeAt(HANDLE process,uintptr_t base,const std::wstring& path,ScanSummary& summary,const std::atomic<bool>& cancel){ReviewImageCodeAt(process,base,path,summary,cancel,false);}
}
