#pragma once
#include "scanner/ImageCodeEvidence.hpp"
#include <psapi.h>
namespace scanner {
// Header/mapping hint only; the emitting rule separately compares current
// disk identity, stable header/destination bytes and process lifetime.
inline bool ImageEntryOutsideExecutableAllocation(HANDLE process,uintptr_t base){
    IMAGE_DOS_HEADER dos{};IMAGE_NT_HEADERS64 nt{};SIZE_T got{};
    if(!ReadProcessMemory(process,reinterpret_cast<void*>(base),&dos,sizeof(dos),&got)||got!=sizeof(dos)||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<64||dos.e_lfanew>4096||
       base>UINTPTR_MAX-size_t(dos.e_lfanew)-sizeof(nt)||!ReadProcessMemory(process,reinterpret_cast<void*>(base+dos.e_lfanew),&nt,sizeof(nt),&got)||got!=sizeof(nt)||
       nt.Signature!=IMAGE_NT_SIGNATURE||nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||!nt.OptionalHeader.SizeOfImage||nt.OptionalHeader.SizeOfImage>512*1024*1024||
       nt.OptionalHeader.AddressOfEntryPoint<nt.OptionalHeader.SizeOfImage||base>UINTPTR_MAX-nt.OptionalHeader.AddressOfEntryPoint)return false;
    MEMORY_BASIC_INFORMATION page{};const auto target=base+nt.OptionalHeader.AddressOfEntryPoint;
    if(VirtualQueryEx(process,reinterpret_cast<void*>(target),&page,sizeof(page))!=sizeof(page)||page.State!=MEM_COMMIT||page.Protect&PAGE_GUARD||
       (page.Type!=MEM_PRIVATE&&page.Type!=MEM_MAPPED)||reinterpret_cast<uintptr_t>(page.AllocationBase)==base)return false;
    const auto p=page.Protect&0xff;return p==PAGE_EXECUTE||p==PAGE_EXECUTE_READ||p==PAGE_EXECUTE_READWRITE||p==PAGE_EXECUTE_WRITECOPY;
}
// Discovery priority only. A private image page can result from normal loader
// relocation or instrumentation; it is never a finding without disk comparison.
inline size_t PrivateExecutableImagePages(HANDLE process,uintptr_t base){
    auto read=[&](uintptr_t at,void* out,size_t size){SIZE_T got{};return at&&ReadProcessMemory(process,reinterpret_cast<void*>(at),out,size,&got)&&got==size;};
    IMAGE_DOS_HEADER dos{};IMAGE_NT_HEADERS64 nt{};
    if(!read(base,&dos,sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<64||dos.e_lfanew>4096||base>UINTPTR_MAX-size_t(dos.e_lfanew)-sizeof(nt)||
       !read(base+dos.e_lfanew,&nt,sizeof(nt))||nt.Signature!=IMAGE_NT_SIGNATURE||nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||
       !nt.FileHeader.NumberOfSections||nt.FileHeader.NumberOfSections>32||nt.FileHeader.SizeOfOptionalHeader!=sizeof(IMAGE_OPTIONAL_HEADER64)||nt.OptionalHeader.SizeOfImage>512*1024*1024)return 0;
    std::vector<IMAGE_SECTION_HEADER> sections(nt.FileHeader.NumberOfSections);
    const auto table=base+dos.e_lfanew+24+nt.FileHeader.SizeOfOptionalHeader;
    if(table>UINTPTR_MAX-sections.size()*sizeof(sections[0])||!read(table,sections.data(),sections.size()*sizeof(sections[0])))return 0;
    std::vector<PSAPI_WORKING_SET_EX_INFORMATION> pages;
    for(const auto& section:sections){
        if(!(section.Characteristics&IMAGE_SCN_MEM_EXECUTE)||(section.Characteristics&IMAGE_SCN_MEM_WRITE))continue;
        const size_t span=(std::min)(section.Misc.VirtualSize,section.SizeOfRawData);
        if(!span||section.VirtualAddress>=nt.OptionalHeader.SizeOfImage||span>nt.OptionalHeader.SizeOfImage-section.VirtualAddress)continue;
        for(auto page:ImageSamplePages((span+4095)/4096,16)){
            if(pages.size()>=32)break;const size_t rva=section.VirtualAddress+page*4096;if(base>UINTPTR_MAX-rva)continue;
            MEMORY_BASIC_INFORMATION mbi{};const auto address=base+rva;
            if(VirtualQueryEx(process,reinterpret_cast<void*>(address),&mbi,sizeof(mbi))!=sizeof(mbi)||mbi.State!=MEM_COMMIT||mbi.Type!=MEM_IMAGE||
               reinterpret_cast<uintptr_t>(mbi.AllocationBase)!=base||mbi.Protect&(PAGE_GUARD|PAGE_NOACCESS)||!(mbi.Protect&(PAGE_EXECUTE_READ|PAGE_EXECUTE_WRITECOPY)))continue;
            PSAPI_WORKING_SET_EX_INFORMATION item{};item.VirtualAddress=reinterpret_cast<void*>(address);pages.push_back(item);
        }
    }
    if(pages.empty()||!QueryWorkingSetEx(process,pages.data(),DWORD(pages.size()*sizeof(pages[0]))))return 0;
    size_t privatePages=0;for(const auto& page:pages)if(page.VirtualAttributes.Valid&&!page.VirtualAttributes.Shared)++privatePages;
    return privatePages;
}
}
