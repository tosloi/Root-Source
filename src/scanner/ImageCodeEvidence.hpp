#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <algorithm>
#include <cstring>
#include <span>
#include <string>
#include <vector>
namespace scanner {
struct ImageCodeRange { uint32_t rva{},raw{},size{}; };
// Spread the bounded sample over the entire code extent, including both ends.
// A prefix-only read permanently excludes the tail of large modules.
inline std::vector<size_t> ImageSamplePages(size_t pages,size_t limit) {
    std::vector<size_t> result;
    const size_t count=(std::min)(pages,limit);
    for(size_t i=0;i<count;++i)
        result.push_back(count==1?0:i*(pages-1)/(count-1));
    return result;
}
struct ImageCodePlan {
    IMAGE_NT_HEADERS64 nt{}; uint32_t ntOffset{};
    size_t writableCodeSections{};
    std::vector<ImageCodeRange> ranges;
    std::vector<unsigned char> expected;
    std::string error;
};
template<class T> inline bool ReadImageValue(std::span<const unsigned char> bytes,size_t at,T& value) {
    if(at>bytes.size()||sizeof(T)>bytes.size()-at)return false;
    memcpy(&value,bytes.data()+at,sizeof(T));return true;
}
inline ImageCodePlan PlanImageCode(std::vector<unsigned char> bytes,uint64_t actualBase) {
    ImageCodePlan p;
    auto fail=[&](const char* message){p.error=message;p.ranges.clear();return p;};
    IMAGE_DOS_HEADER dos{};
    if(!ReadImageValue(bytes,0,dos)||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<0||
       !ReadImageValue(bytes,size_t(dos.e_lfanew),p.nt))return fail("Unreadable PE headers");
    const auto& nt=p.nt;const auto& opt=nt.OptionalHeader;
    if(nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||
       opt.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.FileHeader.SizeOfOptionalHeader!=sizeof(opt)||
       !nt.FileHeader.NumberOfSections||nt.FileHeader.NumberOfSections>96||!opt.SizeOfImage||
       opt.NumberOfRvaAndSizes>IMAGE_NUMBEROF_DIRECTORY_ENTRIES)return fail("Unsupported PE layout");
    p.ntOffset=dos.e_lfanew;
    std::vector<IMAGE_SECTION_HEADER> sections(nt.FileHeader.NumberOfSections);
    uint64_t previousEnd=0;
    for(size_t i=0;i<sections.size();++i){
        auto& s=sections[i];
        if(!ReadImageValue(bytes,size_t(dos.e_lfanew)+sizeof(nt)+i*sizeof(s),s)||
           uint64_t(s.PointerToRawData)+s.SizeOfRawData>bytes.size()||
           s.VirtualAddress<previousEnd||uint64_t(s.VirtualAddress)+s.Misc.VirtualSize>opt.SizeOfImage)
            return fail("Invalid section extent");
        previousEnd=uint64_t(s.VirtualAddress)+s.Misc.VirtualSize;
        if((s.Characteristics&IMAGE_SCN_MEM_EXECUTE)&&!(s.Characteristics&IMAGE_SCN_MEM_WRITE))
            p.ranges.push_back({s.VirtualAddress,s.PointerToRawData,(std::min)(s.Misc.VirtualSize,s.SizeOfRawData)});
        if((s.Characteristics&IMAGE_SCN_MEM_EXECUTE)&&(s.Characteristics&IMAGE_SCN_MEM_WRITE))++p.writableCodeSections;
    }
    auto raw=[&](uint32_t rva,size_t size,size_t& offset){
        for(const auto& s:sections)if(rva>=s.VirtualAddress&&uint64_t(rva-s.VirtualAddress)+size<=s.SizeOfRawData){
            offset=size_t(s.PointerToRawData)+(rva-s.VirtualAddress);return true;
        }
        return false;
    };
    auto directory=[&](size_t i){return i<opt.NumberOfRvaAndSizes?opt.DataDirectory[i]:IMAGE_DATA_DIRECTORY{};};
    // Dynamic relocations / hybrid code transformations require their own normalizer.
    const auto config=directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG);
    if(config.Size){
        size_t offset{};DWORD declared{};
        if(!raw(config.VirtualAddress,config.Size,offset)||!ReadImageValue(bytes,offset,declared))return fail("Invalid load configuration");
        const size_t available=std::min<size_t>(declared,config.Size);
        IMAGE_LOAD_CONFIG_DIRECTORY64 cfg{};
        memcpy(&cfg,bytes.data()+offset,(std::min)(available,sizeof(cfg)));
        if(cfg.DynamicValueRelocTable||cfg.DynamicValueRelocTableOffset||cfg.CHPEMetadataPointer)
            return fail("Dynamic or hybrid relocations not normalized");
    }
    const auto reloc=directory(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    if(actualBase!=opt.ImageBase&&!reloc.Size)return fail("Relocated image has no relocation table");
    size_t relocRaw{};
    if(reloc.Size&&!raw(reloc.VirtualAddress,reloc.Size,relocRaw))return fail("Invalid relocation directory");
    for(size_t cursor=0;cursor<reloc.Size;){
        IMAGE_BASE_RELOCATION block{};
        if(!ReadImageValue(bytes,relocRaw+cursor,block)||block.SizeOfBlock<sizeof(block)||
           block.SizeOfBlock>reloc.Size-cursor||(block.SizeOfBlock-sizeof(block))%2)return fail("Invalid relocation block");
        for(size_t i=sizeof(block);i<block.SizeOfBlock;i+=2){
            WORD entry{};ReadImageValue(bytes,relocRaw+cursor+i,entry);const auto type=entry>>12;
            if(type==IMAGE_REL_BASED_ABSOLUTE)continue;
            if(type!=IMAGE_REL_BASED_DIR64)return fail("Unsupported relocation type");
            const uint64_t rva=uint64_t(block.VirtualAddress)+(entry&4095);size_t target{};
            if(rva>UINT32_MAX||!raw(uint32_t(rva),8,target))return fail("Invalid relocation target");
            uint64_t value{};ReadImageValue(bytes,target,value);value+=actualBase-opt.ImageBase;
            memcpy(bytes.data()+target,&value,8);
        }
        cursor+=block.SizeOfBlock;
    }
    // Import address slots are loader-owned; omit intersecting chunks at runtime.
    p.expected=std::move(bytes);return p;
}
inline bool ImageChunkHasLoaderSlots(const ImageCodePlan& p,uint32_t rva,size_t size){
    if(p.nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_IAT)return false;
    const auto iat=p.nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    return iat.Size&&uint64_t(rva)<uint64_t(iat.VirtualAddress)+iat.Size&&uint64_t(iat.VirtualAddress)<uint64_t(rva)+size;
}
inline size_t ImageCodeDifferences(std::span<const unsigned char> expected,std::span<const unsigned char> actual){
    if(expected.size()!=actual.size())return 0;
    size_t count=0;for(size_t i=0;i<actual.size();++i)count+=expected[i]!=actual[i];return count;
}
inline bool SubstantialImageCodeChange(size_t different,size_t compared){
    return compared>=256&&different>=64&&different>compared/4;
}
}
