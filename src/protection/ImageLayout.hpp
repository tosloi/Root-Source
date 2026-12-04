#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <algorithm>
#include <cstring>
#include <span>
#include <vector>
#include <cstdint>
namespace protection {
using Bytes=std::span<const unsigned char>;
struct Range {uint32_t rva{},size{};};
struct ProtectedRange {uint32_t rva{},size{};bool executable{};};
struct ImageLayout {
 bool valid{};uint64_t preferred{};uint32_t imageSize{},headersSize{};
 std::vector<unsigned char> mapped;std::vector<ProtectedRange> regions;std::vector<Range> mutableSlots;
 IMAGE_DATA_DIRECTORY imports{},iat{};
};
template<class T> bool Read(Bytes b,size_t off,T& value){if(off>b.size()||sizeof(T)>b.size()-off)return false;std::memcpy(&value,b.data()+off,sizeof(T));return true;}
inline bool Contains(size_t size,uint64_t off,uint64_t length){return off<=size&&length<=size-off;}
inline ImageLayout BuildLayout(Bytes file,uintptr_t loadedBase){
 ImageLayout out;IMAGE_DOS_HEADER dos{};IMAGE_NT_HEADERS64 nt{};
 if(!Read(file,0,dos)||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<sizeof(dos)||!Read(file,size_t(dos.e_lfanew),nt)||nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.FileHeader.SizeOfOptionalHeader!=sizeof(IMAGE_OPTIONAL_HEADER64)||!nt.FileHeader.NumberOfSections||nt.FileHeader.NumberOfSections>96)return out;
 const auto& h=nt.OptionalHeader;
 if(h.NumberOfRvaAndSizes!=IMAGE_NUMBEROF_DIRECTORY_ENTRIES||h.SizeOfImage<4096||h.SizeOfImage>128*1024*1024||h.SizeOfHeaders<sizeof(dos)||!Contains(file.size(),0,h.SizeOfHeaders)||h.SizeOfHeaders>h.SizeOfImage)return out;
 out.preferred=h.ImageBase;out.imageSize=h.SizeOfImage;out.headersSize=h.SizeOfHeaders;out.mapped.resize(h.SizeOfImage);std::memcpy(out.mapped.data(),file.data(),h.SizeOfHeaders);
 const size_t sections=size_t(dos.e_lfanew)+sizeof(nt);
 if(!Contains(h.SizeOfHeaders,sections,uint64_t(nt.FileHeader.NumberOfSections)*sizeof(IMAGE_SECTION_HEADER)))return {};
 std::vector<Range> occupied;size_t executable=0;
 out.regions.push_back({0,h.SizeOfHeaders,false});
 for(size_t i=0;i<nt.FileHeader.NumberOfSections;++i){IMAGE_SECTION_HEADER sec{};if(!Read(file,sections+i*sizeof(sec),sec))return {};
  const auto size=std::max(sec.Misc.VirtualSize,sec.SizeOfRawData);if(!size)continue;
  if(sec.VirtualAddress<h.SizeOfHeaders||!Contains(h.SizeOfImage,sec.VirtualAddress,size)||!Contains(file.size(),sec.PointerToRawData,sec.SizeOfRawData))return {};
  for(const auto& r:occupied)if(uint64_t(sec.VirtualAddress)<uint64_t(r.rva)+r.size&&uint64_t(r.rva)<uint64_t(sec.VirtualAddress)+size)return {};
  occupied.push_back({sec.VirtualAddress,size});if(sec.SizeOfRawData)std::memcpy(out.mapped.data()+sec.VirtualAddress,file.data()+sec.PointerToRawData,sec.SizeOfRawData);
  const bool x=(sec.Characteristics&IMAGE_SCN_MEM_EXECUTE)!=0,w=(sec.Characteristics&IMAGE_SCN_MEM_WRITE)!=0;
  if(x&&w)return {};if(x)++executable;
  if(!w&&!(sec.Characteristics&IMAGE_SCN_MEM_DISCARDABLE))out.regions.push_back({sec.VirtualAddress,sec.Misc.VirtualSize?sec.Misc.VirtualSize:sec.SizeOfRawData,x});
 }
 if(!executable)return {};
 auto validDirectory=[&](size_t index){const auto d=h.DataDirectory[index];return !d.Size||Contains(h.SizeOfImage,d.VirtualAddress,d.Size);};
 for(size_t i=0;i<IMAGE_NUMBEROF_DIRECTORY_ENTRIES;++i)if(i!=IMAGE_DIRECTORY_ENTRY_SECURITY&&!validDirectory(i))return {};
 // Delay imports need a separate binding model. Do not silently exclude them.
 if(h.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size)return {};
 const auto reloc=h.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];const uint64_t delta=uint64_t(loadedBase)-h.ImageBase;
 if(delta&&!reloc.Size)return {};
 for(size_t pos=reloc.VirtualAddress;reloc.Size&&pos<uint64_t(reloc.VirtualAddress)+reloc.Size;){IMAGE_BASE_RELOCATION block{};
  if(!Read(Bytes(out.mapped),pos,block)||block.SizeOfBlock<sizeof(block)||(block.SizeOfBlock-sizeof(block))%2||!Contains(uint64_t(reloc.VirtualAddress)+reloc.Size,pos,block.SizeOfBlock))return {};
  for(size_t p=pos+sizeof(block);p<pos+block.SizeOfBlock;p+=2){WORD entry{};Read(Bytes(out.mapped),p,entry);auto type=entry>>12;uint64_t target=uint64_t(block.VirtualAddress)+(entry&4095);
   if(!type)continue;if(type!=IMAGE_REL_BASED_DIR64||!Contains(out.mapped.size(),target,8))return {};uint64_t value{};std::memcpy(&value,out.mapped.data()+target,8);value+=delta;std::memcpy(out.mapped.data()+target,&value,8);
  }pos+=block.SizeOfBlock;
 }
 // The Windows loader records the actual ASLR base in the mapped PE header.
 const uint64_t actualBase=loadedBase;
 std::memcpy(out.mapped.data()+size_t(dos.e_lfanew)+offsetof(IMAGE_NT_HEADERS64,OptionalHeader)+offsetof(IMAGE_OPTIONAL_HEADER64,ImageBase),&actualBase,8);
 out.imports=h.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];out.iat=h.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
 if(out.iat.Size)out.mutableSlots.push_back({out.iat.VirtualAddress,out.iat.Size});
 // The loader legitimately initializes these *specific* CFG/XFG pointer slots.
 // Their contents are pinned separately, not excluded from all verification.
 const auto config=h.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
 if(config.Size){DWORD size{};if(!Read(Bytes(out.mapped),config.VirtualAddress,size)||size>config.Size)return {};
  for(const size_t offset:{offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,GuardCFCheckFunctionPointer),offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,GuardCFDispatchFunctionPointer),offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,GuardRFFailureRoutineFunctionPointer),offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,GuardRFVerifyStackPointerFunctionPointer),offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,GuardXFGCheckFunctionPointer),offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,GuardXFGDispatchFunctionPointer),offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,GuardXFGTableDispatchFunctionPointer)}){
   if(offset+8>size)continue;uint64_t va{};if(!Read(Bytes(out.mapped),config.VirtualAddress+offset,va))return {};if(!va)continue;
   if(va<uint64_t(loadedBase)||!Contains(out.mapped.size(),va-uint64_t(loadedBase),8))return {};out.mutableSlots.push_back({uint32_t(va-uint64_t(loadedBase)),8});
  }
 }
 out.valid=true;return out;
}
inline bool MatchRange(const ImageLayout& layout,const ProtectedRange& region,Bytes actual){
 if(actual.size()!=region.size||!Contains(layout.mapped.size(),region.rva,region.size))return false;
 const uint64_t end=uint64_t(region.rva)+region.size;uint64_t cursor=region.rva;
 std::vector<std::pair<uint64_t,uint64_t>> skipped;
 for(const auto& range:layout.mutableSlots){const auto first=std::max(uint64_t(region.rva),uint64_t(range.rva)),last=std::min(end,uint64_t(range.rva)+range.size);if(first<last)skipped.emplace_back(first,last);}
 std::sort(skipped.begin(),skipped.end());
 for(const auto& [first,last]:skipped){if(first>cursor&&std::memcmp(actual.data()+size_t(cursor-region.rva),layout.mapped.data()+size_t(cursor),size_t(first-cursor)))return false;cursor=std::max(cursor,last);}
 if(cursor<end&&std::memcmp(actual.data()+size_t(cursor-region.rva),layout.mapped.data()+size_t(cursor),size_t(end-cursor)))return false;
 return true;
}
}
