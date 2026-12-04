#include "scanner/NativeImportMetadata.hpp"
#include <limits>
namespace scanner::detail {
__declspec(noinline) AsciiMetadata CollectImageAscii(HANDLE process,uintptr_t base,size_t extent,uint32_t rva,size_t capacity,
 unsigned char minimum,unsigned char maximum,std::chrono::steady_clock::time_point deadline,const std::atomic<bool>& cancel) {
 AsciiMetadata result;
 for(size_t index=0;index<capacity&&!cancel.load()&&std::chrono::steady_clock::now()<deadline;++index){
  if(!base||extent>UINTPTR_MAX-base||index>UINT64_MAX-rva)return result;
  const auto offset=uint64_t(rva)+index;if(offset>=extent)return result;
  unsigned char value{};SIZE_T got{};
  if(!ReadProcessMemory(process,reinterpret_cast<const void*>(base+size_t(offset)),&value,1,&got)||got!=1)return result;
  if(!value){result.terminated=true;return result;}
  if(value<minimum||value>maximum)return result;
  result.value.push_back(char(value));
 }
 return result;
}
__declspec(noinline) ImportThunkMetadata CollectImportThunkMetadata(HANDLE process,uintptr_t base,size_t extent,
 uint32_t identifierRva,uint32_t destinationRva,size_t capacity,
 std::chrono::steady_clock::time_point deadline,const std::atomic<bool>& cancel) {
 static_assert(sizeof(uintptr_t)==8);
 ImportThunkMetadata result;
 auto read=[&](uint64_t offset,void* out,size_t count){
  if(!base||extent>UINTPTR_MAX-base||offset>extent||count>extent-size_t(offset))return false;
  SIZE_T got{};return ReadProcessMemory(process,reinterpret_cast<const void*>(base+size_t(offset)),out,count,&got)&&got==count;
 };
 for(size_t index=0;index<capacity&&!cancel.load()&&std::chrono::steady_clock::now()<deadline;++index){
  if(index>(UINT64_MAX-identifierRva)/8||index>(UINT64_MAX-destinationRva)/8){result.readFailed=true;break;}
  const uint64_t first=uint64_t(identifierRva)+index*8,second=uint64_t(destinationRva)+index*8;
  uintptr_t identifier{},destination{};
  if(!read(first,&identifier,8)||!read(second,&destination,8)){result.readFailed=true;break;}
  if(!identifier){result.terminated=true;break;}
  if(!(identifier&IMAGE_ORDINAL_FLAG64)){
   WORD hint{};unsigned char initial{};
   if(!read(identifier,&hint,2)||!read(identifier+2,&initial,1)||initial<33||initial>126){++result.invalidIdentifiers;continue;}
  }
  ++result.validIdentifiers;
  if(!destination||(destination>=base&&destination-base<extent))continue;
  ImportThunkRow row{identifier,destination,base+size_t(second),index};
  row.pageAvailable=VirtualQueryEx(process,reinterpret_cast<const void*>(destination),&row.page,sizeof(row.page))==sizeof(row.page);
  result.outsideOwner.push_back(row);
 }
 return result;
}
}
