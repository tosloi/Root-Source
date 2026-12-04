#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <vector>
namespace scanner {
struct DllExport {std::string name;uint32_t rva{};bool forwarded{};};
struct DllExports {bool valid{};std::vector<DllExport> named;};
// The entire requested directory must be present. Offsets are checked against
// this actual buffer, never a larger advertised directory size. Unsupported
// layouts are unavailable, not evidence that the target has no exports.
inline DllExports ParseDllExportBlock(std::string_view b,uint32_t directoryRva,uint32_t imageSize){
 DllExports result;auto invalid=[](){return DllExports{};};
 if(!directoryRva||b.size()<sizeof(IMAGE_EXPORT_DIRECTORY)||b.size()>512*1024||directoryRva>=imageSize||b.size()>imageSize-directoryRva)return result;
 IMAGE_EXPORT_DIRECTORY dir{};std::memcpy(&dir,b.data(),sizeof(dir));
 if(dir.NumberOfNames>8192||dir.NumberOfFunctions>65536)return result;
 auto span=[&](uint32_t rva,size_t size,size_t& offset){if(rva<directoryRva)return false;offset=size_t(rva)-directoryRva;return offset<=b.size()&&size<=b.size()-offset;};
 if(!dir.NumberOfNames){result.valid=true;return result;}
 size_t names{},ordinals{},functions{};
 if(!span(dir.AddressOfNames,size_t(dir.NumberOfNames)*4,names)||!span(dir.AddressOfNameOrdinals,size_t(dir.NumberOfNames)*2,ordinals)||!span(dir.AddressOfFunctions,size_t(dir.NumberOfFunctions)*4,functions))return result;
 // Valid C++ mangled JVM exports can exceed 512 bytes. Bound each name
 // independently while retaining the aggregate text/directory allowances.
 size_t textBudget=256*1024;
 auto text=[&](uint32_t rva,std::string& out){size_t at{};if(!span(rva,1,at))return false;auto end=b.find('\0',at);if(end==b.npos||end==at||end-at>4096||end-at>textBudget)return false;textBudget-=end-at;out.assign(b.substr(at,end-at));return true;};
 for(size_t i=0;i<dir.NumberOfNames;++i){uint32_t nameRva{},functionRva{};uint16_t ordinal{};
  std::memcpy(&nameRva,b.data()+names+i*4,4);std::memcpy(&ordinal,b.data()+ordinals+i*2,2);
  if(ordinal>=dir.NumberOfFunctions)return invalid();
  std::memcpy(&functionRva,b.data()+functions+size_t(ordinal)*4,4);
  if(!functionRva||functionRva>=imageSize)return invalid();
  DllExport entry;entry.rva=functionRva;if(!text(nameRva,entry.name))return invalid();
  entry.forwarded=functionRva>=directoryRva&&size_t(functionRva)-directoryRva<b.size();
  if(entry.forwarded){std::string target;if(!text(functionRva,target)||target.find('.')==target.npos)return invalid();}
  result.named.push_back(std::move(entry));
 }
 result.valid=true;return result;
}
inline DllExports ReadDllExports(HANDLE process,uintptr_t base){
 DllExports unavailable;std::array<unsigned char,4096> header{},again{};SIZE_T got{};
 if(!base||!ReadProcessMemory(process,reinterpret_cast<void*>(base),header.data(),header.size(),&got)||got!=header.size())return unavailable;
 IMAGE_DOS_HEADER dos{};std::memcpy(&dos,header.data(),sizeof(dos));
 if(dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<64||size_t(dos.e_lfanew)>header.size()-24)return unavailable;
 const size_t nt=dos.e_lfanew;DWORD signature{};IMAGE_FILE_HEADER file{};WORD magic{};
 std::memcpy(&signature,header.data()+nt,4);std::memcpy(&file,header.data()+nt+4,sizeof(file));const size_t optional=nt+24;
 if(signature!=IMAGE_NT_SIGNATURE||file.SizeOfOptionalHeader<2||file.SizeOfOptionalHeader>header.size()-optional)return unavailable;
 std::memcpy(&magic,header.data()+optional,2);uint32_t imageSize{},count{};IMAGE_DATA_DIRECTORY directory{};
 if(magic==IMAGE_NT_OPTIONAL_HDR64_MAGIC){IMAGE_OPTIONAL_HEADER64 value{};if(file.SizeOfOptionalHeader<sizeof(value))return unavailable;std::memcpy(&value,header.data()+optional,sizeof(value));imageSize=value.SizeOfImage;count=value.NumberOfRvaAndSizes;directory=value.DataDirectory[0];}
 else if(magic==IMAGE_NT_OPTIONAL_HDR32_MAGIC){IMAGE_OPTIONAL_HEADER32 value{};if(file.SizeOfOptionalHeader<sizeof(value))return unavailable;std::memcpy(&value,header.data()+optional,sizeof(value));imageSize=value.SizeOfImage;count=value.NumberOfRvaAndSizes;directory=value.DataDirectory[0];}
 else return unavailable;
 if(!imageSize||imageSize>(std::numeric_limits<uintptr_t>::max)()-base)return unavailable;
 if(!count||(!directory.VirtualAddress&&!directory.Size)){DllExports empty;empty.valid=true;return empty;}
 if(directory.Size<sizeof(IMAGE_EXPORT_DIRECTORY)||directory.Size>512*1024||directory.VirtualAddress>=imageSize||directory.Size>imageSize-directory.VirtualAddress)return unavailable;
 std::string data(directory.Size,'\0'),repeated(directory.Size,'\0');const auto address=reinterpret_cast<void*>(base+directory.VirtualAddress);
 if(!ReadProcessMemory(process,address,data.data(),data.size(),&got)||got!=data.size()||!ReadProcessMemory(process,address,repeated.data(),repeated.size(),&got)||got!=repeated.size()||data!=repeated)return unavailable;
 if(!ReadProcessMemory(process,reinterpret_cast<void*>(base),again.data(),again.size(),&got)||got!=again.size()||header!=again)return unavailable;
 return ParseDllExportBlock(data,directory.VirtualAddress,imageSize);
}
}
