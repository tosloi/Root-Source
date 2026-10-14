#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <array>
#include <chrono>
#include <charconv>
#include <set>
#include <string>
#include <cstdint>
#include <string_view>
#include <vector>
namespace scanner {
// Read a named or ordinal export in the target. Forwarder strings are data,
// never executable addresses. No local-process address is substituted.
inline uintptr_t RemoteNamedExport(HANDLE process,uintptr_t base,size_t extent,std::string_view name,std::string* forwarder=nullptr){
    if(forwarder)forwarder->clear();
    if(!base||extent<sizeof(IMAGE_DOS_HEADER)||extent>UINTPTR_MAX-base||name.empty()||name.size()>255)return 0;
    auto read=[&](size_t rva,void* dst,size_t count){
        SIZE_T got{};return rva<=extent&&count<=extent-rva&&
            ReadProcessMemory(process,reinterpret_cast<void*>(base+rva),dst,count,&got)&&got==count;
    };
    IMAGE_DOS_HEADER dos{};IMAGE_NT_HEADERS64 nt{};
    if(!read(0,&dos,sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<0||!read(dos.e_lfanew,&nt,sizeof(nt))||
       nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||
       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.FileHeader.SizeOfOptionalHeader!=sizeof(IMAGE_OPTIONAL_HEADER64)||
       !nt.OptionalHeader.SizeOfImage||nt.OptionalHeader.SizeOfImage>extent||nt.OptionalHeader.NumberOfRvaAndSizes>16||
       nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_EXPORT)return 0;
    const auto dir=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY exports{};
    if(dir.Size<sizeof(exports)||dir.VirtualAddress>extent||dir.Size>extent-dir.VirtualAddress||
       !read(dir.VirtualAddress,&exports,sizeof(exports))||exports.NumberOfNames>65536||
       !exports.NumberOfFunctions||exports.NumberOfFunctions>65536)return 0;
    std::vector<DWORD> names(exports.NumberOfNames),functions(exports.NumberOfFunctions);
    std::vector<WORD> ordinals(exports.NumberOfNames);
    if((!names.empty()&&!read(exports.AddressOfNames,names.data(),names.size()*sizeof(DWORD)))||
       !read(exports.AddressOfFunctions,functions.data(),functions.size()*sizeof(DWORD))||
       (!ordinals.empty()&&!read(exports.AddressOfNameOrdinals,ordinals.data(),ordinals.size()*sizeof(WORD))))return 0;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(50);
    size_t ordinalIndex=SIZE_MAX;
    if(name.front()=='#') {
        uint32_t ordinal{};const auto [end,error]=std::from_chars(name.data()+1,name.data()+name.size(),ordinal);
        if(error!=std::errc{}||end!=name.data()+name.size()||ordinal<exports.Base||uint64_t(ordinal-exports.Base)>=functions.size())return 0;
        ordinalIndex=ordinal-exports.Base;
    }
    for(size_t i=0;i<(ordinalIndex!=SIZE_MAX?size_t(1):names.size());++i){
        if(std::chrono::steady_clock::now()>=deadline)return 0;
        if(ordinalIndex==SIZE_MAX){
        std::array<char,256> text{};
        if(!read(names[i],text.data(),name.size()+1)||text[name.size()]||std::string_view(text.data(),name.size())!=name)continue;
        if(ordinals[i]>=functions.size())return 0;
        ordinalIndex=ordinals[i];
        }
        const auto rva=functions[ordinalIndex];
        if(!rva||rva>=extent)return 0;
        if(rva>=dir.VirtualAddress&&uint64_t(rva)<uint64_t(dir.VirtualAddress)+dir.Size){
            if(!forwarder)return 0;
            std::string text;
            for(size_t j=0;j<256&&uint64_t(rva)+j<uint64_t(dir.VirtualAddress)+dir.Size;++j){
                char c{};if(!read(size_t(rva)+j,&c,1))return 0;
                if(!c){*forwarder=std::move(text);return 0;}
                if(static_cast<unsigned char>(c)<33||static_cast<unsigned char>(c)>126)return 0;
                text+=c;
            }
            return 0;
        }
        MEMORY_BASIC_INFORMATION m{};
        if(VirtualQueryEx(process,reinterpret_cast<void*>(base+rva),&m,sizeof(m))!=sizeof(m)||m.State!=MEM_COMMIT||
           (m.Protect&(PAGE_GUARD|PAGE_NOACCESS))||!(m.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY)))return 0;
        return base+rva;
    }
    return 0;
}
// Module inventory comes from the selected target, including forwarder hosts.
// API-set contracts absent from that inventory remain explicitly unavailable.
template<class Modules> uintptr_t RemoteExportChain(HANDLE process,const Modules& modules,std::string module,std::string symbol){
    std::set<std::pair<std::string,std::string>> visited;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(250);
    for(int depth=0;depth<8;++depth){
        if(std::chrono::steady_clock::now()>=deadline)return 0;
        for(char& c:module)if(c>='A'&&c<='Z')c+=32;
        if(!module.ends_with(".dll"))module+=".dll";
        if(module.find_first_of("\\/:#")!=std::string::npos||!visited.insert({module,symbol}).second)return 0;
        std::string forward;
        bool found=false;
        for(const auto& entry:modules){
            if(_stricmp(entry.name.c_str(),module.c_str())||entry.end<=entry.base)continue;
            found=true;
            const auto address=RemoteNamedExport(process,entry.base,entry.end-entry.base,symbol,&forward);
            if(address)return address;
            break;
        }
        if(!found||forward.empty())return 0;
        const auto dot=forward.rfind('.');
        if(dot==std::string::npos||!dot||dot+1==forward.size())return 0;
        module=forward.substr(0,dot);symbol=forward.substr(dot+1);
    }
    return 0;
}

}
