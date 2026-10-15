#include "scanner/MappingChecks.hpp"
#include <cstring>
#include <iostream>
#include <stdexcept>
int main(){try{
    using namespace scanner;unsigned checks=0,missed=0;auto expect=[&](bool ok,const char* label){++checks;if(!ok)throw std::runtime_error(label);};
    struct Buffer{BYTE* p{};~Buffer(){if(p)VirtualFree(p,0,MEM_RELEASE);}}memory{static_cast<BYTE*>(VirtualAlloc(nullptr,65536,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE))};
    expect(memory.p!=nullptr,"owned inert image allocation");const auto base=reinterpret_cast<uintptr_t>(memory.p);DWORD old{};
    auto setup=[&](unsigned sections,size_t ntAt,size_t codeAt){
        VirtualProtect(memory.p,65536,PAGE_READWRITE,&old);memset(memory.p,0,65536);
        auto dos=reinterpret_cast<IMAGE_DOS_HEADER*>(memory.p);dos->e_magic=IMAGE_DOS_SIGNATURE;dos->e_lfanew=static_cast<LONG>(ntAt);
        auto nt=reinterpret_cast<IMAGE_NT_HEADERS64*>(memory.p+ntAt);nt->Signature=IMAGE_NT_SIGNATURE;nt->FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;nt->FileHeader.NumberOfSections=static_cast<WORD>(sections);nt->FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);
        nt->OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;nt->OptionalHeader.SizeOfHeaders=static_cast<DWORD>(codeAt);nt->OptionalHeader.SizeOfImage=static_cast<DWORD>(codeAt+sections*4096);
        auto table=reinterpret_cast<IMAGE_SECTION_HEADER*>(memory.p+ntAt+sizeof(*nt));
        for(unsigned i=0;i<sections;++i){memcpy(table[i].Name,i?".data":".text",5);table[i].VirtualAddress=static_cast<DWORD>(codeAt+i*4096);table[i].Misc.VirtualSize=4096;table[i].Characteristics=IMAGE_SCN_MEM_READ|(i?0:IMAGE_SCN_MEM_EXECUTE);}
        expect(VirtualProtect(memory.p+codeAt,4096,PAGE_EXECUTE_READ,&old)!=FALSE,"inert code extent protection");return table;
    };
    auto review=[&](const char* label){MappedImageEvidence found;const auto detected=InspectMappedImage(GetCurrentProcess(),base,found);std::cout<<"FILELESS LAYOUT "<<label<<" | reviewed="<<detected<<'\n';if(!detected)++missed;else expect(found.base==base&&found.allocation==base,"owned image location retained");};
    setup(1,128,4096);review("single combined code/read section");
    setup(3,8192,12288);review("NT headers beyond the first page");
    auto table=setup(3,128,4096);memset(memory.p,0,64);for(unsigned i=0;i<3;++i)memset(table[i].Name,0x7f+i,8);review("erased prefix with renamed sections");
    setup(3,128,4096);expect(VirtualProtect(memory.p+4096,4096,PAGE_EXECUTE,&old)!=FALSE,"execute-only fixture protection");review("execute-only code section");
    expect(missed==0,"four coherent fileless image layouts must be reviewed");
    setup(3,128,4096);expect(VirtualProtect(memory.p+4096,4096,PAGE_READWRITE,&old)!=FALSE,"data-only negative control");MappedImageEvidence ignored;
    expect(!InspectMappedImage(GetCurrentProcess(),base,ignored),"data-only PE file copy not executable evidence");
    memset(memory.p,0,65536);expect(!InspectMappedImage(GetCurrentProcess(),base,ignored),"ordinary zero data not a native image");
    std::cout<<"PASS "<<checks<<" fileless layout checks; no instructions executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
