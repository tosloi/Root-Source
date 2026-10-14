#include "scanner/ImageCodeEvidence.hpp"
#include <iostream>
#include <stdexcept>
#include <functional>
using namespace scanner;
int main(){
 unsigned checks=0;auto expect=[&](bool ok,const char* message){++checks;if(!ok)throw std::runtime_error(message);};
 std::vector<unsigned char> disk(16384);
 IMAGE_DOS_HEADER dos{};dos.e_magic=IMAGE_DOS_SIGNATURE;dos.e_lfanew=128;memcpy(disk.data(),&dos,sizeof(dos));
 IMAGE_NT_HEADERS64 nt{};nt.Signature=IMAGE_NT_SIGNATURE;nt.FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;
 nt.FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);nt.FileHeader.NumberOfSections=2;
 nt.OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;nt.OptionalHeader.ImageBase=0x180000000;
 nt.OptionalHeader.SizeOfImage=16384;nt.OptionalHeader.NumberOfRvaAndSizes=16;
 nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]={12288,12};
 memcpy(disk.data()+128,&nt,sizeof(nt));
 IMAGE_SECTION_HEADER code{};code.VirtualAddress=4096;code.PointerToRawData=4096;code.SizeOfRawData=code.Misc.VirtualSize=8192;code.Characteristics=IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_EXECUTE;
 IMAGE_SECTION_HEADER reloc{};reloc.VirtualAddress=reloc.PointerToRawData=12288;reloc.SizeOfRawData=reloc.Misc.VirtualSize=4096;reloc.Characteristics=IMAGE_SCN_MEM_READ;
 memcpy(disk.data()+128+sizeof(nt),&code,sizeof(code));memcpy(disk.data()+128+sizeof(nt)+sizeof(code),&reloc,sizeof(reloc));
 IMAGE_BASE_RELOCATION block{4096,12};memcpy(disk.data()+12288,&block,sizeof(block));WORD entry=0xa100;memcpy(disk.data()+12296,&entry,2);
 uint64_t pointer=nt.OptionalHeader.ImageBase+100;memcpy(disk.data()+4352,&pointer,8);
 auto plan=PlanImageCode(disk,nt.OptionalHeader.ImageBase+65536);uint64_t normalized{};ReadImageValue(plan.expected,4352,normalized);
 expect(plan.error.empty()&&plan.ranges.size()==1,"valid code plan");expect(normalized==pointer+65536,"DIR64 ASLR normalized");
 auto actual=plan.expected;
 expect(ImageCodeDifferences(plan.expected,actual)==0,"ASLR alone no code change");
 std::fill(actual.begin()+8192,actual.begin()+10240,0xcc);
 auto expectedChunk=std::span(plan.expected).subspan(8192,4096);auto actualChunk=std::span(actual).subspan(8192,4096);
 expect(SubstantialImageCodeChange(ImageCodeDifferences(expectedChunk,actualChunk),4096),"change beyond first code page found");
 expect(!SubstantialImageCodeChange(5,4096),"small hook not substantial replacement");
 expect(ImageCodeDifferences(std::vector<unsigned char>{1,2,3},std::vector<unsigned char>{1,9,3})==1,"single-byte changes retained for review");
 expect(ImageSamplePages(0,256).empty(),"empty sample");
 expect(ImageSamplePages(3,256)==std::vector<size_t>({0,1,2}),"small image fully sampled");
 const auto samples=ImageSamplePages(2048,256);
 expect(samples.size()==256&&samples.front()==0&&samples.back()==2047,"large image sample includes tail within budget");
 expect(std::adjacent_find(samples.begin(),samples.end(),std::greater_equal<size_t>())==samples.end(),"sample pages unique and increasing");
 expect(ImageSamplePages(10,0).empty()&&ImageSamplePages(10,1)==std::vector<size_t>{0},"zero and singleton budgets");
 expect(!SubstantialImageCodeChange(64,128),"tiny read not sufficient");
 auto broken=disk;broken.resize(300);expect(!PlanImageCode(broken,0).error.empty(),"truncated PE rejected");
 broken=disk;DWORD huge=0xffffffff;memcpy(broken.data()+12292,&huge,4);expect(!PlanImageCode(broken,nt.OptionalHeader.ImageBase).error.empty(),"relocation block overflow rejected");
 broken=disk;WORD unsupported=0x3100;memcpy(broken.data()+12296,&unsupported,2);expect(!PlanImageCode(broken,nt.OptionalHeader.ImageBase).error.empty(),"unsupported relocation rejected");
 broken=disk;auto changed=nt;changed.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]={0,0};memcpy(broken.data()+128,&changed,sizeof(changed));
 expect(!PlanImageCode(broken,nt.OptionalHeader.ImageBase+1).error.empty(),"missing ASLR metadata rejected");
 changed=nt;changed.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT]={8192,8};memcpy(broken.data()+128,&changed,sizeof(changed));
 auto slots=PlanImageCode(broken,nt.OptionalHeader.ImageBase);
 expect(ImageChunkHasLoaderSlots(slots,8192,4096),"IAT slots excluded");expect(!ImageChunkHasLoaderSlots(slots,4096,4096),"adjacent code not excluded");
 broken=disk;auto writable=code;writable.Characteristics|=IMAGE_SCN_MEM_WRITE;
 memcpy(broken.data()+128+sizeof(nt),&writable,sizeof(writable));
 const auto writablePlan=PlanImageCode(broken,nt.OptionalHeader.ImageBase);
 expect(writablePlan.ranges.empty()&&writablePlan.writableCodeSections==1,"writable code explicitly counted as uncovered");
 broken=disk;auto oversized=code;oversized.SizeOfRawData=0xffffffff;
 memcpy(broken.data()+128+sizeof(nt),&oversized,sizeof(oversized));expect(!PlanImageCode(broken,nt.OptionalHeader.ImageBase).error.empty(),"raw extent overflow rejected");
 broken=disk;changed=nt;changed.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG]={12800,sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64)};
 memcpy(broken.data()+128,&changed,sizeof(changed));IMAGE_LOAD_CONFIG_DIRECTORY64 cfg{};cfg.Size=sizeof(cfg);cfg.DynamicValueRelocTable=123;
 memcpy(broken.data()+12800,&cfg,sizeof(cfg));expect(!PlanImageCode(broken,nt.OptionalHeader.ImageBase).error.empty(),"dynamic relocation baseline explicitly unsupported");
 std::cout<<"PASS "<<checks<<" image code tests; inert byte fixtures only\n";
}
