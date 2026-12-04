#include "protection/Integrity.hpp"
#include "protection/ImageLayout.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <random>
#include <stdexcept>
using namespace protection;
// Inert, never-executed data used solely by the owned mutation child.
const volatile unsigned char Anchor[64]={0x73,0x19,0xd2,0xa4,0x5b,0xc8,0x2f,0x91,0xe7,0x35,0xa8,0x4c,0x6f,0x21,0xb3,0xdd};
__declspec(noinline) unsigned InertFunction(){return Anchor[3];}
int Child(const std::filesystem::path& exe,const wchar_t* argument){
 std::wstring cmd=L"\""+exe.wstring()+L"\" "+argument;STARTUPINFOW info{sizeof(info)};PROCESS_INFORMATION process{};
 if(!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&info,&process))return -1;
 auto wait=WaitForSingleObject(process.hProcess,12000);DWORD code{};if(wait==WAIT_OBJECT_0)GetExitCodeProcess(process.hProcess,&code);else{TerminateProcess(process.hProcess,99);code=99;}
 CloseHandle(process.hThread);CloseHandle(process.hProcess);return int(code);
}
std::vector<unsigned char> Fixture(){
 std::vector<unsigned char> b(0x800);IMAGE_DOS_HEADER dos{};dos.e_magic=IMAGE_DOS_SIGNATURE;dos.e_lfanew=0x80;std::memcpy(b.data(),&dos,sizeof(dos));
 IMAGE_NT_HEADERS64 nt{};nt.Signature=IMAGE_NT_SIGNATURE;nt.FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;nt.FileHeader.NumberOfSections=2;nt.FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);
 auto& h=nt.OptionalHeader;h.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;h.ImageBase=0x180000000ull;h.SizeOfImage=0x4000;h.SizeOfHeaders=0x400;h.NumberOfRvaAndSizes=16;
 std::memcpy(b.data()+0x80,&nt,sizeof(nt));IMAGE_SECTION_HEADER text{};text.VirtualAddress=0x1000;text.Misc.VirtualSize=0x180;text.SizeOfRawData=0x200;text.PointerToRawData=0x400;text.Characteristics=IMAGE_SCN_MEM_READ|IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_CNT_CODE;
 IMAGE_SECTION_HEADER data=text;data.VirtualAddress=0x2000;data.Misc.VirtualSize=0x200;data.PointerToRawData=0x600;data.Characteristics=IMAGE_SCN_MEM_READ|IMAGE_SCN_CNT_INITIALIZED_DATA;
 std::memcpy(b.data()+0x80+sizeof(nt),&text,sizeof(text));std::memcpy(b.data()+0x80+sizeof(nt)+sizeof(text),&data,sizeof(data));return b;
}
int main(int argc,char** argv){
 const std::string mode=argc>1?argv[1]:"";if(!Initialize()){std::cerr<<"Integrity startup failure "<<FailureCode()<<'\n';
 wchar_t self[32768];GetModuleFileNameW(nullptr,self,32768);std::ifstream in(self,std::ios::binary);std::vector<unsigned char> raw((std::istreambuf_iterator<char>(in)),{});
 auto mapped=BuildLayout(Bytes(raw).first(raw.size()-124),reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
 for(const auto& range:mapped.regions){std::vector<unsigned char> memory(range.size);SIZE_T got{};if(!ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr))+range.rva),memory.data(),memory.size(),&got))continue;
  for(size_t i=0;i<memory.size();++i){bool skip=false;for(const auto& m:mapped.mutableSlots)if(range.rva+i>=m.rva&&range.rva+i<uint64_t(m.rva)+m.size)skip=true;if(!skip&&memory[i]!=mapped.mapped[range.rva+i]){std::cerr<<"First differing RVA "<<std::hex<<range.rva+i<<" expected "<<unsigned(mapped.mapped[range.rva+i])<<" actual "<<unsigned(memory[i])<<'\n';break;}}
 }
 Shutdown();return 2;}
 if(mode=="--probe"){bool ok=VerifyNow();Shutdown();return ok?0:2;}
 if(mode=="--iat"){
  wchar_t self[32768];GetModuleFileNameW(nullptr,self,32768);(void)GetFileAttributesW(self);
  auto image=reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));auto dos=reinterpret_cast<IMAGE_DOS_HEADER*>(image);auto nt=reinterpret_cast<IMAGE_NT_HEADERS64*>(image+dos->e_lfanew);
  auto directory=nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];uint64_t* slot=nullptr;
  for(size_t off=0;off+sizeof(IMAGE_IMPORT_DESCRIPTOR)<=directory.Size;off+=sizeof(IMAGE_IMPORT_DESCRIPTOR)){
   auto d=reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image+directory.VirtualAddress+off);if(!d->Name)break;
   auto names=reinterpret_cast<uint64_t*>(image+d->OriginalFirstThunk);for(size_t i=0;names[i];++i)if(!(names[i]&IMAGE_ORDINAL_FLAG64)&&std::strcmp(reinterpret_cast<char*>(image+names[i]+2),"GetFileAttributesW")==0)slot=reinterpret_cast<uint64_t*>(image+d->FirstThunk+i*8);
  }
  if(!slot){Shutdown();return 5;}DWORD old{},ignored{};auto original=*slot;if(!VirtualProtect(slot,8,PAGE_READWRITE,&old)){Shutdown();return 6;}
  *slot=0;VirtualProtect(slot,8,old,&ignored);const bool rejected=!VerifyNow()&&FailureCode()==5;
  VirtualProtect(slot,8,PAGE_READWRITE,&ignored);*slot=original;VirtualProtect(slot,8,old,&ignored);Shutdown();return rejected?0:7;
 }
 if(mode=="--mutate"||mode=="--background"||mode=="--writable"){
  void* address=mode!="--writable"?const_cast<unsigned char*>(Anchor):reinterpret_cast<void*>(&InertFunction);DWORD old{};
  if(!VirtualProtect(address,1,mode!="--writable"?PAGE_READWRITE:PAGE_EXECUTE_READWRITE,&old)){Shutdown();return 3;}
  if(mode!="--writable"){auto p=static_cast<volatile unsigned char*>(address);*p^=1;DWORD ignored{};VirtualProtect(address,1,old,&ignored);}
  if(mode=="--background")for(int i=0;i<120&&Healthy();++i)Sleep(50);
  const bool rejected=mode=="--background"?!Healthy():!VerifyNow()&&!Healthy();DWORD ignored{};
  if(mode!="--writable"){VirtualProtect(address,1,PAGE_READWRITE,&ignored);*static_cast<volatile unsigned char*>(address)^=1;}VirtualProtect(address,1,old,&ignored);
  const bool latched=!VerifyNow();Shutdown();return rejected&&latched?0:4;
 }
 size_t checks=0;auto expect=[&](bool ok){++checks;if(!ok){Shutdown();throw std::runtime_error("integrity check "+std::to_string(checks));}};
 expect(VerifyNow());auto file=Fixture();auto layout=BuildLayout(file,0x180000000ull);expect(layout.valid&&layout.regions.size()==3);
 for(const auto& range:layout.regions){auto bytes=std::span(layout.mapped).subspan(range.rva,range.size);expect(MatchRange(layout,range,bytes));}
 auto changed=layout.mapped;changed[0x1010]=1;expect(!MatchRange(layout,layout.regions[1],Bytes(changed).subspan(0x1000,0x180)));
 auto invalid=file;reinterpret_cast<IMAGE_NT_HEADERS64*>(invalid.data()+0x80)->OptionalHeader.SizeOfImage=0xffffffff;expect(!BuildLayout(invalid,0x180000000ull).valid);
 invalid=file;auto sec=reinterpret_cast<IMAGE_SECTION_HEADER*>(invalid.data()+0x80+sizeof(IMAGE_NT_HEADERS64));sec->Characteristics|=IMAGE_SCN_MEM_WRITE;expect(!BuildLayout(invalid,0x180000000ull).valid);
 invalid=file;reinterpret_cast<IMAGE_NT_HEADERS64*>(invalid.data()+0x80)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT]={0x2000,8};layout=BuildLayout(invalid,0x180000000ull);changed=layout.mapped;changed[0x2000]=1;expect(MatchRange(layout,layout.regions[2],Bytes(changed).subspan(0x2000,0x200)));changed[0x2010]=1;expect(!MatchRange(layout,layout.regions[2],Bytes(changed).subspan(0x2000,0x200)));
 // Legitimate ASLR fixups must compare equal at a different load base.
 invalid=file;auto nt=reinterpret_cast<IMAGE_NT_HEADERS64*>(invalid.data()+0x80);nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]={0x2000,12};
 IMAGE_BASE_RELOCATION relocation{0x1000,12};std::memcpy(invalid.data()+0x600,&relocation,sizeof(relocation));WORD entry=(IMAGE_REL_BASED_DIR64<<12)|8;std::memcpy(invalid.data()+0x608,&entry,2);uint64_t pointer=0x180001100ull;std::memcpy(invalid.data()+0x408,&pointer,8);
 layout=BuildLayout(invalid,0x180100000ull);uint64_t actual{};expect(layout.valid&&Read(Bytes(layout.mapped),0x1008,actual)&&actual==0x180101100ull);
 invalid=file;auto sections=reinterpret_cast<IMAGE_SECTION_HEADER*>(invalid.data()+0x80+sizeof(IMAGE_NT_HEADERS64));sections[1].VirtualAddress=0x1000;expect(!BuildLayout(invalid,0x180000000ull).valid);
 invalid=file;sections=reinterpret_cast<IMAGE_SECTION_HEADER*>(invalid.data()+0x80+sizeof(IMAGE_NT_HEADERS64));sections[1].PointerToRawData=0xffff0000;expect(!BuildLayout(invalid,0x180000000ull).valid);
 invalid=file;nt=reinterpret_cast<IMAGE_NT_HEADERS64*>(invalid.data()+0x80);nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]={0xffff0000,100};expect(!BuildLayout(invalid,0x180000000ull).valid);
 invalid=file;nt=reinterpret_cast<IMAGE_NT_HEADERS64*>(invalid.data()+0x80);nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]={0x2000,32};expect(!BuildLayout(invalid,0x180000000ull).valid);
 for(DWORD size:{DWORD(0),DWORD(7),DWORD(1000000)}){invalid=file;nt=reinterpret_cast<IMAGE_NT_HEADERS64*>(invalid.data()+0x80);nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]={0x2000,12};relocation.SizeOfBlock=size;std::memcpy(invalid.data()+0x600,&relocation,sizeof(relocation));expect(!BuildLayout(invalid,0x180100000ull).valid);}
 for(size_t n=0;n<file.size();n+=13)expect(!BuildLayout(Bytes(file).first(n),0x180000000ull).valid);
 std::mt19937 random(33);for(int i=0;i<3000;++i){std::vector<unsigned char> bytes(random()%4096);for(auto& ch:bytes)ch=static_cast<unsigned char>(random());expect(!BuildLayout(bytes,0x180000000ull).valid);}
 wchar_t path[32768];GetModuleFileNameW(nullptr,path,32768);expect(Child(path,L"--mutate")==0);expect(Child(path,L"--background")==0);expect(Child(path,L"--writable")==0);expect(Child(path,L"--iat")==0);
 auto directory=std::filesystem::current_path()/"build-ninja"/("integrity-fixtures-"+std::to_string(GetCurrentProcessId()));std::filesystem::create_directories(directory);
 std::ifstream input(path,std::ios::binary);std::vector<unsigned char> original((std::istreambuf_iterator<char>(input)),{});
 for(int kind=0;kind<4;++kind){auto bytes=original;if(kind==0)bytes.back()^=1;else if(kind==1)bytes.resize(bytes.size()-124);else if(kind==2)bytes.push_back(1);else bytes[0x40]^=1;
  auto owned=directory/("changed-"+std::to_string(kind)+".exe");{std::ofstream out(owned,std::ios::binary);out.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());}expect(Child(owned,L"--probe")!=0);std::filesystem::remove(owned);
 }
 std::filesystem::remove(directory);expect(VerifyNow());Shutdown();std::cout<<"PASS "<<checks<<" signed build seal, owned file/memory mutations, sticky failure, executable permissions, ASLR and malformed PE checks\n";
}
