#include "scanner/CapturedHookEvidence.hpp"
#include <fstream>
#include <iostream>
#include <cstring>
#include <stdexcept>
using namespace scanner::captured_hook;
namespace {int checks{};void Check(bool b,const char* text){++checks;if(!b)throw std::runtime_error(text);}
constexpr uintptr_t Base=0x10000000;constexpr size_t Extent=256*1024;constexpr uintptr_t Name=Base+0x1900;
std::vector<unsigned char> Fixture(){std::vector<unsigned char>b(Extent);IMAGE_EXPORT_DIRECTORY d{};d.Name=0x1900;d.Base=1;d.NumberOfFunctions=1;d.NumberOfNames=1;d.AddressOfFunctions=0x1840;d.AddressOfNames=0x1844;d.AddressOfNameOrdinals=0x1848;std::memcpy(b.data()+0x1800,&d,sizeof(d));DWORD fn=0x38000,n=0x1920;std::memcpy(b.data()+0x1840,&fn,4);std::memcpy(b.data()+0x1844,&n,4);std::memcpy(b.data()+0x1900,"mc_hooks.dll",13);std::memcpy(b.data()+0x1920,"__i2i_ctx",10);return b;}
Reader Reading(const std::vector<unsigned char>&b){return [&b](uintptr_t p,void* d,size_t n){if(p<Base||p-Base>b.size()||n>b.size()-(p-Base))return false;std::memcpy(d,b.data()+p-Base,n);return true;};}
Evidence Positive(){Evidence e;e.confirmed=true;e.identity.valid=true;e.allocation=Base;e.extent=Extent;for(const auto& pair:std::vector<std::pair<std::string,std::string>>{{"gdi32full.dll","SwapBuffers"},{"glfw.dll","glfwSwapBuffers"},{"glfw.dll","glfwDestroyWindow"},{"opengl32.dll","glReadPixels"}}){Hook h;h.module=pair.first;h.symbol=pair.second;h.allocation=Base;h.callback=Base+0x3000+e.hooks.size()*0x100;h.entry=Base+0x4000+e.hooks.size()*0x100;h.relay=Base+0x5000+e.hooks.size()*0x100;e.hooks.push_back(h);}return e;}
}
int main(int argc,char**argv){try{
 auto original=Fixture();Check(ValidateExportIdentity(Reading(original),Base,Extent,Name).valid,"complete structural export identity");
 for(size_t index:{size_t(0x180c),size_t(0x1810),size_t(0x1814),size_t(0x1818),size_t(0x181c),size_t(0x1820),size_t(0x1824),size_t(0x1840),size_t(0x1844),size_t(0x1848),size_t(0x1900),size_t(0x1920)}){auto b=Fixture();if(index==0x181c||index==0x1820||index==0x1824||index==0x1840){DWORD invalid=0xffffffff;std::memcpy(b.data()+index,&invalid,4);}else b[index]^=0x7f;Check(!ValidateExportIdentity(Reading(b),Base,Extent,Name).valid,"corrupt identity rejected");}
 auto onlyNames=Fixture();std::fill(onlyNames.begin()+0x1800,onlyNames.begin()+0x184c,static_cast<unsigned char>(0));Check(!ValidateExportIdentity(Reading(onlyNames),Base,Extent,Name).valid,"strings without a directory rejected");
 Check(!ValidateExportIdentity(Reading(original),Base,128,Name).valid,"out of range name rejected");Check(!ValidateExportIdentity(Reading(original),Base,SIZE_MAX,Name).valid,"overflow extent rejected");
 Reader fail=[](uintptr_t,void*,size_t){return false;};Check(!ValidateExportIdentity(fail,Base,Extent,Name).valid,"unreadable is not identity");
 auto e=Positive();Check(CompleteEvidence(e),"all corroborating observations required");
 for(size_t i=0;i<4;++i){auto c=e;c.hooks.erase(c.hooks.begin()+i);Check(!CompleteEvidence(c),"missing hook rejected");}
 for(size_t i=0;i<4;++i){auto c=e;c.hooks[i].allocation+=0x1000;Check(!CompleteEvidence(c),"different allocation rejected");auto d=e;d.hooks[i].callback=Base+Extent;Check(!CompleteEvidence(d),"external callback rejected");}
 auto duplicate=e;duplicate.hooks[3]=duplicate.hooks[2];Check(!CompleteEvidence(duplicate),"duplicate hook rejected");e.confirmed=false;Check(!CompleteEvidence(e),"unstable anchors rejected");e=Positive();e.identity.valid=false;Check(!CompleteEvidence(e),"hooks without export identity rejected");

 // Owned inert memory exercises the complete collector. No fixture instructions execute.
 auto* allocation=static_cast<unsigned char*>(VirtualAlloc(nullptr,Extent,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));Check(allocation!=nullptr,"owned evidence allocation");
 auto* bridges=static_cast<unsigned char*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE));Check(bridges!=nullptr,"owned inert bridge allocation");
 struct Release{void* a;void* b;~Release(){VirtualFree(a,0,MEM_RELEASE);VirtualFree(b,0,MEM_RELEASE);}} release{allocation,bridges};
 auto bytes=Fixture();std::memcpy(allocation,bytes.data(),bytes.size());DWORD old{};Check(VirtualProtect(allocation+0x3000,4096,PAGE_EXECUTE_READ,&old)!=0,"owned callback page executable");
 std::vector<HookSite> sites;const auto model=Positive();
 for(size_t i=0;i<4;++i){auto* entry=bridges+i*256;auto* relay=entry+32;entry[0]=0xe9;int32_t jump=int32_t(relay-(entry+5));std::memcpy(entry+1,&jump,4);const unsigned char prefix[]{0x9c,0x41,0x53,0x49,0x89,0xe3,0x48,0x81,0xec};std::memcpy(relay,prefix,sizeof(prefix));relay[0xaa]=0x48;relay[0xab]=0xb8;uint64_t callback=uintptr_t(allocation+0x3000+i*64);std::memcpy(relay+0xac,&callback,8);relay[0xb4]=0xff;relay[0xb5]=0xd0;sites.push_back({model.hooks[i].module,model.hooks[i].symbol,uintptr_t(entry)});}
 std::atomic<bool> liveCancel{false};auto full=InspectSites(GetCurrentProcess(),sites,liveCancel);Check(CompleteEvidence(full),"complete owned live-memory evidence path");
 allocation[0x1900]='x';Check(!CompleteEvidence(InspectSites(GetCurrentProcess(),sites,liveCancel)),"live hooks without matching identity negative");allocation[0x1900]='m';
 bridges[32]=0x90;Check(!CompleteEvidence(InspectSites(GetCurrentProcess(),sites,liveCancel)),"live generic bridge negative");bridges[32]=0x9c;
 Check(VirtualProtect(allocation+0x3000,4096,PAGE_READWRITE,&old)!=0,"callback page made non-executable");Check(!CompleteEvidence(InspectSites(GetCurrentProcess(),sites,liveCancel)),"non-executable callbacks negative");

 std::atomic<bool> cancel{true};Check(!Inspect(GetCurrentProcess(),cancel).confirmed,"cancellation respected");cancel=false;Check(!CompleteEvidence(Inspect(GetCurrentProcess(),cancel)),"ordinary process negative control");
 if(argc==2){std::ifstream f(argv[1],std::ios::binary);std::vector<unsigned char>b((std::istreambuf_iterator<char>(f)),{});Check(b.size()>=8*1024*1024,"captured sample available");constexpr uintptr_t sampleBase=0x1fac6330000;Reader r=[&](uintptr_t p,void* d,size_t n){if(p<sampleBase||p-sampleBase>b.size()||n>b.size()-(p-sampleBase))return false;std::memcpy(d,b.data()+p-sampleBase,n);return true;};Check(ValidateExportIdentity(r,sampleBase,72998912,sampleBase+0x77c812).valid,"actual partial capture export metadata validated");}
 std::cout<<"PASS "<<checks<<" checks\n";return 0;
 }catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
