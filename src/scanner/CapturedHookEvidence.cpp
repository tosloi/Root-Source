#include "scanner/CapturedHookEvidence.hpp"
#include "scanner/DllExports.hpp"
#include <Psapi.h>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <cwctype>
namespace scanner::captured_hook {
namespace {
constexpr size_t MaxExtent=256u*1024*1024, SearchLimit=16u*1024*1024;
bool Add(uintptr_t a,size_t b,uintptr_t& out){if(b>UINTPTR_MAX-a)return false;out=a+b;return true;}
bool Span(uintptr_t base,size_t extent,uintptr_t p,size_t n){return p>=base && p-base<=extent && n<=extent-(p-base);}
bool Bytes(const Reader& r,uintptr_t p,const char* text,size_t n){std::array<char,64> b{};return n<=b.size()&&r(p,b.data(),n)&&std::memcmp(b.data(),text,n)==0;}
bool Exec(DWORD p){p&=0xff;return p==PAGE_EXECUTE||p==PAGE_EXECUTE_READ||p==PAGE_EXECUTE_READWRITE||p==PAGE_EXECUTE_WRITECOPY;}
bool Region(HANDLE h,uintptr_t p,MEMORY_BASIC_INFORMATION& m){return VirtualQueryEx(h,reinterpret_cast<void*>(p),&m,sizeof(m))==sizeof(m)&&m.State==MEM_COMMIT&&!(m.Protect&(PAGE_GUARD|PAGE_NOACCESS));}
std::wstring Leaf(std::wstring p){auto at=p.find_last_of(L"\\/");if(at!=p.npos)p.erase(0,at+1);std::transform(p.begin(),p.end(),p.begin(),[](wchar_t c){return wchar_t(towlower(c));});return p;}
}
ExportIdentity ValidateExportIdentity(const Reader& read,uintptr_t base,size_t extent,uintptr_t name){
 ExportIdentity no;if(!base||extent>UINTPTR_MAX-base||extent>MaxExtent||!Span(base,extent,name,13)||!Bytes(read,name,"mc_hooks.dll",13))return no;
 const auto nameRva=name-base;if(nameRva>UINT32_MAX)return no;
 const uintptr_t begin=std::max(base,name>65536?name-65536:uintptr_t{});
 const uintptr_t end=base+std::min<size_t>(extent,nameRva+65536);
 std::vector<unsigned char> buffer(size_t(end-begin));if(buffer.size()<40||!read(begin,buffer.data(),buffer.size()))return no;
 for(size_t i=12;i+4<=buffer.size();++i){DWORD ptr{};std::memcpy(&ptr,buffer.data()+i,4);if(ptr!=nameRva||i-12>buffer.size()-40)continue;
  IMAGE_EXPORT_DIRECTORY d{};std::memcpy(&d,buffer.data()+i-12,sizeof(d));
  if(d.Name!=nameRva||d.Base!=1||d.NumberOfFunctions!=1||d.NumberOfNames!=1)continue;
  auto rva=[&](DWORD value,size_t n,uintptr_t& p){return Add(base,value,p)&&Span(base,extent,p,n);};
  uintptr_t functions{},names{},ordinals{};
  if(!rva(d.AddressOfFunctions,4,functions)||!rva(d.AddressOfNames,4,names)||!rva(d.AddressOfNameOrdinals,2,ordinals))continue;
  DWORD fn{},exportName{};WORD ordinal{};
  if(!read(functions,&fn,4)||!read(names,&exportName,4)||!read(ordinals,&ordinal,2)||ordinal!=0)continue;
  uintptr_t symbol{},data{};
  if(!rva(exportName,10,symbol)||!rva(fn,1,data)||!Bytes(read,symbol,"__i2i_ctx",10))continue;
  if(data>=begin+i-12&&data<begin+i-12+sizeof(IMAGE_EXPORT_DIRECTORY))continue; // reject forwarders/data inside directory window
  return {true,begin+i-12,name,data};
 }
 return no;
}
bool CompleteEvidence(const Evidence& e){
 if(!e.confirmed||!e.identity.valid||!e.allocation||e.hooks.size()!=4||e.extent>MaxExtent)return false;
 static const std::array<std::pair<const char*,const char*>,4> expected{{{"gdi32full.dll","SwapBuffers"},{"glfw.dll","glfwSwapBuffers"},{"glfw.dll","glfwDestroyWindow"},{"opengl32.dll","glReadPixels"}}};
 std::set<uintptr_t> entries,relays,callbacks;for(const auto& h:e.hooks){entries.insert(h.entry);relays.insert(h.relay);callbacks.insert(h.callback);}
 if(entries.size()!=4||relays.size()!=4||callbacks.size()!=4)return false;
 for(const auto& [module,symbol]:expected){size_t count{};for(const auto& h:e.hooks)if(h.module==module&&h.symbol==symbol&&h.allocation==e.allocation&&h.callback>=e.allocation&&h.callback-e.allocation<e.extent)++count;if(count!=1)return false;}
 return true;
}
Evidence InspectSites(HANDLE process,const std::vector<HookSite>& sites,const std::atomic<bool>& cancel){
 Evidence e;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(4);
 auto keep=[&]{return !cancel.load()&&std::chrono::steady_clock::now()<deadline;};
 Reader read=[&](uintptr_t p,void* dst,size_t n){SIZE_T got{};return keep()&&ReadProcessMemory(process,reinterpret_cast<void*>(p),dst,n,&got)&&got==n;};
 if(!process||cancel.load()||sites.size()!=4)return e;
 std::array<HMODULE,2048> modules{};DWORD needed{};
 if(!EnumProcessModulesEx(process,modules.data(),DWORD(sizeof(modules)),&needed,LIST_MODULES_ALL)||needed>sizeof(modules)){e.limited=true;return e;}
 std::vector<std::pair<uintptr_t,size_t>> imageRanges;
 std::map<std::wstring,uintptr_t> named;
 for(size_t i=0;i<needed/sizeof(HMODULE);++i){MODULEINFO info{};std::array<wchar_t,32768> name{};
  if(GetModuleInformation(process,modules[i],&info,sizeof(info)))imageRanges.push_back({uintptr_t(info.lpBaseOfDll),info.SizeOfImage});
  if(GetModuleFileNameExW(process,modules[i],name.data(),DWORD(name.size())))named.emplace(Leaf(name.data()),uintptr_t(modules[i]));
 }
 for(const auto& source:sites){
  Hook h;h.module=source.module;h.symbol=source.symbol;h.entry=source.entry;
  if(!read(h.entry,h.entryBytes.data(),h.entryBytes.size())){e.limited=true;return e;}if(h.entryBytes[0]!=0xe9)return e;
  int32_t displacement{};std::memcpy(&displacement,h.entryBytes.data()+1,4);
  const int64_t destination=int64_t(h.entry)+5+displacement;if(destination<=0)return e;h.relay=uintptr_t(destination);
  MEMORY_BASIC_INFORMATION relay{};if(!Region(process,h.relay,relay)||relay.Type!=MEM_PRIVATE||!Exec(relay.Protect))return e;
  if(!read(h.relay,h.relayBytes.data(),h.relayBytes.size())){e.limited=true;return e;}
  const unsigned char prefix[]{0x9c,0x41,0x53,0x49,0x89,0xe3,0x48,0x81,0xec};
  if(std::memcmp(h.relayBytes.data(),prefix,sizeof(prefix))||h.relayBytes[0xaa]!=0x48||h.relayBytes[0xab]!=0xb8||h.relayBytes[0xb4]!=0xff||h.relayBytes[0xb5]!=0xd0)return e;
  uint64_t callback{};std::memcpy(&callback,h.relayBytes.data()+0xac,8);h.callback=uintptr_t(callback);
  MEMORY_BASIC_INFORMATION target{};if(!Region(process,h.callback,target)||target.Type!=MEM_PRIVATE||!Exec(target.Protect))return e;
  h.allocation=uintptr_t(target.AllocationBase);
  for(const auto& [base,size]:imageRanges)if(h.allocation>=base&&h.allocation-base<size)return e;
  if(e.allocation&&e.allocation!=h.allocation)return e;e.allocation=h.allocation;e.hooks.push_back(h);
 }
 uintptr_t cursor=e.allocation;
 while(keep()){
  MEMORY_BASIC_INFORMATION m{};if(VirtualQueryEx(process,reinterpret_cast<void*>(cursor),&m,sizeof(m))!=sizeof(m)){e.limited=true;return e;}
  if(uintptr_t(m.AllocationBase)!=e.allocation)break;
  uintptr_t end{};if(!Add(uintptr_t(m.BaseAddress),m.RegionSize,end)||end<=cursor||end-e.allocation>MaxExtent){e.limited=true;return e;}cursor=end;
 }
 if(!keep()){e.limited=true;return e;}e.extent=cursor-e.allocation;
 std::array<unsigned char,4096> header{};if(!read(e.allocation,header.data(),header.size())){e.limited=true;return e;}
 if(!std::all_of(header.begin(),header.end(),[](auto b){return b==0;}))return e;
 const size_t limit=std::min(e.extent,SearchLimit);constexpr size_t Chunk=512*1024;std::vector<unsigned char> buffer(Chunk+64);
 for(size_t offset=0;offset<limit&&keep();offset+=Chunk){
  const size_t n=std::min(buffer.size(),limit-offset);uintptr_t address=e.allocation+offset;
  if(!read(address,buffer.data(),n)){e.limited=true;continue;}
  const char marker[]="mc_hooks.dll";
  for(size_t i=0;i+sizeof(marker)<=n;++i)if(!std::memcmp(buffer.data()+i,marker,sizeof(marker))){
   auto identity=ValidateExportIdentity(read,e.allocation,e.extent,address+i);
   MEMORY_BASIC_INFORMATION data{};
   if(identity.valid&&Region(process,identity.exportedData,data)&&uintptr_t(data.AllocationBase)==e.allocation&&data.Type==MEM_PRIVATE){e.identity=identity;break;}
  }
  if(e.identity.valid)break;
 }
 if(!keep()){e.limited=true;return e;}if(!e.identity.valid)return e;
 // Stable anchors are read again. This is corroboration, not an atomic snapshot.
 for(const auto& h:e.hooks){std::array<unsigned char,24> entry{};std::array<unsigned char,192> relay{};MEMORY_BASIC_INFORMATION m{};
  if(!read(h.entry,entry.data(),entry.size())||!read(h.relay,relay.data(),relay.size())||entry!=h.entryBytes||relay!=h.relayBytes||!Region(process,h.callback,m)||uintptr_t(m.AllocationBase)!=e.allocation){e.limited=true;return e;}}
 auto repeated=ValidateExportIdentity(read,e.allocation,e.extent,e.identity.name);
 e.confirmed=repeated.valid&&repeated.directory==e.identity.directory&&repeated.exportedData==e.identity.exportedData;
 return e;
}

Evidence Inspect(HANDLE process,const std::atomic<bool>& cancel){
 Evidence unavailable;if(!process||cancel.load())return unavailable;
 HMODULE modules[2048]{};DWORD needed{};
 if(!EnumProcessModulesEx(process,modules,sizeof(modules),&needed,LIST_MODULES_ALL)||needed>sizeof(modules)){unavailable.limited=true;return unavailable;}
 std::map<std::wstring,uintptr_t> named;
 for(size_t i=0;i<needed/sizeof(HMODULE);++i){wchar_t path[32768]{};if(GetModuleFileNameExW(process,modules[i],path,32768))named.emplace(Leaf(path),uintptr_t(modules[i]));}
 const std::array<std::pair<const wchar_t*,const char*>,4> wanted{{{L"gdi32full.dll","SwapBuffers"},{L"glfw.dll","glfwSwapBuffers"},{L"glfw.dll","glfwDestroyWindow"},{L"opengl32.dll","glReadPixels"}}};
 std::vector<HookSite> sites;
 for(const auto& [module,symbol]:wanted){auto found=named.find(module);if(found==named.end())return unavailable;
  auto exports=ReadDllExports(process,found->second);if(!exports.valid){unavailable.limited=true;return unavailable;}
  auto exp=std::find_if(exports.named.begin(),exports.named.end(),[&](const auto& x){return x.name==symbol&&!x.forwarded;});if(exp==exports.named.end())return unavailable;
  HookSite site;for(const wchar_t* c=module;*c;++c)site.module.push_back(static_cast<char>(*c));site.symbol=symbol;site.entry=found->second+exp->rva;sites.push_back(site);
 }
 return InspectSites(process,sites,cancel);
}
}
