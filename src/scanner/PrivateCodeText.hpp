#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
#include <map>
#include <set>
namespace scanner {
inline bool IsPrivateExecutable(const MEMORY_BASIC_INFORMATION& info){return info.State==MEM_COMMIT&&info.Type==MEM_PRIVATE&&!(info.Protect&(PAGE_GUARD|PAGE_NOACCESS))&&(info.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));}
template<class Select> void ReviewClientTextInPrivateCode(HANDLE process,ScanSummary& summary,Select select){
 std::map<uintptr_t,std::set<std::string>> groups;
 for(const auto& d:summary.detections){
  if(!d.sourceFile.empty()||!select(d))continue;
  for(size_t i=0;i<d.hitAddresses.size()&&i<64;++i){
   MEMORY_BASIC_INFORMATION a{},b{};auto address=reinterpret_cast<LPCVOID>(d.hitAddresses[i]);
   if(VirtualQueryEx(process,address,&a,sizeof(a))!=sizeof(a)||!IsPrivateExecutable(a))continue;
   if(VirtualQueryEx(process,address,&b,sizeof(b))!=sizeof(b)||!IsPrivateExecutable(b)||a.AllocationBase!=b.AllocationBase||a.BaseAddress!=b.BaseAddress||a.RegionSize!=b.RegionSize||a.Protect!=b.Protect)continue;
   auto base=reinterpret_cast<uintptr_t>(a.AllocationBase);if(groups.size()>=64&&!groups.contains(base))continue;groups[base].insert(d.message);
  }
 }
 for(const auto& [base,names]:groups)if(names.size()>=3){
  summary.notes.push_back("Context only: "+std::to_string(names.size())+" distinct text-signature labels have recorded hits in the same repeatedly observed private executable allocation. JIT code, runtime-generated buffers, instrumentation and stale bytes can also occur here. Page properties do not authenticate these strings, reconstruct a DLL or prove execution/injection. This context is not promoted to a cheat finding.");
 }
}
}
