// Reads only this fixture process; no remote writer, agent attachment or instruction execution.
#include "scanner/JvmReview.hpp"
#include "scanner/UserSignatures.hpp"
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
#include <Windows.h>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <cstring>
namespace scanner::jvm_review {
 void Jni(HANDLE,ScanSummary&,const std::atomic<bool>&);
 void Metadata(HANDLE,ScanSummary&,const std::atomic<bool>&);
}
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct Stop{~Stop(){protection::Shutdown();}} stop;
#endif
 if(scanner::UserSignatures.size()!=1005)return 11;
 wchar_t self[32768]{};if(!GetModuleFileNameW(nullptr,self,32768))return 12;
 const auto dll=std::filesystem::path(self).parent_path()/L"owned-jvm-fixture"/L"jvm.dll";
 HMODULE module=LoadLibraryW(dll.c_str());if(!module)throw std::runtime_error("Owned data fixture DLL unavailable");
 struct Unload{HMODULE h;~Unload(){FreeLibrary(h);}} unload{module};
 using Prepare=bool(*)(size_t,uintptr_t,size_t,bool);
 auto prepare=reinterpret_cast<Prepare>(GetProcAddress(module,"PrepareOwnedTable"));if(!prepare)throw std::runtime_error("Owned table setup unavailable");
 // Executable mapping is data for inspection only: never called or used by a real JVM.
 void* destination=VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READ);
 if(!destination)throw std::runtime_error("Owned inert page allocation failed");
 struct Release{void* p;~Release(){VirtualFree(p,0,MEM_RELEASE);}} release{destination};
 std::atomic<bool> cancel{};unsigned checks=0;
 auto check=[&](size_t offset,size_t slot,bool malformed,bool cancelled,bool expected){
  if(!prepare(offset,reinterpret_cast<uintptr_t>(destination),slot,malformed))throw std::runtime_error("Owned fixture setup rejected");
  cancel=cancelled;scanner::ScanSummary summary;auto begin=std::chrono::steady_clock::now();
  scanner::jvm_review::Jni(GetCurrentProcess(),summary,cancel);
  bool seen=false;for(const auto& d:summary.detections)seen|=d.message=="JNI dispatch destination outside JVM code (review)";
  const auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count();
  std::cout<<"JNI owned offset="<<offset<<" slot="<<slot<<" malformed="<<malformed<<" cancel="<<cancelled<<" observed="<<seen<<" expected="<<expected<<" elapsed_ms="<<ms<<std::endl;
  if(seen!=expected)throw std::runtime_error("JNI original-limit coverage mismatch");++checks;
 };
 for(size_t offset:{size_t(0),size_t(4096),size_t(1024*1024),size_t(16*1024*1024),size_t(24*1024*1024)})check(offset,10,false,false,true);
 check(0,96,false,false,false);check(0,10,true,false,false);check(0,10,false,true,false);
 // Metadata observation is deliberately separate from any detection/cheat verdict.
 cancel=false;void* metadata=VirtualAlloc(nullptr,65536,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
 if(!metadata)throw std::runtime_error("Owned metadata allocation failed");Release metadataRelease{metadata};
 std::string name="net/";name+="minecraft_";name+="rootOwned/Fixture";
 const uint16_t length=static_cast<uint16_t>(name.size());memcpy(static_cast<char*>(metadata)+6,&length,2);memcpy(static_cast<char*>(metadata)+8,name.data(),name.size());
 scanner::ScanSummary observed;scanner::jvm_review::Metadata(GetCurrentProcess(),observed,cancel);bool named=false;
 for(const auto& value:observed.notes)named|=value.find("Experimental JVM symbol-shaped namespace at ")!=std::string::npos&&value.find(name)!=std::string::npos;
 std::cout<<"Metadata owned observation="<<named<<std::endl;if(!named)throw std::runtime_error("Owned metadata observation missing");++checks;
 cancel=true;scanner::ScanSummary stopped;scanner::jvm_review::Metadata(GetCurrentProcess(),stopped,cancel);
 for(const auto& value:stopped.notes)if(value.find("Experimental JVM symbol-shaped namespace at ")!=std::string::npos)throw std::runtime_error("Cancelled metadata observation");++checks;
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS "<<checks<<" owned JNI/runtime controls under original time and byte limits; inert destinations never invoked\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
