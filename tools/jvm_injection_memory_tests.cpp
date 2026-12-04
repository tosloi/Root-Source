#include "scanner/JournalChecks.hpp"
#include "jvm_injection_fixtures.hpp"
#include <filesystem>
#include <iostream>
#include <cstring>
#include <fstream>
int main(int argc,char** argv){
 if(argc==3&&std::string(argv[1])=="--dragonite-sample"){
  const std::filesystem::path root=argv[2];std::vector<void*> allocations;
  for(const auto* file:{"compat/DeviceIdentity.class","compat/NetBuf.class","system/KnotBuf.class"}){
   std::ifstream in(root/"me/orbit/scheduler/dispatch/spi"/file,std::ios::binary);if(!in)return 30;std::string bytes((std::istreambuf_iterator<char>(in)),{});if(bytes.empty()||bytes.size()>65536)return 31;
   auto* memory=VirtualAlloc(nullptr,128*1024,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!memory)return 32;std::memcpy(memory,bytes.data(),bytes.size());allocations.push_back(memory);
  }
  scanner::ScanSummary s;std::atomic<bool> cancel{false};scanner::CheckMemoryInjections(GetCurrentProcess(),GetCurrentProcessId(),{},s,cancel);
  for(auto p:allocations)VirtualFree(p,0,MEM_RELEASE);
  size_t matches{};for(const auto& d:s.detections)if(d.message=="Dragonite loader class cohort bytes observed (review)")++matches;
  if(matches!=1)return 33;std::cout<<"PASS real supplied Dragonite class-byte memory cohort; no JVM loading, licensing or execution\n";return 0;
 }
 if((argc==4&&std::string(argv[1])=="--child")||(argc==5&&std::string(argv[1])=="--sample")){
  const bool sample=std::string(argv[1])=="--sample";
  const std::string mode=sample?"cohort":argv[2],variant=sample?"normal":argv[3];std::vector<std::string> data;
  if(sample){for(int i=2;i<5;++i){std::ifstream in(argv[i],std::ios::binary);if(!in)return 19;data.emplace_back(std::istreambuf_iterator<char>(in),std::istreambuf_iterator<char>());}}
  else if(mode=="cohort"){
   data.push_back(injection_fixture::AgentClass("random/package","boot",variant));
   data.push_back(injection_fixture::AgentClass("random/package","loader",variant));
   data.push_back(injection_fixture::AgentClass("random/package","dispatch",variant));
  }else data.push_back(injection_fixture::Class(injection_fixture::Calls(mode),variant));
  std::vector<void*> allocations;for(const auto& bytes:data){auto memory=VirtualAlloc(nullptr,128*1024,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!memory)return 10;std::memcpy(memory,bytes.data(),bytes.size());allocations.push_back(memory);}
  scanner::ScanSummary result;std::atomic<bool> stop=false;scanner::CheckMemoryInjections(GetCurrentProcess(),GetCurrentProcessId(),{},result,stop);
  for(auto memory:allocations)VirtualFree(memory,0,MEM_RELEASE);
  size_t findings=0;for(const auto& d:result.detections)if(mode=="cohort"?d.message=="Executor agent class cohort bytes observed (review)":d.message.starts_with("Class bytes observed: ")){
   ++findings;if(d.severity!=scanner::Severity::Suspicious||d.evidence.find("not established")==d.evidence.npos)return 11;
  }
  const bool positive=variant=="normal";
  if(findings!=(positive?1:0)){std::cerr<<mode<<"/"<<variant<<" expected "<<positive<<" got "<<findings<<'\n';return 12;}
  if(sample)std::cout<<"PASS actual supplied executor class bytes form one stable memory cohort; classes never loaded or executed\n";
  return 0;
 }
 wchar_t self[32768];if(!GetModuleFileNameW(nullptr,self,32768))return 2;
 unsigned checks=0;
 for(const auto* mode:{"unsafe","anonymous","compiler","classpath","transformer","cohort"})for(const auto* variant:{"normal","unused","unreachable","wrong-descriptor","wrong-kind","lookalike","truncated-code"}){
  if(std::string(mode)=="cohort"&&std::string(variant)!="normal"&&std::string(variant)!="unused"&&std::string(variant)!="unreachable")continue;
  std::wstring command=L"\""+std::wstring(self)+L"\" --child ";for(char c:std::string(mode)+" "+variant)command+=wchar_t(c);
  STARTUPINFOW si{sizeof(si)};PROCESS_INFORMATION pi{};
  if(!CreateProcessW(self,command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&si,&pi))return 3;
  auto wait=WaitForSingleObject(pi.hProcess,20000);DWORD exit=99;
  if(wait==WAIT_OBJECT_0)GetExitCodeProcess(pi.hProcess,&exit);else{TerminateProcess(pi.hProcess,99);WaitForSingleObject(pi.hProcess,5000);}
  CloseHandle(pi.hThread);CloseHandle(pi.hProcess);if(exit){std::cerr<<"FAIL owned child "<<mode<<"/"<<variant<<" exit "<<exit<<'\n';return 4;}++checks;
 }
 std::cout<<"PASS "<<checks<<" isolated owned-process memory class-byte cases, five JVM capabilities and relocated cohort; fixture classes never defined, attached or executed\n";return 0;
}
