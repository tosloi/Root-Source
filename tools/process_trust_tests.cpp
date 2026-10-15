#include "scanner/ProcessTrustChecks.hpp"
#include "owned_java_job.hpp"
#include <TlHelp32.h>
#include <filesystem>
#include <iostream>
#include <stdexcept>
int wmain(int argc,wchar_t** argv){try{
 using namespace scanner;unsigned checks=0;auto expect=[&](bool ok,const char* label){++checks;if(!ok)throw std::runtime_error(label);};
 using F=FileSignatureState;
 expect(SideloadTrustAnomaly(F::Signed,F::Unsigned,true,true,false,true,true),"unsigned system-basename shadow in signed host");
 expect(SideloadTrustAnomaly(F::Signed,F::Invalid,true,true,true,false,false),"protected file with invalid independent signature");
 expect(SideloadTrustAnomaly(F::Signed,F::Unsigned,true,true,true,false,false),"unsigned replacement at OS protected path");
 expect(!SideloadTrustAnomaly(F::Signed,F::Unsigned,true,true,false,true,false),"ordinary unsigned plugin does not inherit a verdict");
 expect(!SideloadTrustAnomaly(F::Signed,F::Signed,true,true,false,true,true),"independently signed app-local library clean");
 expect(!SideloadTrustAnomaly(F::Signed,F::Unavailable,true,true,true,true,true),"missing signature data not treated as unsigned");
 expect(!SideloadTrustAnomaly(F::Unsigned,F::Unsigned,true,true,false,true,true),"signed-host rule requires verified host");
 expect(!SideloadTrustAnomaly(F::Signed,F::Unsigned,true,false,false,true,true),"process/file race rejected");
 expect(!SideloadTrustAnomaly(F::Signed,F::Unsigned,false,true,false,true,true),"data mappings do not prove loaded DLLs");
 wchar_t system[32768]{},self[32768]{};expect(GetSystemDirectoryW(system,32768)&&GetModuleFileNameW(nullptr,self,32768),"signature fixture paths");
 expect(ReviewExecutableSignature(std::wstring(system)+L"\\kernel32.dll")==F::Signed,"actual catalog/embedded Windows signature verified");
 expect(ReviewExecutableSignature(self)==F::Unsigned,"owned test executable independently unsigned");
 std::atomic<bool> cancel=true;ScanSummary stopped;ReviewRunningProcessTrust(stopped,cancel);expect(stopped.detections.empty(),"cancelled global scan has no findings");
 cancel=false;ScanSummary baseline;ReviewProcessTrust(GetCurrentProcess(),baseline,cancel);expect(baseline.detections.empty(),"ordinary owned executable baseline");expect(!baseline.notes.empty(),"coverage notes retained");
 const auto temp=std::filesystem::temp_directory_path()/(L"RootTrustFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));expect(std::filesystem::create_directory(temp),"fresh owned fixture directory");
 struct Clean {std::filesystem::path root;std::vector<std::filesystem::path> files;~Clean(){std::error_code e;for(auto& file:files)std::filesystem::remove(file,e);std::filesystem::remove(root,e);}}clean{temp};
 const auto host=temp/L"owned-host.exe";expect(std::filesystem::copy_file(std::filesystem::path(system)/L"rundll32.exe",host),"signed host copied without changing original");clean.files.push_back(host);
 expect(ReviewExecutableSignature(host.wstring())==F::Signed,"copied host independently signed");
 const auto dllSource=std::filesystem::absolute(argv[0]).parent_path()/L"ProcessTrustFixture.dll";
 const auto peerName=GetFileAttributesW((std::wstring(system)+L"\\ntshrui.dll").c_str())!=INVALID_FILE_ATTRIBUTES?L"ntshrui.dll":L"version.dll";
 for(bool shadow:{false,true}){
  const auto dll=temp/(shadow?peerName:L"root-owned-fixture.dll");expect(std::filesystem::copy_file(dllSource,dll),"owned inert DLL copied");clean.files.push_back(dll);
  expect(ReviewExecutableSignature(dll.wstring())==F::Unsigned,"DLL does not inherit signed host signature");
  struct Child {PROCESS_INFORMATION p{};owned_java::KillOnCloseJob job;~Child(){if(p.hProcess){TerminateProcess(p.hProcess,0);WaitForSingleObject(p.hProcess,5000);CloseHandle(p.hThread);CloseHandle(p.hProcess);}}}child;
  std::wstring line=L"\""+host.wstring()+L"\" \""+dll.wstring()+L"\",RootOwnedFixture";STARTUPINFOW startup{};startup.cb=sizeof(startup);
  expect(CreateProcessW(host.c_str(),line.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW,nullptr,temp.c_str(),&startup,&child.p)!=FALSE,"owned signed host started suspended");expect(child.job.Attach(child.p.hProcess),"owned child kill-on-close job");expect(ResumeThread(child.p.hThread)!=DWORD(-1),"owned child resumed");
  bool loaded=false;for(unsigned attempt=0;attempt<60&&!loaded;++attempt){HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,child.p.dwProcessId);if(snap!=INVALID_HANDLE_VALUE){MODULEENTRY32W m{};m.dwSize=sizeof(m);if(Module32FirstW(snap,&m))do{if(_wcsicmp(m.szExePath,dll.c_str())==0)loaded=true;}while(Module32NextW(snap,&m));CloseHandle(snap);}if(!loaded)Sleep(50);}
  expect(loaded&&WaitForSingleObject(child.p.hProcess,0)==WAIT_TIMEOUT,"owned DLL actually loaded in live signed host");
  ScanSummary observed;observed.pid=4242;ReviewProcessTrust(child.p.hProcess,observed,cancel);size_t hits=0;
  for(const auto& finding:observed.detections)if(finding.message=="System DLL shadowed in signed host (review)"&&std::filesystem::path(finding.sourceFile)==dll)++hits;
  expect(hits==(shadow?1u:0u),"live collector flags system-name shadow, ordinary unsigned plugin stays clean");
  if(shadow){ScanSummary global;global.pid=4242;ReviewRunningProcessTrust(global,cancel);size_t globalHits=0;
   for(const auto& finding:global.detections)if(finding.message=="System DLL shadowed in signed host (review)"&&std::filesystem::path(finding.sourceFile)==dll)++globalHits;
   if(globalHits!=1){for(const auto& note:global.notes)std::cerr<<note<<'\n';std::cerr<<"Owned target PID "<<child.p.dwProcessId<<'\n';}
   expect(globalHits==1,"global scheduling must retain the owned signed-host shadow instead of starving it behind early processes");}
 }
 std::cout<<"PASS "<<checks<<" signed-host sideload trust checks and actual signature/collector baseline; no DLL replaced or injected\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
