#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/NativeThreadEntries.hpp"
#include "owned_java_job.hpp"
#include <filesystem>
#include <chrono>
#include <iostream>
#include <stdexcept>
std::wstring Setting(const wchar_t* name){auto n=GetEnvironmentVariableW(name,nullptr,0);if(!n||n>32768)throw std::runtime_error("Owned JVM fixture setting missing");std::wstring value(n,0);auto got=GetEnvironmentVariableW(name,value.data(),n);if(!got||got>=n)throw std::runtime_error("Owned JVM fixture setting changed");value.resize(got);return value;}
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct StopProtection{~StopProtection(){protection::Shutdown();}} stopProtection;
 if(scanner::UserSignatures.size()!=1005)return 11;
#endif
 size_t checks=0;auto expect=[&](bool v,const char* why){++checks;if(!v)throw std::runtime_error(why);};
 std::atomic<bool> cancel{true};auto stopped=scanner::ReadJvmCodeCacheBounds(GetCurrentProcess(),cancel);expect(!stopped.valid&&stopped.reason=="cancelled","early cancellation");cancel=false;
 expect(!scanner::ReadJvmCodeCacheBounds(GetCurrentProcess(),cancel).valid,"non-JVM process stays unavailable");
 const auto java=Setting(L"ROOT_OWNED_CACHE_JAVA"),directory=Setting(L"ROOT_OWNED_CACHE_CLASSES");
 expect(std::filesystem::is_regular_file(java)&&std::filesystem::is_regular_file(std::filesystem::path(directory)/L"RootCacheReadFixture.class"),"designated owned fixture inputs available");
 std::wstring command=L"\""+java+L"\" -Xms32m -Xmx64m -XX:-UsePerfData -cp \""+directory+L"\" RootCacheReadFixture";
 wchar_t windows[32768]{};expect(GetWindowsDirectoryW(windows,32768)!=0,"system environment available");std::wstring environment=L"SystemRoot="+std::wstring(windows);environment+=L'\0';environment+=L'\0';
 STARTUPINFOW startup{sizeof(startup)};PROCESS_INFORMATION child{};
 expect(CreateProcessW(java.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,environment.data(),nullptr,&startup,&child)!=FALSE,"owned JVM launch");
 struct Child{PROCESS_INFORMATION p;~Child(){if(p.hProcess){if(WaitForSingleObject(p.hProcess,0)==WAIT_TIMEOUT){TerminateProcess(p.hProcess,0);WaitForSingleObject(p.hProcess,5000);}CloseHandle(p.hThread);CloseHandle(p.hProcess);}}}owned{child};
 owned_java::KillOnCloseJob job;expect(job.Attach(child.hProcess),"owned child cleanup job");
 scanner::JvmCodeCacheBounds cache;const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(4);
 do{cache=scanner::ReadJvmCodeCacheBounds(child.hProcess,cancel);if(cache.valid)break;if(WaitForSingleObject(child.hProcess,0)!=WAIT_TIMEOUT)break;Sleep(20);}while(std::chrono::steady_clock::now()<end);
 if(!cache.valid)throw std::runtime_error("Owned JVM cache unavailable: "+cache.reason);
 expect(cache.low&&cache.high>cache.low,"actual JVM reservation recovered");expect(cache.layout.valid,"actual JVM segment schema recovered");
 expect(!scanner::OutsideDeclaredCodeCache(cache.low,cache)&&!scanner::OutsideDeclaredCodeCache(cache.high-1,cache),"verified reservation boundaries");
 expect(scanner::OutsideDeclaredCodeCache(cache.high,cache),"upper bound remains outside");
 cancel=true;expect(!scanner::ReadJvmCodeCacheBounds(child.hProcess,cancel).valid,"owned JVM cancellation");
 expect(WaitForSingleObject(child.hProcess,0)==WAIT_TIMEOUT,"owned child survived read-only review");
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 12;
#endif
 std::cout<<"PASS "<<checks<<" owned JVM cache controls; no remote allocation, memory write, thread creation or attachment\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
