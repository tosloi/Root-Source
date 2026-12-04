#include "protection/ProtectedString.hpp"
#include "scanner/MsbuildProjectReview.hpp"
#include "scanner/LocalArchiveRead.hpp"
#include <winternl.h>
#include <shellapi.h>
#include <bcrypt.h>
#include <set>
#pragma comment(lib,"shell32.lib")
#pragma comment(lib,"bcrypt.lib")
namespace scanner {namespace {
// Separate literal call sites prevent optimizer merging of SDK decrypt markers.
__declspec(noinline) std::string NativeCapabilityLabel(){return ROOT_STRING("Active MSBuild native injection capabilities (review)");}
__declspec(noinline) std::string ManagedCapabilityLabel(){return ROOT_STRING("Active MSBuild managed payload capabilities (review)");}
__declspec(noinline) std::string InputCapabilityLabel(){return ROOT_STRING("Active MSBuild input automation (review)");}

uint64_t Birth(HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:0;}
std::wstring Command(HANDLE p){
 using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);const auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));if(!query)return {};
 ULONG needed=0;query(p,60,nullptr,0,&needed);if(needed<sizeof(UNICODE_STRING)||needed>128*1024)return {};
 std::vector<uint64_t> storage((needed+7)/8);if(query(p,60,storage.data(),ULONG(storage.size()*8),&needed)<0)return {};
 const auto& value=*reinterpret_cast<const UNICODE_STRING*>(storage.data());const auto begin=reinterpret_cast<uintptr_t>(storage.data()),at=reinterpret_cast<uintptr_t>(value.Buffer),size=storage.size()*8;
 if(value.Length%2||value.Length>32766||value.Length>value.MaximumLength||at<begin+sizeof(UNICODE_STRING)||at-begin>size||value.Length>size-(at-begin))return {};
 return std::wstring(value.Buffer,value.Length/2);
}
std::string Utf8(const std::wstring& p){int n=WideCharToMultiByte(CP_UTF8,0,p.data(),int(p.size()),nullptr,0,nullptr,nullptr);std::string s(n,0);if(n)WideCharToMultiByte(CP_UTF8,0,p.data(),int(p.size()),s.data(),n,nullptr,nullptr);return s;}
std::string Hash(std::string_view b){BCRYPT_ALG_HANDLE a{};if(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return {};unsigned char digest[32]{};auto status=BCryptHash(a,nullptr,0,reinterpret_cast<PUCHAR>(const_cast<char*>(b.data())),ULONG(b.size()),digest,32);BCryptCloseAlgorithmProvider(a,0);if(status<0)return {};std::string s;for(auto c:digest){s+="0123456789abcdef"[c>>4];s+="0123456789abcdef"[c&15];}return s;}
}
__declspec(noinline) void ReviewActiveMsbuildProject(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel){
 if(cancel.load())return;const auto born=Birth(process);const auto pid=GetProcessId(process);const auto command=Command(process);
 if(!born||command.empty()){summary.notes.push_back("Active MSBuild project inspection unavailable: command-line metadata could not be read; no clean verdict.");return;}
 int count=0;auto args=CommandLineToArgvW(command.c_str(),&count);if(!args)return;struct Free{LPWSTR* p;~Free(){LocalFree(p);}}free{args};
 size_t checked=0,incomplete=0;std::set<std::wstring> seen;
 for(int i=1;i<count&&!cancel.load();++i){const std::wstring arg=args[i];
  if(arg.empty()||arg[0]==L'/'||arg[0]==L'-')continue;
  if(arg.size()<3||arg[1]!=L':'||(arg[2]!=L'\\'&&arg[2]!=L'/')){++incomplete;continue;}
  if(!seen.insert(arg).second)continue;if(checked>=4){++incomplete;break;}++checked;
  std::string bytes,reason;if(!ReadLocalArchive(arg,2*1024*1024,bytes,reason,cancel)){++incomplete;continue;}
  const auto inspected=InspectMsbuildProject(bytes,cancel);if(!inspected.complete){++incomplete;continue;}
  if(!inspected.valid||(!inspected.inputAutomation&&!inspected.nativeInjection&&!inspected.managedPayload))continue;
  if(Birth(process)!=born||Command(process)!=command||WaitForSingleObject(process,0)!=WAIT_TIMEOUT){++incomplete;break;}
  Detection d;d.message=inspected.nativeInjection?NativeCapabilityLabel():inspected.managedPayload?ManagedCapabilityLabel():InputCapabilityLabel();
  d.severity=Severity::Suspicious;d.hits=1;d.sourceFile=Utf8(arg);d.fileHash=Hash(bytes);
  d.evidence="Live MSBuild process PID "+std::to_string(pid)+", creation FILETIME "+std::to_string(born)+", names this current local project in its observed command line. XML structure links an invoked target task to a C# CodeTaskFactory/RoslynCodeTaskFactory body with "+
   (inspected.nativeInjection?"remote-process memory-write and execution API terms":inspected.managedPayload?"managed assembly loading and encoded/downloaded payload terms":"native input synthesis, key polling and repeated/threaded activity terms")+
   ". These are parsed source capabilities, not compiled instruction analysis or proof the APIs ran. Conditions, dynamic imports and data flow are unresolved. File size/time and process lifetime/command metadata were reread. No BAM, SysMain, DiagTrack or CSRSS history was required. MSBuild's legitimate signature does not attest its project. No task was executed by Root; no link to selected Java PID "+std::to_string(summary.pid)+" is established. Raw command lines and source are omitted.";
  summary.detections.push_back(std::move(d));
 }
 summary.notes.push_back("Active MSBuild current-project review: PID "+std::to_string(pid)+", "+std::to_string(checked)+" absolute local inputs, "+std::to_string(incomplete)+" unavailable/relative/response/limited inputs. Four files/process, 2 MiB/file, 100 ms XML parsing. Both native and WOW64 command metadata use the kernel query. Renamed hosts, stopped processes, relative/response/imported projects, obfuscated/dynamic code and unavailable metadata remain gaps; no history absence is treated as clean.");
}
}
