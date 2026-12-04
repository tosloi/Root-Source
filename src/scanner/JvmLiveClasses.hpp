#pragma once
#include "scanner/MemoryScanner.hpp"
#include "protection/ProtectedString.hpp"
#include <Windows.h>
#include <filesystem>
#include <map>
#include <set>
#include <chrono>
namespace scanner {
struct LiveClass {std::string name,parent,loader;auto operator<=>(const LiveClass&)const=default;};
inline std::vector<LiveClass> ParseLiveClasses(std::string_view text,uint32_t pid){
 std::vector<LiveClass> out;const auto first=text.find('\n');if(first==text.npos)return out;
 auto heading=text.substr(0,first);if(heading.ends_with('\r'))heading.remove_suffix(1);if(heading!=std::to_string(pid)+":")return out;
 std::vector<std::string> parents;size_t pos=first+1;std::set<std::string> names;
 while(pos<text.size()){
  auto end=text.find('\n',pos);if(end==text.npos)end=text.size();auto line=text.substr(pos,end-pos);pos=end+1;if(line.ends_with('\r'))line.remove_suffix(1);
  auto marker=line.find("|--");if(marker==line.npos)continue;if(marker%3||marker>768)return {};size_t depth=marker/3;
  for(size_t i=0;i<marker;i+=3)if(line.substr(i,3)!="|  ")return {};
  auto entry=line.substr(marker+3);if(entry.ends_with(" (intf)"))entry.remove_suffix(7);auto separator=entry.rfind('/');if(separator==entry.npos)return {};
  auto name=entry.substr(0,separator),loader=entry.substr(separator+1);
  if(name.empty()||name.size()>4096||loader.size()>20)return {};
  if(loader!="null"){
   if(!loader.starts_with("0x")||loader.size()<3)return {};
   for(char c:loader.substr(2))if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))return {};
  }
  if(depth>parents.size())return {};
  // Duplicate class names in separate loaders are valid; preserve them.
  out.push_back({std::string(name),depth?parents[depth-1]:"",std::string(loader)});
  parents.resize(depth);parents.push_back(std::string(name));if(out.size()>100000)return {};
 }
 return out;
}
inline bool HasThdiClassCohort(const std::vector<LiveClass>& rows){
 for(const auto* names:{&rows})for(const auto& root:*names){
  const bool obf=root.name==ROOT_CSTR("thdi.q"),raw=root.name==ROOT_CSTR("com.thdi.helpers.TextureHelper");if(!obf&&!raw)continue;
  const auto trigger=obf?ROOT_CSTR("thdi.c"):ROOT_CSTR("com.thdi.features.Hastage");const auto aim=obf?ROOT_CSTR("thdi.h"):ROOT_CSTR("com.thdi.features.tosloi");const auto dispatch=obf?ROOT_CSTR("thdi.a"):ROOT_CSTR("com.thdi.api.event.RenderFrame");
  if(root.loader=="null")continue;bool t=false,a=false,d=false;
  for(const auto& row:rows){if(row.loader!=root.loader)continue;t|=row.name==trigger&&row.parent==root.name;a|=row.name==aim&&row.parent==root.name;d|=row.name==dispatch;}
  if(t&&a&&d)return true;
 }return false;
}
inline uint64_t LiveClassBirth(HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:0;}
inline std::wstring FindClassDiagnosticTool(HANDLE process){
 std::vector<std::filesystem::path> candidates;wchar_t configured[32768]{};auto n=GetEnvironmentVariableW(L"ROOT_JCMD_PATH",configured,32768);if(n&&n<32768)candidates.emplace_back(configured);
 wchar_t image[32768]{};DWORD size=32768;if(QueryFullProcessImageNameW(process,0,image,&size))candidates.push_back(std::filesystem::path(image).parent_path()/L"jcmd.exe");
 n=GetEnvironmentVariableW(L"JAVA_HOME",configured,32768);if(n&&n<32768)candidates.push_back(std::filesystem::path(configured)/L"bin"/L"jcmd.exe");
 for(const auto& path:candidates){auto spelling=path.wstring();if(spelling.size()<3||spelling[1]!=L':'||spelling.find_first_of(L"\"\r\n")!=spelling.npos||_wcsicmp(path.filename().c_str(),L"jcmd.exe"))continue;
  const auto attr=GetFileAttributesW(spelling.c_str());if(attr!=INVALID_FILE_ATTRIBUTES&&!(attr&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))&&GetDriveTypeW(spelling.substr(0,3).c_str())==DRIVE_FIXED)return spelling;
 }return {};
}
inline bool QueryLiveClasses(const std::wstring& tool,uint32_t pid,std::string& output,const std::atomic<bool>& cancel){
 output.clear();SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE read{},write{};if(!CreatePipe(&read,&write,&sa,0))return false;
 struct Close{HANDLE h;~Close(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}}readOwned{read},writeOwned{write};SetHandleInformation(read,HANDLE_FLAG_INHERIT,0);
 SIZE_T bytes{};InitializeProcThreadAttributeList(nullptr,1,0,&bytes);std::vector<unsigned char> storage(bytes);auto attributes=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
 if(!InitializeProcThreadAttributeList(attributes,1,0,&bytes))return false;
 struct Attr{LPPROC_THREAD_ATTRIBUTE_LIST p;~Attr(){DeleteProcThreadAttributeList(p);}}attr{attributes};
 HANDLE inherited[]={write};if(!UpdateProcThreadAttribute(attributes,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,sizeof(inherited),nullptr,nullptr))return false;
 STARTUPINFOEXW start{};start.StartupInfo.cb=sizeof(start);start.StartupInfo.dwFlags=STARTF_USESTDHANDLES;start.StartupInfo.hStdOutput=write;start.StartupInfo.hStdError=write;start.StartupInfo.hStdInput=nullptr;start.lpAttributeList=attributes;PROCESS_INFORMATION info{};
 std::wstring command=L"\""+tool+L"\" "+std::to_wstring(pid)+L" VM.class_hierarchy";
 if(!CreateProcessW(tool.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT,nullptr,nullptr,&start.StartupInfo,&info))return false;
 Close child{info.hProcess},thread{info.hThread};CloseHandle(write);writeOwned.h=nullptr;
 const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(12);bool ok=true;
 while(true){DWORD available{};if(!PeekNamedPipe(read,nullptr,0,nullptr,&available,nullptr)){if(GetLastError()==ERROR_BROKEN_PIPE)break;ok=false;break;}
  if(available){char chunk[65536];DWORD got{};if(output.size()+std::min<DWORD>(available,sizeof(chunk))>16*1024*1024||!ReadFile(read,chunk,std::min<DWORD>(available,sizeof(chunk)),&got,nullptr)){ok=false;break;}output.append(chunk,got);}
  else if(WaitForSingleObject(child.h,0)==WAIT_OBJECT_0)break;
  if(cancel.load()||std::chrono::steady_clock::now()>deadline){ok=false;break;}if(!available)Sleep(10);
 }
 if(!ok){TerminateProcess(child.h,1);WaitForSingleObject(child.h,1000);return false;}
 DWORD code{};return GetExitCodeProcess(child.h,&code)&&code==0;
}
inline void ReviewLiveJvmClasses(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel){
 if(cancel.load())return;const auto pid=GetProcessId(process);const auto birth=LiveClassBirth(process);auto tool=FindClassDiagnosticTool(process);
 if(!pid||!birth||tool.empty()){summary.activity.push_back({"live_jvm_classes","unavailable",0});summary.notes.push_back(ROOT_STRING("Live JVM class query unavailable: trusted local JDK jcmd.exe required beside Java, in JAVA_HOME/bin or at ROOT_JCMD_PATH. Startup observer is not required. Tool absence is a coverage gap."));return;}
 std::string first,second;if(!QueryLiveClasses(tool,pid,first,cancel)||!QueryLiveClasses(tool,pid,second,cancel)||birth!=LiveClassBirth(process)||WaitForSingleObject(process,0)!=WAIT_TIMEOUT){summary.activity.push_back({"live_jvm_classes","unavailable",0});return;}
 auto a=ParseLiveClasses(first,pid),b=ParseLiveClasses(second,pid);if(a.empty()||b.empty()){summary.activity.push_back({"live_jvm_classes","unavailable",0});return;}
 summary.activity.push_back({"live_jvm_classes","observed",b.size()});
 if(HasThdiClassCohort(a)&&HasThdiClassCohort(b)){
  Detection d;d.message=ROOT_STRING("THDI loaded-class cohort (review)");d.severity=Severity::Warning;d.hits=1;
  d.evidence=ROOT_STRING("The live JVM diagnostic interface reported the reviewed THDI feature base, triggerbot-class name, aim-class name and dispatcher in the same class-loader data scope in two queries to this retained PID and creation time. Both feature classes inherit from that feature base. This is structured loaded-class naming/relationship evidence, not a bytecode identity, active feature execution, the injection API, a caller identity or proof of self-destruct. Names can be copied. No custom agent was loaded and no restart was required.");summary.detections.push_back(std::move(d));
 }
 summary.notes.push_back(ROOT_STRING("Live JVM class inspection used the supported VM.class_hierarchy diagnostic command twice. This can start the JVM attach listener and has JVM-reported medium impact. No custom agent or class retransformation is used. Each child query is capped at 12 seconds/16 MiB, parser at 100,000 classes. Only the helper process is stopped on timeout; the game is never terminated. Tool/output authenticity and same-user JVM access are assumed; unsupported or denied queries are unavailable coverage."));
}
}
