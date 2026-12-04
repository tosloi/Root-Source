#include "scanner/WindowsHistoryChecks.hpp"
#include "scanner/HistoryEvidence.hpp"
#include "scanner/ContextObservations.hpp"
#include <TlHelp32.h>
#include <winevt.h>
#include <sddl.h>
#include <ntsecapi.h>
#include <shlobj.h>
#include <filesystem>
#include <functional>
#include <optional>
#include <chrono>
#include <array>
#include <sstream>
#include "json.hpp"
namespace scanner {
namespace history_review {
using Clock=std::chrono::steady_clock;
struct Handle {HANDLE h{INVALID_HANDLE_VALUE};~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}operator HANDLE()const{return h;}};
struct Key {HKEY h{};~Key(){if(h)RegCloseKey(h);}};
struct Event {EVT_HANDLE h{};~Event(){if(h)EvtClose(h);}};
struct Service {SC_HANDLE h{};~Service(){if(h)CloseServiceHandle(h);}};
std::string Utf8(const std::wstring& s){if(s.empty())return {};int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),int(s.size()),nullptr,0,nullptr,nullptr);if(n<=0)return {};std::string out(n,0);WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),int(s.size()),out.data(),n,nullptr,nullptr);return out;}
uint64_t Ticks(){FILETIME ft{};GetSystemTimeAsFileTime(&ft);return uint64_t(ft.dwHighDateTime)<<32|ft.dwLowDateTime;}
uint64_t LogonTime(){
 Handle token;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h))return 0;TOKEN_STATISTICS stats{};DWORD n{};
 if(!GetTokenInformation(token,TokenStatistics,&stats,sizeof(stats),&n))return 0;
 HMODULE dll=LoadLibraryW(L"secur32.dll");if(!dll)return 0;
 auto query=reinterpret_cast<NTSTATUS(NTAPI*)(PLUID,PSECURITY_LOGON_SESSION_DATA*)>(GetProcAddress(dll,"LsaGetLogonSessionData"));
 auto release=reinterpret_cast<NTSTATUS(NTAPI*)(PVOID)>(GetProcAddress(dll,"LsaFreeReturnBuffer"));
 PSECURITY_LOGON_SESSION_DATA data{};uint64_t time=0;if(query&&release&&query(&stats.AuthenticationId,&data)>=0&&data){time=uint64_t(data->LogonTime.QuadPart);release(data);}FreeLibrary(dll);return time;
}
struct Context {
 ScanSummary& out;const std::atomic<bool>& cancel;Clock::time_point end{Clock::now()+std::chrono::seconds(18)};
 bool Stop()const{return cancel.load()||Clock::now()>=end;}
 void Log(const std::string& code,const std::string& status,size_t count=0){
  auto found=std::find_if(out.activity.begin(),out.activity.end(),[&](const auto& item){return item.code==code;});
  if(found==out.activity.end())out.activity.push_back({code,status,count});else *found={code,status,count};
 }
 void Note(const std::string& s){out.notes.push_back("Windows history: "+s);}
 void Observe(const std::string& s){RecordContextObservation(out,s);}
 void Review(const std::string& name,const std::string& detail){Detection d;d.message=name;d.evidence=detail;d.severity=Severity::Warning;d.hits=1;out.detections.push_back(std::move(d));}
};
std::vector<unsigned char> ReadLocal(const std::filesystem::path& path,size_t cap,Context& c,Clock::time_point localEnd=Clock::time_point::max()){
 if(c.Stop())return {};Handle file{CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr)};
 if(file.h==INVALID_HANDLE_VALUE)return {};BY_HANDLE_FILE_INFORMATION info{};LARGE_INTEGER size{};
 if(GetFileType(file)!=FILE_TYPE_DISK||!GetFileInformationByHandle(file,&info)||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||!GetFileSizeEx(file,&size)||size.QuadPart<=0||uint64_t(size.QuadPart)>cap)return {};
 std::vector<unsigned char> data(size_t(size.QuadPart));size_t off=0;while(off<data.size()&&!c.Stop()&&Clock::now()<localEnd){DWORD got{},take=DWORD(std::min(size_t(256*1024),data.size()-off));if(!ReadFile(file,data.data()+off,take,&got,nullptr)||!got)return {};off+=got;}if(off!=data.size())return {};return data;
}
std::optional<DWORD> Dword(HKEY root,const wchar_t* path,const wchar_t* name){DWORD n{},type{},len=sizeof(n);if(RegGetValueW(root,path,name,RRF_RT_REG_DWORD,&type,&n,&len)!=ERROR_SUCCESS)return {};return n;}
__declspec(noinline) void Recycle(Context& c,uint64_t logon){
 c.Log("recycle","unavailable");
 Handle token;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h)){c.Note("recycle-bin owner unavailable.");return;}
 DWORD bytes{};GetTokenInformation(token,TokenUser,nullptr,0,&bytes);if(bytes>65536||!bytes)return;std::vector<unsigned char> data(bytes);if(!GetTokenInformation(token,TokenUser,data.data(),bytes,&bytes))return;
 LPWSTR sid{};if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,&sid))return;std::wstring owner(sid);LocalFree(sid);
 size_t checked=0,changed=0;const auto drives=GetLogicalDrives();
 for(int i=0;i<26&&!c.Stop();++i)if(drives&(1u<<i)){std::wstring root{wchar_t('A'+i),L':',L'\\'};if(GetDriveTypeW(root.c_str())!=DRIVE_FIXED)continue;
  auto path=std::filesystem::path(root)/L"$Recycle.Bin"/owner;WIN32_FILE_ATTRIBUTE_DATA info{};
  if(GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&info)&&!(info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)){++checked;auto t=uint64_t(info.ftLastWriteTime.dwHighDateTime)<<32|info.ftLastWriteTime.dwLowDateTime;if(logon&&t>=logon&&t<=Ticks())++changed;}
 }
 c.Log("recycle",checked?"observed":"unavailable",changed);
 c.Observe("Recycle-bin directory inventory for the scanner's Windows user: "+std::to_string(checked)+" accessible local fixed-drive directories; "+std::to_string(changed)+" changed since this user's logon. Directory changes also occur during ordinary recycle-bin use and do not prove evidence deletion");
}
__declspec(noinline) void Registry(Context& c,uint64_t logon){
 auto install=Dword(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",L"InstallDate");
 if(install){const auto now=(Ticks()/10000000ull)-11644473600ull;if(*install<1000000000u||uint64_t(*install)>now+86400)c.Review("Windows install date inconsistency (review)","InstallDate falls outside a plausible past range relative to the scanner's clock. Clock errors, upgrades, imaging and management tools must be reviewed; this is not proof of spoofing.");}
 else c.Note("Windows InstallDate unavailable; not interpreted as tampering.");
 size_t roots=0,users=0,entries=0,older=0;const auto now=Ticks();
 for(const auto path:{L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings"}){
  if(c.Stop())break;Key root;if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,path,0,KEY_READ,&root.h)!=ERROR_SUCCESS)continue;++roots;
  for(DWORD i=0;i<256&&!c.Stop();++i){wchar_t name[256];DWORD len=256;auto status=RegEnumKeyExW(root.h,i,name,&len,nullptr,nullptr,nullptr,nullptr);if(status==ERROR_NO_MORE_ITEMS)break;if(status!=ERROR_SUCCESS)continue;Key user;if(RegOpenKeyExW(root.h,name,0,KEY_QUERY_VALUE,&user.h)!=ERROR_SUCCESS)continue;++users;
   for(DWORD j=0;j<4096&&!c.Stop();++j){wchar_t value[2048];DWORD n=2048,type{},size=64;unsigned char bytes[64]{};status=RegEnumValueW(user.h,j,value,&n,nullptr,&type,bytes,&size);if(status==ERROR_NO_MORE_ITEMS)break;if(status!=ERROR_SUCCESS||type!=REG_BINARY||size!=24)continue;uint64_t t{};std::memcpy(&t,bytes,8);if(t<125911584000000000ull||t>now)continue;++entries;if(logon&&t<logon)++older;}
  }
 }
 c.Log("windows_history",roots?"limited":"unavailable",entries);
 c.Observe("BAM retention inventory: "+std::to_string(roots)+" accessible current-control-set roots, "+std::to_string(users)+" user branches, "+std::to_string(entries)+" plausible execution-history timestamps, "+std::to_string(older)+" before the scanner user's logon. Retention, Windows updates and permissions prevent an absence-based cleaning conclusion");
 Key mini;if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\MiniNt",0,KEY_READ,&mini.h)==ERROR_SUCCESS)c.Observe("Windows PE MiniNt configuration key is present. Legitimate PE environments use it; its presence alone does not establish an event-log exploit");
 for(HKEY root:{HKEY_LOCAL_MACHINE,HKEY_CURRENT_USER}){auto policy=Dword(root,L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",L"EnableScriptBlockLogging");if(policy&&!*policy)c.Observe("PowerShell script-block logging has an explicit disabled policy in "+std::string(root==HKEY_LOCAL_MACHINE?"machine":"current-user")+" configuration. Administrative policy is not proof of a history bypass");}
}
std::vector<unsigned char> UnpackPrefetch(std::vector<unsigned char> data){
 if(data.size()<8||std::memcmp(data.data(),"MAM",3))return data;
 if(data[3]!=4)return {};const auto size=history::U32(data,4);if(size<0x70||size>16*1024*1024)return {};
 auto dll=GetModuleHandleW(L"ntdll.dll");auto workspace=reinterpret_cast<LONG(NTAPI*)(USHORT,PULONG,PULONG)>(GetProcAddress(dll,"RtlGetCompressionWorkSpaceSize"));
 auto decompress=reinterpret_cast<LONG(NTAPI*)(USHORT,PUCHAR,ULONG,PUCHAR,ULONG,PULONG,PVOID)>(GetProcAddress(dll,"RtlDecompressBufferEx"));
 ULONG work{},fragment{},got{};if(!workspace||!decompress||workspace(4,&work,&fragment)<0||work>16*1024*1024)return {};
 std::vector<unsigned char> out(size),buffer(work);if(decompress(4,out.data(),size,data.data()+8,ULONG(data.size()-8),&got,buffer.data())<0||got!=size)return {};return out;
}
std::wstring LocalPath(const std::string& text){
 if(text.size()>2048)return {};std::wstring value(text.begin(),text.end());
 if(value.starts_with(L"\\DEVICE\\")||value.starts_with(L"\\Device\\")){for(wchar_t drive=L'A';drive<=L'Z';++drive){wchar_t letter[]{drive,L':',0},device[1024]{};if(!QueryDosDeviceW(letter,device,1024))continue;std::wstring prefix(device);if(value.size()>prefix.size()&&_wcsnicmp(value.c_str(),prefix.c_str(),prefix.size())==0&&value[prefix.size()]==L'\\'){value=std::wstring(letter)+value.substr(prefix.size());break;}}}
 if(value.size()<3||value[1]!=L':'||value[2]!=L'\\')return {};std::wstring root=value.substr(0,3);if(GetDriveTypeW(root.c_str())!=DRIVE_FIXED)return {};return value;
}
__declspec(noinline) void Prefetch(Context& c,const std::filesystem::path& windows){
 c.Log("prefetch","unavailable");
 auto deadline=Clock::now()+std::chrono::seconds(3);size_t parsed=0,failed=0,scripts=0,missing=0;uint64_t bytes=0;std::error_code ec;
 std::filesystem::directory_iterator it(windows/L"Prefetch",ec),end;if(ec){c.Note("Prefetch directory unavailable (permissions or Windows configuration); script and executable history incomplete.");return;}
 for(;it!=end&&!ec&&!c.Stop()&&Clock::now()<deadline&&parsed+failed<128&&bytes<48*1024*1024;it.increment(ec)){
  if(history::Lower(it->path().extension().string())!=".pf")continue;auto raw=ReadLocal(it->path(),4*1024*1024,c,deadline);bytes+=raw.size();auto unpack=DecodePrefetchForReview(std::move(raw));auto pf=history::ParsePrefetch(unpack);if(!pf.valid){++failed;continue;}++parsed;
  for(const auto& file:pf.files){if(history::Lower(pf.executable)=="cmd.exe"&&history::ScriptReference(file))++scripts;
   auto path=LocalPath(file);if(path.empty())continue;auto base=history::Lower(std::filesystem::path(path).filename().string());if(base!=history::Lower(pf.executable)||!base.ends_with(".exe"))continue;
   const auto attrs=GetFileAttributesW(path.c_str());if(attrs==INVALID_FILE_ATTRIBUTES){const auto error=GetLastError();if(error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND)++missing;}
  }
 }
 c.Log("prefetch",parsed?"limited":"unavailable",parsed);
 c.Observe("Bounded Prefetch inspection: "+std::to_string(parsed)+" structurally valid files, "+std::to_string(failed)+" unreadable/unsupported files; "+std::to_string(scripts)+" CMD script references, "+std::to_string(missing)+" executable references currently missing on resolved local fixed drives. A reference does not prove script execution; missing files may be updates or uninstalls");
 c.Note("Prefetch coverage is limited to 128 artifacts/48 MiB/three seconds; unsupported compressed variants, Unicode-only references and older history may be unavailable.");
}
std::string DataField(const std::wstring& xml,const std::wstring& name){
 for(const auto quote:{L'\'',L'"'}){auto marker=std::wstring(L"Name=")+quote+name+quote;auto p=xml.find(marker);if(p==xml.npos)continue;p=xml.find(L'>',p);if(p==xml.npos)return {};auto end=xml.find(L"</Data>",p);if(end==xml.npos||end-p>1024)return {};auto s=Utf8(xml.substr(p+1,end-p-1));
  for(const auto& [from,to]:std::array<std::pair<std::string,std::string>,5>{{{"&amp;","&"},{"&lt;","<"},{"&gt;",">"},{"&quot;","\""},{"&apos;","'"}}}){size_t at=0;while((at=s.find(from,at))!=s.npos){s.replace(at,from.size(),to);at+=to.size();}}return s;}
 return {};
}
struct ServiceInventory {std::map<std::string,std::string> displayToName;size_t queried{},running{},stopped{},unavailable{};};
__declspec(noinline) ServiceInventory Services(Context& c){
 c.Log("services","unavailable");ServiceInventory result;Service scm{OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT)};if(!scm.h){c.Note("service manager unavailable.");return result;}
 for(const auto name:{L"EventLog",L"SysMain",L"PcaSvc",L"DPS",L"Schedule",L"Bam",L"DiagTrack",L"WSearch",L"WinDefend"}){
  if(c.Stop())break;Service service{OpenServiceW(scm.h,name,SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG)};if(!service.h){++result.unavailable;continue;}
  SERVICE_STATUS_PROCESS status{};DWORD n{};if(!QueryServiceStatusEx(service.h,SC_STATUS_PROCESS_INFO,reinterpret_cast<LPBYTE>(&status),sizeof(status),&n)){++result.unavailable;continue;}++result.queried;if(status.dwCurrentState==SERVICE_RUNNING)++result.running;else if(status.dwCurrentState==SERVICE_STOPPED)++result.stopped;
  wchar_t display[1024];DWORD len=1024;if(GetServiceDisplayNameW(scm.h,name,display,&len))result.displayToName.emplace(Utf8(display),Utf8(name));
 }
 c.Log("services",result.unavailable?"limited":"observed",result.queried);
 c.Observe("Service inventory: "+std::to_string(result.queried)+" queried, "+std::to_string(result.running)+" running, "+std::to_string(result.stopped)+" stopped, "+std::to_string(result.unavailable)+" unavailable. Demand-start, disabled, shared-host and delayed-start services are normal configurations; process creation time is not a service restart record");return result;
}
__declspec(noinline) void EventLogs(Context& c,const ServiceInventory& services,uint64_t boot){
 c.Log("event_logs","unavailable");
 size_t clearCount=0,registryDeleted=0,storage=0,events=0,unavailable=0;history::ServiceSequence sequence;auto deadline=Clock::now()+std::chrono::seconds(3);
 Event renderer{EvtCreateRenderContext(0,nullptr,EvtRenderContextSystem)};if(!renderer.h){c.Note("event system renderer unavailable.");return;}
 for(const auto channel:{L"System",L"Security",L"Microsoft-Windows-Storage-ClassPnP/Operational"}){
  if(c.Stop()||Clock::now()>=deadline)break;
  Event config{EvtOpenChannelConfig(nullptr,channel,0)};if(config.h){DWORD n{};EVT_VARIANT enabled{};bool active=EvtGetChannelConfigProperty(config.h,EvtChannelConfigEnabled,0,sizeof(enabled),&enabled,&n)&&(enabled.Type&EVT_VARIANT_TYPE_MASK)==EvtVarTypeBoolean&&enabled.BooleanVal;
   EvtGetChannelConfigProperty(config.h,EvtChannelLoggingConfigLogFilePath,0,0,nullptr,&n);if(active&&n&&n<65536){std::vector<unsigned char> bytes(n);if(EvtGetChannelConfigProperty(config.h,EvtChannelLoggingConfigLogFilePath,0,n,reinterpret_cast<EVT_VARIANT*>(bytes.data()),&n)){auto v=reinterpret_cast<EVT_VARIANT*>(bytes.data());if((v->Type&EVT_VARIANT_TYPE_MASK)==EvtVarTypeString&&v->StringVal){wchar_t path[32768];auto count=ExpandEnvironmentStringsW(v->StringVal,path,32768);if(count&&count<=32768){auto attr=GetFileAttributesW(path);if(attr!=INVALID_FILE_ATTRIBUTES&&(attr&FILE_ATTRIBUTE_READONLY))c.Review("Active event log file is read-only (review)","An enabled channel's configured log file has the read-only attribute. Configuration and maintenance need review; this does not identify an actor or prove a logging bypass.");}}}}
  }
  Event query{EvtQuery(nullptr,channel,L"*[System[(EventID=104 or EventID=1102 or EventID=7036 or EventID=4657 or EventID=507) and TimeCreated[timediff(@SystemTime) <= 86400000]]]",EvtQueryChannelPath|EvtQueryForwardDirection)};
  if(!query.h){++unavailable;continue;}
  while(!c.Stop()&&Clock::now()<deadline&&events<2048){EVT_HANDLE raw{};DWORD count{};if(!EvtNext(query.h,1,&raw,25,0,&count)){if(GetLastError()!=ERROR_NO_MORE_ITEMS)++unavailable;break;}Event event{raw};++events;
   DWORD n{},properties{};EvtRender(renderer.h,event.h,EvtRenderEventValues,0,nullptr,&n,&properties);if(!n||n>65536)continue;std::vector<unsigned char> values(n);if(!EvtRender(renderer.h,event.h,EvtRenderEventValues,n,values.data(),&n,&properties)||properties<=EvtSystemTimeCreated)continue;
   auto v=reinterpret_cast<EVT_VARIANT*>(values.data());if((v[EvtSystemProviderName].Type&EVT_VARIANT_TYPE_MASK)!=EvtVarTypeString||!v[EvtSystemProviderName].StringVal||(v[EvtSystemEventID].Type&EVT_VARIANT_TYPE_MASK)!=EvtVarTypeUInt16||(v[EvtSystemTimeCreated].Type&EVT_VARIANT_TYPE_MASK)!=EvtVarTypeFileTime)continue;
   auto provider=Utf8(v[EvtSystemProviderName].StringVal);auto id=v[EvtSystemEventID].UInt16Val;auto time=v[EvtSystemTimeCreated].FileTimeVal;if(time<boot||time>Ticks())continue;
   if(history::ClearedLog(id,provider)){++clearCount;continue;}if(history::StorageEvent(id,provider)){++storage;continue;}
   if(!((id==7036&&provider=="Service Control Manager")||(id==4657&&provider=="Microsoft-Windows-Security-Auditing")))continue;
   EvtRender(nullptr,event.h,EvtRenderEventXml,0,nullptr,&n,&properties);if(n>256*1024||!n)continue;std::vector<wchar_t> xml(n/2+1);if(!EvtRender(nullptr,event.h,EvtRenderEventXml,n,xml.data(),&n,&properties))continue;
   if(id==4657){if(history::RegistryValueDeleted(id,provider,DataField(xml.data(),L"OperationType"),DataField(xml.data(),L"ObjectName"),DataField(xml.data(),L"ObjectValueName")))++registryDeleted;continue;}
   auto display=DataField(xml.data(),L"param1"),state=history::Lower(DataField(xml.data(),L"param2"));if(services.displayToName.contains(display))sequence.Add(services.displayToName.at(display),state);
  }
 }
 if(registryDeleted)c.Observe("Provider-validated registry value deletion audit records: "+std::to_string(registryDeleted)+" IFEO Debugger or BAM executable values since boot. This records deletion when registry auditing was enabled; it does not establish the purpose, delete an entire key, or prove a cheat bypass");
 if(clearCount)c.Review("Event log clearing recorded (review)",std::to_string(clearCount)+" provider-validated log-clear events were retained since boot within the 24-hour query. Windows recorded a clear, which may be authorized administration; the record does not establish cheating or motive.");
 c.Observe("Recorded service stop/start sequences since boot: "+std::to_string(sequence.restarted.size())+" monitored services. Only retained chronological SCM state pairs with recognized state text are counted; normal updates and maintenance can restart services");
 if(storage)c.Observe("Storage-ClassPnP event 507 records since boot: "+std::to_string(storage)+". This provider's storage activity is not sufficient to identify a FAT32 file modification, a writer, or cheat execution");
 c.Log("event_logs",unavailable||c.Stop()||Clock::now()>=deadline||events>=2048?"limited":"observed",events);
 c.Note("Event coverage: "+std::to_string(events)+" retained events examined, "+std::to_string(unavailable)+" unavailable queries/reads; 24 hours, 2048 events and three seconds maximum. Localized unrecognized SCM states, disabled channels, unavailable Security access and pruned records are not absence evidence.");
}
void ScanMemory(HANDLE process,size_t budget,Clock::time_point deadline,Context& c,const std::function<void(std::string_view)>& consume,size_t& read){
 SYSTEM_INFO info{};GetSystemInfo(&info);uintptr_t address=uintptr_t(info.lpMinimumApplicationAddress),max=uintptr_t(info.lpMaximumApplicationAddress);std::vector<char> buffer(256*1024);std::string tail;uintptr_t priorEnd=0;size_t regions=0;
 while(address<max&&!c.Stop()&&Clock::now()<deadline&&read<budget&&regions++<100000){MEMORY_BASIC_INFORMATION region{};if(!VirtualQueryEx(process,reinterpret_cast<void*>(address),&region,sizeof(region)))break;auto base=uintptr_t(region.BaseAddress);if(!region.RegionSize||base>UINTPTR_MAX-region.RegionSize)break;address=base+region.RegionSize;
  const DWORD protect=region.Protect&255;bool readable=protect==PAGE_READONLY||protect==PAGE_READWRITE||protect==PAGE_WRITECOPY||protect==PAGE_EXECUTE_READ||protect==PAGE_EXECUTE_READWRITE||protect==PAGE_EXECUTE_WRITECOPY;
  if(region.State!=MEM_COMMIT||!readable||(region.Protect&(PAGE_GUARD|PAGE_NOACCESS))){tail.clear();continue;}
  for(size_t offset=0;offset<region.RegionSize&&!c.Stop()&&Clock::now()<deadline&&read<budget;){size_t take=std::min({buffer.size(),region.RegionSize-offset,budget-read});SIZE_T got{};auto here=base+offset;
   if(ReadProcessMemory(process,reinterpret_cast<void*>(here),buffer.data(),take,&got)&&got){if(here!=priorEnd)tail.clear();std::string chunk=tail+std::string(buffer.data(),got);consume(chunk);
    // Scan both UTF-16 alignments without retaining non-public account data.
    for(size_t alignment=0;alignment<2;++alignment){std::string wide;wide.reserve(chunk.size()/2);for(size_t i=alignment;i+1<chunk.size();i+=2)wide.push_back(chunk[i+1]==0?chunk[i]:'\0');consume(wide);}
    tail=chunk.substr(chunk.size()>1024?chunk.size()-1024:0);priorEnd=here+got;read+=got;
   }else{tail.clear();read+=take;}offset+=take;
  }
 }
}
__declspec(noinline) std::set<wchar_t> FatDrives(Context& c){std::set<wchar_t> drives;const auto mask=GetLogicalDrives();for(int i=0;i<26&&!c.Stop();++i)if(mask&(1u<<i)){std::wstring root{wchar_t('A'+i),L':',L'\\'};auto type=GetDriveTypeW(root.c_str());if(type!=DRIVE_FIXED&&type!=DRIVE_REMOVABLE)continue;wchar_t fs[32];if(GetVolumeInformationW(root.c_str(),nullptr,0,nullptr,nullptr,nullptr,fs,32)&&_wcsicmp(fs,L"FAT32")==0)drives.insert(wchar_t('A'+i));}c.Log("storage","limited",drives.size());c.Observe("FAT32 inventory: "+std::to_string(drives.size())+" local fixed/removable drive letters. A FAT32 volume is ordinary storage and cannot establish modification or a bypass");return drives;}
__declspec(noinline) void AccountsAndFat(Context& c,HANDLE target,const std::set<wchar_t>& fat){
 std::set<std::string> mc,launcher,discord,fatPaths;std::map<std::string,std::string> discordNames;size_t targetBytes=0,otherBytes=0,discordBytes=0;auto deadline=Clock::now()+std::chrono::seconds(2);
 if(target)ScanMemory(target,128*1024*1024,deadline,c,[&](std::string_view s){history::MinecraftNames(s,mc);},targetBytes);
 const auto memoryNames=mc;
 wchar_t profile[MAX_PATH];if(SUCCEEDED(SHGetFolderPathW(nullptr,CSIDL_PROFILE,nullptr,SHGFP_TYPE_CURRENT,profile))){auto raw=ReadLocal(std::filesystem::path(profile)/L".lunarclient/settings/game/accounts.json",2*1024*1024,c);
  if(!raw.empty()){auto json=nlohmann::json::parse(raw.begin(),raw.end(),nullptr,false);size_t nodes=0;std::function<void(const nlohmann::json&,int)> visit=[&](const auto& value,int depth){if(depth>16||++nodes>4096||mc.size()>=64)return;if(value.is_object()){for(auto it=value.begin();it!=value.end();++it){if((it.key()=="name"||it.key()=="mcUsername")&&it->is_string()){auto n=it->template get<std::string>();if(history::Name(n)){mc.insert(n);launcher.insert(n);}}else if(it->is_structured())visit(*it,depth+1);}}else if(value.is_array())for(const auto& item:value)visit(item,depth+1);};if(!json.is_discarded())visit(json,0);}
 }
 deadline=Clock::now()+std::chrono::seconds(2);Handle snapshot{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)};PROCESSENTRY32W entry{sizeof(entry)};size_t count=0;
 if(snapshot.h!=INVALID_HANDLE_VALUE&&Process32FirstW(snapshot,&entry))do{
  if(c.Stop()||Clock::now()>=deadline||count>=6||otherBytes>=128*1024*1024)break;
  bool disc=_wcsicmp(entry.szExeFile,L"Discord.exe")==0||_wcsicmp(entry.szExeFile,L"DiscordPTB.exe")==0||_wcsicmp(entry.szExeFile,L"DiscordCanary.exe")==0;
  bool search=!fat.empty()&&_wcsicmp(entry.szExeFile,L"SearchIndexer.exe")==0;if(!disc&&!search)continue;++count;
  Handle process{OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,entry.th32ProcessID)};if(!process.h){c.Note(std::string(disc?"Discord":"SearchIndexer")+" memory unavailable (access or process exit).");continue;}
  size_t bytes=0;ScanMemory(process,std::min(size_t(32*1024*1024),size_t(128*1024*1024)-otherBytes),deadline,c,[&](std::string_view s){if(disc)history::DiscordReferences(s,discord,&discordNames);if(search){for(size_t i=0;i+4<s.size()&&fatPaths.size()<128;++i){if(!fat.contains(wchar_t(std::toupper(static_cast<unsigned char>(s[i]))))||s[i+1]!=':'||s[i+2]!='\\')continue;size_t end=i+3;while(end<s.size()&&end-i<512&&static_cast<unsigned char>(s[end])>=32&&s[end]!='"'&&s[end]!='\0')++end;if(end==s.size()||end-i>=512)continue;auto path=history::Lower(std::string(s.substr(i,end-i)));if(path.ends_with(".exe")||path.ends_with(".dll")||path.ends_with(".zip")||path.ends_with(".res")||path.ends_with(".ico")||path.ends_with(".ini")||path.ends_with(".mui"))fatPaths.insert(path);i=end;}}},bytes);otherBytes+=bytes;if(disc)discordBytes+=bytes;
 }while(Process32NextW(snapshot,&entry));
 for(const auto& name:memoryNames)c.out.accountReferences.push_back({"minecraft",name,"","minecraft_memory"});
 for(const auto& name:launcher)c.out.accountReferences.push_back({"minecraft",name,"","lunar_cache"});
 for(const auto& id:discord)c.out.accountReferences.push_back({"discord",discordNames.contains(id)?discordNames.at(id):"",id,"discord_cache"});
 c.Log("minecraft_accounts",targetBytes||!launcher.empty()?"limited":"unavailable",mc.size());
 c.Log("discord_accounts",discordBytes?"limited":"unavailable",discord.size());
 c.Observe("Minecraft public-name references: "+std::to_string(mc.size())+" distinct names in bounded selected-process memory and this Windows user's Lunar account cache. Cached names are not proof of alternate-account ownership or cheating");
 c.Observe("Discord cached public-user references: "+std::to_string(discord.size())+" distinct identifiers in bounded accessible Discord process memory. These may include contacts or old cache entries, not signed-in accounts. No credentials, tokens or messages are extracted or exported");
 c.Observe("SearchIndexer FAT32 path references: "+std::to_string(fatPaths.size())+" distinct candidate paths on inventoried local FAT32 drive letters. Cached references do not prove access, execution or modification");
 c.Note("Account/path memory coverage: "+std::to_string(targetBytes)+" selected-process bytes attempted, "+std::to_string(otherBytes)+" auxiliary-process bytes attempted; per-stage two-second bounds, 128 MiB selected/128 MiB auxiliary maximum, six auxiliary processes. Inaccessible or unsampled memory is unknown; only public names/identifiers and their source categories are retained; no credentials or messages are exported.");
}
__declspec(noinline) void HiveHistory(Context& c,const std::filesystem::path& windows){
 size_t readable=0,valid=0,ifeo=0,bam=0;auto deadline=Clock::now()+std::chrono::seconds(3);
 for(const auto folder:{L"System32/config",L"System32/config/RegBack"})for(const auto name:{L"SOFTWARE",L"SYSTEM"}){
  if(c.Stop()||Clock::now()>=deadline)break;auto bytes=ReadLocal(windows/folder/name,128*1024*1024,c,deadline);if(bytes.empty())continue;++readable;auto parsed=history::ParseHive(bytes,[&]{return c.Stop()||Clock::now()>=deadline;});if(parsed.valid){++valid;ifeo+=parsed.freeIfeo;bam+=parsed.freeBam;}
 }
 if(ifeo||bam)c.Observe("Structurally linked free registry cells: "+std::to_string(ifeo)+" IFEO Debugger key candidates and "+std::to_string(bam)+" BAM user-key candidates in accessible stable live/RegBack hives. Free-cell remnants may be stale/reused and backup content is historical; they do not establish deletion time, actor, current configuration, or a bypass");
 c.Log("registry_history",valid?"limited":"unavailable",ifeo+bam);
 c.Note("Deleted-registry coverage: "+std::to_string(readable)+" bounded hive files readable, "+std::to_string(valid)+" stable REGF/HBIN images accepted. Live locked hives, empty/absent backups, transaction-log replay and VSS-only history are not recovered. Registry audit events are checked independently when retained and accessible. No snapshots are created, registry privileges changed, or system files written.");
}
}
using namespace history_review;
std::vector<unsigned char> DecodePrefetchForReview(std::vector<unsigned char> data){return UnpackPrefetch(std::move(data));}
void RunWindowsHistoryChecks(HANDLE process,uint32_t,ScanSummary& summary,const std::atomic<bool>& cancel){
 Context c{summary,cancel};if(c.Stop())return;
 for(const auto code:{"recycle","windows_history","services","event_logs","prefetch","storage","minecraft_accounts","discord_accounts","registry_history"})c.Log(code,"not_checked");
 try {wchar_t path[MAX_PATH];if(!GetWindowsDirectoryW(path,MAX_PATH)){c.Note("Windows directory unavailable.");return;}const std::filesystem::path windows(path);
 const auto logon=LogonTime(),now=Ticks(),uptime=GetTickCount64()*10000ull,boot=now>uptime?now-uptime:0;
 Recycle(c,logon);Registry(c,logon);const auto services=Services(c);EventLogs(c,services,boot);Prefetch(c,windows);const auto fat=FatDrives(c);AccountsAndFat(c,process,fat);HiveHistory(c,windows);
 if(c.Stop())c.Note(cancel.load()?"cancelled; remaining collectors incomplete.":"18-second scheduling limit reached; remaining collectors incomplete.");
 }catch(const std::exception&){c.Note("collector stopped after a C++ data/API error; earlier observations retained, remaining coverage incomplete.");}
}
}
