// Production collector bodies with test-only input admission. Actual memory reads and file parsing remain real.
// The profile API is redirected to owned JSON, and process enumeration admits only retained owned child PIDs.
#include <Windows.h>
#include <TlHelp32.h>
#include <shlobj.h>
#include <filesystem>
#include <set>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <thread>
std::wstring ownedProfile;std::set<DWORD> allowedChildren;
BOOL WINAPI OwnedFirst(HANDLE,LPPROCESSENTRY32W);
BOOL WINAPI OwnedNext(HANDLE,LPPROCESSENTRY32W);
HRESULT WINAPI OwnedProfilePath(HWND,int,HANDLE,DWORD,LPWSTR);
#define Process32FirstW OwnedFirst
#define Process32NextW OwnedNext
#define SHGetFolderPathW OwnedProfilePath
#include "scanner/WindowsHistoryChecks.cpp"
#undef Process32FirstW
#undef Process32NextW
#undef SHGetFolderPathW
#include "scanner/UserSignatures.hpp"
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
BOOL WINAPI OwnedFirst(HANDLE snapshot,LPPROCESSENTRY32W entry){if(!Process32FirstW(snapshot,entry))return FALSE;do{if(allowedChildren.contains(entry->th32ProcessID))return TRUE;}while(Process32NextW(snapshot,entry));return FALSE;}
BOOL WINAPI OwnedNext(HANDLE snapshot,LPPROCESSENTRY32W entry){while(Process32NextW(snapshot,entry))if(allowedChildren.contains(entry->th32ProcessID))return TRUE;return FALSE;}
HRESULT WINAPI OwnedProfilePath(HWND,int kind,HANDLE,DWORD,LPWSTR path){if(kind!=CSIDL_PROFILE||ownedProfile.size()>=MAX_PATH)return E_FAIL;wcscpy_s(path,MAX_PATH,ownedProfile.c_str());return S_OK;}
struct Workspace {
 std::filesystem::path root;std::vector<std::filesystem::path> files,dirs;bool created{};
 ~Workspace(){if(!created)return;std::error_code ec;for(const auto& path:files)std::filesystem::remove(path,ec);for(auto i=dirs.rbegin();i!=dirs.rend();++i)std::filesystem::remove(*i,ec);std::filesystem::remove(root,ec);}
 void Dir(const std::filesystem::path& relative){auto path=root/relative;if(!std::filesystem::create_directory(path))throw std::runtime_error("Owned directory unavailable");dirs.push_back(path);}
 void Write(const std::filesystem::path& path,const std::vector<unsigned char>& bytes){if(std::find(files.begin(),files.end(),path)==files.end())files.push_back(path);std::ofstream stream(path,std::ios::binary);stream.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());if(!stream)throw std::runtime_error("Owned data write failed");}
 void Text(const std::filesystem::path& path,const std::string& text){Write(path,{text.begin(),text.end()});}
};
struct Children {
 std::vector<PROCESS_INFORMATION> processes;
 ~Children(){for(auto& p:processes){if(WaitForSingleObject(p.hProcess,0)==WAIT_TIMEOUT){TerminateProcess(p.hProcess,0);WaitForSingleObject(p.hProcess,5000);}CloseHandle(p.hThread);CloseHandle(p.hProcess);}}
 HANDLE Spawn(Workspace& owned,const std::filesystem::path& binary,const std::string& payload){
  auto index=std::to_wstring(processes.size());auto data=owned.root/(L"payload-"+index+L".bin"),ready=owned.root/(L"ready-"+index+L".txt");owned.Text(data,payload);owned.files.push_back(ready);
  std::wstring command=L"\""+binary.wstring()+L"\" \""+data.wstring()+L"\" \""+ready.wstring()+L"\"";STARTUPINFOW startup{sizeof(startup)};PROCESS_INFORMATION p{};
  if(!CreateProcessW(binary.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&startup,&p))throw std::runtime_error("Owned child start failed");processes.push_back(p);
  for(unsigned attempt=0;attempt<200;++attempt){if(WaitForSingleObject(p.hProcess,0)!=WAIT_TIMEOUT)throw std::runtime_error("Owned child stopped");std::ifstream file(ready);DWORD pid{};if(file>>pid){if(pid!=p.dwProcessId)throw std::runtime_error("Owned child identity mismatch");return p.hProcess;}std::this_thread::sleep_for(std::chrono::milliseconds(10));}
  throw std::runtime_error("Owned child readiness timeout");
 }
};
using Buffer=std::vector<unsigned char>;
void Put(Buffer& b,size_t at,uint32_t value){memcpy(b.data()+at,&value,4);}void Word(Buffer& b,size_t at,uint16_t value){memcpy(b.data()+at,&value,2);}
struct Hive {
 Buffer b;size_t next=4128;
 explicit Hive(size_t size):b(size){memcpy(b.data(),"regf",4);Put(b,4,1);Put(b,8,1);Put(b,0x28,uint32_t(size-4096));memcpy(b.data()+4096,"hbin",4);Put(b,4104,uint32_t(size-4096));}
 uint32_t Cell(size_t size,bool free=false){size=(size+4+7)&~size_t(7);auto at=next;next+=size;Put(b,at,free?uint32_t(size):uint32_t(-int32_t(size)));return uint32_t(at-4096);}
 size_t Data(uint32_t cell){return 4100+cell;}
 uint32_t Nk(const std::string& name,uint32_t parent,bool free=false){auto cell=Cell(0x4c+name.size(),free);auto at=Data(cell);b[at]='n';b[at+1]='k';Word(b,at+2,0x20);Put(b,at+0x10,parent);Word(b,at+0x48,uint16_t(name.size()));memcpy(b.data()+at+0x4c,name.data(),name.size());return cell;}
 void Value(uint32_t nk,const std::string& name,uint32_t type,const Buffer& value){auto data=Cell(value.size());memcpy(b.data()+Data(data),value.data(),value.size());auto vk=Cell(20+name.size());auto at=Data(vk);b[at]='v';b[at+1]='k';Word(b,at+2,uint16_t(name.size()));Put(b,at+4,uint32_t(value.size()));Put(b,at+8,data);Put(b,at+12,type);Word(b,at+16,1);memcpy(b.data()+at+20,name.data(),name.size());auto list=Cell(4);Put(b,Data(list),vk);Put(b,Data(nk)+0x24,1);Put(b,Data(nk)+0x28,list);}
 Buffer Done(){Put(b,next,uint32_t(b.size()-next));uint32_t sum=0;for(size_t at=0;at<0x1fc;at+=4)sum^=scanner::history::U32(b,at);if(sum==0xffffffff)sum=0xfffffffe;else if(!sum)sum=1;Put(b,0x1fc,sum);return std::move(b);}
};
Buffer Wide(const std::wstring& text){Buffer result((text.size()+1)*2);memcpy(result.data(),text.data(),text.size()*2);return result;}
Buffer FixtureHive(size_t size,size_t opaqueCells=0){Hive h(size);for(size_t i=0;i<opaqueCells;++i)h.Cell(4);auto root=h.Nk("ROOT",0xffffffff),nt=h.Nk("Windows NT",root),version=h.Nk("CurrentVersion",nt),ifeo=h.Nk("Image File Execution Options",version),deleted=h.Nk("owned.exe",ifeo,true);h.Value(deleted,"Debugger",1,Wide(L"C:\\OwnedFixture\\stub.exe"));auto bam=h.Nk("bam",root),state=h.Nk("State",bam),users=h.Nk("UserSettings",state),sid=h.Nk("S-1-5-21-123",users,true);Buffer ticks(24);uint64_t stamp=134050000000000000ull;memcpy(ticks.data(),&stamp,8);h.Value(sid,"\\Device\\HarddiskVolume1\\owned.exe",3,ticks);return h.Done();}
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct Stop{~Stop(){protection::Shutdown();}} stop;
#endif

 const std::string eventKey="\\registry\\machine\\software\\microsoft\\windows nt\\currentversion\\image file execution options\\owned.exe";
 auto registryEvent=[&](unsigned id,const std::string& provider,const std::string& op,const std::string& key,const std::string& value){return scanner::history::RegistryValueDeleted(id,provider,op,key,value);};
 if(!registryEvent(4657,"Microsoft-Windows-Security-Auditing","%%1906",eventKey,"Debugger")||
    registryEvent(4657,"OtherProvider","%%1906",eventKey,"Debugger")||
    registryEvent(4657,"Microsoft-Windows-Security-Auditing","%%1905",eventKey,"Debugger")||
    registryEvent(4657,"Microsoft-Windows-Security-Auditing","%%1906",eventKey+"\\child","Debugger")||
    registryEvent(4657,"Microsoft-Windows-Security-Auditing","%%1906",eventKey,"OtherValue")||
    registryEvent(4656,"Microsoft-Windows-Security-Auditing","%%1906",eventKey,"Debugger"))throw std::runtime_error("Registry deletion event boundary changed");
 if(scanner::UserSignatures.size()!=1005)return 11;wchar_t self[32768]{};if(!GetModuleFileNameW(nullptr,self,32768))return 12;
 Workspace owned;owned.root=std::filesystem::path(self).parent_path()/(L"owned-collectors-"+std::to_wstring(GetCurrentProcessId()));if(!std::filesystem::create_directory(owned.root))throw std::runtime_error("Owned root exists");owned.created=true;
 for(const auto& path:{L"System32",L"System32/config",L"System32/config/RegBack",L"profile",L"profile/.lunarclient",L"profile/.lunarclient/settings",L"profile/.lunarclient/settings/game",L"processes"})owned.Dir(path);
 ownedProfile=(owned.root/L"profile").wstring();auto profile=owned.root/L"profile/.lunarclient/settings/game/accounts.json";
 std::vector<std::filesystem::path> hives;for(const auto* folder:{L"System32/config",L"System32/config/RegBack"})for(const auto* name:{L"SOFTWARE",L"SYSTEM"})hives.push_back(owned.root/folder/name);
 unsigned checks=0;std::atomic<bool> cancel{};
 auto hiveReview=[&](size_t expected){scanner::ScanSummary summary;scanner::history_review::Context context{summary,cancel};auto begin=std::chrono::steady_clock::now();scanner::history_review::HiveHistory(context,owned.root);size_t count=0;for(const auto& row:summary.activity)if(row.code=="registry_history")count=row.count;
  std::cout<<"Owned hive count="<<count<<" expected="<<expected<<" cancel="<<cancel.load()<<" elapsed_ms="<<std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count()<<std::endl;if(count!=expected||!summary.detections.empty())throw std::runtime_error("Owned hive coverage mismatch");++checks;};
 hiveReview(0);auto ownedSmallHive=FixtureHive(8192);for(const auto& path:hives)owned.Write(path,ownedSmallHive);hiveReview(8);
 auto malformed=ownedSmallHive;Put(malformed,0x1fc,0);owned.Write(hives[0],malformed);hiveReview(6);
 auto large=FixtureHive(32*1024*1024);for(const auto& path:hives)owned.Write(path,large);hiveReview(8);
 // Dense structural traversal must still reach linked private candidates under the original deadline.
 for(const auto& path:hives)owned.Write(path,ownedSmallHive);auto dense=FixtureHive(2*1024*1024,240000);owned.Write(hives[0],dense);hiveReview(8);
 {std::ofstream oversized(hives[0],std::ios::binary|std::ios::trunc);oversized.seekp(128*1024*1024);oversized.put(0);}hiveReview(6);cancel=true;hiveReview(0);cancel=false;
 // Only these owned binaries are admitted by test-only process enumeration.
 auto childSource=std::filesystem::path(self).parent_path()/L"owned-reference-child"/L"ReferenceChild.exe";
 auto discordExe=owned.root/L"processes/Discord.exe",indexExe=owned.root/L"processes/SearchIndexer.exe";
 std::filesystem::copy_file(childSource,discordExe);owned.files.push_back(discordExe);std::filesystem::copy_file(childSource,indexExe);owned.files.push_back(indexExe);Children children;
 std::string payload="Adding session: OwnedMem_123 \"mcUsername\":\"OwnedAscii123\" AudioContextSettingsMigrated:123456789012345678 \"_state.users\":{\"id\":\"223456789012345678\",\"username\":\"OwnedDiscord\"}";
 auto wide=Wide(L"Adding session: OwnedWide123 ");payload.append(reinterpret_cast<const char*>(wide.data()),wide.size());
 HANDLE discord=children.Spawn(owned,discordExe,payload),index=children.Spawn(owned,indexExe,std::string("Z:\\OwnedFixture\\control.exe")+char(0));allowedChildren={GetProcessId(discord),GetProcessId(index)};
 owned.Text(profile,"{\"accounts\":[{\"name\":\"OwnedCache123\"}]}");
 auto accounts=[&](HANDLE target,const std::set<wchar_t>& fat){scanner::ScanSummary summary;scanner::history_review::Context context{summary,cancel};auto begin=std::chrono::steady_clock::now();scanner::history_review::AccountsAndFat(context,target,fat);std::cout<<"Owned account rows="<<summary.accountReferences.size()<<" cancel="<<cancel.load()<<" elapsed_ms="<<std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count()<<std::endl;if(!summary.detections.empty())throw std::runtime_error("References became cheat findings");return summary;};
 auto summary=accounts(discord,{L'Z'});
 auto has=[&](const std::string& source,const std::string& name,const std::string& id=""){return std::any_of(summary.accountReferences.begin(),summary.accountReferences.end(),[&](const auto& row){return row.source==source&&row.name==name&&(id.empty()||row.id==id);});};
 if(!has("minecraft_memory","OwnedMem_123")||!has("minecraft_memory","OwnedWide123")||!has("minecraft_memory","OwnedAscii123")||!has("lunar_cache","OwnedCache123")||!has("discord_cache","OwnedDiscord","223456789012345678"))throw std::runtime_error("Owned positive account fields missing");++checks;
 bool pathSeen=false;for(const auto& note:summary.notes)pathSeen|=note.find("SearchIndexer FAT32 path references: 1 ")!=std::string::npos;if(!pathSeen)throw std::runtime_error("Owned path reference missing");++checks;
 cancel=true;auto cancelled=accounts(discord,{L'Z'});if(!cancelled.accountReferences.empty())throw std::runtime_error("Cancelled accounts emitted data");++checks;cancel=false;allowedChildren.clear();
 auto cache=accounts(nullptr,{});if(cache.accountReferences.size()!=1||cache.accountReferences[0].source!="lunar_cache")throw std::runtime_error("Owned cache-only reference missing");++checks;
 owned.Text(profile,"{invalid json");auto invalid=accounts(nullptr,{});if(!invalid.accountReferences.empty())throw std::runtime_error("Malformed cache accepted");++checks;
 std::string many="[";for(unsigned i=0;i<70;++i){if(i)many+=',';many+="{\"name\":\"OwnedCache"+std::to_string(100+i)+"\"}";}many+=']';owned.Text(profile,many);auto capped=accounts(nullptr,{});if(capped.accountReferences.size()!=64)throw std::runtime_error("Original64name cap changed");++checks;
 // Direct protected-parser cap and same-object association controls.
 std::set<std::string> parsedNames;std::string nameText;for(unsigned i=0;i<70;++i)nameText+="Adding session: OwnedName"+std::to_string(100+i)+" ";scanner::history::MinecraftNames(nameText,parsedNames);if(parsedNames.size()!=64)throw std::runtime_error("Minecraft memory name cap changed");++checks;
 std::set<std::string> parsedIds;std::map<std::string,std::string> parsedUsers;std::string idText;for(unsigned i=0;i<130;++i)idText+="AudioContextSettingsMigrated:"+std::to_string(123456789012345678ull+i)+" ";scanner::history::DiscordReferences(idText,parsedIds,&parsedUsers);if(parsedIds.size()!=128||!parsedUsers.empty())throw std::runtime_error("Discord reference cap changed");++checks;
 parsedIds.clear();parsedUsers.clear();scanner::history::DiscordReferences("_state.users {\"id\":\"223456789012345678\",\"username\":\"OwnedOne\"} {\"id\":\"323456789012345678\",\"username\":\"OwnedTwo\"}",parsedIds,&parsedUsers);if(parsedIds.size()!=2||parsedUsers["223456789012345678"]!="OwnedOne"||parsedUsers["323456789012345678"]!="OwnedTwo")throw std::runtime_error("Cached public name association changed");++checks;
 parsedIds.clear();parsedUsers.clear();scanner::history::DiscordReferences("_state.users {\"id\":\"223456789012345678\"} {\"username\":\"OtherObject\"}",parsedIds,&parsedUsers);if(parsedIds.size()!=1||!parsedUsers.empty())throw std::runtime_error("Cross-object name association accepted");++checks;
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS "<<checks<<" owned hive/account runtime controls; original limits; profile and process admission isolated; no live account cache or unowned process memory read\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
