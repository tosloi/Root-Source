#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/JvmLaunchInputs.hpp"
#include <iostream>
#include <stdexcept>
#include <winioctl.h>
// Only used with freshly created directories below this test's owned root.
bool OwnedJunction(const std::filesystem::path& link,const std::filesystem::path& target){
 if(!std::filesystem::create_directory(link))return false;
 auto handle=CreateFileW(link.c_str(),GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);
 if(handle==INVALID_HANDLE_VALUE){std::filesystem::remove(link);return false;}
 const auto substitute=std::wstring(1,wchar_t(92))+L"??"+wchar_t(92)+target.wstring(),print=target.wstring();
 struct Header{DWORD tag;WORD dataLength,reserved,subOffset,subLength,printOffset,printLength;};
 const size_t size=sizeof(Header)+(substitute.size()+print.size()+2)*2;
 bool ok=false;if(size<=16384){std::vector<unsigned char> bytes(size);Header h{IO_REPARSE_TAG_MOUNT_POINT,WORD(size-8),0,0,WORD(substitute.size()*2),WORD((substitute.size()+1)*2),WORD(print.size()*2)};
  std::memcpy(bytes.data(),&h,sizeof(h));std::memcpy(bytes.data()+sizeof(h),substitute.c_str(),(substitute.size()+1)*2);std::memcpy(bytes.data()+sizeof(h)+(substitute.size()+1)*2,print.c_str(),(print.size()+1)*2);
  DWORD returned{};ok=DeviceIoControl(handle,FSCTL_SET_REPARSE_POINT,bytes.data(),DWORD(bytes.size()),nullptr,0,&returned,nullptr)!=FALSE;
 }CloseHandle(handle);if(!ok)std::filesystem::remove(link);return ok;
}
int main(int argc,char** argv){
 if(argc==3&&std::string(argv[1])=="--fixture"){
  auto eventName=L"Local\\RootWildcardReady-"+scanner::LaunchWide(argv[2]);auto ready=OpenEventW(EVENT_MODIFY_STATE,FALSE,eventName.c_str());if(ready){SetEvent(ready);CloseHandle(ready);}Sleep(20000);return 0;
 }
 try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct StopProtection{~StopProtection(){protection::Shutdown();}} stopProtection;
 if(scanner::UserSignatures.size()!=1005)return 11;
#endif
using namespace scanner;unsigned checks=0;const bool baseline=argc==2&&std::string(argv[1])=="--baseline";std::atomic<bool> cancel=false;
 auto expect=[&](bool value,const char* why){++checks;if(!value)throw std::runtime_error(why);};
 const auto tag=std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64());auto root=std::filesystem::temp_directory_path()/(L"RootWildcardOwned-"+tag);expect(std::filesystem::create_directory(root),"fresh owned directory");
 struct Files{std::filesystem::path root;~Files(){std::error_code ec;for(const auto* n:{L"first.jar",L"second.JAR",L"mixed.JaR",L"ordinary.zip",L"launch.args",L"redirect.jar",L"redirect-folder"})std::filesystem::remove(root/n,ec);std::filesystem::remove(root/L"ignored.jar",ec);std::filesystem::remove(root/L"nested"/L"deep.jar",ec);std::filesystem::remove(root/L"nested",ec);std::filesystem::remove(root,ec);}}files{root};
 for(const auto* name:{L"first.jar",L"second.JAR",L"mixed.JaR",L"ordinary.zip"}){std::ofstream out(root/name,std::ios::binary);out<<"owned inert discovery fixture, not archive execution";expect(bool(out),"owned candidate created");}
 expect(SetFileAttributesW((root/L"first.jar").c_str(),FILE_ATTRIBUTE_HIDDEN)!=FALSE,"hidden direct JAR remains a candidate");
 expect(std::filesystem::create_directory(root/L"ignored.jar"),"directory with jar suffix");expect(std::filesystem::create_directory(root/L"nested"),"nested directory");{std::ofstream out(root/L"nested"/L"deep.jar");out<<"owned nested candidate";}
 auto wildcard=(root/L"*").wstring();const auto argsFile=root/L"launch.args";{auto spelling=wildcard;for(auto& c:spelling)if(c==L'\\')c=L'/';std::ofstream out(argsFile);out<<"-cp \""<<LaunchUtf8(spelling)<<"\"\nfixture.Main\n";expect(bool(out),"owned argument file");}
 std::wstring environment=L"CLASSPATH="+wildcard;environment+=L'\0';environment+=L"PRIVATE_FIXTURE=PrivateWildcardCanary";environment+=L'\0';environment+=L'\0';
 auto eventName=L"Local\\RootWildcardReady-"+tag;HANDLE ready=CreateEventW(nullptr,TRUE,FALSE,eventName.c_str());expect(ready!=nullptr,"owned readiness event");
 wchar_t exe[32768]{};expect(GetModuleFileNameW(nullptr,exe,32768)>0,"owned test path");
#ifdef ROOT_USE_VMP
 auto childExecutable=std::filesystem::path(exe).parent_path()/L"JavaWildcardChild.exe";
 expect(std::filesystem::is_regular_file(childExecutable),"designated inert wildcard child available");
 expect(wcscpy_s(exe,32768,childExecutable.c_str())==0,"designated wildcard child path fits");
#endif
 std::wstring command=L"\""+std::wstring(exe)+L"\" --fixture "+tag;
 STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION child{};expect(CreateProcessW(exe,command.data(),nullptr,nullptr,FALSE,CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,environment.data(),root.c_str(),&startup,&child)!=FALSE,"owned child only");
 struct Child{PROCESS_INFORMATION p;~Child(){if(p.hProcess){TerminateProcess(p.hProcess,0);WaitForSingleObject(p.hProcess,3000);CloseHandle(p.hThread);CloseHandle(p.hProcess);}}}owned{child};const auto waited=WaitForSingleObject(ready,3000);CloseHandle(ready);expect(waited==WAIT_OBJECT_0,"owned child initialized");
 auto review=[&](const std::string& label,const std::string& command,size_t expected){const auto result=CollectJvmLaunchInputs(child.hProcess,command,cancel);size_t hits=0;
  for(const auto& p:result.archives){if(p.filename()==L"first.jar"||p.filename()==L"second.JAR")++hits;expect(p.filename()!=L"mixed.JaR"&&p.filename()!=L"ordinary.zip"&&p.filename()!=L"deep.jar"&&p.filename()!=L"ignored.jar","only supported direct JAR files selected");}
  expect(hits==expected,"wildcard candidate count");for(const auto& n:result.notes)expect(n.find("PrivateWildcardCanary")==n.npos&&n.find("PRIVATE_FIXTURE")==n.npos,"unrelated environment private");expect(result.findings.empty(),"wildcard selection alone no cheat finding");std::cout<<"CASE "<<label<<" archive references "<<hits<<'\n';
 };
 const auto expected=baseline?0:2;review("environment","javaw.exe fixture.Main",expected);review("command option","javaw.exe -cp \""+LaunchUtf8(wildcard)+"\" fixture.Main",expected);review("argument file","javaw.exe @\""+LaunchUtf8(argsFile.wstring())+"\"",expected);
 review("property is literal","javaw.exe -Djava.class.path=\""+LaunchUtf8(wildcard)+"\" fixture.Main",0);review("module path does not expand","javaw.exe --module-path \""+LaunchUtf8(wildcard)+"\" -cp explicit.jar fixture.Main",0);review("unused environment","javaw.exe -cp explicit.jar fixture.Main",0);review("unsupported partial pattern","javaw.exe -cp \""+LaunchUtf8((root/L"part*.jar").wstring())+"\" fixture.Main",0);
 review("property overrides wildcard","javaw.exe -cp \""+LaunchUtf8(wildcard)+"\" -Djava.class.path=\""+LaunchUtf8(wildcard)+"\" fixture.Main",0);
 review("option overrides property","javaw.exe -Djava.class.path=\""+LaunchUtf8(wildcard)+"\" -cp \""+LaunchUtf8(wildcard)+"\" fixture.Main",expected);
 if(!baseline){
  JavaWildcardBudget allowance;const auto snapshot=ReadJavaWildcardArchives(root,allowance,cancel);expect(snapshot.valid&&snapshot.files.size()==2&&snapshot.unavailableEntries==1,"direct fixed-local inventory excludes directory candidates");
  for(const auto& invalid:{std::filesystem::path(L"relative"),std::filesystem::path(LR"(\\invalid.example\share)"),std::filesystem::path(LR"(\\?\UNC\invalid.example\share)"),std::filesystem::path(LR"(\\.\PhysicalDrive0)"),root/L"missing",root/L"first.jar"}){JavaWildcardBudget fresh;const auto r=ReadJavaWildcardArchives(invalid,fresh,cancel);expect(!r.valid&&r.files.empty(),"unsupported/missing directory unavailable without partial candidates");}
  JavaWildcardBudget cancelled;cancel=true;expect(!ReadJavaWildcardArchives(root,cancelled,cancel).valid,"directory cancellation");cancel=false;
  for(int mode=0;mode<4;++mode){JavaWildcardBudget small;if(mode==0)small.directories=0;if(mode==1)small.entries=1;if(mode==2)small.nameBytes=1;if(mode==3)small.work=std::chrono::seconds(1);const auto r=ReadJavaWildcardArchives(root,small,cancel);expect(!r.valid&&r.files.empty(),"directory/entry/name/time allowances reject partial attribution");}
  const auto many=root/L"many";expect(std::filesystem::create_directory(many),"owned candidate-limit directory");
  struct Many{std::filesystem::path path;std::vector<std::filesystem::path> files;~Many(){std::error_code ec;for(const auto& f:files)std::filesystem::remove(f,ec);std::filesystem::remove(path,ec);}}manyFiles{many};
  for(unsigned i=0;i<257;++i){auto p=many/(std::to_wstring(i)+L".jar");std::ofstream out(p);out<<"owned count fixture";if(!out)throw std::runtime_error("owned candidate write");manyFiles.files.push_back(p);}
  JavaWildcardBudget capped;const auto limited=ReadJavaWildcardArchives(many,capped,cancel);expect(!limited.valid&&limited.files.empty(),"candidate cap does not attribute a truncated inventory");
  if(CreateSymbolicLinkW((root/L"redirect.jar").c_str(),(root/L"first.jar").c_str(),2)){JavaWildcardBudget fresh;auto r=ReadJavaWildcardArchives(root,fresh,cancel);expect(r.valid&&r.files.size()==2&&r.unavailableEntries==2,"child reparse candidate not followed");std::filesystem::remove(root/L"redirect.jar");}
  else std::cout<<"SKIPPED file redirect fixture (creation privilege unavailable)\n";
  if(CreateSymbolicLinkW((root/L"redirect-folder").c_str(),root.c_str(),1|2)){JavaWildcardBudget fresh;auto r=ReadJavaWildcardArchives(root/L"redirect-folder",fresh,cancel);expect(!r.valid&&r.files.empty(),"parent directory redirect rejected");std::filesystem::remove(root/L"redirect-folder");}
  else if(OwnedJunction(root/L"redirect-folder",root)){
   JavaWildcardBudget fresh;auto r=ReadJavaWildcardArchives(root/L"redirect-folder",fresh,cancel);expect(!r.valid&&r.files.empty(),"real owned junction redirect rejected");expect(RemoveDirectoryW((root/L"redirect-folder").c_str())!=FALSE,"owned junction removed without traversal");
  }else std::cout<<"SKIPPED directory redirect fixture (filesystem/creation access unavailable)\n";
 }
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 12;
#endif
 std::cout<<(baseline?"BASELINE MISS ":"PASS ")<<checks<<" owned-child wildcard discovery, launcher/property/module distinctions, direct JAR scope and privacy; no candidate executed\n";return 0;
 }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}
}
