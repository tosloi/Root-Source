#include "scanner/ModuleChecks.hpp"
#include <filesystem>
#include <iostream>
#include <stdexcept>
int main(){try{unsigned checks=0;auto expect=[&](bool b,const char* why){++checks;if(!b)throw std::runtime_error(why);};
 scanner::ModuleSnapshot first;first.available=true;first.processCreation=1;first.pid=GetCurrentProcessId();first.files[L"c:\\owned\\old.bin"]="C:\\owned\\old.bin";
 auto after=first;after.files.clear();after.files[L"c:\\owned\\new.exe"]="C:\\owned\\new.exe";
 scanner::ScanSummary result;scanner::RecordModuleSnapshotChanges(first,after,result);expect(result.detections.size()==2,"extension-independent load/unload differences");
 for(const auto& d:result.detections)expect(d.severity==scanner::Severity::Suspicious&&d.evidence.find("does not")!=d.evidence.npos,"changes remain qualified review");
 after.pid=first.pid+1;result={};scanner::RecordModuleSnapshotChanges(first,after,result);expect(result.detections.empty(),"different PID cannot compare even with identical creation time");after.pid=first.pid;
 after.processCreation=2;result={};scanner::RecordModuleSnapshotChanges(first,after,result);expect(result.detections.empty()&&!result.notes.empty(),"different process lifetimes cannot compare");
 after.processCreation=first.processCreation;after.available=false;result={};scanner::RecordModuleSnapshotChanges(first,after,result);expect(result.detections.empty(),"incomplete inventory cannot claim changes");
 first.processCreation=after.processCreation=0;after.available=true;result={};scanner::RecordModuleSnapshotChanges(first,after,result);expect(result.detections.empty(),"unknown lifetime cannot compare");
 wchar_t image[32768]{},temp[32768]{};expect(GetModuleFileNameW(nullptr,image,32768)>0&&GetTempPathW(32768,temp)>0,"owned fixture paths");
 const auto source=std::filesystem::path(image).parent_path()/L"DllIdentityFixture.dll";
 const auto root=std::filesystem::path(temp)/(L"RootOwnedModuleNames-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));expect(std::filesystem::create_directory(root),"fresh owned directory");
 struct Clean{std::filesystem::path root;std::vector<HMODULE> images;~Clean(){for(auto h:images)FreeLibrary(h);std::error_code error;for(const auto* name:{L"owned.dll",L"owned.bin",L"owned.exe"})std::filesystem::remove(root/name,error);std::filesystem::remove(root,error);}}cleanup{root};
 const auto initial=scanner::SnapshotModules(GetCurrentProcessId());expect(initial.available&&initial.processCreation,"owned initial snapshot has lifetime");
 for(const auto* name:{L"owned.dll",L"owned.bin",L"owned.exe"}){auto path=root/name;expect(std::filesystem::copy_file(source,path),"no-op library copied");auto handle=LoadLibraryW(path.c_str());expect(handle!=nullptr,"owned no-op library loaded under exact path");cleanup.images.push_back(handle);}
 const auto loaded=scanner::SnapshotModules(GetCurrentProcessId());result={};scanner::RecordModuleSnapshotChanges(initial,loaded,result);size_t ownLoads=0;
 for(const auto& d:result.detections)if(d.sourceFile.find("RootOwnedModuleNames-")!=std::string::npos){expect(d.message=="Native image loaded during scan (review)","loaded classification");++ownLoads;}
 expect(ownLoads==3,"actual dll/bin/exe modules all retained by production snapshot");
 for(auto h:cleanup.images)FreeLibrary(h);cleanup.images.clear();const auto unloaded=scanner::SnapshotModules(GetCurrentProcessId());result={};scanner::RecordModuleSnapshotChanges(loaded,unloaded,result);size_t ownUnloads=0;
 for(const auto& d:result.detections)if(d.sourceFile.find("RootOwnedModuleNames-")!=std::string::npos){expect(d.message=="Native image unloaded during scan (review)"&&d.severity==scanner::Severity::Suspicious,"ordinary unload not a cheat verdict");++ownUnloads;}
 expect(ownUnloads==3,"actual native unloads observed independent of extensions");
 std::cout<<"PASS "<<checks<<" lifetime-bound native-image snapshots, filename-extension independence, owned load/unload and incomplete/reused-lifetime controls\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
