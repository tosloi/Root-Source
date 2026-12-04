#include "scanner/RuntimeJars.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
int main(){try{unsigned checks=0;auto expect=[&](bool ok,const char* text){++checks;if(!ok)throw std::runtime_error(text);};
 using namespace scanner;std::atomic<bool> cancel=false;
 auto root=std::filesystem::temp_directory_path()/(L"RootArchiveIdentity-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));std::filesystem::create_directory(root);
 auto original=root/L"original.jar",retained=root/L"retained.jar";
 auto write=[&](const std::filesystem::path& path,bool comment){std::string zip("PK\x05\x06",4);zip.append(18,'\0');if(comment){zip[20]=3;zip+="new";}std::ofstream out(path,std::ios::binary);out.write(zip.data(),zip.size());};
 write(original,false);HANDLE file=CreateFileW(original.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);expect(file!=INVALID_HANDLE_VALUE,"owned archive handle");
 struct Close{HANDLE h;~Close(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}}owned{file};
 LARGE_INTEGER position{};position.QuadPart=17;expect(SetFilePointerEx(file,position,nullptr,FILE_BEGIN),"owned source cursor set");
 auto before=DiscoverOpenJars(GetCurrentProcess(),cancel);RuntimeJarInventory selected=before;selected.identities.clear();selected.paths.clear();
 for(const auto& item:before.identities)if(item.path.filename()==original.filename()&&item.handleValue==reinterpret_cast<ULONG_PTR>(file))selected.identities.push_back(item);
 expect(selected.identities.size()==1,"exact target-owned archive identity recorded");
 ScanSummary stable;ReviewRuntimeArchiveReplacement(GetCurrentProcess(),selected,DiscoverOpenJars(GetCurrentProcess(),cancel),stable,cancel);expect(stable.detections.empty(),"stable archive not flagged");
 expect(MoveFileExW(original.c_str(),retained.c_str(),0),"owned archive renamed while source stays open");
 auto after=DiscoverOpenJars(GetCurrentProcess(),cancel);
 ScanSummary missing;ReviewRuntimeArchiveReplacement(GetCurrentProcess(),selected,after,missing,cancel);expect(missing.detections.empty(),"missing path is unavailable, not replacement proof");
 expect(CreateHardLinkW(original.c_str(),retained.c_str(),nullptr),"owned hard-link alias");
 ScanSummary alias;ReviewRuntimeArchiveReplacement(GetCurrentProcess(),selected,after,alias,cancel);expect(alias.detections.empty(),"hard link to same object is not replacement");expect(DeleteFileW(original.c_str()),"owned alias removed");
 write(original,true);ScanSummary changed;ReviewRuntimeArchiveReplacement(GetCurrentProcess(),selected,after,changed,cancel);
 expect(changed.detections.size()==1&&changed.detections[0].severity==Severity::Warning&&changed.detections[0].message=="Open mod archive replaced during scan (review)","different file at retained archive path recorded as qualified warning");
 expect(changed.detections[0].evidence.find("not class loading")!=std::string::npos,"no cheating or loading verdict");
 for(unsigned mode=0;mode<4;++mode){auto wrong=selected;auto latest=after;if(mode==0)++wrong.created;if(mode==1)++wrong.pid;if(mode==2)latest.identities.clear();if(mode==3)wrong.identities[0].pathMatchedAtCapture=false;ScanSummary negative;ReviewRuntimeArchiveReplacement(GetCurrentProcess(),wrong,latest,negative,cancel);expect(negative.detections.empty(),"wrong process/lifetime or absent retained object cannot support review");}
 cancel=true;ScanSummary cancelled;ReviewRuntimeArchiveReplacement(GetCurrentProcess(),selected,after,cancelled,cancel);expect(cancelled.detections.empty(),"cancelled review");cancel=false;
 LARGE_INTEGER zero{},unchanged{};expect(SetFilePointerEx(file,zero,&unchanged,FILE_CURRENT)&&unchanged.QuadPart==17,"source handle position unchanged");
 expect(CloseHandle(file),"owned handle closed by test only");owned.h=INVALID_HANDLE_VALUE;
 ScanSummary stale;ReviewRuntimeArchiveReplacement(GetCurrentProcess(),selected,after,stale,cancel);expect(stale.detections.empty(),"stale source handle cannot support replacement review");
 std::filesystem::remove(original);std::filesystem::remove(retained);std::filesystem::remove(root);
 std::cout<<"PASS "<<checks<<" live retained archive replacement, missing/hard-link/stale-handle/PID/lifetime/cancel controls; source cursor unchanged; owned files only\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
