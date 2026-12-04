#include "scanner/ArchiveContentHistory.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
int main(){try{unsigned checks=0;auto expect=[&](bool ok,const char* why){++checks;if(!ok)throw std::runtime_error(why);};std::atomic<bool> cancel{};
 auto dir=std::filesystem::temp_directory_path()/(L"RootContentControl-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));std::filesystem::create_directory(dir);auto path=dir/L"ordinary.jar";
 struct Cleanup{std::filesystem::path path;~Cleanup(){std::error_code e;std::filesystem::remove_all(path,e);}}cleanup{dir};
 auto write=[&](char c){std::ofstream f(path,std::ios::binary|std::ios::trunc);f<<std::string(128,c);};write('a');
 scanner::RuntimeJarInventory inventory;inventory.pid=GetCurrentProcessId();inventory.created=scanner::ArchiveProcessBirth(GetCurrentProcess());inventory.paths={path};
 auto baseline=scanner::CaptureArchiveContent(GetCurrentProcess(),inventory,cancel);expect(baseline.files.size()==1,"baseline captured");
 scanner::ScanSummary unchanged;scanner::ReviewArchiveContent(GetCurrentProcess(),baseline,unchanged,cancel);expect(unchanged.detections.empty(),"unchanged negative");
 write('b');HANDLE file=CreateFileW(path.c_str(),FILE_WRITE_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,0,nullptr);expect(file!=INVALID_HANDLE_VALUE,"attribute handle");expect(SetFileTime(file,nullptr,nullptr,&baseline.files[0].written),"original timestamp restored");CloseHandle(file);
 scanner::ScanSummary changed;scanner::ReviewArchiveContent(GetCurrentProcess(),baseline,changed,cancel);expect(changed.detections.size()==1,"same-size overwrite observed");expect(changed.detections[0].message=="Archive contents changed with preserved timestamp (review)","preserved timestamp specifically reported");expect(changed.detections[0].evidence.find("Volume/file ID is unchanged")!=std::string::npos,"same-object rewrite corroborated");
 scanner::ArchiveContentStamp now;expect(scanner::ReadArchiveContentStamp(path,1024,now,cancel),"new stamp");expect(now.size==baseline.files[0].size&&now.hash!=baseline.files[0].hash,"size unchanged bytes differ");
 auto wrong=baseline;wrong.birth++;scanner::ScanSummary mismatch;scanner::ReviewArchiveContent(GetCurrentProcess(),wrong,mismatch,cancel);expect(mismatch.detections.empty(),"PID birth mismatch");
 cancel=true;scanner::ScanSummary stopped;scanner::ReviewArchiveContent(GetCurrentProcess(),baseline,stopped,cancel);expect(stopped.detections.empty(),"cancelled review");cancel=false;
 expect(!scanner::ReadArchiveContentStamp(path,127,now,cancel),"oversize unavailable");
 std::cout<<"PASS "<<checks<<" owned in-place rewrite, restored timestamp, same-size hash, unchanged/session/cancel/budget controls\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what();return 1;}}
