#include "scanner/CapturedHookHistory.hpp"
#include "report/PublicFinding.hpp"
#include "json.hpp"
#include <fstream>
#include <iostream>
#include <cstring>
using json=nlohmann::json;
int main(int argc,char** argv){
 if(argc==5&&std::string(argv[1])=="--validate-capture"){
  std::atomic<bool> cancel{false};
  try{const bool valid=scanner::ValidateRecordedHookCapture(std::filesystem::path(argv[2]),DWORD(std::stoul(argv[3])),std::stoull(argv[4]),cancel);std::cout<<(valid?"PASS":"FAIL")<<" offline recorded-image validation (no live-process validation)\n";return valid?0:3;}catch(...){return 4;}
 }
 wchar_t temp[32768]{};GetTempPathW(32768,temp);
 const auto root=std::filesystem::path(temp)/(L"RootHistoryTest-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
 struct Cleanup{std::filesystem::path p;~Cleanup(){std::error_code ec;std::filesystem::remove_all(p,ec);}}cleanup{root};
 FILETIME b{},e{},k{},u{};if(!GetProcessTimes(GetCurrentProcess(),&b,&e,&k,&u))return 1;
 const uint64_t birth=(uint64_t(b.dwHighDateTime)<<32)|b.dwLowDateTime;const DWORD pid=GetCurrentProcessId();
 const auto dir=root/(L"session-"+std::to_wstring(pid)+L"-fixture")/L"payload-1";std::filesystem::create_directories(dir);
 std::vector<unsigned char> image(65536);IMAGE_EXPORT_DIRECTORY d{};d.Name=0x2100;d.Base=1;d.NumberOfFunctions=d.NumberOfNames=1;d.AddressOfFunctions=0x2200;d.AddressOfNames=0x2210;d.AddressOfNameOrdinals=0x2220;
 std::memcpy(image.data()+0x2000,&d,sizeof(d));std::memcpy(image.data()+0x2100,"mc_hooks.dll",13);std::memcpy(image.data()+0x2300,"__i2i_ctx",10);
 DWORD fn=0x2400,name=0x2300;std::memcpy(image.data()+0x2200,&fn,4);std::memcpy(image.data()+0x2210,&name,4);
 auto writeImage=[&]{std::ofstream f(dir/L"payload.memory.bin",std::ios::binary);f.write(reinterpret_cast<const char*>(image.data()),image.size());};writeImage();
 json hooks=json::array();const char* mods[]{"gdi32full.dll","glfw.dll","glfw.dll","opengl32.dll"};const char* names[]{"SwapBuffers","glfwSwapBuffers","glfwDestroyWindow","glReadPixels"};
 for(size_t i=0;i<4;++i){char entry[32]{},relay[32]{},cb[32]{};sprintf_s(entry,"0x%llx",0x200000ull+i*0x100);sprintf_s(relay,"0x%llx",0x300000ull+i*0x100);sprintf_s(cb,"0x%llx",0x104000ull+i*0x100);hooks.push_back({{"source_module",mods[i]},{"symbol",names[i]},{"entry",entry},{"relay",relay},{"callback",cb}});}
 json metadata={{"pid",pid},{"process_created_filetime",birth},{"interrupted",false},{"identity_confirmed_before_capture",true},{"missing_ranges",json::array()},{"allocation","0x100000"},{"allocation_extent",image.size()},{"bytes_read",image.size()},{"hooks",hooks}};
 auto write=[&](const json& j){std::ofstream(dir/L"capture.json")<<j.dump();};write(metadata);
 std::atomic<bool> cancel{false};size_t checks{};auto expect=[&](bool v){++checks;if(!v){std::cerr<<"FAIL "<<checks<<'\n';throw std::runtime_error("history test failed");}};
 try{
 expect(scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth+1,cancel));
 expect(!scanner::ValidateRecordedHookCapture(dir,pid+1,birth,cancel));
 auto bad=metadata;bad.erase("process_created_filetime");write(bad);expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 bad=metadata;bad["missing_ranges"].push_back({{"bytes",1}});write(bad);expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 bad=metadata;bad["hooks"][1]=bad["hooks"][0];write(bad);expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 bad=metadata;bad["interrupted"]=true;write(bad);expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 bad=metadata;bad["capture_schema"]=2;bad["capture_complete"]=true;bad["post_capture_anchor_state"]="matched";write(bad);expect(scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 bad["post_capture_anchor_state"]="changed";write(bad);expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 bad["post_capture_anchor_state"]="not_checked";write(bad);expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 bad["post_capture_anchor_state"]="matched";bad["capture_complete"]=false;write(bad);expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 bad=metadata;bad["regions"]=json::array();for(unsigned i=0;i<4000;++i)bad["regions"].push_back({{"offset",i*4096u},{"size",65536},{"state",4096},{"protection",64}});write(bad);expect(std::filesystem::file_size(dir/L"capture.json")>65536&&scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 {std::ofstream f(dir/L"capture.json");f<<std::string(40,'[')<<"0"<<std::string(40,']');}expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 {std::ofstream f(dir/L"capture.json");f<<std::string(4*1024*1024+1,' ');}expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 write(metadata);image[0x2100]='X';writeImage();expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 image[0x2100]='m';image[0]=1;writeImage();expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 image[0]=0;writeImage();cancel=true;expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));cancel=false;
 scanner::ScanSummary s;scanner::ReviewCapturedHookHistoryAt(GetCurrentProcess(),root,s,cancel);expect(s.detections.size()==1&&s.detections[0].severity==scanner::Severity::Warning);
 auto publicText=report::DescribeFinding(s.detections[0],s.detections[0].message);expect(publicText.name=="Recorded native component (review)"&&publicText.explanation.find("not independently authenticated")!=std::string::npos&&publicText.explanation.find("mc_hooks")==std::string::npos);
 bad=metadata;bad["process_created_filetime"]=birth+1;write(bad);scanner::ScanSummary clean;scanner::ReviewCapturedHookHistoryAt(GetCurrentProcess(),root,clean,cancel);expect(clean.detections.empty());
 std::ofstream(dir/L"capture.json")<<"{";expect(!scanner::ValidateRecordedHookCapture(dir,pid,birth,cancel));
 std::cout<<"PASS "<<checks<<" historical capture controls\n";
 }catch(...){return 2;}
}
