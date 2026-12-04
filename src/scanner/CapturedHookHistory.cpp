#include "scanner/CapturedHookHistory.hpp"
#include "scanner/CapturedHookEvidence.hpp"
#include "json.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>
namespace scanner {
namespace {
using json=nlohmann::json;
constexpr uint64_t MaxExtent=256ull*1024*1024;
struct File {
 HANDLE h{INVALID_HANDLE_VALUE};
 explicit File(const std::filesystem::path& p){h=CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);}
 ~File(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
 bool Size(uint64_t& size){BY_HANDLE_FILE_INFORMATION i{};if(h==INVALID_HANDLE_VALUE||!GetFileInformationByHandle(h,&i)||(i.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return false;size=(uint64_t(i.nFileSizeHigh)<<32)|i.nFileSizeLow;return true;}
 bool Read(uint64_t offset,void* dst,size_t n){LARGE_INTEGER pos{};pos.QuadPart=offset;DWORD got{};return n<=MAXDWORD&&SetFilePointerEx(h,pos,nullptr,FILE_BEGIN)&&ReadFile(h,dst,DWORD(n),&got,nullptr)&&got==n;}
};
bool Directory(const std::filesystem::path& p){auto a=GetFileAttributesW(p.c_str());return a!=INVALID_FILE_ATTRIBUTES&&(a&FILE_ATTRIBUTE_DIRECTORY)&&!(a&FILE_ATTRIBUTE_REPARSE_POINT);}
uint64_t Address(const json& value){const auto text=value.get<std::string>();if(text.size()<3||text.size()>18||text.substr(0,2)!="0x")return 0;size_t used{};const auto n=std::stoull(text,&used,16);return used==text.size()?n:0;}
}
bool ValidateRecordedHookCapture(const std::filesystem::path& directory,DWORD pid,uint64_t birth,const std::atomic<bool>& cancel){
 try {
  if(cancel.load()||!pid||!birth||!Directory(directory))return false;
  // Earlier collectors emitted overlapping region suffixes, making otherwise
  // valid manifests larger than 64 KiB. Keep a strict input and nesting bound.
  File metadata(directory/L"capture.json");uint64_t length{};if(!metadata.Size(length)||length>4u*1024*1024||!length)return false;
  std::string text(size_t(length),'\0');if(!metadata.Read(0,text.data(),text.size()))return false;
  const auto j=json::parse(text,[](int depth,json::parse_event_t,json&){if(depth>32)throw std::runtime_error("capture metadata nesting limit");return true;});
  if(j.at("pid").get<uint64_t>()!=pid||j.at("process_created_filetime").get<uint64_t>()!=birth||
     j.at("interrupted").get<bool>()||!j.at("identity_confirmed_before_capture").get<bool>()||
     !j.at("missing_ranges").is_array()||!j.at("missing_ranges").empty())return false;
  if(j.value("capture_schema",1)>=2&&(!j.at("capture_complete").get<bool>()||j.at("post_capture_anchor_state")!="matched"))return false;
  captured_hook::Evidence evidence;evidence.allocation=Address(j.at("allocation"));evidence.extent=j.at("allocation_extent").get<size_t>();
  if(!evidence.allocation||evidence.extent<4096||evidence.extent>MaxExtent||evidence.extent>UINTPTR_MAX-evidence.allocation||j.at("bytes_read").get<uint64_t>()!=evidence.extent)return false;
  if(!j.at("hooks").is_array()||j.at("hooks").size()!=4)return false;
  for(const auto& h:j.at("hooks")){captured_hook::Hook item;item.module=h.at("source_module").get<std::string>();item.symbol=h.at("symbol").get<std::string>();item.entry=Address(h.at("entry"));item.relay=Address(h.at("relay"));item.callback=Address(h.at("callback"));item.allocation=evidence.allocation;if(!item.entry||!item.relay||!item.callback)return false;evidence.hooks.push_back(std::move(item));}
  File image(directory/L"payload.memory.bin");uint64_t extent{};if(!image.Size(extent)||extent!=evidence.extent)return false;
  std::array<unsigned char,4096> header{};if(!image.Read(0,header.data(),header.size())||!std::all_of(header.begin(),header.end(),[](auto b){return b==0;}))return false;
  const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
  captured_hook::Reader read=[&](uintptr_t address,void* dst,size_t n){return !cancel.load()&&std::chrono::steady_clock::now()<deadline&&address>=evidence.allocation&&address-evidence.allocation<=extent&&n<=extent-(address-evidence.allocation)&&image.Read(address-evidence.allocation,dst,n);};
  const size_t limit=std::min<size_t>(evidence.extent,16u*1024*1024),chunk=512*1024;
  std::vector<unsigned char> buffer(chunk+64);const char marker[]="mc_hooks.dll";
  for(size_t offset=0;offset<limit&&!cancel.load()&&std::chrono::steady_clock::now()<deadline;offset+=chunk){const auto n=std::min(buffer.size(),limit-offset);if(!image.Read(offset,buffer.data(),n))return false;
   for(size_t i=0;i+sizeof(marker)<=n;++i)if(!std::memcmp(buffer.data()+i,marker,sizeof(marker))){evidence.identity=captured_hook::ValidateExportIdentity(read,evidence.allocation,evidence.extent,evidence.allocation+offset+i);if(evidence.identity.valid)break;}
   if(evidence.identity.valid)break;
  }
  evidence.confirmed=evidence.identity.valid;
  return !cancel.load()&&captured_hook::CompleteEvidence(evidence);
 }catch(...){return false;}
}
void ReviewCapturedHookHistoryAt(HANDLE process,const std::filesystem::path& root,ScanSummary& summary,const std::atomic<bool>& cancel){
 if(cancel.load())return;
 try {
  FILETIME born{},ended{},kernel{},user{};const auto pid=GetProcessId(process);
  if(!pid||!GetProcessTimes(process,&born,&ended,&kernel,&user)){summary.activity.push_back({"native_hook_history","unavailable",0});return;}
  const uint64_t birth=(uint64_t(born.dwHighDateTime)<<32)|born.dwLowDateTime;
  if(!Directory(root)){summary.activity.push_back({"native_hook_history","unavailable",0});return;}
  const auto prefix=L"session-"+std::to_wstring(pid)+L"-";size_t visited{};bool found{},limited{};
  const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(6);
  for(const auto& session:std::filesystem::directory_iterator(root)){
   if(cancel.load())return;
   if(++visited>128||std::chrono::steady_clock::now()>deadline){limited=true;break;}
   if(session.path().filename().wstring().rfind(prefix,0)!=0||!Directory(session.path()))continue;
   for(unsigned i=1;i<=4;++i){
    if(cancel.load())return;
    if(std::chrono::steady_clock::now()>deadline){limited=true;break;}
    if(ValidateRecordedHookCapture(session.path()/(L"payload-"+std::to_wstring(i)),pid,birth,cancel)){found=true;break;}
   }
   if(found||limited)break;
  }
  FILETIME again{};if(!GetProcessTimes(process,&again,&ended,&kernel,&user)||CompareFileTime(&born,&again)){summary.activity.push_back({"native_hook_history","unavailable",0});return;}
  summary.activity.push_back({"native_hook_history",limited?"limited":"observed",found?size_t(1):size_t(0)});
  if(!found||cancel.load())return;
  Detection d;d.message="Recorded native hook component (review)";d.severity=Severity::Warning;d.hits=1;
  d.evidence="A local observer capture bound to this PID and process creation time contains a structurally validated native component image and matching recorded hook metadata. The local recording is not independently authenticated and can be modified by the account owner. This is historical diagnostic evidence, not a current-memory match, proof of self-destruct or a cheating verdict.";
  summary.detections.push_back(std::move(d));
 }catch(...){summary.activity.push_back({"native_hook_history","unavailable",0});}
}
void ReviewCapturedHookHistory(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel){wchar_t temp[32768]{};const auto n=GetTempPathW(DWORD(std::size(temp)),temp);if(!n||n>=std::size(temp))return;ReviewCapturedHookHistoryAt(process,std::filesystem::path(temp)/L"RootObserver",summary,cancel);}
}
