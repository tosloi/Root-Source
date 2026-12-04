#pragma once
#include "scanner/MemoryScanner.hpp"
#include "protection/ProtectedString.hpp"
#include "json.hpp"
#include <Windows.h>
#include <bcrypt.h>
#include <filesystem>
#include <fstream>
#include <chrono>
#include <set>
#pragma comment(lib,"bcrypt.lib")
namespace scanner {
inline uint64_t LoaderBirth(HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:0;}
inline uint64_t LoaderNow(){FILETIME t{};GetSystemTimeAsFileTime(&t);return (uint64_t(t.dwHighDateTime)<<32)|t.dwLowDateTime;}
inline constexpr size_t LoaderCodeRva=4096,LoaderCodeBytes=78288;
inline const std::string LoaderCodeHash=ROOT_STRING("a8cbf2b5a7e35aaad718696f1fec3289019bdd5d77e77fd2a22b914358a768db");
inline std::string LoaderHash(std::string_view bytes){BCRYPT_ALG_HANDLE a{};if(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return {};unsigned char digest[32]{};auto status=BCryptHash(a,nullptr,0,reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data())),ULONG(bytes.size()),digest,32);BCryptCloseAlgorithmProvider(a,0);if(status<0)return {};std::string s;for(auto b:digest){s+="0123456789abcdef"[b>>4];s+="0123456789abcdef"[b&15];}return s;}
inline bool InspectLoaderAt(HANDLE p,uintptr_t base){
 if(!base||base>UINTPTR_MAX-LoaderCodeRva-LoaderCodeBytes)return false;
 MEMORY_BASIC_INFORMATION a{},b{};const auto at=base+LoaderCodeRva;
 auto valid=[&](const MEMORY_BASIC_INFORMATION& m){const auto start=reinterpret_cast<uintptr_t>(m.BaseAddress);return m.AllocationBase==reinterpret_cast<void*>(base)&&m.State==MEM_COMMIT&&m.Type==MEM_PRIVATE&&!(m.Protect&(PAGE_GUARD|PAGE_NOACCESS))&&(m.Protect&(PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY))&&at>=start&&at-start<=m.RegionSize&&LoaderCodeBytes<=m.RegionSize-(at-start);};
 if(VirtualQueryEx(p,reinterpret_cast<void*>(at),&a,sizeof(a))!=sizeof(a)||!valid(a))return false;
 std::string probe(64,0);SIZE_T got{};
 if(!ReadProcessMemory(p,reinterpret_cast<void*>(at+64),probe.data(),probe.size(),&got)||got!=probe.size()||LoaderHash(probe)!=ROOT_STRING("aa6278cfaacaff54ad7cd4b688d36a38cecfe71a27223410562982bd0735d606"))return false;
 std::string first(LoaderCodeBytes,0),second(LoaderCodeBytes,0);
 if(!ReadProcessMemory(p,reinterpret_cast<void*>(at),first.data(),first.size(),&got)||got!=first.size()||LoaderHash(first)!=LoaderCodeHash)return false;
 if(!ReadProcessMemory(p,reinterpret_cast<void*>(at),second.data(),second.size(),&got)||got!=second.size()||first!=second)return false;
 return VirtualQueryEx(p,reinterpret_cast<void*>(at),&b,sizeof(b))==sizeof(b)&&valid(b)&&a.BaseAddress==b.BaseAddress&&a.RegionSize==b.RegionSize&&a.Protect==b.Protect;
}
inline std::filesystem::path LoaderCapturePath(uint32_t pid,uint64_t birth){wchar_t temp[32768]{};auto n=GetTempPathW(32768,temp);if(!n||n>=32768)return {};return std::filesystem::path(temp)/L"RootNativeCapture"/(L"session-"+std::to_wstring(pid)+L"-"+std::to_wstring(birth)+L".json");}
inline nlohmann::json LoaderRecord(uint32_t pid,uint64_t birth,uintptr_t base){return {{"schema",1},{"pid",pid},{"birth",birth},{"time",LoaderNow()},{"base",base},{"rva",LoaderCodeRva},{"bytes",LoaderCodeBytes},{"sha256",LoaderCodeHash},{"type","MEM_PRIVATE"},{"repeated_reads",2}};}
inline bool ValidLoaderRecord(const nlohmann::json& j,uint32_t pid,uint64_t birth,uint64_t now){try{return j.is_object()&&j.size()==10&&j.at("schema")==1&&j.at("pid")==pid&&j.at("birth")==birth&&j.at("time").get<uint64_t>()>=birth&&j.at("time").get<uint64_t>()<=now&&j.at("base").get<uint64_t>()>=65536&&j.at("base").get<uint64_t>()<=UINTPTR_MAX-LoaderCodeRva-LoaderCodeBytes&&j.at("rva")==LoaderCodeRva&&j.at("bytes")==LoaderCodeBytes&&j.at("sha256")==LoaderCodeHash&&j.at("type")=="MEM_PRIVATE"&&j.at("repeated_reads")==2;}catch(...){return false;}}
inline bool SaveLoaderRecord(const nlohmann::json& j){try{auto path=LoaderCapturePath(j.at("pid").get<uint32_t>(),j.at("birth").get<uint64_t>());if(path.empty())return false;std::filesystem::create_directories(path.parent_path());auto attr=GetFileAttributesW(path.parent_path().c_str());if(attr==INVALID_FILE_ATTRIBUTES||attr&FILE_ATTRIBUTE_REPARSE_POINT)return false;HANDLE file=CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);if(file==INVALID_HANDLE_VALUE)return false;FILE_ATTRIBUTE_TAG_INFO info{};bool safe=GetFileInformationByHandleEx(file,FileAttributeTagInfo,&info,sizeof(info))&&!(info.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT);auto data=j.dump();DWORD wrote{};bool ok=safe&&WriteFile(file,data.data(),DWORD(data.size()),&wrote,nullptr)&&wrote==data.size();CloseHandle(file);return ok;}catch(...){return false;}}
inline uintptr_t FindNativeLoader(HANDLE p,const std::atomic<bool>& cancel){
 const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);uintptr_t at=0;std::set<uintptr_t> checked;
 size_t regions=0;while(at<0x7ffffffeffff&&regions++<100000&&!cancel.load()&&std::chrono::steady_clock::now()<deadline){MEMORY_BASIC_INFORMATION m{};if(VirtualQueryEx(p,reinterpret_cast<void*>(at),&m,sizeof(m))!=sizeof(m)||!m.RegionSize||m.RegionSize>UINTPTR_MAX-at)break;
  at=reinterpret_cast<uintptr_t>(m.BaseAddress)+m.RegionSize;
  const auto base=reinterpret_cast<uintptr_t>(m.AllocationBase);if(m.Type!=MEM_PRIVATE||m.State!=MEM_COMMIT||!(m.Protect&(PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY))||!checked.insert(base).second)continue;
  if(checked.size()>4096)break;if(InspectLoaderAt(p,base))return base;
 }return 0;
}
inline void ReviewNativeLoaderCapture(HANDLE p,ScanSummary& summary,const std::atomic<bool>& cancel){
 if(cancel.load())return;const auto pid=GetProcessId(p);const auto birth=LoaderBirth(p);if(!pid||!birth)return;
 const auto base=FindNativeLoader(p,cancel);if(cancel.load())return;
 if(base&&LoaderBirth(p)==birth){auto j=LoaderRecord(pid,birth,base);SaveLoaderRecord(j);Detection d;d.message=ROOT_STRING("Native loader detected");d.severity=Severity::Detect;d.hits=1;d.address=d.baseAddress=base;d.evidence=ROOT_STRING("The complete executable code section of the supplied THDI native loader matches in two equal reads from the selected JVM's private executable allocation. No class or display-name strings were used. The source loader defines Java classes then frees its bridge. This identifies reviewed native loading code resident in private memory; it does not identify the writer, confirm a remote thread, prove feature execution or establish cheating.");summary.detections.push_back(std::move(d));return;}
 auto path=LoaderCapturePath(pid,birth);HANDLE file=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);if(file==INVALID_HANDLE_VALUE)return;
 struct Close{HANDLE h;~Close(){CloseHandle(h);}}close{file};FILE_ATTRIBUTE_TAG_INFO info{};LARGE_INTEGER size{};
 if(!GetFileInformationByHandleEx(file,FileAttributeTagInfo,&info,sizeof(info))||info.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT||!GetFileSizeEx(file,&size)||size.QuadPart<1||size.QuadPart>4096)return;
 std::string data(size_t(size.QuadPart),0);DWORD got{};if(!ReadFile(file,data.data(),DWORD(data.size()),&got,nullptr)||got!=data.size())return;
 try{auto j=nlohmann::json::parse(data,[](int depth,nlohmann::json::parse_event_t,const nlohmann::json&){if(depth>4)throw std::runtime_error("record nesting limit");return true;},false);if(j.is_discarded()||!ValidLoaderRecord(j,pid,birth,LoaderNow())||LoaderBirth(p)!=birth)return;
 Detection d;d.message=ROOT_STRING("Recorded native loader activity");d.severity=Severity::Warning;d.hits=1;
 d.evidence=ROOT_STRING("A local recorder reports two matching complete executable-section reads of the supplied THDI native loader in this JVM's private executable memory, bound to this PID and creation time. The bridge may now be freed. This is recorded injection-related native-code evidence, not a current-memory match, proof of the writing API, a remote thread, cheating or the self-destruct action. Local records are not independently authenticated and can be modified by this account.");summary.detections.push_back(std::move(d));
 }catch(...){}
}
}
