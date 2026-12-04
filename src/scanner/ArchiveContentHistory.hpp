#pragma once
#include "scanner/RuntimeJars.hpp"
#include "protection/ProtectedString.hpp"
#include <bcrypt.h>
#pragma comment(lib,"bcrypt.lib")
namespace scanner {
struct ArchiveContentStamp {std::filesystem::path path;FILE_ID_INFO identity{};FILETIME written{};uint64_t size{};std::string hash;};
inline bool ReadArchiveContentStamp(const std::filesystem::path& path,size_t limit,ArchiveContentStamp& result,const std::atomic<bool>& cancel){
 if(cancel.load())return false;std::string reason;HANDLE file=OpenLocalArchiveObject(path,reason);if(!file)return false;
 struct Close{HANDLE h;~Close(){CloseHandle(h);}}close{file};BY_HANDLE_FILE_INFORMATION info{};
 if(!GetFileInformationByHandle(file,&info)||!GetFileInformationByHandleEx(file,FileIdInfo,&result.identity,sizeof(result.identity))||(info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))return false;
 result.size=(uint64_t(info.nFileSizeHigh)<<32)|info.nFileSizeLow;if(!result.size||result.size>limit)return false;
 std::string bytes(size_t(result.size),0);size_t offset=0;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
 while(offset<bytes.size()){DWORD got{};if(cancel.load()||std::chrono::steady_clock::now()>deadline||!ReadFile(file,bytes.data()+offset,DWORD(std::min<size_t>(65536,bytes.size()-offset)),&got,nullptr)||!got)return false;offset+=got;}
 BY_HANDLE_FILE_INFORMATION after{};if(!GetFileInformationByHandle(file,&after)||info.nFileSizeHigh!=after.nFileSizeHigh||info.nFileSizeLow!=after.nFileSizeLow||CompareFileTime(&info.ftLastWriteTime,&after.ftLastWriteTime))return false;
 BCRYPT_ALG_HANDLE alg{};if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return false;
 unsigned char digest[32]{};const auto status=BCryptHash(alg,nullptr,0,reinterpret_cast<PUCHAR>(bytes.data()),ULONG(bytes.size()),digest,32);BCryptCloseAlgorithmProvider(alg,0);if(status<0)return false;
 result.path=path;result.written=info.ftLastWriteTime;result.hash.clear();const char* hex="0123456789abcdef";for(auto b:digest){result.hash+=hex[b>>4];result.hash+=hex[b&15];}return true;
}
struct ArchiveContentBaseline {uint32_t pid{};uint64_t birth{};std::vector<ArchiveContentStamp> files;size_t unavailable{};};
inline uint64_t ArchiveProcessBirth(HANDLE process){FILETIME c{},e{},k{},u{};return GetProcessTimes(process,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:0;}
inline ArchiveContentBaseline CaptureArchiveContent(HANDLE process,const RuntimeJarInventory& inventory,const std::atomic<bool>& cancel){
 ArchiveContentBaseline out;out.pid=GetProcessId(process);out.birth=ArchiveProcessBirth(process);
 if(!out.birth||out.pid!=inventory.pid||out.birth!=inventory.created)return out;
 size_t remaining=64*1024*1024;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(4);
 for(const auto& path:inventory.paths){if(cancel.load()||out.files.size()>=16||!remaining||std::chrono::steady_clock::now()>deadline){++out.unavailable;break;}
  ArchiveContentStamp stamp;if(ReadArchiveContentStamp(path,std::min<size_t>(32*1024*1024,remaining),stamp,cancel)){remaining-=size_t(stamp.size);out.files.push_back(std::move(stamp));}else ++out.unavailable;
 }return out;
}
inline void ReviewArchiveContent(HANDLE process,const ArchiveContentBaseline& before,ScanSummary& summary,const std::atomic<bool>& cancel){
 if(cancel.load())return;
 if(!before.birth||before.pid!=GetProcessId(process)||before.birth!=ArchiveProcessBirth(process)){summary.activity.push_back({"archive_content_history","unavailable",0});return;}
 size_t checked=0,unavailable=before.unavailable;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(4);
 for(const auto& earlier:before.files){if(cancel.load()||std::chrono::steady_clock::now()>deadline){++unavailable;break;}
  ArchiveContentStamp now;if(!ReadArchiveContentStamp(earlier.path,32*1024*1024,now,cancel)){++unavailable;continue;}++checked;
  if(now.hash==earlier.hash)continue;
  if(before.birth!=ArchiveProcessBirth(process)||WaitForSingleObject(process,0)!=WAIT_TIMEOUT){++unavailable;break;}
  const bool same=SameLocalArchiveIdentity(earlier.identity,now.identity);const bool retainedDate=CompareFileTime(&earlier.written,&now.written)==0;
  Detection d;d.message=retainedDate?ROOT_STRING("Archive contents changed with preserved timestamp (review)"):ROOT_STRING("Archive contents changed during scan (review)");d.severity=Severity::Warning;d.hits=1;
  const auto path=earlier.path.u8string();d.sourceFile={path.begin(),path.end()};d.fileHash=now.hash;
  d.evidence=ROOT_STRING("Independently opened, write/delete-pinned archive reads before and after the scan have different SHA-256 hashes. Earlier SHA-256: ")+earlier.hash+ROOT_STRING("; current SHA-256: ")+now.hash+
   (same?ROOT_STRING(". Volume/file ID is unchanged, consistent with an in-place rewrite."):ROOT_STRING(". Volume/file ID changed, consistent with replacement."))+
   (retainedDate?ROOT_STRING(" The last-write timestamp is identical across both reads."):ROOT_STRING(" The last-write timestamp also changed."))+
   ROOT_STRING(" This establishes a content transition during observation, not its writer, malicious intent, restoration of a clean mod or self-destruct. Legitimate updates and repair tools can also match. No target-owned file cursor was used.");
  summary.detections.push_back(std::move(d));
 }
 summary.activity.push_back({"archive_content_history",unavailable?"limited":"observed",checked});
 summary.notes.push_back(ROOT_STRING("Archive content history: scan-start open-JAR paths only; at most 16 files, 32 MiB each and 64 MiB baseline bytes, four-second scheduling budget per phase and two-second individual read limit. Closed/earlier/oversized/locked files and exhausted bounds are gaps; no post-cleanup reconstruction or self-destruct verdict is claimed."));
}
}
