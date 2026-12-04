#include "scanner/PayloadHostChecks.hpp"
#include "scanner/PePngResources.hpp"
#include "scanner/ClrPayloadChunks.hpp"
#include "scanner/EmbeddedExecutor.hpp"
#include "scanner/LocalArchiveRead.hpp"
#include <TlHelp32.h>
#include <bcrypt.h>
#include <set>
#include <sstream>
#pragma comment(lib,"bcrypt.lib")
namespace scanner {namespace {
struct Handle{HANDLE h{};~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}};
uint64_t Birth(HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:0;}
std::wstring Path(HANDLE p){std::wstring value(32768,0);DWORD size=static_cast<DWORD>(value.size());if(!QueryFullProcessImageNameW(p,0,value.data(),&size))return {};value.resize(size);return value;}
std::string Utf8(const std::wstring& b){int n=WideCharToMultiByte(CP_UTF8,0,b.data(),int(b.size()),nullptr,0,nullptr,nullptr);std::string out(n,0);WideCharToMultiByte(CP_UTF8,0,b.data(),int(b.size()),out.data(),n,nullptr,nullptr);return out;}
std::string Digest(std::string_view bytes){
    BCRYPT_ALG_HANDLE algorithm{};BCRYPT_HASH_HANDLE hash{};std::string result;
    if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return {};
    if(BCryptCreateHash(algorithm,&hash,nullptr,0,nullptr,0,0)>=0){
        unsigned char digest[32]{};
        if(BCryptHashData(hash,reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data())),static_cast<ULONG>(bytes.size()),0)>=0&&BCryptFinishHash(hash,digest,sizeof(digest),0)>=0){
            constexpr char hex[]="0123456789abcdef";for(auto b:digest){result+=hex[b>>4];result+=hex[b&15];}
        }BCryptDestroyHash(hash);
    }BCryptCloseAlgorithmProvider(algorithm,0);return result;
}
bool BrowserScope(std::wstring path){
    for(auto& c:path){if(c>=L'A'&&c<=L'Z')c+=32;if(c==L'/')c=L'\\';}
    // Priority only. These names never exempt a file or establish its publisher.
    for(const auto* scope:{L"\\microsoft\\edge",L"\\google\\chrome",L"\\bravesoftware\\",L"\\mozilla\\"})if(path.find(scope)!=path.npos)return true;
    return false;
}
}
__declspec(noinline) PayloadHostReview ReviewPayloadHostFile(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel,size_t byteLimit){
    PayloadHostReview reviewed;if(cancel.load()){reviewed.reason="cancelled";return reviewed;}
    const auto pid=GetProcessId(process);const auto born=Birth(process);const auto path=Path(process);
    if(!pid||!born||path.empty()||WaitForSingleObject(process,0)!=WAIT_TIMEOUT){reviewed.reason="process image/lifetime unavailable";return reviewed;}
    std::string bytes,reason;
    if(!ReadLocalArchive(path,(std::min)(byteLimit,size_t(32*1024*1024)),bytes,reason,cancel)){reviewed.reason=reason;return reviewed;}
    reviewed.bytes=bytes.size();const auto resources=InspectPePngResources(bytes,cancel);const auto clr=InspectClrPayloadChunks(bytes,cancel);reviewed.resources=resources.leaves;reviewed.images=resources.images;
    const auto executors=InspectEmbeddedExecutors(bytes,cancel);
    reviewed.managed=clr.managed;reviewed.arrays=clr.arrays;
    reviewed.available=resources.native;reviewed.reason=resources.reason;
    const bool stable=GetProcessId(process)==pid&&Birth(process)==born&&Path(process)==path&&WaitForSingleObject(process,0)==WAIT_TIMEOUT;
    reviewed.stable=stable;
    if(!stable){reviewed.reason="process exited or identity changed during current-file inspection";return reviewed;}
    if(!resources.complete){reviewed.reason="incomplete resource coverage: "+resources.reason;}
    if(!clr.complete){if(!reviewed.reason.empty())reviewed.reason+="; ";reviewed.reason+="incomplete CLR chunk coverage: "+clr.reason;}
    const auto digest=resources.findings.empty()&&clr.findings.empty()&&executors.findings.empty()?std::string{}:Digest(bytes);
    for(const auto& archive:executors.findings){
        Detection d;d.message=archive.relocated?"Running executable contains Java executor agent components (review)":"Running executable contains Vora executor components (review)";d.severity=Severity::Suspicious;d.hits=1;d.sourceFile=Utf8(path);d.fileHash=digest;
        std::string components;for(const auto& component:archive.components)components+=component+"; ";
        d.evidence="Observed live process PID "+std::to_string(pid)+", creation FILETIME "+std::to_string(born)+
            ". Its CURRENT local PE file contains a complete embedded ZIP at offset "+std::to_string(archive.offset)+", length "+std::to_string(archive.size)+
            " with independently parsed family components: "+components+
            "Typed declarations and reachable calls were checked. File size/time and process identity were reread. Names, unsigned status and embedded Java alone do not trigger this rule. "
            "This identifies current disk content, which may differ from launch-time or mapped bytes; it does not prove agent attachment, script execution, injection or access to selected Java PID "+std::to_string(summary.pid)+". No supplied code was executed.";
        summary.detections.push_back(std::move(d));
    }
    if(executors.limited)summary.notes.push_back("Embedded executor archive/class/byte limits reached for current process file "+Utf8(path));
    for(const auto& candidate:resources.findings){
        Detection d;d.message="Running executable contains PNG native payload (review)";d.severity=Severity::Suspicious;d.hits=1;d.sourceFile=Utf8(path);d.fileHash=digest;
        d.evidence="Observed live process PID "+std::to_string(pid)+", creation FILETIME "+std::to_string(born)+
            ", image path "+d.sourceFile+". Its CURRENT local file contains a PNG resource at file offset "+std::to_string(candidate.resourceOffset)+
            ", length "+std::to_string(candidate.resourceSize)+", containing a bounded "+(candidate.payload.dll?"DLL":"native executable")+
            " layout via "+candidate.payload.route+", reconstructed extent "+std::to_string(candidate.payload.extent)+
            " bytes. Resource RVA/file bounds, PNG CRC/framing and native sections were checked. Process path/lifetime were reread; file size/time were stable during reading. "
            "Browser folders, filenames, unsigned status and timestamps did not establish intent. Current disk bytes were not compared with the mapped executable and may differ from launch-time bytes. "
            "This does not prove the resource was loaded, external injection, cheating or any access to selected Java PID "+std::to_string(summary.pid)+". No payload was executed.";
        summary.detections.push_back(std::move(d));
    }
    for(const auto& candidate:clr.findings){
        Detection d;d.message="Running executable contains encoded native payload (review)";d.severity=Severity::Suspicious;d.hits=1;d.sourceFile=Utf8(path);d.fileHash=digest;
        d.evidence="Observed live process PID "+std::to_string(pid)+", creation FILETIME "+std::to_string(born)+", image path "+d.sourceFile+
            ". Its CURRENT local file declares a fixed string array in CLR method row "+std::to_string(candidate.method)+", field row "+std::to_string(candidate.field)+
            ", "+std::to_string(candidate.parts)+" assigned literal pieces. Route: "+candidate.payload.route+", reconstructed native extent "+std::to_string(candidate.payload.extent)+
            " bytes. Typed metadata, complete branch-free initializer instructions, array indices, strict Base64 and bounded native sections were checked. "
            "Process identity and file size/time were reread. This is static declared content; the initializer and payload were not invoked. Current disk bytes may differ from launch-time or mapped bytes. "
            "Browser folders, names, unsigned status and timestamps did not establish intent. This does not prove payload loading, external injection, cheating or access to selected Java PID "+std::to_string(summary.pid)+".";
        summary.detections.push_back(std::move(d));
    }return reviewed;
}
__declspec(noinline) void ReviewRunningPayloadHosts(ScanSummary& summary,const std::atomic<bool>& cancel){
    struct Candidate{uint32_t pid;uint64_t born;std::wstring path;};std::vector<Candidate> candidates;
    Handle snapshot{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)};
    if(snapshot.h==INVALID_HANDLE_VALUE){summary.notes.push_back("Running payload host review unavailable: process snapshot.");return;}
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    size_t metadataUnavailable=0,checked=0,unavailable=0,resources=0,images=0,managed=0,arrays=0;bool limited=false;size_t bytes=0;
    PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
    if(Process32FirstW(snapshot.h,&entry))do{
        if(cancel.load()||std::chrono::steady_clock::now()>=deadline||candidates.size()>=512){limited=true;break;}
        if(!entry.th32ProcessID||entry.th32ProcessID==GetCurrentProcessId())continue;
        Handle p{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,entry.th32ProcessID)};
        if(!p.h){++metadataUnavailable;continue;}auto path=Path(p.h);auto born=Birth(p.h);
        if(path.empty()||!born){++metadataUnavailable;continue;}candidates.push_back({entry.th32ProcessID,born,std::move(path)});
    }while(Process32NextW(snapshot.h,&entry));else ++metadataUnavailable;
    // Alternate newest and oldest identities so a newly opened executor is not
    // starved by snapshot order. Browser location is only a tie-breaker.
    std::stable_sort(candidates.begin(),candidates.end(),[](const auto& a,const auto& b){return a.born!=b.born?a.born>b.born:BrowserScope(a.path)&&!BrowserScope(b.path);});
    std::vector<Candidate> ordered;ordered.reserve(candidates.size());
    for(size_t i=0;i<candidates.size();++i)ordered.push_back(candidates[i%2?candidates.size()-1-i/2:i/2]);
    candidates=std::move(ordered);
    std::set<std::wstring> seen;
    for(const auto& candidate:candidates){
        if(cancel.load()||std::chrono::steady_clock::now()>=deadline||checked>=64||bytes>=128*1024*1024){limited=true;break;}
        auto key=candidate.path;for(auto& c:key)if(c>=L'A'&&c<=L'Z')c+=32;if(!seen.insert(key).second)continue;
        Handle p{OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,candidate.pid)};
        if(!p.h||Birth(p.h)!=candidate.born||Path(p.h)!=candidate.path){++unavailable;continue;}
        ++checked;auto reviewed=ReviewPayloadHostFile(p.h,summary,cancel,128*1024*1024-bytes);bytes+=reviewed.bytes;resources+=reviewed.resources;images+=reviewed.images;managed+=reviewed.managed;arrays+=reviewed.arrays;
        if(!reviewed.available||!reviewed.stable||!reviewed.reason.empty())++unavailable;
    }
    summary.notes.push_back("Running embedded payload host review: "+std::to_string(candidates.size())+" process identities observed, "+std::to_string(metadataUnavailable)+
        " inaccessible metadata entries; "+std::to_string(checked)+" unique current image files, "+std::to_string(resources)+" resource leaves, "+std::to_string(images)+
        " PNGs, "+std::to_string(managed)+" CLR files, "+std::to_string(arrays)+" fixed arrays; "+std::to_string(unavailable)+" unavailable/unstable/incomplete files; "+std::to_string(bytes)+" bytes read"+(limited?"; limit/cancellation reached":"")+
        ". Bounds: 512 identities, 64 files, 32 MiB per file, 128 MiB input and three seconds; per-file resource/parser bounds also apply. Newest/oldest process identities alternate; browser paths only break creation-time ties and never establish trust or intent. Embedded ZIP review is bounded to eight archives, 512 resources, 256 classes and eight MiB decoded data per file; complete family classes are required. "
        "Only running image paths are covered; large files, already-exited hosts, dynamic/unsupported array construction, split resources, encryption, unsupported filesystems and unavailable identities remain gaps. "
        "This checks current disk resources and fixed CLR literal arrays, not in-memory code or a connection to Minecraft; raw command lines and browsing data are not read.");
}
}
