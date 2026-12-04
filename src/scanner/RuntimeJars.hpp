#pragma once
#include <Windows.h>
#include "scanner/LocalArchiveRead.hpp"
#include "scanner/MemoryScanner.hpp"
#include <atomic>
#include <chrono>
#include <cstring>
#include <cstdint>
#include <cwctype>
#include <filesystem>
#include <set>
#include <string>
#include <vector>
namespace scanner {
struct RuntimeArchiveIdentity {std::filesystem::path path;FILE_ID_INFO id{};ULONG_PTR handleValue{};bool pathMatchedAtCapture{};};
struct RuntimeJarInventory {
    DWORD pid{};
    uint64_t created{};
    std::vector<std::filesystem::path> paths;
    std::vector<RuntimeArchiveIdentity> identities;
    std::vector<std::string> notes;
};
__declspec(noinline) inline RuntimeJarInventory DiscoverOpenJars(HANDLE selected,const std::atomic<bool>& cancel) {
    RuntimeJarInventory result;
    if(!selected||cancel.load())return result;
    struct Owned {HANDLE h{};~Owned(){if(h)CloseHandle(h);}};
    auto birth=[](HANDLE h){FILETIME c{},e{},k{},u{};return GetProcessTimes(h,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:uint64_t{};};
    const DWORD pid=GetProcessId(selected);const auto created=birth(selected);
    result.pid=pid;result.created=created;
    Owned source{OpenProcess(PROCESS_DUP_HANDLE|PROCESS_QUERY_INFORMATION|SYNCHRONIZE,FALSE,pid)};
    if(!created||!source.h||birth(source.h)!=created){result.notes.push_back("Runtime JAR handle discovery unavailable: target identity or duplicate-handle access unavailable.");return result;}
    using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);
    auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));
    // Native ProcessHandleInformation is optional; unsupported systems report a gap.
    struct Entry {HANDLE value;ULONG_PTR handleCount,pointerCount;ULONG access,type,attributes,reserved;};
    struct Header {ULONG_PTR count,reserved;};
    std::vector<ULONG_PTR> buffer(8192);ULONG returned{};LONG status=-1;
    for(unsigned retry=0;query&&retry<4&&!cancel.load();++retry){
        status=query(source.h,51,buffer.data(),ULONG(buffer.size()*sizeof(ULONG_PTR)),&returned);
        if(status>=0)break;
        if(returned<=buffer.size()*sizeof(ULONG_PTR)||returned>8*1024*1024)break;
        buffer.resize((returned+sizeof(ULONG_PTR)-1)/sizeof(ULONG_PTR));
    }
    if(status<0||returned<sizeof(Header)||returned>buffer.size()*sizeof(ULONG_PTR)){
        result.notes.push_back("Runtime JAR handle snapshot unavailable or exceeded its 8 MB bound.");return result;
    }
    Header header{};memcpy(&header,buffer.data(),sizeof(header));
    if(header.count>(returned-sizeof(Header))/sizeof(Entry)){
        result.notes.push_back("Runtime JAR handle snapshot had invalid dimensions.");return result;
    }
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    std::set<std::wstring> seen;size_t inspected=0,unavailable=0;
    for(size_t i=0;i<header.count;++i){
        if(cancel.load()||inspected>=4096||result.paths.size()>=256||std::chrono::steady_clock::now()>=deadline){result.notes.push_back("Runtime JAR handle discovery reached a limit; coverage incomplete.");break;}
        ++inspected;Entry entry{};
        memcpy(&entry,reinterpret_cast<const unsigned char*>(buffer.data())+sizeof(Header)+i*sizeof(Entry),sizeof(entry));
        Owned copy;
        if(!DuplicateHandle(source.h,entry.value,GetCurrentProcess(),&copy.h,0,FALSE,DUPLICATE_SAME_ACCESS)){++unavailable;continue;}
        // Metadata only: never read/seek the shared file object or close the source handle.
        if(GetFileType(copy.h)!=FILE_TYPE_DISK)continue;
        wchar_t path[32768]{};const DWORD length=GetFinalPathNameByHandleW(copy.h,path,32768,FILE_NAME_OPENED|VOLUME_NAME_DOS);
        if(!length||length>=32768){++unavailable;continue;}
        std::wstring value(path,length),lower=value;
        for(auto& c:lower)c=static_cast<wchar_t>(towlower(c));
        if(!lower.ends_with(L".jar")&&!lower.ends_with(L".zip"))continue;
        if(seen.insert(lower).second)result.paths.emplace_back(value);
        FILE_ID_INFO id{};
        if(!GetFileInformationByHandleEx(copy.h,FileIdInfo,&id,sizeof(id))){++unavailable;continue;}
        bool duplicate=false;for(const auto& previous:result.identities)if(previous.path==value&&SameLocalArchiveIdentity(previous.id,id)){duplicate=true;break;}
        if(!duplicate){if(result.identities.size()>=256){result.notes.push_back("Runtime archive identity limit reached; coverage incomplete.");break;}
            LocalArchiveIdentity currentPath{};std::string reason;const bool matches=ReadLocalArchiveIdentity(value,currentPath,reason)&&SameLocalArchiveIdentity(id,currentPath.id);
            if(!matches)++unavailable;
            result.identities.push_back({value,id,reinterpret_cast<ULONG_PTR>(entry.value),matches});}

    }
    result.notes.push_back("Runtime JAR inventory inspected "+std::to_string(inspected)+" target-owned handles; "+std::to_string(result.paths.size())+" archive candidates; "+std::to_string(unavailable)+" unavailable. An open archive is not proof of class loading or cheating. Closed/in-memory-only archives are not covered by this inventory.");
    return result;
}
// Two snapshots establish a path-to-file-object relationship during this scan.
// Metadata only: no target-file reads, seeks, shared offsets or source closes.
inline void ReviewRuntimeArchiveReplacement(HANDLE selected,const RuntimeJarInventory& before,const RuntimeJarInventory& after,ScanSummary& summary,const std::atomic<bool>& cancel){
    auto born=[](HANDLE process){FILETIME c{},e{},k{},u{};return GetProcessTimes(process,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:uint64_t{};};
    if(!selected||cancel||!before.created||before.created!=after.created||before.pid!=after.pid||before.pid!=GetProcessId(selected)||born(selected)!=before.created)return;
    HANDLE process=OpenProcess(PROCESS_DUP_HANDLE|PROCESS_QUERY_INFORMATION|SYNCHRONIZE,FALSE,before.pid);
    if(!process)return;struct Close{HANDLE h;~Close(){CloseHandle(h);}}owned{process};
    if(born(process)!=before.created||WaitForSingleObject(process,0)!=WAIT_TIMEOUT)return;
    std::set<std::wstring> observed;size_t unavailable=0,checked=0;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    for(const auto& earlier:before.identities){
        if(cancel||checked>=256||std::chrono::steady_clock::now()>=deadline)break;
        if(!earlier.pathMatchedAtCapture){++unavailable;continue;}
        // A stale opened name must not be called a replacement during this scan.
        // The original object must still be in the target's later inventory.
        auto held=std::find_if(after.identities.begin(),after.identities.end(),[&](const auto& current){return SameLocalArchiveIdentity(current.id,earlier.id);});
        if(held==after.identities.end())continue;++checked;
        std::string reason;LocalArchiveIdentity first{},second{};
        if(!ReadLocalArchiveIdentity(earlier.path,first,reason)){++unavailable;continue;}
        if(SameLocalArchiveIdentity(first.id,earlier.id))continue;
        HANDLE copy{};
        if(!DuplicateHandle(process,reinterpret_cast<HANDLE>(held->handleValue),GetCurrentProcess(),&copy,0,FALSE,DUPLICATE_SAME_ACCESS)){++unavailable;continue;}
        Close duplicate{copy};FILE_ID_INFO stillHeld{};
        if(GetFileType(copy)!=FILE_TYPE_DISK||!GetFileInformationByHandleEx(copy,FileIdInfo,&stillHeld,sizeof(stillHeld))||!SameLocalArchiveIdentity(stillHeld,earlier.id))continue;
        if(!ReadLocalArchiveIdentity(earlier.path,second,reason)||!SameLocalArchiveIdentity(first.id,second.id)||born(process)!=before.created||WaitForSingleObject(process,0)!=WAIT_TIMEOUT||cancel){++unavailable;continue;}
        // Case/extended-prefix spelling changes and hard links to the same file
        // object cannot satisfy the mismatch. No name or timestamp-only verdict.
        auto key=LocalArchiveSpelling(earlier.path);for(auto& c:key)c=towlower(c);if(!observed.insert(key).second)continue;
        Detection d;d.message="Open mod archive replaced during scan (review)";d.severity=Severity::Warning;d.hits=1;
        const auto wpath=earlier.path.wstring();const int length=WideCharToMultiByte(CP_UTF8,0,wpath.data(),int(wpath.size()),nullptr,0,nullptr,nullptr);
        d.sourceFile.resize(length);if(length)WideCharToMultiByte(CP_UTF8,0,wpath.data(),int(wpath.size()),d.sourceFile.data(),length,nullptr,nullptr);
        d.evidence="An archive path recorded from this live process at scan start now resolves repeatedly to a different volume/file ID, while a revalidated target-owned handle still references the earlier file object. "
            "This establishes a file-identity change during observation, not class loading, the replacement's contents, the responsible writer or cheating. Legitimate updates, loaders and file-management activity can also match. "
            "The scanner inspected metadata only and did not read or seek the target's shared archive file handle.";
        summary.detections.push_back(std::move(d));
    }
    summary.activity.push_back({"mod_archive_identity",cancel||!before.created?"unavailable":unavailable||std::chrono::steady_clock::now()>=deadline?"limited":"observed",checked});
    summary.notes.push_back("Open archive identity review: "+std::to_string(checked)+" retained file objects compared, "+std::to_string(unavailable)+" unavailable. Closed archives, in-place edits, earlier replacements, missing paths and absent scan-start identities remain gaps; metadata comparison is not a clean-content verdict.");
}

}
