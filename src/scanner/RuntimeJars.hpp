#pragma once
#include <Windows.h>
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
struct RuntimeJarInventory {
    DWORD pid{};
    uint64_t created{};
    std::vector<std::filesystem::path> paths;
    std::vector<std::string> notes;
};
inline RuntimeJarInventory DiscoverOpenJars(HANDLE selected,const std::atomic<bool>& cancel) {
    RuntimeJarInventory result;
    if(!selected||cancel.load())return result;
    struct Owned {HANDLE h{};~Owned(){if(h)CloseHandle(h);}};
    auto birth=[](HANDLE h){FILETIME c{},e{},k{},u{};return GetProcessTimes(h,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:uint64_t{};};
    const DWORD pid=GetProcessId(selected);const auto created=birth(selected);
    result.pid=pid;result.created=created;
    Owned source{OpenProcess(PROCESS_DUP_HANDLE|PROCESS_QUERY_INFORMATION,FALSE,pid)};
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
    }
    result.notes.push_back("Runtime JAR inventory inspected "+std::to_string(inspected)+" target-owned handles; "+std::to_string(result.paths.size())+" archive candidates; "+std::to_string(unavailable)+" unavailable. An open archive is not proof of class loading or cheating. Closed/in-memory-only archives are not covered by this inventory.");
    return result;
}
}
