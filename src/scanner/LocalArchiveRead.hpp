#pragma once
#include <Windows.h>
#include <winternl.h>
#include <filesystem>
#include <string>
#include <atomic>
#include <chrono>
#include <sstream>
#include <algorithm>
#include <cstring>
namespace scanner {
inline std::wstring LocalArchiveSpelling(const std::filesystem::path& path){
    auto spelling=path.lexically_normal().wstring();for(auto& c:spelling)if(c==L'/')c=L'\\';
    // Handle-derived DOS paths use the extended prefix. Strip it only for
    // an explicit drive path; extended UNC/device namespaces stay rejected.
    if(spelling.size()>=7&&spelling.starts_with(L"\\\\?\\")&&spelling[5]==L':'&&spelling[6]==L'\\')spelling.erase(0,4);
    return spelling;
}
inline HANDLE OpenLocalArchiveObject(const std::filesystem::path& path,std::string& reason){
    reason.clear();
    auto spelling=LocalArchiveSpelling(path);
    if(spelling.size()<3||spelling.size()>32000||spelling[1]!=L':'||spelling[2]!=L'\\'||GetDriveTypeW(spelling.substr(0,3).c_str())!=DRIVE_FIXED){reason="only absolute local fixed-drive files are supported";return nullptr;}
    wchar_t device[32768]{};
    if(!QueryDosDeviceW(spelling.substr(0,2).c_str(),device,32768)||_wcsnicmp(device,L"\\Device\\HarddiskVolume",22)!=0){reason="local volume identity unavailable/unsupported";return nullptr;}
    std::wstring native=std::wstring(device)+spelling.substr(2);if(native.size()>32766){reason="native path exceeds limit";return nullptr;}
    UNICODE_STRING name{};name.Length=static_cast<USHORT>(native.size()*2);name.MaximumLength=name.Length;name.Buffer=native.data();
    OBJECT_ATTRIBUTES attributes{};attributes.Length=sizeof(attributes);attributes.ObjectName=&name;attributes.Attributes=0x40|0x1000; // case-insensitive, don't reparse
    using Create=LONG(NTAPI*)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
    auto create=reinterpret_cast<Create>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));
    if(!create){reason="native safe-open API unavailable";return nullptr;}
    HANDLE raw{};IO_STATUS_BLOCK io{};
    LONG status=create(&raw,GENERIC_READ|SYNCHRONIZE,&attributes,&io,nullptr,0,FILE_SHARE_READ,1,0x20|0x40,nullptr,0);
    if(status<0){std::ostringstream out;out<<"local archive safe-open unavailable (NT status 0x"<<std::hex<<static_cast<unsigned long>(status)<<"); redirects/access failures are not a clean result";reason=out.str();return nullptr;}
    return raw;
}
// Pin archive bytes against concurrent writes and deletion while reading.
// An active writer/deleter is unavailable coverage, never a clean result.
// Read a bounded local file through a direct device path. OBJ_DONT_REPARSE
// rejects traversal through reparse redirects; no path-based metadata read
// precedes this open. Caller owns interpretation of the returned bytes.
__declspec(noinline) inline bool ReadLocalArchive(const std::filesystem::path& path,size_t limit,std::string& bytes,std::string& reason,const std::atomic<bool>& cancel){
    bytes.clear();reason.clear();if(cancel.load()){reason="cancelled";return false;}
    HANDLE raw=OpenLocalArchiveObject(path,reason);if(!raw)return false;
    struct Close{HANDLE h;~Close(){if(h)CloseHandle(h);}}owned{raw};
    BY_HANDLE_FILE_INFORMATION before{},after{};
    if(!GetFileInformationByHandle(raw,&before)||(before.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))){reason="unsupported file type or reparse point";return false;}
    uint64_t size=(uint64_t(before.nFileSizeHigh)<<32)|before.nFileSizeLow;
    if(size>limit){reason="archive input budget exceeded";return false;}
    bytes.resize(static_cast<size_t>(size));size_t offset=0;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(offset<bytes.size()){
        if(cancel.load()||std::chrono::steady_clock::now()>=deadline){reason="archive read cancelled/time-limited";bytes.clear();return false;}
        DWORD got{};DWORD want=static_cast<DWORD>(std::min<size_t>(65536,bytes.size()-offset));
        if(!ReadFile(raw,bytes.data()+offset,want,&got,nullptr)||!got){reason="archive read incomplete";bytes.clear();return false;}offset+=got;
    }
    if(!GetFileInformationByHandle(raw,&after)||before.nFileSizeHigh!=after.nFileSizeHigh||before.nFileSizeLow!=after.nFileSizeLow||CompareFileTime(&before.ftLastWriteTime,&after.ftLastWriteTime)!=0){reason="archive file changed during read";bytes.clear();return false;}
    return true;
}
struct LocalArchiveIdentity {FILE_ID_INFO id{};uint64_t size{};FILETIME written{};};
inline bool ReadLocalArchiveIdentity(const std::filesystem::path& path,LocalArchiveIdentity& value,std::string& reason){
    HANDLE file=OpenLocalArchiveObject(path,reason);if(!file)return false;
    struct Close{HANDLE h;~Close(){CloseHandle(h);}}owned{file};BY_HANDLE_FILE_INFORMATION metadata{};
    if(!GetFileInformationByHandle(file,&metadata)||(metadata.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||
       !GetFileInformationByHandleEx(file,FileIdInfo,&value.id,sizeof(value.id))){reason="archive identity unavailable";return false;}
    value.size=(uint64_t(metadata.nFileSizeHigh)<<32)|metadata.nFileSizeLow;value.written=metadata.ftLastWriteTime;return true;
}
inline bool SameLocalArchiveIdentity(const FILE_ID_INFO& a,const FILE_ID_INFO& b){return a.VolumeSerialNumber==b.VolumeSerialNumber&&!std::memcmp(a.FileId.Identifier,b.FileId.Identifier,sizeof(a.FileId.Identifier));}
}
