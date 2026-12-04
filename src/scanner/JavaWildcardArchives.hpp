#pragma once
#include "scanner/LocalArchiveRead.hpp"
#include <array>
#include <tuple>
#include <vector>
#include <cstring>
#include <cstddef>
namespace scanner {
struct JavaWildcardBudget {
 size_t directories=16,entries=8192,nameBytes=1024*1024;
 std::chrono::steady_clock::duration work{};
};
struct JavaWildcardArchives {bool valid{};std::vector<std::filesystem::path> files;size_t unavailableEntries{};std::string reason;};
// Enumerate only direct JAR candidates through a retained fixed-local directory
// handle. Redirects are rejected. Two matching inventories are current reference
// evidence, never an attestation of the launch-time class path or loaded classes.
__declspec(noinline) inline JavaWildcardArchives ReadJavaWildcardArchives(const std::filesystem::path& directory,JavaWildcardBudget& budget,const std::atomic<bool>& cancel){
 JavaWildcardArchives out;auto fail=[&](const char* reason){out.files.clear();out.valid=false;out.reason=reason;return out;};
 if(cancel||!budget.directories||budget.work>=std::chrono::seconds(1))return fail("cancelled or wildcard work allowance exhausted");
 --budget.directories;const auto started=std::chrono::steady_clock::now();
 struct Work{JavaWildcardBudget& budget;std::chrono::steady_clock::time_point start;~Work(){budget.work+=std::chrono::steady_clock::now()-start;}}work{budget,started};
 auto spelling=LocalArchiveSpelling(directory);
 if(spelling.size()<3||spelling.size()>32000||spelling[1]!=L':'||spelling[2]!=L'\\'||spelling.find_first_of(L"*?",3)!=spelling.npos||GetDriveTypeW(spelling.substr(0,3).c_str())!=DRIVE_FIXED)return fail("only resolved fixed-local directory paths are supported");
 wchar_t device[32768]{};if(!QueryDosDeviceW(spelling.substr(0,2).c_str(),device,32768))return fail("local volume identity unavailable");
 std::wstring volume=device;const std::wstring prefix=L"\\Device\\HarddiskVolume";if(!volume.starts_with(prefix)||volume.size()==prefix.size())return fail("unsupported local volume");
 for(size_t i=prefix.size();i<volume.size();++i)if(volume[i]<L'0'||volume[i]>L'9')return fail("unsupported local volume");
 auto native=volume+spelling.substr(2);if(native.size()>32766)return fail("directory path exceeds limit");
 using Create=LONG(NTAPI*)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
 auto create=reinterpret_cast<Create>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));if(!create)return fail("safe directory-open API unavailable");
 auto open=[&](){UNICODE_STRING name{};name.Buffer=native.data();name.Length=static_cast<USHORT>(native.size()*2);name.MaximumLength=name.Length;
  OBJECT_ATTRIBUTES attrs{};attrs.Length=sizeof(attrs);attrs.ObjectName=&name;attrs.Attributes=0x40|0x1000;
  HANDLE handle{};IO_STATUS_BLOCK io{};if(create(&handle,FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|SYNCHRONIZE,&attrs,&io,nullptr,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,1,0x1|0x20,nullptr,0)<0)return HANDLE{};return handle;
 };
 struct Close{HANDLE value;~Close(){if(value)CloseHandle(value);}}owned{open()};if(!owned.value)return fail("directory inaccessible or redirect traversal rejected");
 BY_HANDLE_FILE_INFORMATION before{},after{},pathAgain{};
 if(!GetFileInformationByHandle(owned.value,&before)||!(before.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)||(before.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return fail("directory metadata unavailable or unsupported");
 using Record=std::tuple<std::wstring,LONGLONG,DWORD,LONGLONG,LONGLONG>;
 auto enumerate=[&](std::vector<Record>& records){
  bool restart=true;
  while(true){
   if(cancel||budget.work+std::chrono::steady_clock::now()-started>=std::chrono::seconds(1))return false;
   alignas(FILE_ID_BOTH_DIR_INFO) std::array<unsigned char,65536> buffer{};
   if(!GetFileInformationByHandleEx(owned.value,restart?FileIdBothDirectoryRestartInfo:FileIdBothDirectoryInfo,buffer.data(),DWORD(buffer.size())))return GetLastError()==ERROR_NO_MORE_FILES;
   restart=false;size_t at=0;
   while(true){
    constexpr size_t fixed=offsetof(FILE_ID_BOTH_DIR_INFO,FileName);if(!budget.entries||at>buffer.size()||buffer.size()-at<fixed)return false;--budget.entries;
    FILE_ID_BOTH_DIR_INFO info{};std::memcpy(&info,buffer.data()+at,fixed);
    const size_t span=info.NextEntryOffset?info.NextEntryOffset:buffer.size()-at;
    if(span>buffer.size()-at||span<fixed||info.FileNameLength%2||!info.FileNameLength||info.FileNameLength>span-fixed||info.FileNameLength>budget.nameBytes)return false;
    budget.nameBytes-=info.FileNameLength;std::wstring name(info.FileNameLength/2,0);std::memcpy(name.data(),buffer.data()+at+fixed,info.FileNameLength);
    if(name.find_first_of(L";:/\\\0",0,5)==name.npos&&(name.ends_with(L".jar")||name.ends_with(L".JAR"))){
     if(records.size()>=256)return false;records.emplace_back(std::move(name),info.FileId.QuadPart,info.FileAttributes,info.EndOfFile.QuadPart,info.LastWriteTime.QuadPart);
    }
    if(!info.NextEntryOffset)break;if(info.NextEntryOffset%8)return false;at+=info.NextEntryOffset;
   }
  }
 };
 std::vector<Record> first,second;if(!enumerate(first)||!enumerate(second))return fail("directory enumeration incomplete, cancelled or limited");
 std::sort(first.begin(),first.end());std::sort(second.begin(),second.end());if(first!=second)return fail("directory candidates changed during enumeration");
 auto identity=[](const auto& a,const auto& b){return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow;};
 Close repeated{open()};
 if(!repeated.value||!GetFileInformationByHandle(owned.value,&after)||!GetFileInformationByHandle(repeated.value,&pathAgain)||!identity(before,after)||!identity(before,pathAgain)||CompareFileTime(&before.ftLastWriteTime,&after.ftLastWriteTime)||CompareFileTime(&after.ftLastWriteTime,&pathAgain.ftLastWriteTime))return fail("directory identity or content changed during review");
 for(const auto& [name,id,attrs,size,written]:first){if(attrs&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)){++out.unavailableEntries;continue;}out.files.push_back(std::filesystem::path(spelling)/name);}
 out.valid=true;return out;
}
}
