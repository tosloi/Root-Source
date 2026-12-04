#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winternl.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <cstring>
namespace scanner {
// Scope classification only: a stable header-declared DLL is eligible regardless
// of filename. This neither establishes how it loaded nor detects the main image.
inline bool IsDeclaredDllImage(HANDLE process,uintptr_t base){
 if(!process||!base)return false;
 MEMORY_BASIC_INFORMATION mapping{};
 if(VirtualQueryEx(process,reinterpret_cast<void*>(base),&mapping,sizeof(mapping))!=sizeof(mapping)||mapping.State!=MEM_COMMIT||mapping.Type!=MEM_IMAGE||reinterpret_cast<uintptr_t>(mapping.AllocationBase)!=base)return false;
 IMAGE_DOS_HEADER dos{},dosAgain{};SIZE_T got{};
 if(!ReadProcessMemory(process,reinterpret_cast<void*>(base),&dos,sizeof(dos),&got)||got!=sizeof(dos)||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<64||dos.e_lfanew>4096||uintptr_t(dos.e_lfanew)>UINTPTR_MAX-base)return false;
 unsigned char nt[4+sizeof(IMAGE_FILE_HEADER)]{},again[sizeof(nt)]{};
 const auto address=reinterpret_cast<void*>(base+uintptr_t(dos.e_lfanew));
 if(!ReadProcessMemory(process,address,nt,sizeof(nt),&got)||got!=sizeof(nt)||!ReadProcessMemory(process,address,again,sizeof(again),&got)||got!=sizeof(again)||std::memcmp(nt,again,sizeof(nt))||!ReadProcessMemory(process,reinterpret_cast<void*>(base),&dosAgain,sizeof(dosAgain),&got)||got!=sizeof(dosAgain)||std::memcmp(&dos,&dosAgain,sizeof(dos)))return false;
 DWORD signature{};IMAGE_FILE_HEADER file{};std::memcpy(&signature,nt,4);std::memcpy(&file,nt+4,sizeof(file));
 return signature==IMAGE_NT_SIGNATURE&&(file.Characteristics&IMAGE_FILE_DLL)!=0;
}
enum class DllBackingRelation { Same, Different, Unavailable };
struct DllBackingIdentity {DllBackingRelation relation{DllBackingRelation::Unavailable};std::wstring mappedPath;std::string reason;};
inline bool DllLocalFileIdentity(std::wstring path,FILE_ID_INFO& identity){
 for(auto& c:path)if(c==L'/')c=L'\\';
 if(path.size()>32766||path.empty())return false;
 if(path.size()>3&&path[1]==L':'&&path[2]==L'\\'){
  if(GetDriveTypeW(path.substr(0,3).c_str())!=DRIVE_FIXED)return false;
  wchar_t volume[32768]{};if(!QueryDosDeviceW(path.substr(0,2).c_str(),volume,32768))return false;path=std::wstring(volume)+path.substr(2);
 }
 const std::wstring prefix=L"\\Device\\HarddiskVolume";
 if(!path.starts_with(prefix))return false;size_t at=prefix.size(),first=at;
 while(at<path.size()&&path[at]>=L'0'&&path[at]<=L'9')++at;
 if(at==first||at>=path.size()||path[at]!=L'\\'||path.size()>32766)return false;
 UNICODE_STRING name{};name.Buffer=path.data();name.Length=static_cast<USHORT>(path.size()*2);name.MaximumLength=name.Length;
 OBJECT_ATTRIBUTES attributes{};attributes.Length=sizeof(attributes);attributes.ObjectName=&name;attributes.Attributes=0x40|0x1000;
 using Open=LONG(NTAPI*)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
 auto open=reinterpret_cast<Open>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));if(!open)return false;
 HANDLE file{};IO_STATUS_BLOCK io{};
 if(open(&file,FILE_READ_ATTRIBUTES|SYNCHRONIZE,&attributes,&io,nullptr,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,1,0x20|0x40,nullptr,0)<0)return false;
 const bool ok=GetFileInformationByHandleEx(file,FileIdInfo,&identity,sizeof(identity))!=FALSE;CloseHandle(file);return ok;
}
inline bool SameDllFileIdentity(const FILE_ID_INFO& a,const FILE_ID_INFO& b){return a.VolumeSerialNumber==b.VolumeSerialNumber&&std::memcmp(a.FileId.Identifier,b.FileId.Identifier,sizeof(a.FileId.Identifier))==0;}
__declspec(noinline) inline DllBackingIdentity InspectDllBackingIdentity(HANDLE process,uint32_t pid,uintptr_t base,const std::wstring& loaderPath){
 DllBackingIdentity out;auto fail=[&](const char* reason){out.reason=reason;return out;};
 FILETIME born{},exit{},kernel{},user{},againBorn{};DWORD code{};
 if(!base||!pid||GetProcessId(process)!=pid||!GetProcessTimes(process,&born,&exit,&kernel,&user))return fail("target lifetime unavailable");
 MEMORY_BASIC_INFORMATION before{},after{};
 if(VirtualQueryEx(process,reinterpret_cast<void*>(base),&before,sizeof(before))!=sizeof(before)||before.State!=MEM_COMMIT||before.Type!=MEM_IMAGE||reinterpret_cast<uintptr_t>(before.AllocationBase)!=base)return fail("committed image mapping unavailable");
 std::vector<wchar_t> mapped(32768),repeated(32768);auto n=GetMappedFileNameW(process,reinterpret_cast<void*>(base),mapped.data(),DWORD(mapped.size()));
 if(!n||n>=mapped.size())return fail("kernel mapped path unavailable");out.mappedPath.assign(mapped.data(),n);
 FILE_ID_INFO loaderOne{},mappedOne{},loaderTwo{},mappedTwo{};
 if(!DllLocalFileIdentity(loaderPath,loaderOne)||!DllLocalFileIdentity(out.mappedPath,mappedOne))return fail("current local file identity unavailable");
 if(!DllLocalFileIdentity(loaderPath,loaderTwo)||!DllLocalFileIdentity(out.mappedPath,mappedTwo)||!SameDllFileIdentity(loaderOne,loaderTwo)||!SameDllFileIdentity(mappedOne,mappedTwo))return fail("file identity changed during review");
 auto second=GetMappedFileNameW(process,reinterpret_cast<void*>(base),repeated.data(),DWORD(repeated.size()));
 if(second!=n||_wcsicmp(mapped.data(),repeated.data())||!GetProcessTimes(process,&againBorn,&exit,&kernel,&user)||CompareFileTime(&born,&againBorn)||
    !GetExitCodeProcess(process,&code)||code!=STILL_ACTIVE||VirtualQueryEx(process,reinterpret_cast<void*>(base),&after,sizeof(after))!=sizeof(after)||
    before.BaseAddress!=after.BaseAddress||before.AllocationBase!=after.AllocationBase||before.RegionSize!=after.RegionSize||before.Type!=after.Type||before.State!=after.State||before.Protect!=after.Protect)return fail("target or mapping changed during review");
 out.relation=SameDllFileIdentity(loaderOne,mappedOne)?DllBackingRelation::Same:DllBackingRelation::Different;return out;
}
}
