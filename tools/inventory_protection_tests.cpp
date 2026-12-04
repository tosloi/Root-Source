// Production collector bodies with test-only inventory API responses.
// No real service state, disk format, recycle-bin directory or registry value is changed.
#include <Windows.h>
#include <winsvc.h>
#include <TlHelp32.h>
#include <shlobj.h>
#include <sddl.h>
#include <array>
#include <set>
#include <string>
#include <iostream>
#include <stdexcept>
DWORD WINAPI OwnedDrives();UINT WINAPI OwnedDriveType(LPCWSTR);
BOOL WINAPI OwnedVolume(LPCWSTR,LPWSTR,DWORD,LPDWORD,LPDWORD,LPDWORD,LPWSTR,DWORD);
BOOL WINAPI OwnedAttrs(LPCWSTR,GET_FILEEX_INFO_LEVELS,LPVOID);
SC_HANDLE WINAPI OwnedManager(LPCWSTR,LPCWSTR,DWORD);SC_HANDLE WINAPI OwnedService(SC_HANDLE,LPCWSTR,DWORD);
BOOL WINAPI OwnedStatus(SC_HANDLE,SC_STATUS_TYPE,LPBYTE,DWORD,LPDWORD);
BOOL WINAPI OwnedDisplay(SC_HANDLE,LPCWSTR,LPWSTR,LPDWORD);BOOL WINAPI OwnedClose(SC_HANDLE);
#define GetLogicalDrives OwnedDrives
#define GetDriveTypeW OwnedDriveType
#define GetVolumeInformationW OwnedVolume
#define GetFileAttributesExW OwnedAttrs
#define OpenSCManagerW OwnedManager
#define OpenServiceW OwnedService
#define QueryServiceStatusEx OwnedStatus
#define GetServiceDisplayNameW OwnedDisplay
#define CloseServiceHandle OwnedClose
#include "scanner/WindowsHistoryChecks.cpp"
#undef GetLogicalDrives
#undef GetDriveTypeW
#undef GetVolumeInformationW
#undef GetFileAttributesExW
#undef OpenSCManagerW
#undef OpenServiceW
#undef QueryServiceStatusEx
#undef GetServiceDisplayNameW
#undef CloseServiceHandle
#include "scanner/UserSignatures.hpp"
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
struct Inputs {
 DWORD mask{};std::array<UINT,26> types{};std::array<std::wstring,26> formats{};DWORD volumeFailures{};
 bool attrs=true;DWORD flags=FILE_ATTRIBUTE_DIRECTORY;uint64_t time{};
 bool manager=true;int openFailure=-1,statusFailure=-1,displayFailure=-1;std::array<DWORD,9> states{};
 std::set<uintptr_t> active;bool badHandle{};
} input;
const std::array<std::wstring,9> serviceNames{L"EventLog",L"SysMain",L"PcaSvc",L"DPS",L"Schedule",L"Bam",L"DiagTrack",L"WSearch",L"WinDefend"};
int Drive(LPCWSTR root){return root&&root[0]>=L'A'&&root[0]<=L'Z'?root[0]-L'A':-1;}
int ServiceIndex(LPCWSTR name){for(size_t i=0;i<serviceNames.size();++i)if(name&&serviceNames[i]==name)return int(i);return -1;}
DWORD WINAPI OwnedDrives(){return input.mask;}
UINT WINAPI OwnedDriveType(LPCWSTR root){auto index=Drive(root);return index<0?DRIVE_UNKNOWN:input.types[index];}
BOOL WINAPI OwnedVolume(LPCWSTR root,LPWSTR,DWORD,LPDWORD,LPDWORD,LPDWORD,LPWSTR fs,DWORD size){auto index=Drive(root);if(index<0||(input.volumeFailures&(1u<<index))||input.formats[index].size()+1>size)return FALSE;wcscpy_s(fs,size,input.formats[index].c_str());return TRUE;}
BOOL WINAPI OwnedAttrs(LPCWSTR path,GET_FILEEX_INFO_LEVELS level,LPVOID result){if(!input.attrs||!path||std::wstring(path).find(L"$Recycle.Bin")==std::wstring::npos||level!=GetFileExInfoStandard)return FALSE;auto& value=*static_cast<WIN32_FILE_ATTRIBUTE_DATA*>(result);value={};value.dwFileAttributes=input.flags;value.ftLastWriteTime.dwLowDateTime=DWORD(input.time);value.ftLastWriteTime.dwHighDateTime=DWORD(input.time>>32);return TRUE;}
SC_HANDLE WINAPI OwnedManager(LPCWSTR,LPCWSTR,DWORD access){if(!input.manager||access!=SC_MANAGER_CONNECT)return nullptr;input.active.insert(1);return reinterpret_cast<SC_HANDLE>(1);}
SC_HANDLE WINAPI OwnedService(SC_HANDLE manager,LPCWSTR name,DWORD access){int index=ServiceIndex(name);if(manager!=reinterpret_cast<SC_HANDLE>(1)||!input.active.contains(1)||access!=(SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG)||index<0||index==input.openFailure)return nullptr;auto value=uintptr_t(index+2);input.active.insert(value);return reinterpret_cast<SC_HANDLE>(value);}
BOOL WINAPI OwnedStatus(SC_HANDLE handle,SC_STATUS_TYPE type,LPBYTE bytes,DWORD size,LPDWORD needed){auto value=reinterpret_cast<uintptr_t>(handle);if(value<2||value>10||!input.active.contains(value)||int(value-2)==input.statusFailure||type!=SC_STATUS_PROCESS_INFO||size<sizeof(SERVICE_STATUS_PROCESS))return FALSE;auto& status=*reinterpret_cast<SERVICE_STATUS_PROCESS*>(bytes);status={};status.dwCurrentState=input.states[value-2];*needed=sizeof(status);return TRUE;}
BOOL WINAPI OwnedDisplay(SC_HANDLE manager,LPCWSTR name,LPWSTR output,LPDWORD size){int index=ServiceIndex(name);if(manager!=reinterpret_cast<SC_HANDLE>(1)||index<0||index==input.displayFailure)return FALSE;std::wstring text=L"Owned "+serviceNames[index];if(text.size()+1>*size)return FALSE;wcscpy_s(output,*size,text.c_str());*size=DWORD(text.size());return TRUE;}
BOOL WINAPI OwnedClose(SC_HANDLE handle){auto erased=input.active.erase(reinterpret_cast<uintptr_t>(handle));if(!erased)input.badHandle=true;return erased?TRUE:FALSE;}
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct Stop{~Stop(){protection::Shutdown();}} stop;
#endif
 if(scanner::UserSignatures.size()!=1005)return 11;
 unsigned checks=0;std::atomic<bool> cancel{};auto expect=[&](bool ok,const char* message){if(!ok)throw std::runtime_error(message);++checks;};
 auto reset=[&]{expect(input.active.empty()&&!input.badHandle,"Owned service handle lifetime mismatch");input=Inputs{};cancel=false;};
 auto driveReview=[&](const std::set<wchar_t>& expected){scanner::ScanSummary out;scanner::history_review::Context context{out,cancel};auto got=scanner::history_review::FatDrives(context);expect(got==expected&&out.detections.empty(),"Drive type/filesystem classification mismatch");};
 input.mask=(1u<<2)|(1u<<3)|(1u<<4)|(1u<<5);input.types[2]=DRIVE_FIXED;input.types[3]=DRIVE_REMOVABLE;input.types[4]=DRIVE_REMOTE;input.types[5]=DRIVE_FIXED;input.formats[2]=L"FAT32";input.formats[3]=L"fat32";input.formats[4]=L"FAT32";input.formats[5]=L"NTFS";driveReview({L'C',L'D'});
 input.volumeFailures=1u<<3;driveReview({L'C'});cancel=true;driveReview({});reset();
 input.mask=(1u<<26)-1;input.types.fill(DRIVE_FIXED);input.formats.fill(L"FAT32");std::set<wchar_t> all;for(wchar_t c=L'A';c<=L'Z';++c)all.insert(c);driveReview(all);input.mask=0;driveReview({});reset();
 auto recycleReview=[&](uint64_t logon,size_t expected){scanner::ScanSummary out;scanner::history_review::Context context{out,cancel};scanner::history_review::Recycle(context,logon);size_t count=0;for(const auto& row:out.activity)if(row.code=="recycle")count=row.count;expect(count==expected&&out.detections.empty(),"Recycle timestamp/reparse/cancellation mismatch");};
 input.mask=1u<<2;input.types[2]=DRIVE_FIXED;auto now=scanner::history_review::Ticks();input.time=now;recycleReview(now-10000000,1);input.time=now-20000000;recycleReview(now-10000000,0);input.time=now+864000000000ull;recycleReview(now-10000000,0);input.time=now;recycleReview(0,0);
 input.flags|=FILE_ATTRIBUTE_REPARSE_POINT;recycleReview(now-10000000,0);input.flags=FILE_ATTRIBUTE_DIRECTORY;input.attrs=false;recycleReview(now-10000000,0);input.attrs=true;cancel=true;recycleReview(now-10000000,0);reset();
 auto serviceReview=[&](size_t queried,size_t running,size_t stopped,size_t unavailable,size_t displays){scanner::ScanSummary out;scanner::history_review::Context context{out,cancel};auto result=scanner::history_review::Services(context);expect(result.queried==queried&&result.running==running&&result.stopped==stopped&&result.unavailable==unavailable&&result.displayToName.size()==displays&&out.detections.empty(),"Service state/access/display classification mismatch");expect(input.active.empty()&&!input.badHandle,"Owned service handles leaked");};
 input.states.fill(SERVICE_RUNNING);serviceReview(9,9,0,0,9);
 for(size_t i=0;i<9;++i)input.states[i]=i<3?SERVICE_RUNNING:(i<6?SERVICE_STOPPED:SERVICE_START_PENDING);serviceReview(9,3,3,0,9);
 input.openFailure=8;input.statusFailure=7;serviceReview(7,3,3,2,7);input.displayFailure=6;serviceReview(7,3,3,2,6);reset();input.manager=false;serviceReview(0,0,0,0,0);reset();cancel=true;serviceReview(0,0,0,0,0);
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS "<<checks<<" admitted inventory controls: drive types/filesystem/access, recycle timestamps/reparse/cancellation, service state/access/display and handle lifetime; no system state changed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
