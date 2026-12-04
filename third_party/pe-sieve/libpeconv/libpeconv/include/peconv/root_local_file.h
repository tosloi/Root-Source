#pragma once
// Root integration: read local fixed-volume regular files without following
// reparses. No network paths, symbol downloads or executable file mappings.
#include <windows.h>
#include <winternl.h>
#include <string>
namespace peconv {
inline HANDLE root_open_local_file(const char* input) {
    if(!input)return INVALID_HANDLE_VALUE;
    const int n=MultiByteToWideChar(CP_ACP,0,input,-1,nullptr,0);
    if(n<=1 || n>32767)return INVALID_HANDLE_VALUE;
    std::wstring path(n,L'\0');MultiByteToWideChar(CP_ACP,0,input,-1,path.data(),n);path.resize(n-1);
    if(path.size()<4 || path[1]!=L':' || path[2]!=L'\\'
        || GetDriveTypeW(path.substr(0,3).c_str())!=DRIVE_FIXED)return INVALID_HANDLE_VALUE;
    wchar_t device[32768]{};
    if(!QueryDosDeviceW(path.substr(0,2).c_str(),device,32768))return INVALID_HANDLE_VALUE;
    path=std::wstring(device)+path.substr(2);
    if(!path.starts_with(L"\\Device\\HarddiskVolume") || path.size()>32766)return INVALID_HANDLE_VALUE;
    UNICODE_STRING name{};name.Buffer=path.data();name.Length=USHORT(path.size()*2);name.MaximumLength=name.Length;
    OBJECT_ATTRIBUTES attributes{};attributes.Length=sizeof(attributes);attributes.ObjectName=&name;attributes.Attributes=0x40|0x1000;
    using Open=LONG(NTAPI*)(PHANDLE,ACCESS_MASK,POBJECT_ATTRIBUTES,PIO_STATUS_BLOCK,PLARGE_INTEGER,ULONG,ULONG,ULONG,ULONG,PVOID,ULONG);
    auto open=reinterpret_cast<Open>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtCreateFile"));
    if(!open)return INVALID_HANDLE_VALUE;
    HANDLE file{};IO_STATUS_BLOCK io{};
    if(open(&file,FILE_GENERIC_READ,&attributes,&io,nullptr,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
        1,0x20|0x40,nullptr,0)<0)return INVALID_HANDLE_VALUE;
    LARGE_INTEGER size{};
    if(!GetFileSizeEx(file,&size) || size.QuadPart<=0 || size.QuadPart>64*1024*1024) {
        CloseHandle(file);return INVALID_HANDLE_VALUE;
    }
    return file;
}
}
