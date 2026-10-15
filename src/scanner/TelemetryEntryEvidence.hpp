#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <array>
#include <span>
#include <string>
#include <cstring>
namespace scanner {
inline std::string TelemetryEarlyReturn(std::span<const unsigned char> bytes){
    size_t at=0;
    if(bytes.size()>=4&&bytes[0]==0xf3&&bytes[1]==0x0f&&bytes[2]==0x1e&&bytes[3]==0xfa)at=4;
    const size_t start=at;
    while(at<bytes.size()&&at-start<8){
        if(bytes[at]==0x90){++at;continue;}
        if(bytes.size()-at>=2&&bytes[at]==0x66&&bytes[at+1]==0x90&&at-start<=6){at+=2;continue;}
        break;
    }
    auto remaining=bytes.subspan(at);
    if(!remaining.empty()&&remaining[0]==0xc3)return "immediate return";
    if(remaining.size()>=3&&remaining[0]==0xc2)return "immediate stack-adjusting return";
    if(remaining.size()>=4&&remaining[0]==0x48&&(remaining[1]==0x31||remaining[1]==0x33))remaining=remaining.subspan(1);
    if(remaining.size()>=3&&(remaining[0]==0x31||remaining[0]==0x33)&&remaining[1]==0xc0&&remaining[2]==0xc3)return "zero-result return";
    if(remaining.size()>=6&&remaining[0]==0xb8&&remaining[5]==0xc3)return "constant-result return";
    return {};
}
struct TelemetryEntryObservation {bool available{};std::string shape;};
inline TelemetryEntryObservation ReadStableTelemetryEntry(HANDLE process,uintptr_t address){
    TelemetryEntryObservation out;MEMORY_BASIC_INFORMATION page{},repeat{};
    auto executable=[](DWORD flags){return !(flags&(PAGE_NOACCESS|PAGE_GUARD))&&(flags&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));};
    if(!address||VirtualQueryEx(process,reinterpret_cast<void*>(address),&page,sizeof(page))!=sizeof(page)||page.State!=MEM_COMMIT||!executable(page.Protect))return out;
    std::array<unsigned char,24> bytes{},again{};SIZE_T first{},second{};
    if(!ReadProcessMemory(process,reinterpret_cast<void*>(address),bytes.data(),bytes.size(),&first)||first!=bytes.size()||
       !ReadProcessMemory(process,reinterpret_cast<void*>(address),again.data(),again.size(),&second)||second!=again.size()||bytes!=again||
       VirtualQueryEx(process,reinterpret_cast<void*>(address),&repeat,sizeof(repeat))!=sizeof(repeat)||page.AllocationBase!=repeat.AllocationBase||page.State!=repeat.State||page.Type!=repeat.Type||page.Protect!=repeat.Protect)return out;
    out.available=true;out.shape=TelemetryEarlyReturn(bytes);return out;
}
}
