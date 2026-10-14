#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <string>
#include <string_view>
#include <array>
namespace scanner {
inline std::string DecodeNativeFingerprint(std::string_view hex) {
    std::string bytes;bytes.reserve(hex.size()/2);
    auto digit=[](char c){return c<='9'?c-'0':c-'A'+10;};
    for(size_t i=0;i+1<hex.size();i+=2)bytes.push_back(char((digit(hex[i])<<4)|digit(hex[i+1])));
    return bytes;
}
inline const std::string& ObservedNativeLoaderCode() {
    static const auto bytes=DecodeNativeFingerprint("F30F1EFA574889CF564881ECA80000000F2934240F297C2410440F29442420440F294C2430440F29542440440F295C2450440F29642460440F296C2470440F29B42480000000440F29BC2490000000E820FFFFFF0F2834240F287C2410440F28442420440F284C2430440F28542440440F285C2450440F28642460440F286C2470440F28B42480000000440F28BC24900000004881C4A80000005E5FC3F30F1EFA5331C04883EC10E8AA0C010084C0B000740BE8C70A0100488B5870EB14E85F0C010084C0B0007425E8C70A0100488B587848C7C745A94100E8B6090100488D7C240831C931F64889C2FFD3EB4FE88D090100488378280575114883EC2031C9");return bytes;
}
inline const std::string& ObservedNativeLoaderHeader() {
    static const auto bytes=DecodeNativeFingerprint("F30F1EFA554889E54881ECB000000089BD7CFFFFFF4889B570FFFFFF48899568FFFFFF48898D60FFFFFF4C898558FFFFFF48C745D80000000048C745D0000000");return bytes;
}
// Read-only validation of the native code observed during the controlled test.
// This is sample-specific evidence, not a general proof of cross-process writes.
inline bool VerifyObservedNativeLoader(HANDLE process,uintptr_t address,uintptr_t& allocation) {
    MEMORY_BASIC_INFORMATION page{};
    if(VirtualQueryEx(process,reinterpret_cast<void*>(address),&page,sizeof(page))!=sizeof(page)||
       page.State!=MEM_COMMIT||page.Type!=MEM_PRIVATE||(page.Protect&(PAGE_GUARD|PAGE_NOACCESS))||
       !(page.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY)))return false;
    allocation=reinterpret_cast<uintptr_t>(page.AllocationBase);
    const auto& code=ObservedNativeLoaderCode();const auto& header=ObservedNativeLoaderHeader();
    if(address<allocation||address-allocation!=0x1ac58)return false;
    std::string actual(code.size(),'\0'),prefix(header.size(),'\0');SIZE_T got{};
    for(int pass=0;pass<2;++pass) {
        if(!ReadProcessMemory(process,reinterpret_cast<void*>(address),actual.data(),actual.size(),&got)||got!=actual.size()||actual!=code||
           !ReadProcessMemory(process,reinterpret_cast<void*>(allocation),prefix.data(),prefix.size(),&got)||got!=prefix.size()||prefix!=header)return false;
    }
    MEMORY_BASIC_INFORMATION again{};
    return VirtualQueryEx(process,reinterpret_cast<void*>(address),&again,sizeof(again))==sizeof(again)&&
        again.State==page.State&&again.Type==page.Type&&again.Protect==page.Protect&&again.AllocationBase==page.AllocationBase;
}
}
