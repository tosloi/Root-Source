#include "scanner/NativeLoaderEvidence.hpp"
#include <iostream>
#include <stdexcept>
#include <cstring>
int main() {
    unsigned checks=0;auto expect=[&](bool value){++checks;if(!value)throw std::runtime_error("Native loader evidence regression");};
    auto memory=static_cast<unsigned char*>(VirtualAlloc(nullptr,0x20000,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    if(!memory)return 2;
    auto address=reinterpret_cast<uintptr_t>(memory+0x1ac58);uintptr_t allocation{};
    const auto& code=scanner::ObservedNativeLoaderCode();const auto& prefix=scanner::ObservedNativeLoaderHeader();
    memcpy(memory,prefix.data(),prefix.size());memcpy(memory+0x1ac58,code.data(),code.size());
    expect(!scanner::VerifyObservedNativeLoader(GetCurrentProcess(),address,allocation)); // Data copies are not code evidence.
    DWORD previous{};if(!VirtualProtect(memory+0x1a000,4096,PAGE_EXECUTE_READ,&previous))return 2;
    expect(scanner::VerifyObservedNativeLoader(GetCurrentProcess(),address,allocation));
    expect(allocation==reinterpret_cast<uintptr_t>(memory));
    memory[0]^=1;expect(!scanner::VerifyObservedNativeLoader(GetCurrentProcess(),address,allocation));memory[0]^=1;
    expect(!scanner::VerifyObservedNativeLoader(GetCurrentProcess(),address+1,allocation));
    VirtualProtect(memory+0x1a000,4096,PAGE_READWRITE,&previous);memory[0x1ac58+200]^=1;
    VirtualProtect(memory+0x1a000,4096,PAGE_EXECUTE_READ,&previous);
    expect(!scanner::VerifyObservedNativeLoader(GetCurrentProcess(),address,allocation));
    VirtualFree(memory,0,MEM_RELEASE);
    expect(!scanner::VerifyObservedNativeLoader(GetCurrentProcess(),address,allocation));
    std::cout<<"PASS "<<checks<<" native loader evidence checks; no fixture instructions executed\n";
}
