#include "scanner/TelemetryEntryEvidence.hpp"
#include <iostream>
#include <stdexcept>
#include <vector>
int main(){try{
    using namespace scanner;unsigned count=0;auto expect=[&](bool ok,const char* label){++count;if(!ok)throw std::runtime_error(label);};
    auto match=[](std::initializer_list<unsigned char> data){return !TelemetryEarlyReturn(std::span(data.begin(),data.size())).empty();};
    expect(match({0xc3}),"return entry");expect(match({0xc2,0,0}),"complete stack return");expect(!match({0xc2}),"truncated stack return rejected");
    expect(match({0x31,0xc0,0xc3}),"zero result entry");expect(match({0x48,0x33,0xc0,0xc3}),"alternate 64-bit zero-result encoding");
    expect(match({0xb8,0,0,0,0,0xc3}),"constant result entry");
    expect(match({0xf3,0x0f,0x1e,0xfa,0x90,0x66,0x90,0x48,0x31,0xc0,0xc3}),"entry padding before return shape");
    expect(!match({0x48,0xb8,0,0,0,0,0xc3}),"64-bit immediate cannot be parsed as 32-bit return");
    expect(!match({0x48,0x89,0x5c,0x24,8,0x57}),"normal prologue excluded");
    expect(!match({0xb8,0,0,0,0,0x0f,0x05,0xc3}),"syscall body is not an early-return stub");
    expect(!match({0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,0xc3}),"padding bound");
    auto memory=static_cast<unsigned char*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));expect(memory!=nullptr,"owned inert allocation");
    struct Free{void* p;~Free(){VirtualFree(p,0,MEM_RELEASE);}}owned{memory};memory[0]=0xc3;
    expect(!ReadStableTelemetryEntry(GetCurrentProcess(),reinterpret_cast<uintptr_t>(memory)).available,"non-executable bytes rejected");
    DWORD old{};expect(VirtualProtect(memory,4096,PAGE_EXECUTE_READ,&old)!=FALSE,"inert executable page");
    auto read=ReadStableTelemetryEntry(GetCurrentProcess(),reinterpret_cast<uintptr_t>(memory));
    expect(read.available&&!read.shape.empty(),"stable remote-style read without executing fixture");
    expect(!ReadStableTelemetryEntry(GetCurrentProcess(),0).available,"null entry unavailable");
    expect(!ReadStableTelemetryEntry(nullptr,reinterpret_cast<uintptr_t>(memory)).available,"invalid target unavailable");
    std::cout<<"PASS "<<count<<" telemetry-entry shape, padding, negative and owned-memory checks; no fixture executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
