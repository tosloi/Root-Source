#pragma once
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
namespace scanner {
enum class DetourEntryKind { None, Direct, Indirect, Trap };
struct DetourEntry {DetourEntryKind kind{};uintptr_t destination{},pointerSlot{};std::string description;};
inline bool RelativeEntryAddress(uintptr_t address,size_t length,int64_t displacement,uintptr_t& result){
    const auto maximum=(std::numeric_limits<uintptr_t>::max)();
    if(length>maximum-address)return false;
    const auto next=address+length;
    if(displacement>=0){if(uint64_t(displacement)>maximum-next)return false;result=next+uintptr_t(displacement);}
    else{const auto magnitude=uint64_t(-(displacement+1))+1;if(magnitude>next)return false;result=next-uintptr_t(magnitude);}
    return true;
}
// A narrow x64 entry transfer decoder, not a disassembler or patch attribution.
inline DetourEntry DecodeDetourEntry(std::span<const unsigned char> bytes,uintptr_t address){
    DetourEntry out;if(bytes.empty())return out;
    size_t offset{};
    if(bytes.size()>=4&&bytes[0]==0xf3&&bytes[1]==0x0f&&bytes[2]==0x1e&&bytes[3]==0xfa)offset=4;
    size_t padding{};
    while(offset<bytes.size()&&padding<8){
        if(bytes[offset]==0x90){++offset;++padding;}
        else if(bytes.size()-offset>=2&&bytes[offset]==0x66&&bytes[offset+1]==0x90&&padding<=6){offset+=2;padding+=2;}
        else break;
    }
    if(offset>=bytes.size()||offset>(std::numeric_limits<uintptr_t>::max)()-address)return out;
    const auto code=bytes.subspan(offset);const auto entry=address+offset;
    auto direct=[&](uintptr_t destination,const char* description){out.kind=DetourEntryKind::Direct;out.destination=destination;out.description=description;return out;};
    if(code[0]==0xe9&&code.size()>=5){int32_t displacement{};std::memcpy(&displacement,code.data()+1,4);uintptr_t target{};
        if(RelativeEntryAddress(entry,5,displacement,target))return direct(target,"JMP rel32");return out;}
    if(code[0]==0xeb&&code.size()>=2){uintptr_t target{};
        if(RelativeEntryAddress(entry,2,static_cast<int8_t>(code[1]),target))return direct(target,"JMP rel8");return out;}
    if(code.size()>=6&&code[0]==0xff&&code[1]==0x25){int32_t displacement{};std::memcpy(&displacement,code.data()+2,4);uintptr_t slot{};
        if(RelativeEntryAddress(entry,6,displacement,slot)){out.kind=DetourEntryKind::Indirect;out.pointerSlot=slot;out.description="JMP [RIP+disp32]";}return out;}
    if(code.size()>=12&&(code[0]==0x48||code[0]==0x49)&&code[1]>=0xb8&&code[1]<=0xbf){
        const unsigned reg=(code[1]-0xb8)+(code[0]==0x49?8:0);uintptr_t target{};
        static_assert(sizeof(uintptr_t)==8);std::memcpy(&target,code.data()+2,8);
        if(reg<8&&code[10]==0xff&&code[11]==0xe0+reg)return direct(target,"MOV register, imm64 / JMP register");
        if(reg>=8&&code.size()>=13&&code[10]==0x41&&code[11]==0xff&&code[12]==0xe0+(reg-8))return direct(target,"MOV register, imm64 / JMP register");
        if(reg<8&&code[10]==0x50+reg&&code[11]==0xc3)return direct(target,"MOV register, imm64 / PUSH register / RET");
        if(reg>=8&&code.size()>=13&&code[10]==0x41&&code[11]==0x50+(reg-8)&&code[12]==0xc3)return direct(target,"MOV register, imm64 / PUSH register / RET");
    }
    if(code.size()>=6&&code[0]==0x68&&code[5]==0xc3){int32_t immediate{};std::memcpy(&immediate,code.data()+1,4);
        return direct(static_cast<uintptr_t>(static_cast<int64_t>(immediate)),"PUSH sign-extended imm32 / RET");}
    if(code[0]==0xcc||(code.size()>=2&&code[0]==0x0f&&code[1]==0x0b)){
        out.kind=DetourEntryKind::Trap;out.destination=entry;out.description=code[0]==0xcc?"INT3 breakpoint":"UD2 trap";
    }
    return out;
}
}
