#include "scanner/DetourEntry.hpp"
#include <iostream>
#include <stdexcept>
#include <vector>
int main(){try{
    using namespace scanner;size_t count{};
    auto expect=[&](bool ok){++count;if(!ok)throw std::runtime_error("detour entry check "+std::to_string(count));};
    auto decode=[](std::initializer_list<unsigned char> bytes,uintptr_t address=0x1000){return DecodeDetourEntry(std::span(bytes.begin(),bytes.size()),address);};
    expect(decode({0xe9,0xfb,0xff,0xff,0xff}).destination==0x1000);
    expect(decode({0xeb,0x7f}).destination==0x1081);
    expect(decode({0xeb,0x80}).destination==0xf82);
    const auto indirect=decode({0xff,0x25,0xfa,0xff,0xff,0xff});
    expect(indirect.kind==DetourEntryKind::Indirect&&indirect.pointerSlot==0x1000);
    expect(decode({0x68,0xff,0xff,0xff,0xff,0xc3}).destination==~uintptr_t(0));
    expect(decode({0x68,0x78,0x56,0x34,0x12,0xc3}).destination==0x12345678);
    expect(decode({0xe9,0,0,0,0},~uintptr_t(0)-3).kind==DetourEntryKind::None);
    expect(decode({0xeb,0x80},1).kind==DetourEntryKind::None);
    expect(decode({0xcc}).kind==DetourEntryKind::Trap);
    expect(decode({0x0f,0x0b}).kind==DetourEntryKind::Trap);
    expect(decode({0xf3,0x0f,0x1e,0xfa,0x48,0x83,0xec,0x28}).kind==DetourEntryKind::None);
    expect(decode({0xff,0x15,0,0,0,0}).kind==DetourEntryKind::None);
    expect(decode({0x48,0xb8,1,0,0,0,0,0,0,0,0xff,0xe1}).kind==DetourEntryKind::None);
    for(unsigned reg=0;reg<16;++reg)for(bool push:{false,true}){
        const uintptr_t target=0x1122334455667788;
        std::vector<unsigned char> bytes{static_cast<unsigned char>(reg<8?0x48:0x49),static_cast<unsigned char>(0xb8+(reg%8))};
        for(unsigned i=0;i<8;++i)bytes.push_back(static_cast<unsigned char>(target>>(i*8)));
        if(reg>=8)bytes.push_back(0x41);
        if(push){bytes.push_back(static_cast<unsigned char>(0x50+(reg%8)));bytes.push_back(0xc3);}
        else{bytes.push_back(0xff);bytes.push_back(static_cast<unsigned char>(0xe0+(reg%8)));}
        auto parsed=DecodeDetourEntry(bytes,0x1000);expect(parsed.kind==DetourEntryKind::Direct&&parsed.destination==target);
        for(size_t cut=0;cut<bytes.size();++cut)expect(DecodeDetourEntry(std::span(bytes).first(cut),0x1000).kind==DetourEntryKind::None);
        bytes.insert(bytes.begin(),{0xf3,0x0f,0x1e,0xfa,0x66,0x90,0x90});
        expect(DecodeDetourEntry(bytes,0x1000).destination==target);
    }
    std::vector<unsigned char> padded(8,0x90);padded.insert(padded.end(),{0xeb,0x00});
    expect(DecodeDetourEntry(padded,0x1000).destination==0x100a);
    padded.insert(padded.begin(),0x90);expect(DecodeDetourEntry(padded,0x1000).kind==DetourEntryKind::None);
    // Byte arrays are data only; none of these transfer fixtures is executed.
    std::cout<<"PASS "<<count<<" x64 transfer, padding, register, sign-extension and boundary checks; fixtures not executed\n";
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
