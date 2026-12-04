#include "scanner/NativeImportMetadata.hpp"
#include <array>
#include <cstring>
#include <iostream>
#include <stdexcept>
int main(){try{
 size_t checks=0;auto expect=[&](bool value){++checks;if(!value)throw std::runtime_error("Import metadata boundary regression");};
 std::array<unsigned char,4096> memory{};auto base=reinterpret_cast<uintptr_t>(memory.data());
 std::atomic<bool> cancel=false;auto end=[] {return std::chrono::steady_clock::now()+std::chrono::seconds(2);};
 auto put=[&](size_t offset,uintptr_t value){memcpy(memory.data()+offset,&value,8);};
 auto scan=[&](size_t cap=8){return scanner::detail::CollectImportThunkMetadata(GetCurrentProcess(),base,memory.size(),0x100,0x200,cap,end(),cancel);};
 put(0x100,IMAGE_ORDINAL_FLAG64|1);put(0x200,base+0x500);put(0x108,0x600);put(0x208,base+memory.size()+8);memory[0x602]='A';
 auto data=scan();expect(data.terminated&&!data.readFailed&&data.validIdentifiers==2&&data.invalidIdentifiers==0);expect(data.outsideOwner.size()==1&&data.outsideOwner[0].index==1&&data.outsideOwner[0].slot==base+0x208);
 memory[0x602]=32;data=scan();expect(data.invalidIdentifiers==1&&data.validIdentifiers==1&&data.outsideOwner.empty());
 memory[0x602]=127;expect(scan().invalidIdentifiers==1);memory[0x602]='!';expect(scan().validIdentifiers==2);
 put(0x108,UINT32_MAX);data=scan();expect(data.invalidIdentifiers==1&&data.terminated);put(0x108,0x600);
 data=scan(1);expect(!data.terminated&&data.validIdentifiers==1&&data.outsideOwner.empty());
 put(0x200,base+memory.size());data=scan();expect(data.outsideOwner.size()==2&&data.outsideOwner[0].index==0);
 put(0x200,0);expect(scan().outsideOwner.size()==1);cancel=true;data=scan();expect(!data.terminated&&data.validIdentifiers==0);cancel=false;
 data=scanner::detail::CollectImportThunkMetadata(GetCurrentProcess(),base,memory.size(),0x100,0x200,8,std::chrono::steady_clock::time_point{},cancel);expect(!data.terminated&&data.validIdentifiers==0);
 data=scanner::detail::CollectImportThunkMetadata(GetCurrentProcess(),base,memory.size(),4092,0x200,8,end(),cancel);expect(data.readFailed&&!data.terminated);
 data=scanner::detail::CollectImportThunkMetadata(GetCurrentProcess(),base,memory.size(),0x100,4092,8,end(),cancel);expect(data.readFailed&&!data.terminated);
 data=scan(0);expect(!data.terminated&&data.validIdentifiers==0);
 auto ascii=[&](size_t cap=8){return scanner::detail::CollectImageAscii(GetCurrentProcess(),base,memory.size(),0x300,cap,32,126,end(),cancel);};
 memory[0x300]='x';memory[0x301]=' ';memory[0x302]='y';memory[0x303]=0;
 auto text=ascii();expect(text.terminated&&text.value=="x y");expect(!ascii(3).terminated);
 memory[0x300]=0;expect(ascii().terminated&&ascii().value.empty());memory[0x300]=31;expect(!ascii().terminated);memory[0x300]='x';
 cancel=true;expect(!ascii().terminated);cancel=false;
 auto expired=scanner::detail::CollectImageAscii(GetCurrentProcess(),base,memory.size(),0x300,8,32,126,std::chrono::steady_clock::time_point{},cancel);expect(!expired.terminated&&expired.value.empty());
 const auto normal=reinterpret_cast<uintptr_t>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"Sleep"));
 put(0x200,normal);data=scan();expect(data.outsideOwner.size()==2&&data.outsideOwner[0].pageAvailable&&data.outsideOwner[0].page.Type==MEM_IMAGE);
 std::cout<<"PASS "<<checks<<" native import metadata bounds, counters, names, termination and scheduling checks; data never executed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
