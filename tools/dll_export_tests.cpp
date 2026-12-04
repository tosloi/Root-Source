#include "scanner/DllExports.hpp"
#include <iostream>
#include <stdexcept>
std::string Block(){std::string b(256,'\0');IMAGE_EXPORT_DIRECTORY d{};d.NumberOfNames=1;d.NumberOfFunctions=1;d.AddressOfFunctions=0x1040;d.AddressOfNames=0x1044;d.AddressOfNameOrdinals=0x1048;std::memcpy(b.data(),&d,sizeof(d));uint32_t function=0x2000,name=0x1060;std::memcpy(b.data()+0x40,&function,4);std::memcpy(b.data()+0x44,&name,4);b.replace(0x60,15,"Agent_OnAttach\0",15);return b;}
int main(int argc,char** argv){try{const bool baseline=argc==2&&std::string(argv[1])=="--long-name-baseline";unsigned checks=0;auto expect=[&](bool b,const char* why){++checks;if(!b)throw std::runtime_error(why);};auto parse=[&](const std::string& b){return scanner::ParseDllExportBlock(b,0x1000,0x4000);};
 auto valid=Block();auto result=parse(valid);expect(result.valid&&result.named.size()==1&&result.named[0].name=="Agent_OnAttach"&&result.named[0].rva==0x2000&&!result.named[0].forwarded,"bounded direct export");
 auto change=[&](size_t at,uint32_t value){auto b=valid;std::memcpy(b.data()+at,&value,4);return b;};
 expect(!parse(change(0x44,0x1000+512*1024)).valid,"name outside captured directory rejected");
 auto noTerminator=valid;noTerminator.resize(0x60+14);expect(!parse(noTerminator).valid,"unterminated name rejected without overread");
 expect(!parse(change(28,0xfffffffc)).valid,"function table RVA overflow rejected");
 expect(!parse(change(32,0xfffffffc)).valid,"name table RVA overflow rejected");
 expect(!parse(change(36,0xfffffffc)).valid,"ordinal table RVA overflow rejected");
 auto aliases=valid;uint32_t aliasCount=2,secondName=0x1070;std::memcpy(aliases.data()+24,&aliasCount,4);std::memcpy(aliases.data()+0x48,&secondName,4);uint32_t ordinalTable=0x1050;std::memcpy(aliases.data()+36,&ordinalTable,4);aliases.replace(0x70,13,"Agent_OnLoad\0",13);result=parse(aliases);expect(result.valid&&result.named.size()==2,"multiple names can share one function ordinal");
 auto badOrdinal=valid;uint16_t ordinal=1;std::memcpy(badOrdinal.data()+0x48,&ordinal,2);expect(!parse(badOrdinal).valid,"invalid ordinal rejected");
 expect(!parse(change(0x40,0x4000)).valid&&!parse(change(0x40,0)).valid,"outside or null function RVA rejected");
 expect(!parse(change(20,65537)).valid&&!parse(change(24,8193)).valid,"function/name count limits");
 auto forward=change(0x40,0x1090);forward.replace(0x90,15,"KERNEL32.Sleep\0",15);result=parse(forward);expect(result.valid&&result.named[0].forwarded,"forwarder marked as string, never code");
 expect(!scanner::ParseDllExportBlock(valid,0xfffffff0,0xffffffff).valid,"directory extent overflow rejected");
 expect(!scanner::ParseDllExportBlock(valid,0,0x4000).valid,"zero directory RVA cannot reinterpret DOS header bytes as exports");
 for(size_t i=0;i<0x60+15;++i)expect(!parse(valid.substr(0,i)).valid,"all required table/name truncations rejected");
 auto longBlock=[&](size_t length){auto b=valid;b.resize(0x80+length+1,0);uint32_t two=2,second=0x1080,ordinals=0x1050,function=0x80000;std::memcpy(b.data()+24,&two,4);std::memcpy(b.data()+0x48,&second,4);std::memcpy(b.data()+36,&ordinals,4);std::memcpy(b.data()+0x40,&function,4);std::fill(b.begin()+0x50,b.begin()+0x54,0);b.replace(0x80,length,std::string(length,'N'));return b;};
 const auto parseLong=[&](const std::string& b){return scanner::ParseDllExportBlock(b,0x1000,0x100000);};
 result=parseLong(longBlock(560));expect(baseline?!result.valid:(result.valid&&result.named.size()==2&&result.named[0].name=="Agent_OnAttach"&&result.named[1].name.size()==560),"legal long companion name must not suppress ordinary agent export");
 std::cout<<(baseline?"BASELINE MISS":"CASE supported")<<" companion export length 560; complete table valid "<<result.valid<<'\n';
 if(!baseline){result=parseLong(longBlock(4096));expect(result.valid&&result.named.size()==2&&result.named[1].name.size()==4096,"exact per-name work bound accepted");}
 expect(!parseLong(longBlock(4097)).valid,"oversized name remains explicit unavailable, never partial export output");
 auto aggregate=longBlock(4096);aggregate.resize(0x1401,0);uint32_t count=65,names=0x1044,ordinals=0x1200,name=0x1400;std::memcpy(aggregate.data()+24,&count,4);std::memcpy(aggregate.data()+32,&names,4);std::memcpy(aggregate.data()+36,&ordinals,4);
 for(unsigned i=0;i<count;++i){std::memcpy(aggregate.data()+0x44+i*4,&name,4);uint16_t ordinal=0;std::memcpy(aggregate.data()+0x200+i*2,&ordinal,2);}aggregate.replace(0x400,4096,std::string(4096,'N'));aggregate[0x1400]=0;
 expect(!parseLong(aggregate).valid,"repeated name references cannot exceed aggregate text budget");
 const auto kernel=GetModuleHandleW(L"kernel32.dll");result=scanner::ReadDllExports(GetCurrentProcess(),reinterpret_cast<uintptr_t>(kernel));expect(result.valid&&!result.named.empty(),"production reads own kernel32 exports");
 expect(!scanner::ReadDllExports(GetCurrentProcess(),1).valid,"unreadable base unavailable");
 uint32_t state=0xf521ac34;auto next=[&]{state^=state<<13;state^=state>>17;state^=state<<5;return state;};
 for(unsigned i=0;i<5000;++i){auto b=valid;for(unsigned j=0;j<1+i%5;++j)b[next()%b.size()]=char(next());if(i%5==0)b.resize(next()%(b.size()+1));result=parse(b);expect(result.named.size()<=8192&&(!result.valid?result.named.empty():true),"mutated export output bounded");}
 std::cout<<"PASS "<<checks<<" DLL export names, ordinals, function/forwarder extents, truncation/mutation and owned live-image controls\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
