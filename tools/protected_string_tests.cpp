#include "protection/ProtectedString.hpp"
#include "protection/Integrity.hpp"
#include "scanner/UserSignatures.hpp"
#ifdef ROOT_USE_VMP
#include "scanner/PeSieveReview.hpp"
#endif
#include <iostream>
#include <cstdint>
#include <fstream>
#include <vector>
#include <cstring>
#include <Windows.h>
static volatile const unsigned char probe[8]={31,45,78,92,14,67,83,99};
__declspec(noinline) unsigned InertCode(){return probe[3];}
int main(int argc,char** argv) {
    (void)InertCode();
    protection::HardenProcess();
    if(!protection::Initialize()) return 10+protection::FailureCode();
    if(!protection::Healthy())return 7;
    struct Stop {~Stop(){protection::Shutdown();}} stop;
    // Owned copies must survive releasing subsequent SDK allocations.
    auto first=ROOT_STRING("Root string ownership fixture");
    for(int i=0;i<512;++i){auto other=ROOT_STRING("Other root allocation");if(other.size()!=21)return 2;}
    if(first.size()!=29||first[0]!='R'||first.back()!='e')return 3;
    auto utf8=ROOT_STRING("\xE2\x98\x83");
    if(utf8.size()!=3||static_cast<unsigned char>(utf8[0])!=0xE2)return 4;
    auto empty=ROOT_STRING("");if(!empty.empty())return 5;
    uint64_t hash=14695981039346656037ull;
    for(const auto& value:scanner::UserSignatures){
        if(value.empty())return 6;
        for(unsigned char c:value){hash^=c;hash*=1099511628211ull;}
        hash^=0;hash*=1099511628211ull;
    }
#ifdef ROOT_USE_VMP
    scanner::ScanSummary nativeReview;std::atomic<bool> cancel{};
    scanner::ReviewNativeMemory(GetCurrentProcess(),nativeReview,cancel);
    if(nativeReview.activity.empty()||nativeReview.activity.front().status=="unavailable")return 19;
#endif
    if(!protection::VerifyNow())return 10+protection::FailureCode();
    if(argc>1 && std::string(argv[1])=="--writable-code") {
        DWORD old{};if(!VirtualProtect(reinterpret_cast<void*>(&InertCode),1,PAGE_EXECUTE_READWRITE,&old))return 11;
        const bool rejected=!protection::VerifyNow()&&!protection::Healthy();DWORD ignored{};
        VirtualProtect(reinterpret_cast<void*>(&InertCode),1,old,&ignored);
        if(!rejected||protection::VerifyNow())return 12;
        std::cout<<"PASS writable executable page rejected\n";return 0;
    }
#ifdef ROOT_USE_VMP
    if(argc>1 && std::string(argv[1])=="--mutate-original-import") {
        wchar_t self[32768];GetModuleFileNameW(nullptr,self,32768);(void)GetFileAttributesW(self);
        std::ifstream in(self,std::ios::binary);in.seekg(-156,std::ios::end);unsigned char header[32];in.read(reinterpret_cast<char*>(header),32);
        uint32_t bytes{},count{};std::memcpy(&bytes,header+16,4);std::memcpy(&count,header+20,4);
        if(bytes>1024*1024||count>8192)return 13;
        std::vector<unsigned char> records(bytes);in.seekg(-static_cast<std::streamoff>(156+bytes),std::ios::end);in.read(reinterpret_cast<char*>(records.data()),bytes);
        size_t pos=0;uint64_t* slot=nullptr;
        for(uint32_t i=0;i<count;++i){uint32_t rva{};uint16_t ds{},ns{};if(pos+10>records.size())return 14;
            std::memcpy(&rva,records.data()+pos,4);std::memcpy(&ds,records.data()+pos+4,2);std::memcpy(&ns,records.data()+pos+6,2);
            if(pos+10+ds+ns>records.size())return 15;
            if(std::string(reinterpret_cast<const char*>(records.data()+pos+10+ds),ns)=="GetFileAttributesW")slot=reinterpret_cast<uint64_t*>(reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr))+rva);
            pos+=10+ds+ns;
        }
        if(!slot)return 16;DWORD old{},ignored{};auto original=*slot;
        if(!VirtualProtect(slot,8,PAGE_READWRITE,&old))return 17;
        *slot=0;VirtualProtect(slot,8,old,&ignored);const bool rejected=!protection::VerifyNow()&&!protection::Healthy();
        VirtualProtect(slot,8,PAGE_READWRITE,&ignored);*slot=original;VirtualProtect(slot,8,old,&ignored);
        if(!rejected||protection::VerifyNow())return 18;
        std::cout<<"PASS original import mutation rejected\n";return 0;
    }
#endif
    if(argc>1 && std::string(argv[1])=="--mutate-readonly") {
        DWORD old{};auto pointer=const_cast<unsigned char*>(probe);
        if(!VirtualProtect(pointer,sizeof(probe),PAGE_READWRITE,&old))return 8;
        pointer[0]^=1;DWORD ignored{};VirtualProtect(pointer,sizeof(probe),old,&ignored);
        if(protection::VerifyNow())return 9;
        if(protection::Healthy())return 10;
        std::cout<<"PASS owned readonly mutation rejected\n";return 0;
    }
    std::cout<<scanner::UserSignatures.size()<<" "<<std::hex<<hash<<"\n";
    return 0;
}
