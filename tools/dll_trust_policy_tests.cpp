#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/DllTrustPolicy.hpp"
#include <iostream>
#include <cstring>
#include <stdexcept>

int main(int argc,char** argv){try{
#ifdef ROOT_USE_VMP
    if(!protection::Initialize()||!protection::Healthy()){
        std::wcerr<<protection::FailureMessage()<<L'\n';
        return protection::FailureCode()==protection::DebuggerFailure?21:10;
    }
    struct Stop{~Stop(){protection::Shutdown();}}stop;
    if(scanner::UserSignatures.size()!=1005)return 11;
    // Owned diagnostic mode only; the production scanner has no such switch.
    if(argc==2&&std::strcmp(argv[1],"--await-owned-debugger")==0){
        std::cout<<"OWNED_DEBUG_READY\n"<<std::flush;
        for(unsigned i=0;i<200;++i){
            Sleep(50);
            if(!protection::VerifyNow()){
                std::wcerr<<protection::FailureMessage()<<L'\n';
                return protection::FailureCode()==protection::DebuggerFailure?21:10;
            }
        }
        return 30;
    }
#endif
    using namespace scanner::dll_review;
    unsigned checks=0;
    auto expect=[&](bool value,const char* message){++checks;if(!value)throw std::runtime_error(message);};
    char system[MAX_PATH]{};
    expect(GetSystemDirectoryA(system,MAX_PATH)>0,"system directory available");
    std::string path=std::string(system)+"\\kernel32.dll";
    for(auto& c:path)if(c>='A'&&c<='Z')c+=32;
    expect(GetFileAttributesA(path.c_str())!=INVALID_FILE_ATTRIBUTES,"existing system file control");
    expect(IsKnownSystemOrDriverDll("kernel32.dll",path),"existing system file retained");
    expect(IsKnownSystemOrDriverDll("kernel32.dll"),"existing system name control retained");
    for(const std::string folder:{"c:\\temp\\","c:\\users\\public\\","c:\\users\\owned\\downloads\\",
            "c:\\users\\owned\\desktop\\","c:\\users\\owned\\appdata\\local\\"}){
        expect(!IsKnownSystemOrDriverDll("kernel32.dll",folder+"kernel32.dll"),"writable path cannot inherit system-name trust");
        expect(!IsKnownSystemOrDriverDll("root-owned-missing-6f4a.dll",folder+"driverstore\\x.dll"),"writable-path guard precedes driverstore text");
    }
    expect(!IsKnownSystemOrDriverDll("root-owned-missing-6f4a.dll"),"unknown file name does not inherit system trust");
    expect(!IsKnownSystemOrDriverDll("root-owned-missing-6f4a.dll","c:\\owned\\ordinary.dll"),"ordinary unknown path untrusted");
    for(const std::string name:{"vape.dll","driplite.dll","doomsday.dll","aimassist.dll","bloommodule.dll","javainjector.dll"}){
        expect(HasCheatNamingPattern(name),"existing naming indicators retained");
        expect(HasCheatNamingPattern("c:\\owned\\"+name),"naming review uses filename");
        expect(!IsKnownSystemOrDriverDll(name,"c:\\windows\\system32\\driverstore\\"+name),"indicator prevents driverstore-name shortcut");
    }
    expect(!HasCheatNamingPattern("c:\\payload\\ordinary.dll"),"directory marker alone excluded");
    expect(!HasCheatNamingPattern("c:/injector/ordinary.dll"),"forward-slash directory marker excluded");
    expect(!HasCheatNamingPattern("kernel32.dll"),"ordinary system name remains clean");
#ifdef ROOT_USE_VMP
    if(!protection::VerifyNow()||!protection::Healthy())return 12;
#endif
    std::cout<<"PASS "<<checks<<" DLL trust-policy controls; read-only system metadata, no DLL loaded or modified\n";
    return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
