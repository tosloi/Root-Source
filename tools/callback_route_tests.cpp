#include "owned_protection_fixture.hpp"
#include "scanner/CallbackRouteChecks.hpp"
#include <iostream>
#include <algorithm>
#include <cstring>
#include <stdexcept>
int main(){try{
    OwnedProtectionFixture protectionGuard;
    unsigned tests=0;auto expect=[&](bool ok,const char* label){++tests;if(!ok)throw std::runtime_error(label);};
    struct Allocation{BYTE* p{};~Allocation(){if(p)VirtualFree(p,0,MEM_RELEASE);}};
    Allocation image{static_cast<BYTE*>(VirtualAlloc(nullptr,0x20000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE))};
    Allocation code{static_cast<BYTE*>(VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READ))};
    expect(image.p&&code.p,"allocate inert fixtures");uintptr_t base=reinterpret_cast<uintptr_t>(image.p),dest=reinterpret_cast<uintptr_t>(code.p);
    IMAGE_DOS_HEADER dos{};dos.e_magic=IMAGE_DOS_SIGNATURE;dos.e_lfanew=0x100;memcpy(image.p,&dos,sizeof(dos));
    IMAGE_NT_HEADERS64 nt{};nt.Signature=IMAGE_NT_SIGNATURE;nt.FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;nt.FileHeader.NumberOfSections=1;nt.FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);
    nt.OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;nt.OptionalHeader.ImageBase=base;nt.OptionalHeader.SizeOfImage=0x6000;nt.OptionalHeader.NumberOfRvaAndSizes=16;
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS]={0x800,sizeof(IMAGE_TLS_DIRECTORY64)};
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]={0x2000,64};
    auto header=[&]{memcpy(image.p+0x100,&nt,sizeof(nt));};header();
    IMAGE_TLS_DIRECTORY64 tls{};tls.AddressOfCallBacks=base+0x1000;memcpy(image.p+0x800,&tls,sizeof(tls));
    auto pointer=[&](size_t offset,uintptr_t value){memcpy(image.p+offset,&value,8);};pointer(0x1000,base+0x1800);
    DWORD descriptor[8]={1,0x2800,0,0x3000,0x3100,0,0,0};memcpy(image.p+0x2000,descriptor,sizeof(descriptor));
    memcpy(image.p+0x2800,"fixture.dll",12);pointer(0x3000,base+0x1900);pointer(0x3100,0x3200);memcpy(image.p+0x3202,"Callback",9);
    std::atomic<bool> cancel=false;
    auto scan=[&]{scanner::ScanSummary s;scanner::ReviewImageCallbackRoutes(GetCurrentProcess(),base,0x20000,"fixture.dll",s,cancel);return s;};
    expect(scan().detections.empty(),"ordinary TLS and unresolved delay thunk benign");
    pointer(0x1000,dest);auto s=scan();expect(s.detections.size()==1,"TLS private executable route");expect(s.detections[0].message.starts_with("TLS callback"),"TLS identity");expect(s.detections[0].address==dest,"destination evidence");
    pointer(0x3000,dest);s=scan();expect(s.detections.size()==2,"both independent mechanisms");expect(s.detections[1].message.starts_with("Delay-load"),"delay identity");expect(s.detections[1].severity==scanner::Severity::Suspicious,"review severity");
    DWORD old{};expect(VirtualProtect(code.p,4096,PAGE_READWRITE,&old)!=FALSE,"non-executable protection");expect(scan().detections.empty(),"non-executable destination rejected");VirtualProtect(code.p,4096,PAGE_EXECUTE_READ,&old);
    pointer(0x1000,0);pointer(0x3000,base+0x1900);expect(scan().detections.empty(),"null TLS callback array valid");
    pointer(0x1000,dest);cancel=true;expect(scan().notes.empty()&&scan().detections.empty(),"cancellation produces nothing");cancel=false;
    descriptor[0]=0;memcpy(image.p+0x2000,descriptor,sizeof(descriptor));pointer(0x1000,base+0x1800);expect(scan().detections.empty(),"unsupported VA-based delay format rejected");
    descriptor[0]=1;memcpy(image.p+0x2000,descriptor,sizeof(descriptor));pointer(0x3000,dest);pointer(0x3100,0x7000);expect(scan().detections.empty(),"invalid import-name RVA rejected");pointer(0x3100,0x3200);
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]={0x2000,8};header();expect(scan().detections.empty(),"truncated descriptor rejected");
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]={0xfffffff0,64};header();expect(scan().detections.empty(),"out-of-image descriptor rejected");
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]={0x2000,64};header();
    for(size_t i=0;i<256;++i)pointer(0x3100+i*8,IMAGE_ORDINAL_FLAG64|1);
    expect(scan().detections.empty(),"unterminated delay-import name table produces no findings");
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]={0,0};header();
    for(size_t i=0;i<65;++i)pointer(0x1000+i*8,dest);expect(scan().detections.empty(),"unterminated TLS array rejected");
    nt.OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR32_MAGIC;header();expect(scan().detections.empty(),"32-bit metadata rejected");
    nt.OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS]={};
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]={0x4000,0x100};header();
    IMAGE_EXPORT_DIRECTORY exports{};exports.Base=7;exports.NumberOfFunctions=3;exports.AddressOfFunctions=0x4200;memcpy(image.p+0x4000,&exports,sizeof(exports));
    DWORD functions[3]={0x1800,0x4090,0x10000};memcpy(image.p+0x4200,functions,sizeof(functions));memcpy(image.p+0x4090,"other.Forwarded",16);
    expect(scan().detections.empty(),"non-executable exported data excluded");
    expect(VirtualProtect(image.p+0x10000,4096,PAGE_EXECUTE_READ,&old)!=FALSE,"inert external export page");
    s=scan();expect(s.detections.size()==1&&s.detections[0].message.starts_with("Export address table"),"export-table private-code route");
    expect(s.detections[0].address==base+0x10000&&s.detections[0].evidence.find("ordinal 9")!=std::string::npos,"export ordinal/destination evidence");
    functions[2]=0;memcpy(image.p+0x4200,functions,sizeof(functions));expect(scan().detections.empty(),"forwarder and null exports benign");
    exports.NumberOfFunctions=20000;memcpy(image.p+0x4000,&exports,sizeof(exports));expect(scan().detections.empty(),"export table count cap");
    exports.NumberOfFunctions=3;exports.AddressOfFunctions=0xfffffff0;memcpy(image.p+0x4000,&exports,sizeof(exports));expect(scan().detections.empty(),"invalid export function table");
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]={};
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG]={0x5000,sizeof(IMAGE_LOAD_CONFIG_DIRECTORY64)};header();
    IMAGE_LOAD_CONFIG_DIRECTORY64 config{};config.Size=sizeof(config);config.GuardFlags=IMAGE_GUARD_CF_INSTRUMENTED;config.GuardCFCheckFunctionPointer=base+0x5500;config.GuardCFDispatchFunctionPointer=base+0x5508;
    memcpy(image.p+0x5000,&config,sizeof(config));pointer(0x5500,base+0x1800);pointer(0x5508,base+0x1900);
    expect(scan().detections.empty(),"ordinary guard check/dispatch destinations benign");
    pointer(0x5508,base+0x10000);s=scan();expect(s.detections.size()==1&&s.detections[0].message.starts_with("Control-flow guard"),"CFG dispatch pointer redirection");
    pointer(0x5500,base+0x10000);expect(scan().detections.size()==2,"independent CFG check/dispatch redirections");
    config.GuardFlags=0;memcpy(image.p+0x5000,&config,sizeof(config));expect(scan().detections.empty(),"non-CF-instrumented metadata ignored");
    config.GuardFlags=IMAGE_GUARD_CF_INSTRUMENTED;config.Size=64;memcpy(image.p+0x5000,&config,sizeof(config));expect(scan().detections.empty(),"old load-config size ignored");
    config.Size=sizeof(config)+1;memcpy(image.p+0x5000,&config,sizeof(config));expect(scan().detections.empty(),"oversized load-config declaration rejected");
    // Anonymous executable section mappings are fileless MEM_MAPPED, rather
    // than VirtualAlloc's MEM_PRIVATE. The fixture never invokes any pointer.
    struct Shared{HANDLE section{};void* view{};~Shared(){if(view)UnmapViewOfFile(view);if(section)CloseHandle(section);}}shared;
    shared.section=CreateFileMappingW(INVALID_HANDLE_VALUE,nullptr,PAGE_EXECUTE_READWRITE,0,4096,nullptr);
    expect(shared.section!=nullptr,"owned pagefile-backed executable section created");
    for(size_t step=16;step<256&&!shared.view;++step){
        const auto requested=base+step*65536;
        if(requested<base)break;
        shared.view=MapViewOfFileEx(shared.section,FILE_MAP_READ|FILE_MAP_WRITE|FILE_MAP_EXECUTE,0,0,4096,reinterpret_cast<void*>(requested));
    }
    expect(shared.view!=nullptr,"owned mapped view near fixture for 32-bit export RVA");const auto mapped=reinterpret_cast<uintptr_t>(shared.view);
    MEMORY_BASIC_INFORMATION mappedPage{};expect(VirtualQuery(shared.view,&mappedPage,sizeof(mappedPage))==sizeof(mappedPage)&&mappedPage.Type==MEM_MAPPED,"mapped fixture memory type confirmed");
    unsigned missed=0;
    auto route=[&](const char* label){auto observed=scan();std::cout<<"MAPPED ROUTE "<<label<<" | findings="<<observed.detections.size()<<'\n';
        if(observed.detections.size()!=1||observed.detections[0].address!=mapped)++missed;
        else expect(observed.detections[0].severity==scanner::Severity::Suspicious,"mapped routes stay review evidence");};
    auto clear=[&]{for(auto index:{IMAGE_DIRECTORY_ENTRY_TLS,IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT,IMAGE_DIRECTORY_ENTRY_EXPORT,IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG})nt.OptionalHeader.DataDirectory[index]={};};
    clear();nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS]={0x800,sizeof(tls)};header();pointer(0x1000,mapped);pointer(0x1008,0);route("TLS callback");
    clear();nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]={0x2000,64};header();memcpy(image.p+0x2000,descriptor,sizeof(descriptor));pointer(0x3000,mapped);pointer(0x3008,0);pointer(0x3100,IMAGE_ORDINAL_FLAG64|1);pointer(0x3108,0);route("delay-load import");
    clear();nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]={0x4000,0x100};header();exports.NumberOfFunctions=1;exports.AddressOfFunctions=0x4200;memcpy(image.p+0x4000,&exports,sizeof(exports));functions[0]=static_cast<DWORD>(mapped-base);memcpy(image.p+0x4200,functions,sizeof(DWORD));route("export address table");
    clear();nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG]={0x5000,sizeof(config)};header();config.Size=sizeof(config);config.GuardFlags=IMAGE_GUARD_CF_INSTRUMENTED;memcpy(image.p+0x5000,&config,sizeof(config));pointer(0x5500,mapped);pointer(0x5508,base+0x1800);route("CFG check pointer");
    pointer(0x5500,base+0x1800);pointer(0x5508,mapped);route("CFG dispatch pointer");
    expect(missed==0,"five section-backed fileless execution routes must be reviewed");
    // Positive targets at the last supported entries, under the original30ms bound.
    expect(VirtualProtect(image.p,0x20000,PAGE_READWRITE,&old)!=FALSE,"owned metadata buffer writable before larger tables");
    unsigned lateMissed=0;
    nt.OptionalHeader.SizeOfImage=0x20000;
    clear();nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS]={0x800,sizeof(tls)};header();
    for(size_t i=0;i<64;++i)pointer(0x1000+i*8,i==63?mapped:base+0x1800);pointer(0x1000+64*8,0);
    s=scan();std::cout<<"LATE TLS63 findings="<<s.detections.size()<<std::endl;
    if(s.detections.size()!=1||s.detections[0].address!=mapped)++lateMissed; ++tests;
    clear();nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]={0x2000,64};header();
    DWORD boundaryDescriptor[8]={1,0x2800,0,0x6000,0x7000,0,0,0};memset(image.p+0x2000,0,64);memcpy(image.p+0x2000,boundaryDescriptor,sizeof(boundaryDescriptor));
    for(size_t i=0;i<255;++i){pointer(0x6000+i*8,i==254?mapped:base+0x1800);pointer(0x7000+i*8,IMAGE_ORDINAL_FLAG64|1);}pointer(0x6000+255*8,0);pointer(0x7000+255*8,0);
    s=scan();std::cout<<"LATE DELAY254 findings="<<s.detections.size()<<std::endl;
    if(s.detections.size()!=1||s.detections[0].address!=mapped)++lateMissed; ++tests;
    const auto ordinaryResolved=reinterpret_cast<uintptr_t>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"Sleep"));
    MEMORY_BASIC_INFORMATION ordinaryPage{};
    expect(ordinaryResolved&&VirtualQuery(reinterpret_cast<void*>(ordinaryResolved),&ordinaryPage,sizeof(ordinaryPage))==sizeof(ordinaryPage)&&ordinaryPage.Type==MEM_IMAGE,"resolved delay prefix uses actual ordinary image-backed code");
    for(size_t i=0;i<254;++i)pointer(0x6000+i*8,ordinaryResolved);
    s=scan();std::cout<<"LATE DELAY254 RESOLVED findings="<<s.detections.size()<<std::endl;
    if(s.detections.size()!=1||s.detections[0].address!=mapped)++lateMissed; ++tests;
    for(size_t i=0;i<254;++i)pointer(0x6000+i*8,base+0x1800);
    memset(image.p+0x2800,'A',251);memcpy(image.p+0x2800+251,".dll",4);image.p[0x2800+255]=0;
    s=scan();std::cout<<"LATE DELAY254 LONGNAME findings="<<s.detections.size()<<std::endl;
    if(s.detections.size()!=1||s.detections[0].address!=mapped)++lateMissed; ++tests;
    for(size_t i=0;i<254;++i)pointer(0x6000+i*8,ordinaryResolved);
    s=scan();std::cout<<"LATE DELAY254 LONGNAME RESOLVED findings="<<s.detections.size()<<std::endl;
    if(s.detections.size()!=1||s.detections[0].address!=mapped)++lateMissed; ++tests;
    clear();nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]={0x4000,0x100};header();
    exports.NumberOfFunctions=16384;exports.AddressOfFunctions=0x8000;memcpy(image.p+0x4000,&exports,sizeof(exports));memset(image.p+0x8000,0,16384*sizeof(DWORD));
    DWORD lastRva=static_cast<DWORD>(mapped-base);memcpy(image.p+0x8000+16383*sizeof(DWORD),&lastRva,sizeof(lastRva));
    s=scan();std::cout<<"LATE EXPORT16383 findings="<<s.detections.size()<<std::endl;
    if(s.detections.size()!=1||s.detections[0].address!=mapped)++lateMissed; ++tests;
    expect(std::any_of(s.notes.begin(),s.notes.end(),[](const auto& note){return note.find("16384 export slots")!=std::string::npos;}),"zero-entry native traversal preserves reviewed export count");
    for(size_t i=0;i<16383;++i){DWORD ordinary=i%2?0x4090:0x1800;memcpy(image.p+0x8000+i*sizeof(DWORD),&ordinary,sizeof(ordinary));}
    s=scan();std::cout<<"LATE EXPORT16383 NONZERO findings="<<s.detections.size()<<std::endl;
    if(s.detections.size()!=1||s.detections[0].address!=mapped)++lateMissed; ++tests;
    expect(std::any_of(s.notes.begin(),s.notes.end(),[](const auto& note){return note.find("16384 export slots")!=std::string::npos;}),"ordinary-entry native traversal preserves reviewed export count");
    expect(lateMissed==0,"all last supported targets survive existing time limit");
    expect(VirtualProtect(shared.view,4096,PAGE_READWRITE,&old)!=FALSE,"mapped negative-control protection");expect(scan().detections.empty(),"non-executable shared mappings remain benign");
    scanner::ScanSummary probe;scanner::ReviewCallbackRoutes(GetCurrentProcess(),probe,cancel);
    expect(probe.detections.empty(),"ordinary test-process modules contain no private routes");expect(!probe.notes.empty(),"collector coverage notes");
    protectionGuard.Verify();
    std::cout<<"PASS "<<tests<<" new TLS/delay-import route checks and real module-collector probe; no fixture instructions executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}}
