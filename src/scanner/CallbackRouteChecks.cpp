#include "scanner/NativeImportMetadata.hpp"
#include "scanner/NativeBufferOps.hpp"
#include "scanner/CallbackRouteChecks.hpp"
#include <TlHelp32.h>
#include <array>
#include <cstring>
#include <chrono>
#include <sstream>
#include <algorithm>
#include <vector>
namespace scanner { namespace {
__declspec(noinline) std::string Hex(uintptr_t value){std::ostringstream out;out<<"0x"<<std::hex<<value;return out.str();}
__declspec(noinline) bool Read(HANDLE p,uintptr_t a,void* out,size_t size){SIZE_T got{};return a&&ReadProcessMemory(p,reinterpret_cast<void*>(a),out,size,&got)&&got==size;}
bool Executable(DWORD p){return !(p&(PAGE_GUARD|PAGE_NOACCESS))&&(p&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));}
struct Image {
    HANDLE p;uintptr_t base;size_t size;IMAGE_NT_HEADERS64 nt{};
    __declspec(noinline) bool ReadRva(size_t rva,void* out,size_t count)const{return rva<=size&&count<=size-rva&&Read(p,base+rva,out,count);}
    __declspec(noinline) bool Contains(uintptr_t a,size_t count=1)const{return a>=base&&a-base<=size&&count<=size-(a-base);}
    __declspec(noinline) bool Header(){
        IMAGE_DOS_HEADER dos{};
        if(!base||size>UINTPTR_MAX-base||!ReadRva(0,&dos,sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<0||
           !ReadRva(size_t(dos.e_lfanew),&nt,sizeof(nt)))return false;
        if(nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||
           nt.FileHeader.SizeOfOptionalHeader!=sizeof(IMAGE_OPTIONAL_HEADER64)||nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||
           !nt.OptionalHeader.SizeOfImage||nt.OptionalHeader.SizeOfImage>size||nt.OptionalHeader.NumberOfRvaAndSizes>16)return false;
        size=nt.OptionalHeader.SizeOfImage;return true;
    }
    __declspec(noinline) IMAGE_DATA_DIRECTORY Directory(size_t index)const{return index<nt.OptionalHeader.NumberOfRvaAndSizes?nt.OptionalHeader.DataDirectory[index]:IMAGE_DATA_DIRECTORY{};}
};
bool StableNonImageRoute(const Image& image,uintptr_t slot,uintptr_t dest){
    if(!dest||image.Contains(dest))return false;
    MEMORY_BASIC_INFORMATION first{},last{};uintptr_t repeat{};
    if(VirtualQueryEx(image.p,reinterpret_cast<void*>(dest),&first,sizeof(first))!=sizeof(first)||
       first.State!=MEM_COMMIT||(first.Type!=MEM_PRIVATE&&first.Type!=MEM_MAPPED)||!Executable(first.Protect))return false;
    return Read(image.p,slot,&repeat,sizeof(repeat))&&repeat==dest&&
        VirtualQueryEx(image.p,reinterpret_cast<void*>(dest),&last,sizeof(last))==sizeof(last)&&
        first.AllocationBase==last.AllocationBase&&first.BaseAddress==last.BaseAddress&&first.RegionSize==last.RegionSize&&
        first.Type==last.Type&&first.State==last.State&&first.Protect==last.Protect;
}
void AddRoute(ScanSummary& summary,const std::string& kind,const std::string& path,uintptr_t base,uintptr_t slot,uintptr_t dest,const std::string& details){
    Detection d;d.message=kind;d.severity=Severity::Suspicious;d.hits=1;d.address=dest;d.baseAddress=base;d.sourceFile=path;
    d.evidence=details+" Pointer slot "+Hex(slot)+" -> "+Hex(dest)+
        "; committed executable non-image destination (MEM_PRIVATE or MEM_MAPPED) outside the owning image. Pointer and page identity/protection were reread. "
        "No function was executed, no thread was created, and no filename/cheat string was used. This is an execution-route anomaly for review, not proof the route ran or an external process injected it; legitimate custom instrumentation is possible.";
    summary.detections.push_back(std::move(d));
}
struct DelayDescriptor {DWORD attributes,name,module,iat,intTable,bound,unload,timestamp;};
}
__declspec(noinline) void ReviewImageCallbackRoutes(HANDLE p,uintptr_t base,size_t extent,const std::string& path,ScanSummary& s,const std::atomic<bool>& cancel){
    if(cancel.load())return;Image image{p,base,extent};
    if(!image.Header()){s.notes.push_back("Callback-route metadata unavailable/unsupported: "+path);return;}
    const auto end=std::chrono::steady_clock::now()+std::chrono::milliseconds(30);
    size_t tlsEntries=0,delayEntries=0,exportEntries=0,guardEntries=0,gaps=0;bool limited=false;
    auto stop=[&]{return cancel.load()||std::chrono::steady_clock::now()>=end;};
    auto tls=image.Directory(IMAGE_DIRECTORY_ENTRY_TLS);
    if(tls.Size&&(tls.VirtualAddress>image.size||tls.Size>image.size-tls.VirtualAddress)){++gaps;tls={};}
    if(tls.VirtualAddress||tls.Size){
        IMAGE_TLS_DIRECTORY64 first{},again{};
        if(tls.Size<sizeof(first)||!image.ReadRva(tls.VirtualAddress,&first,sizeof(first))||
           !image.ReadRva(tls.VirtualAddress,&again,sizeof(again))||memcmp(&first,&again,sizeof(first))){++gaps;}
        else if(first.AddressOfCallBacks){
            // The table itself may have been redirected outside the image.
            // Require readable slots, a bounded null terminator and stable metadata.
            std::array<uintptr_t,65> pointers{};size_t count=0;bool terminated=false;
            for(;count<pointers.size()&&!stop();++count){
                if(first.AddressOfCallBacks>UINTPTR_MAX-count*8||!Read(p,first.AddressOfCallBacks+count*8,&pointers[count],8)){++gaps;break;}
                if(!pointers[count]){terminated=true;break;}
            }
            if(!terminated){++gaps;limited|=count>=pointers.size()||stop();}
            else if(image.ReadRva(tls.VirtualAddress,&again,sizeof(again))&&!memcmp(&first,&again,sizeof(first))){
                for(size_t i=0;i<count&&!stop();++i){++tlsEntries;auto slot=uintptr_t(first.AddressOfCallBacks)+i*8;
                    if(StableNonImageRoute(image,slot,pointers[i]))AddRoute(s,"TLS callback routes to non-image executable memory (review)",path,base,slot,pointers[i],"PE TLS directory "+Hex(base+tls.VirtualAddress)+", callback index "+std::to_string(i)+".");
                }
            }else ++gaps;
        }
    }
    auto delay=image.Directory(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT);
    if(delay.Size&&(delay.VirtualAddress>image.size||delay.Size>image.size-delay.VirtualAddress)){++gaps;delay={};}
    if(delay.VirtualAddress||delay.Size){
        bool terminated=false;
        for(size_t i=0;i<64&&!stop();++i){
            DelayDescriptor d{},again{};
            if(i*sizeof(d)>delay.Size||sizeof(d)>delay.Size-i*sizeof(d)||!image.ReadRva(uint64_t(delay.VirtualAddress)+i*sizeof(d),&d,sizeof(d))){++gaps;break;}
            if(!d.attributes&&!d.name&&!d.module&&!d.iat&&!d.intTable&&!d.bound&&!d.unload&&!d.timestamp){terminated=true;break;}
            if(d.attributes!=1||!d.name||!d.iat||!d.intTable||!image.ReadRva(uint64_t(delay.VirtualAddress)+i*sizeof(d),&again,sizeof(again))||memcmp(&d,&again,sizeof(d))){++gaps;continue;}
            const auto name=detail::CollectImageAscii(p,base,image.size,d.name,256,32,126,end,cancel);
            if(!name.terminated||name.value.empty()){++gaps;continue;}
            struct Route {uintptr_t slot,destination,identifier;size_t index;};std::vector<Route> candidates;
            const auto metadata=detail::CollectImportThunkMetadata(p,base,image.size,d.intTable,d.iat,256,end,cancel);
            gaps+=metadata.invalidIdentifiers+(metadata.readFailed?1:0);
            delayEntries+=metadata.validIdentifiers;
            const bool thunksEnded=metadata.terminated;
            for(const auto& row:metadata.outsideOwner){
                if(stop()){limited=true;break;}
                const auto identifier=row.identifier,dest=row.destination,slot=row.slot;
                const auto n=row.index;
                // Native collection supplies facts only. Keep the page policy
                // here and requery/reread every actual candidate below.
                if(!row.pageAvailable||row.page.State!=MEM_COMMIT||
                   (row.page.Type!=MEM_PRIVATE&&row.page.Type!=MEM_MAPPED)||!Executable(row.page.Protect))continue;
                if(!StableNonImageRoute(image,slot,dest))continue;
                uintptr_t idAgain{};
                if(!image.ReadRva(uint64_t(d.intTable)+n*8,&idAgain,8)||idAgain!=identifier||
                   !image.ReadRva(uint64_t(delay.VirtualAddress)+i*sizeof(d),&again,sizeof(again))||memcmp(&d,&again,sizeof(d))){++gaps;continue;}
                candidates.push_back({slot,dest,identifier,n});
            }
            if(!thunksEnded){++gaps;limited=true;}
            else if(image.ReadRva(uint64_t(delay.VirtualAddress)+i*sizeof(d),&again,sizeof(again))&&!memcmp(&d,&again,sizeof(d))) {
                for(const auto& route:candidates){uintptr_t identifier{};
                    if(stop())break;
                    if(!image.ReadRva(uint64_t(d.intTable)+route.index*8,&identifier,8)||identifier!=route.identifier||!StableNonImageRoute(image,route.slot,route.destination)){++gaps;continue;}
                    AddRoute(s,"Delay-load import routes to non-image executable memory (review)",path,base,route.slot,route.destination,"PE delay-import descriptor for "+name.value+", import index "+std::to_string(route.index)+". Ordinary unresolved delay-loader thunks inside the owner image are excluded.");
                }
            }else ++gaps;
        }
        if(!terminated){++gaps;limited=true;}
    }
    auto exports=image.Directory(IMAGE_DIRECTORY_ENTRY_EXPORT);
    if(exports.VirtualAddress||exports.Size){
        IMAGE_EXPORT_DIRECTORY first{},again{};
        if(exports.Size<sizeof(first)||exports.VirtualAddress>image.size||exports.Size>image.size-exports.VirtualAddress||
           !image.ReadRva(exports.VirtualAddress,&first,sizeof(first))||!first.NumberOfFunctions||first.NumberOfFunctions>16384||
           !image.ReadRva(exports.VirtualAddress,&again,sizeof(again))||memcmp(&first,&again,sizeof(first))){++gaps;}
        else {
            static_assert(sizeof(uint32_t)==sizeof(DWORD));
            std::vector<uint32_t> functions(first.NumberOfFunctions);
            if(!image.ReadRva(first.AddressOfFunctions,functions.data(),functions.size()*sizeof(DWORD)))++gaps;
            else for(size_t i=0;i<functions.size()&&!stop();++i){
                // Generic native selection skips only entries already excluded
                // by the protected ordinary in-image/zero-RVA conditions below.
                const auto next=detail::FindU32AtLeast(functions,i,functions.size(),uint32_t(image.size));
                exportEntries+=next==detail::NoBufferCandidate?functions.size()-i:next-i;
                if(next==detail::NoBufferCandidate)break;
                i=next;auto rva=functions[i];++exportEntries;
                // Export-directory RVAs encode forwarder strings, not code.
                if(!rva||(rva>=exports.VirtualAddress&&uint64_t(rva)-exports.VirtualAddress<exports.Size)||rva<image.size)continue;
                if(rva>UINTPTR_MAX-base)continue;auto destination=base+rva;
                auto slot=base+first.AddressOfFunctions+i*sizeof(DWORD);MEMORY_BASIC_INFORMATION page{},repeatPage{};DWORD repeat{};
                if(VirtualQueryEx(p,reinterpret_cast<void*>(destination),&page,sizeof(page))!=sizeof(page)||page.State!=MEM_COMMIT||(page.Type!=MEM_PRIVATE&&page.Type!=MEM_MAPPED)||!Executable(page.Protect))continue;
                if(!Read(p,slot,&repeat,sizeof(repeat))||repeat!=rva||!image.ReadRva(exports.VirtualAddress,&again,sizeof(again))||memcmp(&first,&again,sizeof(first))||
                   VirtualQueryEx(p,reinterpret_cast<void*>(destination),&repeatPage,sizeof(repeatPage))!=sizeof(repeatPage)||
                   page.AllocationBase!=repeatPage.AllocationBase||page.BaseAddress!=repeatPage.BaseAddress||page.Protect!=repeatPage.Protect||page.State!=repeatPage.State||page.Type!=repeatPage.Type){++gaps;continue;}
                AddRoute(s,"Export address table routes outside image to non-image code (review)",path,base,slot,destination,
                    "PE export directory "+Hex(base+exports.VirtualAddress)+", ordinal "+std::to_string(uint64_t(first.Base)+i)+"; stable 32-bit export RVA "+Hex(rva)+". Forwarder strings and ordinary in-image exports are excluded.");
            }
        }
    }
    auto config=image.Directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG);
    if(config.VirtualAddress||config.Size){
        DWORD declared{};
        if(config.VirtualAddress>image.size||config.Size>image.size-config.VirtualAddress||config.Size<sizeof(declared)||
           !image.ReadRva(config.VirtualAddress,&declared,sizeof(declared))||declared>config.Size){++gaps;}
        else if(declared>=offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,GuardFlags)+sizeof(DWORD)){
            IMAGE_LOAD_CONFIG_DIRECTORY64 first{},again{};size_t amount=std::min<size_t>(declared,sizeof(first));
            if(!image.ReadRva(config.VirtualAddress,&first,amount)||!image.ReadRva(config.VirtualAddress,&again,amount)||memcmp(&first,&again,amount)){++gaps;}
            else if(first.GuardFlags&IMAGE_GUARD_CF_INSTRUMENTED){
                for(const auto& [label,slot]:{std::pair<const char*,uintptr_t>{"check",uintptr_t(first.GuardCFCheckFunctionPointer)},
                    std::pair<const char*,uintptr_t>{"dispatch",uintptr_t(first.GuardCFDispatchFunctionPointer)}}){
                    if(!slot||stop())continue;uintptr_t destination{};
                    if(!Read(p,slot,&destination,sizeof(destination))){++gaps;continue;}++guardEntries;
                    if(!StableNonImageRoute(image,slot,destination))continue;
                    if(!image.ReadRva(config.VirtualAddress,&again,amount)||memcmp(&first,&again,amount)){++gaps;continue;}
                    AddRoute(s,"Control-flow guard pointer routes to non-image executable memory (review)",path,base,slot,destination,
                        "CF-instrumented image load configuration "+Hex(base+config.VirtualAddress)+", guard "+std::string(label)+" pointer slot. Default in-image and image-backed system dispatch destinations are excluded.");
                }
            }
        }
    }
    if(stop())limited=true;
    if(tls.VirtualAddress||tls.Size||delay.VirtualAddress||delay.Size||exports.VirtualAddress||exports.Size||config.VirtualAddress||config.Size||gaps)
        s.notes.push_back("Callback-route review "+path+": "+std::to_string(tlsEntries)+" TLS slots, "+std::to_string(delayEntries)+" delay-import slots, "+std::to_string(exportEntries)+" export slots, "+std::to_string(guardEntries)+" guard slots; "+std::to_string(gaps)+" unavailable/invalid observations"+(limited?"; bounded/cancelled coverage":"")+". x64 PE only; at most 64 callbacks/descriptors, 256 imports per descriptor, 16384 exports, 30 ms per image. External image-backed destinations and erased metadata are outside these rules.");
}
__declspec(noinline) void ReviewCallbackRoutes(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel){
    if(cancel.load())return;BOOL wow{};
    if(!IsWow64Process(process,&wow)||wow){summary.notes.push_back("Callback-route review requires an inspectable x64 target.");return;}
    HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,GetProcessId(process));
    if(snapshot==INVALID_HANDLE_VALUE){summary.notes.push_back("Callback-route module inventory unavailable (Windows error "+std::to_string(GetLastError())+").");return;}
    MODULEENTRY32W entry{};entry.dwSize=sizeof(entry);size_t count=0;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    if(Module32FirstW(snapshot,&entry))do{
        if(cancel.load()||count>=256||std::chrono::steady_clock::now()>=deadline){summary.notes.push_back("Callback-route review reached its 256-module/three-second limit or cancellation.");break;}
        int n=WideCharToMultiByte(CP_UTF8,0,entry.szExePath,-1,nullptr,0,nullptr,nullptr);std::string path(n>0?n:0,0);if(n>0){WideCharToMultiByte(CP_UTF8,0,entry.szExePath,-1,path.data(),n,nullptr,nullptr);path.pop_back();}
        ReviewImageCallbackRoutes(process,reinterpret_cast<uintptr_t>(entry.modBaseAddr),entry.modBaseSize,path,summary,cancel);++count;
    }while(Module32NextW(snapshot,&entry));
    else summary.notes.push_back("Callback-route module enumeration unavailable.");
    CloseHandle(snapshot);summary.notes.push_back("TLS/delay-load/export route checks inspected "+std::to_string(count)+" modules from the selected process. Snapshot findings do not establish execution history.");
}
}
