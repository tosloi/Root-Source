#include "scanner/NativeThreadEntries.hpp"
#include <TlHelp32.h>
#include <array>
#include <cstring>
#include <map>
#include <set>
#include <chrono>
#include <sstream>
namespace scanner { namespace {
bool Read(HANDLE p,uintptr_t a,void* out,size_t bytes){SIZE_T got{};return a&&ReadProcessMemory(p,reinterpret_cast<void*>(a),out,bytes,&got)&&got==bytes;}
std::string Hex(uintptr_t value){std::ostringstream out;out<<"0x"<<std::hex<<value;return out.str();}
uint64_t Birth(HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:uint64_t{};}
bool Exec(DWORD flags){return !(flags&(PAGE_GUARD|PAGE_NOACCESS))&&(flags&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));}
bool ImageRead(HANDLE p,uintptr_t base,size_t extent,size_t offset,void* out,size_t bytes){return offset<=extent&&bytes<=extent-offset&&Read(p,base+offset,out,bytes);}
std::map<std::string,uintptr_t> DataExports(HANDLE p,uintptr_t base,size_t extent){
    std::map<std::string,uintptr_t> found;IMAGE_DOS_HEADER dos{};IMAGE_NT_HEADERS64 nt{};
    if(!ImageRead(p,base,extent,0,&dos,sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<0||
       !ImageRead(p,base,extent,dos.e_lfanew,&nt,sizeof(nt))||nt.Signature!=IMAGE_NT_SIGNATURE||nt.FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||
       nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_EXPORT)return found;
    auto dir=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];IMAGE_EXPORT_DIRECTORY e{};
    if(dir.Size<sizeof(e)||!ImageRead(p,base,extent,dir.VirtualAddress,&e,sizeof(e))||e.NumberOfNames>16384||e.NumberOfFunctions>16384)return found;
    std::vector<DWORD> names(e.NumberOfNames),functions(e.NumberOfFunctions);std::vector<WORD> ordinals(e.NumberOfNames);
    if(!ImageRead(p,base,extent,e.AddressOfNames,names.data(),names.size()*4)||!ImageRead(p,base,extent,e.AddressOfNameOrdinals,ordinals.data(),ordinals.size()*2)||!ImageRead(p,base,extent,e.AddressOfFunctions,functions.data(),functions.size()*4))return found;
    for(size_t i=0;i<names.size();++i){if(ordinals[i]>=functions.size()||names[i]>=extent)continue;
        std::array<char,128> name{};size_t count=std::min<size_t>(127,extent-names[i]);if(!ImageRead(p,base,extent,names[i],name.data(),count)||!memchr(name.data(),0,count))continue;
        std::string value(name.data());if(!value.starts_with("gHotSpotVMStruct"))continue;auto rva=functions[ordinals[i]];
        if(!rva||rva>=extent||(rva>=dir.VirtualAddress&&uint64_t(rva)-dir.VirtualAddress<dir.Size))continue;
        found[value]=base+rva;
    }return found;
}
}
bool OutsideDeclaredCodeCache(uintptr_t a,const JvmCodeCacheBounds& c){return c.valid&&c.low&&c.high>c.low&&a&&(a<c.low||a>=c.high);}
JvmCodeCacheBounds ReadJvmCodeCacheBounds(HANDLE p,const std::atomic<bool>& cancel){
    JvmCodeCacheBounds out;if(cancel.load()){out.reason="cancelled";return out;}BOOL wow{};
    if(!IsWow64Process(p,&wow)||wow){out.reason="target architecture unavailable/unsupported";return out;}
    HANDLE modules=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,GetProcessId(p));MODULEENTRY32W module{};module.dwSize=sizeof(module);uintptr_t base{};size_t extent{};
    if(modules!=INVALID_HANDLE_VALUE){if(Module32FirstW(modules,&module))do{if(_wcsicmp(module.szModule,L"jvm.dll")==0){base=reinterpret_cast<uintptr_t>(module.modBaseAddr);extent=module.modBaseSize;break;}}while(Module32NextW(modules,&module));CloseHandle(modules);}
    if(!base||extent>UINTPTR_MAX-base){out.reason="selected JVM module unavailable";return out;}
    const auto exports=DataExports(p,base,extent);
    auto exported=[&](const char* name,uint64_t& value){auto entry=exports.find(name);return entry!=exports.end()&&Read(p,entry->second,&value,8);};
    uint64_t table{},stride{},typeAt{},fieldAt{},staticAt{},addressAt{};
    if(!exported("gHotSpotVMStructs",table)||!exported("gHotSpotVMStructEntryArrayStride",stride)||
       !exported("gHotSpotVMStructEntryTypeNameOffset",typeAt)||!exported("gHotSpotVMStructEntryFieldNameOffset",fieldAt)||
       !exported("gHotSpotVMStructEntryIsStaticOffset",staticAt)||!exported("gHotSpotVMStructEntryAddressOffset",addressAt)||
       stride<8||stride>256||typeAt>stride-8||fieldAt>stride-8||addressAt>stride-8||staticAt>stride-4||table<base||table>=base+extent){out.reason="HotSpot exported schema unavailable or invalid";return out;}
    auto text=[&](uintptr_t pointer){std::array<char,64> value{};if(pointer<base||pointer>=base+extent)return std::string{};size_t count=std::min<size_t>(63,base+extent-pointer);if(!Read(p,pointer,value.data(),count)||!memchr(value.data(),0,count))return std::string{};return std::string(value.data());};
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(250);bool ended=false;
    for(size_t i=0;i<4096&&!cancel.load()&&std::chrono::steady_clock::now()<deadline;++i){
        if(i*stride>extent||table-base>extent-i*stride||stride>extent-(table-base+i*stride))break;
        std::array<unsigned char,256> entry{};if(!Read(p,table+i*stride,entry.data(),size_t(stride)))break;
        uintptr_t type{},field{},address{};DWORD isStatic{};memcpy(&type,entry.data()+typeAt,8);memcpy(&field,entry.data()+fieldAt,8);memcpy(&address,entry.data()+addressAt,8);memcpy(&isStatic,entry.data()+staticAt,4);
        if(!type){ended=true;break;}
        if(isStatic!=1||text(type)!="CodeCache")continue;auto name=text(field);
        if(address<base||address-base>extent||8>extent-(address-base))continue;
        if(name=="_low_bound")out.lowSlot=address;else if(name=="_high_bound")out.highSlot=address;
    }
    uintptr_t againLow{},againHigh{};
    if(!ended||!out.lowSlot||!out.highSlot||!Read(p,out.lowSlot,&out.low,8)||!Read(p,out.highSlot,&out.high,8)||
       out.low<65536||out.high<=out.low||out.high-out.low>2ULL*1024*1024*1024||out.low%4096||out.high%4096||
       !Read(p,out.lowSlot,&againLow,8)||!Read(p,out.highSlot,&againHigh,8)||againLow!=out.low||againHigh!=out.high){out.reason="CodeCache fields unavailable, incomplete, unstable or implausible";return out;}
    MEMORY_BASIC_INFORMATION first{},last{};
    if(VirtualQueryEx(p,reinterpret_cast<void*>(out.low),&first,sizeof(first))!=sizeof(first)||
       VirtualQueryEx(p,reinterpret_cast<void*>(out.high-1),&last,sizeof(last))!=sizeof(last)||first.Type!=MEM_PRIVATE||last.Type!=MEM_PRIVATE||
       (first.State!=MEM_COMMIT&&first.State!=MEM_RESERVE)||(last.State!=MEM_COMMIT&&last.State!=MEM_RESERVE)||first.AllocationBase!=last.AllocationBase){out.reason="CodeCache reservation not corroborated by memory mappings";return out;}
    out.valid=true;out.reason="stable HotSpot CodeCache globals and private reservation";return out;
}
void ReviewNativeThreadEntries(HANDLE p,ScanSummary& s,const std::atomic<bool>& cancel){
    if(cancel.load())return;auto cache=ReadJvmCodeCacheBounds(p,cancel);
    if(!cache.valid){s.notes.push_back("Headerless native-thread entry review unavailable: "+cache.reason+". No heuristic fallback or clean verdict.");return;}
    const auto processBorn=Birth(p);const DWORD pid=GetProcessId(p);if(!processBorn||!pid){s.notes.push_back("Native-thread entry review unavailable: selected process identity unavailable.");return;}
    using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationThread"));
    HANDLE threads=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);if(!query||threads==INVALID_HANDLE_VALUE){s.notes.push_back("Native-thread start inventory unavailable.");if(threads!=INVALID_HANDLE_VALUE)CloseHandle(threads);return;}
    size_t checked=0,unavailable=0;bool limited=false;const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(1);
    THREADENTRY32 thread{};thread.dwSize=sizeof(thread);
    if(Thread32First(threads,&thread))do{
        if(cancel.load()||checked>=256||std::chrono::steady_clock::now()>=end){limited=true;break;}if(thread.th32OwnerProcessID!=pid)continue;++checked;
        HANDLE handle=OpenThread(THREAD_QUERY_INFORMATION|SYNCHRONIZE,FALSE,thread.th32ThreadID);if(!handle){++unavailable;continue;}
        uintptr_t start{},again{},low{},high{};
        FILETIME c{},e{},k{},u{},repeatCreated{};bool haveBirth=GetThreadTimes(handle,&c,&e,&k,&u)!=FALSE;
        if(!haveBirth||GetProcessIdOfThread(handle)!=pid||query(handle,9,&start,8,nullptr)<0||!start){++unavailable;CloseHandle(handle);continue;}
        if(!OutsideDeclaredCodeCache(start,cache)){CloseHandle(handle);continue;}
        MEMORY_BASIC_INFORMATION page{},repeat{};
        if(VirtualQueryEx(p,reinterpret_cast<void*>(start),&page,sizeof(page))!=sizeof(page)){++unavailable;CloseHandle(handle);continue;}
        const bool candidate=page.State==MEM_COMMIT&&
            (page.Type==MEM_PRIVATE||page.Type==MEM_MAPPED)&&Exec(page.Protect);
        const bool stable=candidate&&haveBirth&&WaitForSingleObject(handle,0)==WAIT_TIMEOUT&&GetThreadTimes(handle,&repeatCreated,&e,&k,&u)&&CompareFileTime(&c,&repeatCreated)==0&&
            query(handle,9,&again,8,nullptr)>=0&&again==start&&Birth(p)==processBorn&&Read(p,cache.lowSlot,&low,8)&&Read(p,cache.highSlot,&high,8)&&low==cache.low&&high==cache.high&&
            VirtualQueryEx(p,reinterpret_cast<void*>(start),&repeat,sizeof(repeat))==sizeof(repeat)&&page.AllocationBase==repeat.AllocationBase&&page.Type==repeat.Type&&page.State==repeat.State&&page.Protect==repeat.Protect;
        if(stable){Detection d;d.message="Native thread entry outside declared JVM code cache (review)";d.severity=Severity::Suspicious;d.hits=1;d.address=start;d.baseAddress=reinterpret_cast<uintptr_t>(page.AllocationBase);
            d.evidence="Selected Java TID "+std::to_string(thread.th32ThreadID)+" has a stable registered Win32 entry "+Hex(start)+" in committed executable "+(page.Type==MEM_PRIVATE?std::string("private"):std::string("mapped"))+" memory outside HotSpot's declared CodeCache reservation "+Hex(cache.low)+".."+Hex(cache.high)+". Thread/process lifetime, entry, cache globals and destination mapping were rechecked. No PE header or cheat strings are required. A registered entry does not prove it ran, identify its creator or prove cheating; custom native runtimes may produce similar entries.";s.detections.push_back(std::move(d));}
        else if(candidate)++unavailable;
        CloseHandle(handle);
    }while(Thread32Next(threads,&thread));
    else ++unavailable;
    CloseHandle(threads);s.notes.push_back("Headerless native-thread entry review: "+std::to_string(checked)+" threads, "+std::to_string(unavailable)+" unavailable/unstable; declared CodeCache "+Hex(cache.low)+".."+Hex(cache.high)+(limited?"; limit/cancellation reached":"")+". 256-thread/one-second bound; no thread suspension. Target-controlled JVM metadata is not attested. Exited threads, entries inside code cache and unsupported JVMs remain gaps.");
}
}
