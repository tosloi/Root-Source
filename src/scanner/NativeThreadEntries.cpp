#include "scanner/NativeThreadEntries.hpp"
#include <TlHelp32.h>
#include <array>
#include <cstring>
#include <map>
#include <set>
#include <chrono>
#include <sstream>
#include <algorithm>
#include <initializer_list>
#include <string_view>
namespace scanner { namespace {
bool Read(HANDLE p,uintptr_t a,void* out,size_t bytes){SIZE_T got{};return a&&ReadProcessMemory(p,reinterpret_cast<void*>(a),out,bytes,&got)&&got==bytes;}
std::string Hex(uintptr_t value){std::ostringstream out;out<<"0x"<<std::hex<<value;return out.str();}
uint64_t Birth(HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:uint64_t{};}
bool Exec(DWORD flags){return !(flags&(PAGE_GUARD|PAGE_NOACCESS))&&(flags&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));}
bool ImageRead(HANDLE p,uintptr_t base,size_t extent,size_t offset,void* out,size_t bytes){return offset<=extent&&bytes<=extent-offset&&Read(p,base+offset,out,bytes);}
__declspec(noinline) std::map<std::string,uintptr_t> DataExports(HANDLE p,uintptr_t base,size_t extent){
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
// Format-only bounded table traversal. Owner strings come from the protected caller;
// no CodeCache decisions, slot interpretation, findings or rule labels live here.
struct VmStructRow {std::string owner,name;uintptr_t address{};DWORD isStatic{};std::array<unsigned char,256> bytes{};};
struct VmStructRows {bool ended{};std::vector<VmStructRow> rows;};
__declspec(noinline) VmStructRows CollectVmStructRows(HANDLE p,uintptr_t base,size_t extent,uint64_t table,uint64_t stride,
 uint64_t typeAt,uint64_t fieldAt,uint64_t staticAt,uint64_t addressAt,
 std::initializer_list<std::string_view> owners,std::chrono::steady_clock::time_point deadline,const std::atomic<bool>& cancel){
 VmStructRows out;
 if(stride<8||stride>256||typeAt>stride-8||fieldAt>stride-8||addressAt>stride-8||staticAt>stride-4||table<base||table-base>=extent)return out;
 auto text=[&](uintptr_t pointer){std::array<char,64> value{};if(pointer<base||pointer>=base+extent)return std::string{};size_t count=std::min<size_t>(63,base+extent-pointer);if(!Read(p,pointer,value.data(),count)||!memchr(value.data(),0,count))return std::string{};return std::string(value.data());};
 for(size_t i=0;i<4096&&!cancel.load()&&std::chrono::steady_clock::now()<deadline;++i){
  if(i*stride>extent||table-base>extent-i*stride||stride>extent-(table-base+i*stride))break;
  VmStructRow row;if(!Read(p,table+i*stride,row.bytes.data(),size_t(stride)))break;
  uintptr_t type{},field{};memcpy(&type,row.bytes.data()+typeAt,8);memcpy(&field,row.bytes.data()+fieldAt,8);
  if(!type){out.ended=true;break;}
  row.owner=text(type);if(std::find(owners.begin(),owners.end(),row.owner)==owners.end())continue;
  row.name=text(field);memcpy(&row.address,row.bytes.data()+addressAt,8);memcpy(&row.isStatic,row.bytes.data()+staticAt,4);
  out.rows.push_back(std::move(row));
 }
 return out;
}
}
bool OutsideDeclaredCodeCache(uintptr_t a,const JvmCodeCacheBounds& c){return c.valid&&c.low&&c.high>c.low&&a&&(a<c.low||a>=c.high);}
__declspec(noinline) JvmCodeCacheBounds ReadJvmCodeCacheBounds(HANDLE p,const std::atomic<bool>& cancel){
    JvmCodeCacheBounds out;if(cancel.load()){out.reason="cancelled";return out;}BOOL wow{};
    if(!IsWow64Process(p,&wow)||wow){out.reason="target architecture unavailable/unsupported";return out;}
    out.pid=GetProcessId(p);out.processBirth=Birth(p);
    if(!out.pid||!out.processBirth){out.reason="target identity unavailable";return out;}
    HANDLE modules=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,GetProcessId(p));MODULEENTRY32W module{};module.dwSize=sizeof(module);uintptr_t base{};size_t extent{};
    if(modules!=INVALID_HANDLE_VALUE){if(Module32FirstW(modules,&module))do{if(_wcsicmp(module.szModule,L"jvm.dll")==0){base=reinterpret_cast<uintptr_t>(module.modBaseAddr);extent=module.modBaseSize;break;}}while(Module32NextW(modules,&module));CloseHandle(modules);}
    if(!base||extent>UINTPTR_MAX-base){out.reason="selected JVM module unavailable";return out;}
    const auto exports=DataExports(p,base,extent);
    auto exported=[&](const char* name,uint64_t& value){auto entry=exports.find(name);return entry!=exports.end()&&Read(p,entry->second,&value,8);};
    uint64_t table{},stride{},typeAt{},fieldAt{},staticAt{},addressAt{},offsetAt{};
    const bool haveOffsets=exported("gHotSpotVMStructEntryOffsetOffset",offsetAt);
    if(!exported("gHotSpotVMStructs",table)||!exported("gHotSpotVMStructEntryArrayStride",stride)||
       !exported("gHotSpotVMStructEntryTypeNameOffset",typeAt)||!exported("gHotSpotVMStructEntryFieldNameOffset",fieldAt)||
       !exported("gHotSpotVMStructEntryIsStaticOffset",staticAt)||!exported("gHotSpotVMStructEntryAddressOffset",addressAt)||
       stride<8||stride>256||typeAt>stride-8||fieldAt>stride-8||addressAt>stride-8||staticAt>stride-4||table<base||table>=base+extent){out.reason="HotSpot exported schema unavailable or invalid";return out;}
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(250);
    const auto candidates=CollectVmStructRows(p,base,extent,table,stride,typeAt,fieldAt,staticAt,addressAt,
        {"CodeHeap","VirtualSpace","GrowableArrayBase","GrowableArray<int>","CodeCache"},deadline,cancel);
    bool ended=candidates.ended;std::map<std::string,size_t> offsets;
    for(const auto& candidate:candidates.rows){
        if(cancel.load()||std::chrono::steady_clock::now()>=deadline){ended=false;break;}
        const auto& owner=candidate.owner;const auto& name=candidate.name;
        const auto address=candidate.address;const auto isStatic=candidate.isStatic;const auto& entry=candidate.bytes;
        if(isStatic==0&&haveOffsets&&offsetAt<=stride-8&&
           (owner=="CodeHeap"||owner=="VirtualSpace"||owner=="GrowableArrayBase"||owner=="GrowableArray<int>")){
            uint64_t offset{};memcpy(&offset,entry.data()+offsetAt,8);
            if(offset<=4096)offsets[owner+"::"+name]=size_t(offset);
        }
        if(isStatic!=1||owner!="CodeCache")continue;
        if(address<base||address-base>extent||8>extent-(address-base))continue;
        if(name=="_low_bound")out.lowSlot=address;else if(name=="_high_bound")out.highSlot=address;else if(name=="_heaps")out.layout.heapsSlot=address;
    }
    uintptr_t againLow{},againHigh{};
    if(!ended||!out.lowSlot||!out.highSlot||!Read(p,out.lowSlot,&out.low,8)||!Read(p,out.highSlot,&out.high,8)||
       out.low<65536||out.high<=out.low||out.high-out.low>2ULL*1024*1024*1024||out.low%4096||out.high%4096||
       !Read(p,out.lowSlot,&againLow,8)||!Read(p,out.highSlot,&againHigh,8)||againLow!=out.low||againHigh!=out.high){out.reason="CodeCache fields unavailable, incomplete, unstable or implausible";return out;}
    MEMORY_BASIC_INFORMATION first{},last{};
    if(VirtualQueryEx(p,reinterpret_cast<void*>(out.low),&first,sizeof(first))!=sizeof(first)||
       VirtualQueryEx(p,reinterpret_cast<void*>(out.high-1),&last,sizeof(last))!=sizeof(last)||first.Type!=MEM_PRIVATE||last.Type!=MEM_PRIVATE||
       (first.State!=MEM_COMMIT&&first.State!=MEM_RESERVE)||(last.State!=MEM_COMMIT&&last.State!=MEM_RESERVE)||first.AllocationBase!=last.AllocationBase){out.reason="CodeCache reservation not corroborated by memory mappings";return out;}
    if(Birth(p)!=out.processBirth){out.reason="target identity changed";return out;}
    auto field=[&](const char* name,size_t& destination){const auto found=offsets.find(name);if(found==offsets.end())return false;destination=found->second;return true;};
    auto& layout=out.layout;
    layout.valid=layout.heapsSlot&&field("GrowableArrayBase::_len",layout.arrayLength)&&field("GrowableArrayBase::_capacity",layout.arrayCapacity)&&
        field("GrowableArray<int>::_data",layout.arrayData)&&field("CodeHeap::_memory",layout.heapMemory)&&field("CodeHeap::_segmap",layout.heapMap)&&
        field("CodeHeap::_log2_segment_size",layout.heapLog2)&&field("VirtualSpace::_low",layout.spaceLow)&&field("VirtualSpace::_high",layout.spaceHigh);
    out.valid=true;out.reason="stable HotSpot CodeCache globals and private reservation";return out;
}
JvmCacheSegmentState ReadJvmCacheSegment(HANDLE p,uintptr_t address,const JvmCodeCacheBounds& cache,std::string* reason){
    using State=JvmCacheSegmentState;
    if(reason)reason->clear();
    auto unavailable=[&](const char* value){if(reason)*reason=value;return State::Unavailable;};
    if(!cache.valid||!cache.pid||GetProcessId(p)!=cache.pid||Birth(p)!=cache.processBirth)return unavailable("selected process identity unavailable");
    if(OutsideDeclaredCodeCache(address,cache))return State::Outside;
    if(!address||!cache.layout.valid)return unavailable("address or heap schema unavailable");
    const auto& layout=cache.layout;
    auto readOffset=[&](uintptr_t base,size_t offset,auto& value){return base>=65536&&offset<=UINTPTR_MAX-base&&
        sizeof(value)<=UINTPTR_MAX-base-offset&&Read(p,base+offset,&value,sizeof(value));};
    uintptr_t heaps{},data{},low{},high{};int32_t length{},capacity{};
    if(!Read(p,cache.lowSlot,&low,8)||!Read(p,cache.highSlot,&high,8)||low!=cache.low||high!=cache.high||
       !Read(p,layout.heapsSlot,&heaps,8)||!readOffset(heaps,layout.arrayLength,length)||!readOffset(heaps,layout.arrayCapacity,capacity)||
       !readOffset(heaps,layout.arrayData,data)||length<1||length>8||capacity<length||capacity>16||data%8)return unavailable("heap array unavailable or implausible");
    std::array<uintptr_t,8> pointers{},againPointers{};
    if(!Read(p,data,pointers.data(),size_t(length)*8))return unavailable("heap pointer inventory unavailable");
    struct HeapView {uintptr_t heap{},low{},high{},mapLow{},mapHigh{};int32_t log2{};};
    std::array<HeapView,8> views{};int chosen=-1;
    auto view=[&](uintptr_t heap,HeapView& out){
        out.heap=heap;
        return layout.heapMemory<=UINTPTR_MAX-heap&&layout.heapMap<=UINTPTR_MAX-heap&&
            readOffset(heap+layout.heapMemory,layout.spaceLow,out.low)&&readOffset(heap+layout.heapMemory,layout.spaceHigh,out.high)&&
            readOffset(heap+layout.heapMap,layout.spaceLow,out.mapLow)&&readOffset(heap+layout.heapMap,layout.spaceHigh,out.mapHigh)&&
            readOffset(heap,layout.heapLog2,out.log2)&&out.low>=cache.low&&out.low<=out.high&&out.high<=cache.high&&
            out.log2>=3&&out.log2<=20&&out.mapLow>=65536&&out.mapHigh>=out.mapLow&&
            out.mapHigh-out.mapLow<=512ULL*1024*1024&&((out.high-out.low)>>out.log2)<=out.mapHigh-out.mapLow;
    };
    for(int i=0;i<length;++i){
        if(!view(pointers[i],views[i]))return unavailable("heap view unavailable or inconsistent");
        if(address>=views[i].low&&address<views[i].high){if(chosen>=0)return unavailable("overlapping heap views");chosen=i;}
    }
    if(chosen<0)return unavailable("address outside declared committed heaps");
    const auto& found=views[size_t(chosen)];const auto index=(address-found.low)>>found.log2;
    if(index>=found.mapHigh-found.mapLow)return unavailable("segment index outside map");
    const auto slot=found.mapLow+index;
    MEMORY_BASIC_INFORMATION page{},againPage{};unsigned char segment{},againSegment{};
    if(VirtualQueryEx(p,reinterpret_cast<void*>(slot),&page,sizeof(page))!=sizeof(page)||page.State!=MEM_COMMIT||page.Type!=MEM_PRIVATE||
       page.Protect&(PAGE_GUARD|PAGE_NOACCESS)||!Read(p,slot,&segment,1))return unavailable("segment byte unavailable");
    // Heap metadata is mutable. Recheck every range and the pointer inventory,
    // not only the byte that happens to look like an unused sentinel.
    uintptr_t againHeaps{},againData{};int32_t againLength{},againCapacity{};
    if(!Read(p,layout.heapsSlot,&againHeaps,8)||againHeaps!=heaps||!readOffset(heaps,layout.arrayLength,againLength)||againLength!=length||
       !readOffset(heaps,layout.arrayCapacity,againCapacity)||againCapacity!=capacity||!readOffset(heaps,layout.arrayData,againData)||againData!=data||
       !Read(p,data,againPointers.data(),size_t(length)*8)||pointers!=againPointers)return unavailable("heap inventory changed");
    for(int i=0;i<length;++i){HeapView again;if(!view(pointers[i],again)||again.low!=views[i].low||again.high!=views[i].high||
        again.mapLow!=views[i].mapLow||again.mapHigh!=views[i].mapHigh||again.log2!=views[i].log2)return unavailable("heap view changed");}
    if(!Read(p,slot,&againSegment,1)||againSegment!=segment||
       VirtualQueryEx(p,reinterpret_cast<void*>(slot),&againPage,sizeof(againPage))!=sizeof(againPage)||
       page.BaseAddress!=againPage.BaseAddress||page.AllocationBase!=againPage.AllocationBase||page.RegionSize!=againPage.RegionSize||
       page.State!=againPage.State||page.Type!=againPage.Type||page.Protect!=againPage.Protect||
       !Read(p,cache.lowSlot,&low,8)||!Read(p,cache.highSlot,&high,8)||low!=cache.low||high!=cache.high||Birth(p)!=cache.processBirth)return unavailable("segment or mapping changed");
    // 255 means never allocated in HotSpot's segment map. Non-255 does not
    // prove a live CodeBlob: freed blocks retain their map entries.
    return segment==255?State::UnusedSegment:State::TrackedSegment;
}

__declspec(noinline) NativeInstructionResult RecordNativeInstruction(HANDLE p,HANDLE thread,uint64_t threadBorn,uintptr_t instruction,const JvmCodeCacheBounds& cache,ScanSummary& s){
    if(!cache.valid)return NativeInstructionResult::Unavailable;
    FILETIME created{},exit{},kernel{},user{};
    if(!threadBorn||!cache.pid||GetProcessId(p)!=cache.pid||Birth(p)!=cache.processBirth||GetProcessIdOfThread(thread)!=cache.pid||
       !GetThreadTimes(thread,&created,&exit,&kernel,&user)||((uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime)!=threadBorn||
       WaitForSingleObject(thread,0)!=WAIT_TIMEOUT)return NativeInstructionResult::Unavailable;
    MEMORY_BASIC_INFORMATION page{},again{};uintptr_t low{},high{};
    if(VirtualQueryEx(p,reinterpret_cast<void*>(instruction),&page,sizeof(page))!=sizeof(page))return NativeInstructionResult::Unavailable;
    if(page.State!=MEM_COMMIT||!Exec(page.Protect)||(page.Type!=MEM_PRIVATE&&page.Type!=MEM_MAPPED))return NativeInstructionResult::Ignored;
    const bool inside=!OutsideDeclaredCodeCache(instruction,cache);
    const auto segment=inside?ReadJvmCacheSegment(p,instruction,cache):JvmCacheSegmentState::Outside;
    if(inside&&segment==JvmCacheSegmentState::Unavailable)return NativeInstructionResult::Unavailable;
    if(inside&&segment!=JvmCacheSegmentState::UnusedSegment)return NativeInstructionResult::Ignored;
    if(!Read(p,cache.lowSlot,&low,8)||!Read(p,cache.highSlot,&high,8)||low!=cache.low||high!=cache.high||
       VirtualQueryEx(p,reinterpret_cast<void*>(instruction),&again,sizeof(again))!=sizeof(again)||page.BaseAddress!=again.BaseAddress||
       page.RegionSize!=again.RegionSize||page.AllocationBase!=again.AllocationBase||page.State!=again.State||page.Type!=again.Type||page.Protect!=again.Protect||
       (inside&&ReadJvmCacheSegment(p,instruction,cache)!=JvmCacheSegmentState::UnusedSegment))return NativeInstructionResult::Unavailable;
    Detection d;d.message=inside?"Sampled Java instruction in declared unused code-cache segment (review)":"Sampled Java instruction outside declared code cache (review)";
    d.severity=Severity::Suspicious;d.hits=1;d.address=instruction;d.baseAddress=reinterpret_cast<uintptr_t>(page.AllocationBase);
    d.evidence="A captured control-context sample for selected Java TID "+std::to_string(GetThreadId(thread))+
        " records instruction pointer "+Hex(instruction)+" in committed executable "+(page.Type==MEM_PRIVATE?std::string("private"):std::string("mapped"))+
        (inside?" memory whose current HotSpot segment-map byte is the never-allocated sentinel (255)":" memory outside HotSpot's declared CodeCache")+
        "; cache bounds "+Hex(cache.low)+".."+Hex(cache.high)+
        ". The thread was resumed before analysis; process/thread creation times, liveness, cache globals and the destination mapping were rechecked. "+
        (inside?"Heap pointer inventory, committed heap/map ranges, segment sizes and map byte were reread. Metadata describes the later inspection, not necessarily the instant of the captured sample; allocation races can mimic this observation. ":"")+
        "No new thread-start address, PE header or plaintext cheat string is required. This is review evidence, not proof of an external writer, a hijack or a cheat. Custom runtimes may differ; target-controlled cache metadata is not attested.";
    s.detections.push_back(std::move(d));return NativeInstructionResult::Recorded;
}

__declspec(noinline) void ReviewNativeThreadEntries(HANDLE p,ScanSummary& s,const std::atomic<bool>& cancel){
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
        const bool inside=!OutsideDeclaredCodeCache(start,cache);
        if(inside){const auto state=ReadJvmCacheSegment(p,start,cache);
            if(state!=JvmCacheSegmentState::UnusedSegment){if(state==JvmCacheSegmentState::Unavailable)++unavailable;CloseHandle(handle);continue;}}

        MEMORY_BASIC_INFORMATION page{},repeat{};
        if(VirtualQueryEx(p,reinterpret_cast<void*>(start),&page,sizeof(page))!=sizeof(page)){++unavailable;CloseHandle(handle);continue;}
        const bool candidate=page.State==MEM_COMMIT&&
            (page.Type==MEM_PRIVATE||page.Type==MEM_MAPPED)&&Exec(page.Protect);
        bool stable=candidate&&haveBirth&&WaitForSingleObject(handle,0)==WAIT_TIMEOUT&&GetThreadTimes(handle,&repeatCreated,&e,&k,&u)&&CompareFileTime(&c,&repeatCreated)==0&&
            query(handle,9,&again,8,nullptr)>=0&&again==start&&Birth(p)==processBorn&&Read(p,cache.lowSlot,&low,8)&&Read(p,cache.highSlot,&high,8)&&low==cache.low&&high==cache.high&&
            VirtualQueryEx(p,reinterpret_cast<void*>(start),&repeat,sizeof(repeat))==sizeof(repeat)&&page.AllocationBase==repeat.AllocationBase&&page.Type==repeat.Type&&page.State==repeat.State&&page.Protect==repeat.Protect;
        if(stable&&inside)stable=ReadJvmCacheSegment(p,start,cache)==JvmCacheSegmentState::UnusedSegment;
        if(stable){Detection d;d.message=inside?"Native thread entry in declared unused JVM cache segment (review)":"Native thread entry outside declared JVM code cache (review)";d.severity=Severity::Suspicious;d.hits=1;d.address=start;d.baseAddress=reinterpret_cast<uintptr_t>(page.AllocationBase);
            d.evidence="Selected Java TID "+std::to_string(thread.th32ThreadID)+" has a stable registered Win32 entry "+Hex(start)+
                " in committed executable "+(page.Type==MEM_PRIVATE?std::string("private"):std::string("mapped"))+
                (inside?" memory currently marked never allocated by HotSpot's segment map":" memory outside HotSpot's declared CodeCache")+
                "; cache bounds "+Hex(cache.low)+".."+Hex(cache.high)+
                ". Thread/process lifetime, entry, cache globals and destination mapping were rechecked. "+
                (inside?"Heap inventory, ranges, segment size and sentinel byte were reread. Concurrent allocation/deallocation or custom runtimes may produce similar observations. ":"")+
                "No PE header or cheat strings are required. A registered entry does not prove it ran or identify its creator; target-controlled metadata is not attested. Review this observation alongside independent evidence.";
            s.detections.push_back(std::move(d));}
        else if(candidate)++unavailable;
        CloseHandle(handle);
    }while(Thread32Next(threads,&thread));
    else ++unavailable;
    CloseHandle(threads);s.notes.push_back("Headerless native-thread entry review: "+std::to_string(checked)+" threads, "+std::to_string(unavailable)+" unavailable/unstable; declared CodeCache "+Hex(cache.low)+".."+Hex(cache.high)+(limited?"; limit/cancellation reached":"")+". 256-thread/one-second bound; no thread suspension. Target-controlled JVM metadata is not attested. Exited threads, tracked/freed code-cache blocks and unsupported JVMs remain gaps. Unused-segment schema "+(cache.layout.valid?std::string("available"):std::string("unavailable"))+".");
}
}
