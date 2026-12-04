#include "scanner/JvmReview.hpp"
#include "scanner/JvmLiveClasses.hpp"
#include "scanner/JvmObserverHistory.hpp"
#include "scanner/JvmReviewEvidence.hpp"
#include "scanner/NativeBufferOps.hpp"
#include "scanner/NativeMemoryWalk.hpp"
#include "scanner/ContextObservations.hpp"
#include <TlHelp32.h>
#include <shellapi.h>
#include <winevt.h>
#include <bcrypt.h>
#include <filesystem>
#include <chrono>
#include <set>
#include <sstream>
#include <cstring>
#pragma comment(lib,"bcrypt.lib")
namespace scanner { namespace jvm_startup_review {
struct Handle {HANDLE h{};~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}};
struct Event {EVT_HANDLE h{};~Event(){if(h)EvtClose(h);}};
std::string Utf8(const std::wstring& s){if(s.empty())return {};int n=WideCharToMultiByte(CP_UTF8,0,s.data(),int(s.size()),nullptr,0,nullptr,nullptr);std::string r(n,0);WideCharToMultiByte(CP_UTF8,0,s.data(),int(s.size()),r.data(),n,nullptr,nullptr);return r;}
std::wstring Wide(const std::string& s){if(s.empty())return {};int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),nullptr,0);std::wstring r(n,0);MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),r.data(),n);return r;}
std::string Hex(uintptr_t n){std::ostringstream o;o<<"0x"<<std::hex<<n;return o.str();}
bool Read(HANDLE p,uintptr_t a,void* dst,size_t n){SIZE_T got{};return a&&ReadProcessMemory(p,reinterpret_cast<void*>(a),dst,n,&got)&&got==n;}
bool Exec(DWORD p){return !(p&(PAGE_GUARD|PAGE_NOACCESS))&&(p&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY));}
uint64_t Birth(HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:0;}
void Finding(ScanSummary& s,std::string message,std::string evidence,uintptr_t address=0,std::string file={}) {
    Detection d;d.message=std::move(message);d.evidence=std::move(evidence);d.address=address;d.sourceFile=std::move(file);d.hits=1;d.severity=Severity::Suspicious;s.detections.push_back(std::move(d));
}
// Hash only bounded, local, readable files. Identity metadata is compared before
// and after reading; this describes today's file, not historical file content.
std::string FileIdentity(const std::wstring& path,const std::atomic<bool>& cancel){
    if(path.size()<3||path[1]!=L':'||path[2]!=L'\\'||GetDriveTypeW(path.substr(0,3).c_str())!=DRIVE_FIXED)return "file identity unavailable (not a local fixed-drive absolute path)";
    Handle file{CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,nullptr)};
    if(file.h==INVALID_HANDLE_VALUE)return "file identity unavailable (Windows error "+std::to_string(GetLastError())+"); absence is not proof of deletion";
    BY_HANDLE_FILE_INFORMATION before{},after{};if(!GetFileInformationByHandle(file.h,&before)||(before.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))return "file identity unavailable";
    uint64_t size=(uint64_t(before.nFileSizeHigh)<<32)|before.nFileSizeLow;
    std::string result="current size="+std::to_string(size)+", volume="+Hex(before.dwVolumeSerialNumber)+", file ID="+Hex((uint64_t(before.nFileIndexHigh)<<32)|before.nFileIndexLow);
    if(size>64*1024*1024)return result+"; SHA-256 omitted (64 MiB bound)";
    BCRYPT_ALG_HANDLE alg{};BCRYPT_HASH_HANDLE hash{};
    if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return result;
    if(BCryptCreateHash(alg,&hash,nullptr,0,nullptr,0,0)<0){BCryptCloseAlgorithmProvider(alg,0);return result;}
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(1);
    std::array<unsigned char,65536> buffer{};uint64_t total=0;bool ok=true;
    while(total<size){DWORD got{};if(cancel.load()||std::chrono::steady_clock::now()>end||!ReadFile(file.h,buffer.data(),DWORD(std::min<uint64_t>(buffer.size(),size-total)),&got,nullptr)||!got||BCryptHashData(hash,buffer.data(),got,0)<0){ok=false;break;}total+=got;}
    std::array<unsigned char,32> digest{};
    ok=ok&&BCryptFinishHash(hash,digest.data(),DWORD(digest.size()),0)>=0&&GetFileInformationByHandle(file.h,&after)&&
        before.nFileSizeHigh==after.nFileSizeHigh&&before.nFileSizeLow==after.nFileSizeLow&&CompareFileTime(&before.ftLastWriteTime,&after.ftLastWriteTime)==0;
    BCryptDestroyHash(hash);BCryptCloseAlgorithmProvider(alg,0);
    if(!ok)return result+"; SHA-256 unavailable/unstable or time limit reached";
    const char* digits="0123456789abcdef";std::string value;for(auto b:digest){value+=digits[b>>4];value+=digits[b&15];}return result+"; current SHA-256="+value;
}
__declspec(noinline) void Agents(const std::string& command,ScanSummary& s,const std::atomic<bool>& cancel){
    int count{};auto raw=CommandLineToArgvW(Wide(command).c_str(),&count);
    if(!raw){s.notes.push_back("Structured JVM startup review unavailable.");return;}
    std::vector<std::wstring> args(raw,raw+count);LocalFree(raw);
    auto agents=StartupAgents(args);size_t checked=0;
    for(const auto& a:agents){if(cancel.load()||checked++>=16)break;
        std::string detail="Selected Java process startup option -"+Utf8(a.kind)+": "+Utf8(a.path)+". Agent options are omitted to avoid exposing secrets. ";
        detail+=a.file?FileIdentity(a.path,cancel):"Library-name resolution is not inferred from the scanner's environment.";
        RecordContextObservation(s,detail);
    }
    for(const auto& a:args)if(a.starts_with(L"-Xbootclasspath")||a.starts_with(L"--patch-module")||a.starts_with(L"-Djava.system.class.loader")||a.starts_with(L"-Dcom.sun.management.jmxremote")||a.starts_with(L"-XX:+EnableDynamicAgentLoading")||a.starts_with(L"-Djdk.attach.allowAttachSelf"))
        RecordContextObservation(s,"Selected Java startup has a class-loading, diagnostic or attach-policy option: "+Utf8(a.substr(0,a.find(L'=')))+" (value omitted)");
    s.notes.push_back("Structured JVM startup review: "+std::to_string(agents.size())+" agent options; at most 16 inspected. Relative file paths remain unresolved. Target environment overrides are not covered.");
}
__declspec(noinline) void Objects(HANDLE p,ScanSummary& s,const std::atomic<bool>& cancel){
    using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);auto module=GetModuleHandleW(L"ntdll.dll");
    auto query=reinterpret_cast<Query>(GetProcAddress(module,"NtQueryInformationProcess"));auto object=reinterpret_cast<Query>(GetProcAddress(module,"NtQueryObject"));
    Handle target{OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_DUP_HANDLE,FALSE,GetProcessId(p))};
    if(!query||!object||!target.h||!Birth(p)||Birth(p)!=Birth(target.h)){s.notes.push_back("Named-object review unavailable: target handle access/identity.");return;}
    struct Entry{HANDLE value;ULONG_PTR handles,pointers;ULONG access,type,attributes,reserved;};struct Header{ULONG_PTR count,reserved;};
    std::vector<ULONG_PTR> data(8192);ULONG returned{};LONG status=-1;
    for(int i=0;i<4;++i){status=query(target.h,51,data.data(),ULONG(data.size()*sizeof(ULONG_PTR)),&returned);if(status>=0)break;if(returned<=data.size()*sizeof(ULONG_PTR)||returned>8*1024*1024)break;data.resize((returned+7)/8);}
    if(status<0||returned<sizeof(Header)||returned>data.size()*sizeof(ULONG_PTR)){s.notes.push_back("Named-object snapshot unavailable or exceeds 8 MiB.");return;}
    Header head{};memcpy(&head,data.data(),sizeof(head));if(head.count>(returned-sizeof(head))/sizeof(Entry))return;
    struct UString{USHORT length,max;PWSTR buffer;};
    auto name=[&](HANDLE h,ULONG type){std::array<ULONG_PTR,1024> b{};ULONG got{};if(object(h,type,b.data(),sizeof(b),&got)<0)return std::wstring{};UString u{};memcpy(&u,b.data(),sizeof(u));auto start=reinterpret_cast<uintptr_t>(b.data()),at=reinterpret_cast<uintptr_t>(u.buffer);if(u.length%2||at<start||at>start+sizeof(b)||u.length>start+sizeof(b)-at)return std::wstring{};return std::wstring(u.buffer,u.length/2);};
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(2);size_t checked=0,failed=0;std::set<std::wstring> seen;
    for(size_t i=0;i<head.count&&checked<2048&&!cancel.load()&&std::chrono::steady_clock::now()<end;++i){++checked;Entry e{};memcpy(&e,reinterpret_cast<unsigned char*>(data.data())+sizeof(head)+i*sizeof(e),sizeof(e));Handle copy;if(!DuplicateHandle(target.h,e.value,GetCurrentProcess(),&copy.h,0,FALSE,DUPLICATE_SAME_ACCESS)){++failed;continue;}
        auto type=name(copy.h,2);if(type!=L"Mutant"&&type!=L"Event"&&type!=L"Semaphore"&&type!=L"Section")continue;
        auto value=name(copy.h,1);if(value.empty()){++failed;continue;}if(!InterestingObject(value)||!seen.insert(type+value).second)continue;
        RecordContextObservation(s,"Selected Java PID "+std::to_string(GetProcessId(p))+", creation ticks "+std::to_string(Birth(p))+" owns "+Utf8(type)+" "+Utf8(value)+". Name-based lead only; no client activity or self-destruction inferred");
    }
    s.notes.push_back("Named-object review: "+std::to_string(checked)+" handles inspected, "+std::to_string(failed)+" unavailable, snapshot count "+std::to_string(head.count)+"; two-second/2048-handle bound, safe synchronization/section types only. Handle reuse and unnamed objects limit coverage.");
}
} // namespace jvm_startup_review
using namespace jvm_startup_review;
namespace jvm_review {
__declspec(noinline) size_t ReviewJniTableCandidate(std::span<const unsigned char> data,size_t n,uintptr_t address,HANDLE p,uintptr_t base,size_t extent,const std::vector<IMAGE_SECTION_HEADER>& sections,ScanSummary& s,size_t& tables,size_t& unreadable,size_t& findings){
    constexpr size_t tableBytes=233*sizeof(uintptr_t);
    auto inCode=[&](uintptr_t a){for(const auto& sec:sections)if((sec.Characteristics&IMAGE_SCN_MEM_EXECUTE)&&sec.VirtualAddress<extent&&sec.Misc.VirtualSize<=extent-sec.VirtualAddress&&a>=base+sec.VirtualAddress&&a-base-sec.VirtualAddress<sec.Misc.VirtualSize)return true;return false;};
                std::array<uintptr_t,233> q{},again{};memcpy(q.data(),data.data()+n,tableBytes);if(!JniTableCandidate(q,inCode))return 8;
                if(!Read(p,address,again.data(),tableBytes)||q!=again){++unreadable;return 8;}++tables;
                for(size_t i=4;i<q.size()&&findings<16;++i){if(inCode(q[i]))continue;
                    MEMORY_BASIC_INFORMATION page{},recheck{};uintptr_t repeat{};
                    if(VirtualQueryEx(p,reinterpret_cast<void*>(q[i]),&page,sizeof(page))!=sizeof(page))continue;
                    bool stable=Read(p,address+i*8,&repeat,8)&&repeat==q[i]&&VirtualQueryEx(p,reinterpret_cast<void*>(q[i]),&recheck,sizeof(recheck))==sizeof(recheck)&&page.AllocationBase==recheck.AllocationBase&&page.Type==recheck.Type&&page.State==recheck.State&&page.Protect==recheck.Protect;
                    if(!ReviewJniDestination(i,stable,page.State==MEM_COMMIT&&Exec(page.Protect),page.Type==MEM_PRIVATE,page.Type==MEM_IMAGE))continue;
                    Finding(s,"JNI dispatch destination outside JVM code (review)","Heuristically identified stable JNI table "+Hex(address)+", slot "+std::to_string(i)+" -> "+Hex(q[i])+", allocation "+Hex(reinterpret_cast<uintptr_t>(page.AllocationBase))+". Table and destination mapping were reread. Fast field accessor slots are excluded. Legitimate native instrumentation is possible; table discovery is heuristic and this does not identify a cheat.",q[i]);++findings;
                }
    return tableBytes;
}
__declspec(noinline) void Jni(HANDLE p,ScanSummary& s,const std::atomic<bool>& cancel){
    BOOL wow{};if(!IsWow64Process(p,&wow)||wow){s.notes.push_back("JNI table review unavailable for this target architecture.");return;}
    Handle snapshot{CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,GetProcessId(p))};MODULEENTRY32W m{};m.dwSize=sizeof(m);uintptr_t base{};size_t extent{};
    if(snapshot.h!=INVALID_HANDLE_VALUE&&Module32FirstW(snapshot.h,&m))do{if(_wcsicmp(m.szModule,L"jvm.dll")==0){base=reinterpret_cast<uintptr_t>(m.modBaseAddr);extent=m.modBaseSize;break;}}while(Module32NextW(snapshot.h,&m));
    IMAGE_DOS_HEADER dos{};IMAGE_NT_HEADERS64 nt{};
    if(!base||!Read(p,base,&dos,sizeof(dos))||dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<0||size_t(dos.e_lfanew)>extent||sizeof(nt)>extent-size_t(dos.e_lfanew)||!Read(p,base+dos.e_lfanew,&nt,sizeof(nt))||nt.Signature!=IMAGE_NT_SIGNATURE||nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.FileHeader.NumberOfSections>96){s.notes.push_back("JNI table review unavailable: valid x64 jvm.dll image not found.");return;}
    std::vector<IMAGE_SECTION_HEADER> sections(nt.FileHeader.NumberOfSections);
    size_t off=size_t(dos.e_lfanew)+offsetof(IMAGE_NT_HEADERS64,OptionalHeader)+nt.FileHeader.SizeOfOptionalHeader;
    if(off>extent||sections.size()*sizeof(IMAGE_SECTION_HEADER)>extent-off||!Read(p,base+off,sections.data(),sections.size()*sizeof(IMAGE_SECTION_HEADER)))return;
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);size_t budget=32*1024*1024,tables=0,unreadable=0,findings=0;
    constexpr size_t tableBytes=233*sizeof(uintptr_t);
    for(const auto& sec:sections){
        if(!(sec.Characteristics&IMAGE_SCN_MEM_WRITE)||(sec.Characteristics&IMAGE_SCN_MEM_EXECUTE)||sec.VirtualAddress>=extent||sec.Misc.VirtualSize>extent-sec.VirtualAddress)continue;
        detail::WalkZeroPrefixedChunks(p,base+sec.VirtualAddress,sec.Misc.VirtualSize,4096,tableBytes,4,budget,unreadable,findings,16,deadline,cancel,
            [&](std::span<const unsigned char> data,size_t n,uintptr_t address){return ReviewJniTableCandidate(data,n,address,p,base,extent,sections,s,tables,unreadable,findings);});
    }
    s.notes.push_back("JNI dispatch review: "+std::to_string(tables)+" stable table candidates, "+std::to_string(unreadable)+" unreadable/unstable spans. Bounded to 32 MiB and two seconds; writable x64 JVM tables only, fast accessors excluded. Missing tables are incomplete coverage, not a clean verdict.");
}
__declspec(noinline) void Metadata(HANDLE p,ScanSummary& s,const std::atomic<bool>& cancel){
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(1);size_t budget=16*1024*1024,readBytes=0;uintptr_t at=0;std::set<std::string> names;
    MEMORY_BASIC_INFORMATION page{};
    while(!cancel.load()&&budget>=4096&&std::chrono::steady_clock::now()<end&&names.size()<8&&VirtualQueryEx(p,reinterpret_cast<void*>(at),&page,sizeof(page))==sizeof(page)){
        auto base=reinterpret_cast<uintptr_t>(page.BaseAddress);if(!page.RegionSize||page.RegionSize>UINTPTR_MAX-base)break;at=base+page.RegionSize;
        if(page.Type!=MEM_PRIVATE||page.State!=MEM_COMMIT||page.Protect&(PAGE_GUARD|PAGE_NOACCESS)||Exec(page.Protect)||!(page.Protect&PAGE_READWRITE))continue;
        size_t size=std::min<size_t>({page.RegionSize,budget,65536});std::string bytes(size,0);budget-=size;if(!Read(p,base,bytes.data(),size))continue;readBytes+=size;
        size_t pos=0;while(names.size()<8&&(pos=bytes.find("net/minecraft_",pos))!=std::string::npos){size_t start=pos++;if(start<6)continue;uint16_t length{};memcpy(&length,bytes.data()+start-2,2);if(length>200||length>bytes.size()-start)continue;auto value=bytes.substr(start,length);if(!ExperimentalNamespace(value)||!names.insert(value).second)continue;std::string again(length,0);if(!Read(p,base+start,again.data(),length)||again!=value)continue;
            RecordContextObservation(s,"Experimental JVM symbol-shaped namespace at "+Hex(base+start)+": "+value+". Repeated bytes and adjacent length agree, but class liveness, class-loader ownership and JNI field-handle identity are unverified. This cannot identify Doomsday or self-destruction");
        }
    }
    s.notes.push_back("Experimental JVM metadata review sampled "+std::to_string(readBytes)+" writable private bytes (16 MiB/one second; first 64 KiB per region). This is not a loaded-class inventory or a JNI static-field-handle detector.");
}
}
void ReviewJvmRuntime(HANDLE p,const std::string& command,ScanSummary& s,const std::atomic<bool>& cancel){
    if(!cancel.load()&&!command.empty())Agents(command,s,cancel);
    if(!cancel.load())jvm_review::Jni(p,s,cancel);
    if(!cancel.load())Objects(p,s,cancel);
    if(!cancel.load())ReviewJvmObserverHistory(p,s,cancel);
    if(!cancel.load())ReviewLiveJvmClasses(p,s,cancel);
    if(!cancel.load())jvm_review::Metadata(p,s,cancel);
}
__declspec(noinline) void ReviewSupportingHistory(ScanSummary& s,const std::atomic<bool>& cancel){
    if(cancel.load())return;
    std::set<std::string> paths;size_t enriched=0;
    for(auto& d:s.detections){if(cancel.load()||enriched>=16)break;if(!d.message.starts_with("BAM ")||d.sourceFile.empty()||!paths.insert(d.sourceFile).second)continue;d.evidence+=" Current-file metadata: "+FileIdentity(Wide(d.sourceFile),cancel)+". Current bytes do not establish the historical executable's contents.";++enriched;}
    Event query{EvtQuery(nullptr,L"Microsoft-Windows-Windows Defender/Operational",L"*[System[EventID=1116 and TimeCreated[timediff(@SystemTime)<=604800000]]]",EvtQueryChannelPath|EvtQueryReverseDirection)};
    if(!query.h){s.notes.push_back("Defender history unavailable (Windows error "+std::to_string(GetLastError())+"). Missing history is not a clean result.");return;}
    const wchar_t* fields[]={L"Event/System/EventRecordID",L"Event/System/TimeCreated/@SystemTime",L"Event/EventData/Data[@Name='Threat Name']",L"Event/EventData/Data[@Name='Path']"};
    Event context{EvtCreateRenderContext(4,fields,EvtRenderContextValues)};if(!context.h)return;
    auto end=std::chrono::steady_clock::now()+std::chrono::seconds(2);size_t seen=0,unreadable=0;
    std::vector<Detection> correlated;
    for(;seen<128&&!cancel.load()&&std::chrono::steady_clock::now()<end;++seen){EVT_HANDLE raw{};DWORD count{};if(!EvtNext(query.h,1,&raw,100,0,&count))break;Event event{raw};DWORD size{},props{};EvtRender(context.h,event.h,EvtRenderEventValues,0,nullptr,&size,&props);if(!size||size>128*1024){++unreadable;continue;}std::vector<ULONG_PTR> storage((size+7)/8);if(!EvtRender(context.h,event.h,EvtRenderEventValues,size,storage.data(),&size,&props)||props!=4){++unreadable;continue;}
        auto v=reinterpret_cast<EVT_VARIANT*>(storage.data());if(v[0].Type!=EvtVarTypeUInt64||v[1].Type!=EvtVarTypeFileTime||v[2].Type!=EvtVarTypeString||v[3].Type!=EvtVarTypeString||!v[2].StringVal||!v[3].StringVal){++unreadable;continue;}
        std::wstring resource(v[3].StringVal);std::string detail="Defender event 1116, record "+std::to_string(v[0].UInt64Val)+", UTC FILETIME "+std::to_string(v[1].FileTimeVal)+", reported threat "+Utf8(v[2].StringVal)+", resource "+Utf8(resource)+". Historical product observation; not proof of current Minecraft injection.";
        bool match=false;for(const auto& d:s.detections)if(!d.sourceFile.empty()&&HistoryPathMatches(resource,Wide(d.sourceFile))){match=true;break;}
        if(match&&correlated.size()<16){Detection d;d.message="Defender history matches a reviewed file path (review)";d.severity=Severity::Suspicious;d.hits=1;d.evidence=detail+" Exact path association only; historical/current file hashes are not known to match.";correlated.push_back(std::move(d));}
        else if(seen<16)RecordContextObservation(s,detail);
    }
    s.detections.insert(s.detections.end(),correlated.begin(),correlated.end());
    s.notes.push_back("Supporting history: "+std::to_string(enriched)+" BAM file identities reviewed; "+std::to_string(seen)+" Defender records, "+std::to_string(unreadable)+" unreadable. Seven-day/128-event/two-second bound; only 16 uncorrelated records displayed. Historical detections may be remediated or false positives.");
}
}
