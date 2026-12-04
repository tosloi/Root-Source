#include "scanner/ProcessTrustChecks.hpp"
#include "scanner/MainImageChecks.hpp"
#include "scanner/ImagePrivateCode.hpp"
#include <TlHelp32.h>
#include <psapi.h>
#include <filesystem>
#include <map>
#include <chrono>
#include <algorithm>
namespace scanner { namespace trust_review {
struct Handle{HANDLE h{};~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}};
uint64_t Birth(HANDLE p){FILETIME c{},e{},k{},u{};return GetProcessTimes(p,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:0;}
std::wstring Path(HANDLE p){std::wstring out(32768,0);DWORD n=DWORD(out.size());if(!QueryFullProcessImageNameW(p,0,out.data(),&n))return {};out.resize(n);return out;}
std::wstring Lower(std::wstring p){for(auto& c:p){if(c>=L'A'&&c<=L'Z')c+=32;if(c==L'/')c=L'\\';}return p;}
std::string Utf8(const std::wstring& p){int n=WideCharToMultiByte(CP_UTF8,0,p.data(),int(p.size()),nullptr,0,nullptr,nullptr);std::string out(n,0);if(n)WideCharToMultiByte(CP_UTF8,0,p.data(),int(p.size()),out.data(),n,nullptr,nullptr);return out;}
bool Stamp(const std::wstring& path,WIN32_FILE_ATTRIBUTE_DATA& out){return path.size()>3&&path[1]==L':'&&GetDriveTypeW(path.substr(0,3).c_str())==DRIVE_FIXED&&GetFileAttributesExW(path.c_str(),GetFileExInfoStandard,&out)&&!(out.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&!out.nFileSizeHigh&&out.nFileSizeLow<=64*1024*1024;}
bool Same(const WIN32_FILE_ATTRIBUTE_DATA& a,const WIN32_FILE_ATTRIBUTE_DATA& b){return a.nFileSizeLow==b.nFileSizeLow&&a.nFileSizeHigh==b.nFileSizeHigh&&CompareFileTime(&a.ftLastWriteTime,&b.ftLastWriteTime)==0;}
struct Session {
    std::chrono::steady_clock::time_point end=std::chrono::steady_clock::now()+std::chrono::seconds(7);
    size_t files{},modules{},gaps{},processes{},codeReviews{};bool limited{};
    struct Cached{WIN32_FILE_ATTRIBUTE_DATA stamp;FileSignatureState state;};std::map<std::wstring,Cached> cache;
    bool Active(const std::atomic<bool>& c){if(c.load()||std::chrono::steady_clock::now()>=end){limited=true;return false;}return true;}
    FileSignatureState Trust(const std::wstring& path,const std::atomic<bool>& cancel){
        WIN32_FILE_ATTRIBUTE_DATA before{},after{};if(!Active(cancel)||!Stamp(path,before)){++gaps;return FileSignatureState::Unavailable;}
        auto key=Lower(path);if(auto found=cache.find(key);found!=cache.end()&&Same(before,found->second.stamp))return found->second.state;
        if(files>=192){limited=true;++gaps;return FileSignatureState::Unavailable;}++files;
        auto state=ReviewExecutableSignature(path);if(!Stamp(path,after)||!Same(before,after)){++gaps;return FileSignatureState::Unavailable;}
        cache[key]={after,state};return state;
    }
};
bool MappedPathMatches(HANDLE p,uintptr_t base,const std::wstring& path){
    if(path.size()<3||path[1]!=L':')return false;std::vector<wchar_t> device(32768),mapped(32768);
    if(!QueryDosDeviceW(path.substr(0,2).c_str(),device.data(),32768)||!GetMappedFileNameW(p,reinterpret_cast<void*>(base),mapped.data(),32768))return false;
    return Lower(std::wstring(device.data())+path.substr(2))==Lower(mapped.data());
}
MainImageFileRelation ModuleBackingRelation(HANDLE process,uintptr_t base,const std::wstring& loader,std::wstring& backing){
    std::vector<wchar_t> mapped(32768);const auto count=GetMappedFileNameW(process,reinterpret_cast<void*>(base),mapped.data(),static_cast<DWORD>(mapped.size()));
    if(!count||count>=mapped.size())return MainImageFileRelation::Unavailable;backing.assign(mapped.data(),count);
    return CompareMainImageFiles(loader,backing);
}
bool SameLoaderPath(DWORD pid,uintptr_t base,const std::wstring& expected){
    Handle snapshot{CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,pid)};if(snapshot.h==INVALID_HANDLE_VALUE)return false;
    MODULEENTRY32W entry{};entry.dwSize=sizeof(entry);size_t count=0;
    if(Module32FirstW(snapshot.h,&entry))do{if(reinterpret_cast<uintptr_t>(entry.modBaseAddr)==base)return _wcsicmp(entry.szExePath,expected.c_str())==0;}while(++count<128&&Module32NextW(snapshot.h,&entry));
    return false;
}
std::wstring BackingDosPath(const std::wstring& native){
    std::vector<wchar_t> mapped(32768);for(wchar_t drive=L'A';drive<=L'Z';++drive){std::wstring prefix{drive,L':'};
        if(QueryDosDeviceW(prefix.c_str(),mapped.data(),static_cast<DWORD>(mapped.size()))){const std::wstring device=mapped.data();
            if(native.size()>device.size()&&native[device.size()]==L'\\'&&_wcsnicmp(native.c_str(),device.c_str(),device.size())==0)return prefix+native.substr(device.size());}}
    return native;
}
__declspec(noinline) bool ReviewShadowModuleSelection(const MODULEENTRY32W& e,const std::wstring& systemPrefix,const std::vector<wchar_t>& system){const std::wstring p=e.szExePath;return !Lower(p).starts_with(systemPrefix)&&Lower(p).ends_with(L".dll")&&GetFileAttributesW((std::filesystem::path(system.data())/std::filesystem::path(p).filename()).c_str())!=INVALID_FILE_ATTRIBUTES;}
__declspec(noinline) void Review(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel,Session& session){
    if(!session.Active(cancel))return;const auto born=Birth(process);const auto pid=GetProcessId(process);const auto path=Path(process);
    if(!born||path.empty()||WaitForSingleObject(process,0)!=WAIT_TIMEOUT){++session.gaps;return;}
    BOOL wow{};if(!IsWow64Process(process,&wow)||wow){++session.gaps;return;}++session.processes;
    const auto host=session.Trust(path,cancel);
    // Inspect the live mapping even when the on-disk host is genuinely signed.
    ScanSummary image;image.pid=pid;ReviewMainImageIdentity(process,image,cancel,host==FileSignatureState::Signed);
    auto stable=[&](){return Birth(process)==born&&Path(process)==path&&WaitForSingleObject(process,0)==WAIT_TIMEOUT;};
    if(!stable()){++session.gaps;return;}
    for(auto& d:image.detections){
        if(d.message=="Main executable entry point redirects outside image (review)")d.message=host==FileSignatureState::Signed?"Signed host entry point redirects outside image (review)":"Process entry point redirects outside image (review)";
        else d.message=host==FileSignatureState::Signed?"Signed host main-image replacement (review)":"Process main-image replacement (review)";
        d.evidence="Observed process PID "+std::to_string(pid)+", current image file "+Utf8(path)+". "+
            (host==FileSignatureState::Signed?"Its current disk executable has a verified signature; this does not attest its memory. ":"Current-file signature is not used as an exemption. ")+d.evidence+
            " This system-wide observation does not establish access to Minecraft PID "+std::to_string(summary.pid)+".";summary.detections.push_back(std::move(d));}
    if(image.notes.empty())++session.gaps;
    for(const auto& note:image.notes)if(note.find("unavailable")!=note.npos||note.find("unsupported")!=note.npos){++session.gaps;break;}
    if(host!=FileSignatureState::Signed||!session.Active(cancel))return;
    std::vector<wchar_t> system(32768);if(!GetSystemDirectoryW(system.data(),32768)){++session.gaps;return;}
    const auto systemPrefix=Lower(std::wstring(system.data())+L"\\");
    using Protected=BOOL(WINAPI*)(HANDLE,LPCWSTR);
    HMODULE sfc=LoadLibraryExW(L"sfc.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
    struct Library{HMODULE h;~Library(){if(h)FreeLibrary(h);}}library{sfc};
    const auto protectedFile=sfc?reinterpret_cast<Protected>(GetProcAddress(sfc,"SfcIsFileProtected")):nullptr;
    Handle snapshot{CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,pid)};if(snapshot.h==INVALID_HANDLE_VALUE){++session.gaps;return;}
    MODULEENTRY32W entry{};entry.dwSize=sizeof(entry);std::vector<MODULEENTRY32W> entries;
    if(Module32FirstW(snapshot.h,&entry))do{if(entries.size()>=128){session.limited=true;break;}entries.push_back(entry);}while(Module32NextW(snapshot.h,&entry));else ++session.gaps;
    auto shadowCandidate=[&](const MODULEENTRY32W& e){return ReviewShadowModuleSelection(e,systemPrefix,system);};
    std::map<uintptr_t,unsigned> priority;for(const auto& m:entries){
        const auto base=reinterpret_cast<uintptr_t>(m.modBaseAddr);std::wstring backing;
        const bool differentBacking=!MappedPathMatches(process,base,m.szExePath)&&ModuleBackingRelation(process,base,m.szExePath,backing)==MainImageFileRelation::Different;
        priority[base]=differentBacking?4:PrivateExecutableImagePages(process,base)>=2?3:shadowCandidate(m)?2:0;
    }
    std::stable_sort(entries.begin(),entries.end(),[&](const auto& a,const auto& b){return priority.at(reinterpret_cast<uintptr_t>(a.modBaseAddr))>priority.at(reinterpret_cast<uintptr_t>(b.modBaseAddr));});
    const auto startedFiles=session.files,startedCodeReviews=session.codeReviews;
    for(const auto& entry:entries){
        if(!session.Active(cancel)||session.files-startedFiles>=8){session.limited=true;break;}
        const std::wstring module=entry.szExePath;if(!Lower(module).ends_with(L".dll"))continue;++session.modules;
        const auto base=reinterpret_cast<uintptr_t>(entry.modBaseAddr);MEMORY_BASIC_INFORMATION first{},last{};
        if(VirtualQueryEx(process,entry.modBaseAddr,&first,sizeof(first))!=sizeof(first)||first.State!=MEM_COMMIT||first.Type!=MEM_IMAGE){++session.gaps;continue;}
        if(!MappedPathMatches(process,base,module)){
            std::wstring backing;const auto relation=ModuleBackingRelation(process,base,module,backing);
            if(relation==MainImageFileRelation::Different){
                std::wstring repeated;
                if(stable()&&SameLoaderPath(pid,base,module)&&ModuleBackingRelation(process,base,module,repeated)==MainImageFileRelation::Different&&Lower(backing)==Lower(repeated)&&
                   VirtualQueryEx(process,entry.modBaseAddr,&last,sizeof(last))==sizeof(last)&&first.AllocationBase==last.AllocationBase&&first.BaseAddress==last.BaseAddress&&first.State==last.State&&first.Type==last.Type&&first.RegionSize==last.RegionSize){
                    Detection d;d.message="Loaded DLL backing file differs from loader path (review)";d.severity=Severity::Suspicious;d.hits=1;d.address=d.baseAddress=base;d.sourceFile=Utf8(BackingDosPath(backing));
                    d.evidence="Observed signed host "+Utf8(path)+", PID "+std::to_string(pid)+", creation FILETIME "+std::to_string(born)+
                        ". Its loader inventory names '"+Utf8(module)+"', while the same stable image-backed module maps '"+Utf8(backing)+
                        "'. Both paths resolve to distinct volume/file IDs on repeated comparison; process lifetime, loader path and kernel mapping were reread. Alternate spellings and hard links to the same file do not trigger this rule. "
                        "The claimed file's signature cannot attest the differently mapped DLL. Legitimate custom loaders or rename/lifetime behavior may require review. This does not prove DLL search-order abuse, a writer, executed cheating or access to selected Java PID "+std::to_string(summary.pid)+".";
                    summary.detections.push_back(std::move(d));
                }else ++session.gaps;
                continue;
            }
            if(relation!=MainImageFileRelation::Same){++session.gaps;continue;}
        }
        const bool outside=!Lower(module).starts_with(systemPrefix);const auto peer=std::filesystem::path(system.data())/std::filesystem::path(module).filename();
        const bool protectedPath=protectedFile&&protectedFile(nullptr,module.c_str());
        // Avoid checking signatures of arbitrary unsigned plugins. Require a
        // protected path or an actual same-name System32 file first.
        const bool codeCandidate=priority.at(base)==3&&session.codeReviews-startedCodeReviews<2&&session.codeReviews<24;
        if(codeCandidate){
            const auto trust=session.Trust(module,cancel);
            if(trust==FileSignatureState::Signed&&stable()){
                ++session.codeReviews;ScanSummary code;
                ReviewImageCodeAt(process,base,module,code,cancel,true);
                if(stable())for(auto& d:code.detections){
                    d.evidence="Observed independently signed host "+Utf8(path)+", PID "+std::to_string(pid)+", creation FILETIME "+std::to_string(born)+
                        ". The current DLL file also has a verified independent signature. "+d.evidence+
                        " Private image pages only selected this candidate; normal relocations were normalized before comparison. This does not prove an injector, execution or Minecraft access.";
                    summary.detections.push_back(std::move(d));
                }
            }
        }
        if(!protectedPath&&(!outside||GetFileAttributesW(peer.c_str())==INVALID_FILE_ATTRIBUTES))continue;
        const auto trust=session.Trust(module,cancel);
        if(trust!=FileSignatureState::Unsigned&&trust!=FileSignatureState::Invalid)continue;
        const bool signedPeer=outside&&session.Trust(peer.wstring(),cancel)==FileSignatureState::Signed;
        const bool unchanged=stable()&&VirtualQueryEx(process,entry.modBaseAddr,&last,sizeof(last))==sizeof(last)&&
            first.AllocationBase==last.AllocationBase&&first.Type==last.Type&&first.State==last.State&&first.RegionSize==last.RegionSize&&MappedPathMatches(process,base,module);
        if(!SideloadTrustAnomaly(host,trust,true,unchanged,protectedPath,outside,signedPeer))continue;
        Detection d;d.message=protectedPath?"Protected DLL signature mismatch in signed host (review)":"System DLL shadowed in signed host (review)";d.severity=Severity::Suspicious;d.hits=1;d.address=d.baseAddress=base;d.sourceFile=Utf8(module);
        d.evidence="Observed signed host "+Utf8(path)+", PID "+std::to_string(pid)+", creation FILETIME "+std::to_string(born)+". Its loaded image-backed DLL has "+
            (trust==FileSignatureState::Invalid?"an invalid":"no verified")+" independent embedded/catalog signature. "+
            (protectedPath?"Windows reports this exact file path protected. ":"A separately verified signed System32 file has the same basename: "+Utf8(peer.wstring())+". ")+
            "Current file size/time, process lifetime and mapped native path were rechecked. The host signature does not cover this DLL. Legitimate application-local replacements or instrumentation require review; no cheat, loader invocation, DLL search order or Minecraft access is proved.";
        summary.detections.push_back(std::move(d));
    }
}
}
using namespace trust_review;
void ReviewProcessTrust(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel){Session s;Review(process,summary,cancel,s);summary.notes.push_back("Process trust review: "+std::to_string(s.modules)+" loaded DLLs, "+std::to_string(s.files)+" independent file-signature checks, "+std::to_string(s.gaps)+" unavailable observations"+(s.limited?"; limit reached":"")+". Current file signatures do not attest mapped bytes; unsigned plugins alone are not findings.");}
__declspec(noinline) void ReviewRunningProcessTrust(ScanSummary& summary,const std::atomic<bool>& cancel){
    Session s;Handle snapshot{CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0)};PROCESSENTRY32W e{};e.dwSize=sizeof(e);
    struct Candidate{DWORD pid;uint64_t born;std::wstring path;unsigned rank;};std::vector<Candidate> candidates;
    std::vector<wchar_t> windows(32768),system(32768);GetWindowsDirectoryW(windows.data(),32768);GetSystemDirectoryW(system.data(),32768);const auto windowsPrefix=Lower(std::wstring(windows.data())+L"\\");
    const auto discoveryEnd=std::chrono::steady_clock::now()+std::chrono::seconds(2);size_t probes=0;
    if(snapshot.h!=INVALID_HANDLE_VALUE&&Process32FirstW(snapshot.h,&e))do{
        if(!s.Active(cancel)||std::chrono::steady_clock::now()>=discoveryEnd||candidates.size()>=512){s.limited=true;break;}if(!e.th32ProcessID||e.th32ProcessID==GetCurrentProcessId())continue;
        Handle p{OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE,FALSE,e.th32ProcessID)};if(!p.h){++s.gaps;continue;}auto path=Path(p.h);auto born=Birth(p.h);if(path.empty()||!born){++s.gaps;continue;}
        unsigned rank=!Lower(path).starts_with(windowsPrefix)?1:0;
        candidates.push_back({e.th32ProcessID,born,std::move(path),rank});
    }while(Process32NextW(snapshot.h,&e));else ++s.gaps;
    // Do not spend all probes on the first snapshot entries. A freshly started
    // signed payload host would otherwise be permanently starved on busy PCs.
    // Alternate recent and old identities, retaining coverage for long-lived
    // signed hosts as well. This is discovery priority, never a verdict.
    std::stable_sort(candidates.begin(),candidates.end(),[](const auto& a,const auto& b){return a.born>b.born;});
    for(size_t position=0;position<candidates.size()&&position<128;++position){
        if(!s.Active(cancel)||std::chrono::steady_clock::now()>=discoveryEnd){s.limited=true;break;}
        const size_t index=position%2?candidates.size()-1-position/2:position/2;auto& candidate=candidates[index];++probes;
        Handle p{OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE,FALSE,candidate.pid)};
        if(!p.h||Birth(p.h)!=candidate.born||Path(p.h)!=candidate.path){++s.gaps;continue;}
        ScanSummary hint;ReviewMainImageIdentity(p.h,hint,cancel);if(!hint.detections.empty())candidate.rank=3;
        Handle modules{CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,candidate.pid)};MODULEENTRY32W m{};m.dwSize=sizeof(m);size_t n=0;
        if(candidate.rank<3&&modules.h!=INVALID_HANDLE_VALUE&&Module32FirstW(modules.h,&m))do{const std::wstring dll=m.szExePath;
            const auto moduleBase=reinterpret_cast<uintptr_t>(m.modBaseAddr);
            if(!MappedPathMatches(p.h,moduleBase,dll)){std::wstring backing;if(ModuleBackingRelation(p.h,moduleBase,dll,backing)==MainImageFileRelation::Different){candidate.rank=6;break;}}
            if(ImageEntryOutsideExecutableAllocation(p.h,reinterpret_cast<uintptr_t>(m.modBaseAddr))){candidate.rank=5;break;}
            if(PrivateExecutableImagePages(p.h,reinterpret_cast<uintptr_t>(m.modBaseAddr))>=2){candidate.rank=4;break;}
            if(!Lower(dll).starts_with(windowsPrefix)&&Lower(dll).ends_with(L".dll")&&GetFileAttributesW((std::filesystem::path(system.data())/std::filesystem::path(dll).filename()).c_str())!=INVALID_FILE_ATTRIBUTES){candidate.rank=2;break;}
        }while(++n<128&&Module32NextW(modules.h,&m));
    }
    std::stable_sort(candidates.begin(),candidates.end(),[](const auto& a,const auto& b){return a.rank>b.rank;});
    for(const auto& c:candidates){if(!s.Active(cancel)||s.processes>=64){s.limited=true;break;}Handle p{OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE,FALSE,c.pid)};
        if(!p.h||Birth(p.h)!=c.born||Path(p.h)!=c.path){++s.gaps;continue;}Review(p.h,summary,cancel,s);}
    summary.notes.push_back("Running DLL sideload/main-image review: "+std::to_string(candidates.size())+" process identities discovered, "+std::to_string(probes)+" priority probes, "+std::to_string(s.processes)+" x64 processes reviewed, "+std::to_string(s.modules)+" loaded DLLs, "+std::to_string(s.files)+" independent signatures, "+std::to_string(s.gaps)+" unavailable observations"+(s.limited?"; limit/cancellation reached":"")+". Bounds: seven seconds total, two-second discovery, 512 identities/128 alternating newest-oldest priority probes, 64 reviewed processes, 128 modules per process, eight new module signatures per process, 192 signature checks, 64 MiB per signature file. Observed loader/backing identity conflicts, entry redirections, private image-code candidates and application-local system-basename collisions receive priority; priority is not a finding. Signed-host main code is compared using supported relocation normalization and bounded repeated samples. Signed-DLL code comparison is limited to two candidates per process and 24 total; private executable image pages only prioritize repeated relocation-normalized comparisons. No executable-name or signed-host exemption. Protected/inaccessible/WOW64/exited processes, unavailable signatures, unlisted modules, large/writable/unsupported or unsampled code and activity between snapshots remain gaps. These system-wide findings do not establish a link to Minecraft.");
}
}
