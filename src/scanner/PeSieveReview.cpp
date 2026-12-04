#include "scanner/PeSieveReview.hpp"
#include "protection/ProtectedString.hpp"
#include "scanner/NativeThreadEntries.hpp"
#include "scanners/scanner.h"
#include "scanners/code_scanner.h"
#include "scanners/iat_scanner.h"
#include "scanners/workingset_scanner.h"
#include "utils/artefacts_util.h"
#include <array>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>

extern pesieve::PatternMatcher g_Matcher;
namespace scanner {
namespace {
std::mutex engineMutex;
struct Observation {
    std::string category, details;
    uintptr_t base{};
    MEMORY_BASIC_INFORMATION region{};
    std::array<unsigned char,256> prefix{};
};
using Observations=std::map<std::pair<std::string,uintptr_t>,Observation>;
bool SameRegion(const MEMORY_BASIC_INFORMATION& a,const MEMORY_BASIC_INFORMATION& b) {
    return a.BaseAddress==b.BaseAddress && a.AllocationBase==b.AllocationBase &&
        a.RegionSize==b.RegionSize && a.State==b.State && a.Type==b.Type && a.Protect==b.Protect;
}
bool Sample(HANDLE process,Observation& o) {
    if(VirtualQueryEx(process,reinterpret_cast<void*>(o.base),&o.region,sizeof(o.region))!=sizeof(o.region)
        || o.region.State!=MEM_COMMIT || (o.region.Protect&(PAGE_GUARD|PAGE_NOACCESS)))return false;
    SIZE_T read{};
    return ReadProcessMemory(process,reinterpret_cast<void*>(o.base),o.prefix.data(),o.prefix.size(),&read)
        && read==o.prefix.size();
}
} // anonymous namespace
// Keep this decision helper visible to the private protection map, not the public DLL exports.
__declspec(noinline) Observations CollectNativeObservations(HANDLE process,pesieve::ProcessScanReport& report,const JvmCodeCacheBounds& cache) {
    Observations out;
    for(auto* item:report.moduleReports) {
        if(!item || item->status!=pesieve::SCAN_SUSPICIOUS)continue;
        Observation o; o.base=reinterpret_cast<uintptr_t>(item->module);
        if(auto* code=dynamic_cast<pesieve::CodeScanReport*>(item)) {
            o.category=code->countUnpackedSections()?ROOT_STRING("Unpacked native code (review)"):ROOT_STRING("Native code modifications (review)");
        } else if(dynamic_cast<pesieve::IATScanReport*>(item)) {
            o.category=ROOT_STRING("Native import hooks (review)");
        } else if(auto* page=dynamic_cast<pesieve::WorkingSetScanReport*>(item)) {
            if(!page->is_executable)continue;
            // Java JIT and legitimate native dispatch produce private executable memory.
            // Never turn a generic code heuristic inside the declared cache into a finding.
            if(!page->has_pe) {
                if(!cache.valid || !page->has_shellcode || !page->all_matched_count)continue;
                const auto end=o.base+item->moduleSize;
                if(end<o.base || (o.base<cache.high && end>cache.low))continue;
                o.category=ROOT_STRING("Executable memory patterns (review)");
            } else {
                o.category=ROOT_STRING("Unlisted executable image (review)");
            }
        } else continue; // Includes all header, mapping and replacement reports.
        if(!Sample(process,o))continue;
        std::stringstream text;
        item->toJSON(text,0,pesieve::JSON_DETAILS2);
        o.details=text.str();
        if(o.details.size()>128*1024)continue;
        auto key=std::make_pair(o.category,o.base);
        out.emplace(std::move(key),std::move(o));
        if(out.size()>=128)break;
    }
    return out;
}
void ReviewNativeMemory(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel) {
    auto unavailable=[&](const char* note) {
        summary.notes.emplace_back(note);
        summary.activity.push_back({"native_memory","unavailable",0});
    };
    if(cancel.load())return;
    FILETIME birth{},exit{},kernel{},user{};
    if(!process || !GetProcessTimes(process,&birth,&exit,&kernel,&user)
        || WaitForSingleObject(process,0)!=WAIT_TIMEOUT) {
        unavailable("Passive native review unavailable: target identity or liveness could not be verified.");return;
    }
    std::unique_lock<std::mutex> lock(engineMutex,std::defer_lock);
    if(!lock.try_lock()) {
        unavailable("Passive native review unavailable: engine already in use.");return;
    }
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
    auto keepGoing=[&] {return !cancel.load() && std::chrono::steady_clock::now()<deadline
        && WaitForSingleObject(process,0)==WAIT_TIMEOUT;};
    // Ignore the main executable by name as well as disabling header/mapping replacement
    // classification in this engine build. No new process-hollowing checks are enabled.
    std::array<char,32768> image{};DWORD imageSize=DWORD(image.size());
    if(!QueryFullProcessImageNameA(process,0,image.data(),&imageSize)) {
        unavailable("Passive native review unavailable: main image name could not be read.");return;
    }
    std::string ignored(image.data(),imageSize);
    const auto slash=ignored.find_last_of("\\/");if(slash!=std::string::npos)ignored.erase(0,slash+1);
    if(ignored.empty() || ignored.find(';')!=std::string::npos) {
        unavailable("Passive native review unavailable: unsupported main image name.");return;
    }
    auto cache=ReadJvmCodeCacheBounds(process,cancel);
    pesieve::t_params params{};
    params.pid=GetProcessId(process);params.quiet=true;params.out_filter=pesieve::OUT_NO_DIR;
    params.no_hooks=false;params.iat=pesieve::PE_IATS_CLEAN_SYS_FILTERED;
    params.data=pesieve::PE_DATA_NO_SCAN;params.dotnet_policy=pesieve::PE_DNET_SKIP_ALL;
    params.shellcode=cache.valid?pesieve::SHELLC_PATTERNS_AND_STATS:pesieve::SHELLC_NONE;
    params.modules_ignored={ULONG(ignored.size()+1),ignored.data()};
    // No thread suspension, reflection, symbol downloads, cache, obfuscation-only
    // heuristics, import reconstruction, dumps, reports or process creation.
    if(cache.valid)g_Matcher.initShellcodePatterns();
    try {
        pesieve::ProcessScanner engine(process,false,params);
        engine.rootContinue=keepGoing;
        auto scan=[&]() {return std::unique_ptr<pesieve::ProcessScanReport>(engine.scanRemote());};
        auto first=scan();
        if(!first || !keepGoing()) {unavailable("Passive native review interrupted or time budget reached.");return;}
        auto candidates=CollectNativeObservations(process,*first,cache);
        const auto firstSummary=first->generateSummary();
        bool limited=firstSummary.errors || firstSummary.skipped;
        if(!cache.valid)limited=true;
        size_t confirmed{};
        if(!candidates.empty()) {
            auto second=scan();
            if(!second || !keepGoing()) {unavailable("Passive native confirmation interrupted or time budget reached.");return;}
            auto repeated=CollectNativeObservations(process,*second,cache);
            const auto secondSummary=second->generateSummary();
            limited=limited || secondSummary.errors || secondSummary.skipped;
            for(const auto& [key,one]:candidates) {
                auto found=repeated.find(key);
                if(found==repeated.end() || one.details!=found->second.details
                    || !SameRegion(one.region,found->second.region) || one.prefix!=found->second.prefix) {limited=true;continue;}
                Detection d;d.message=one.category;d.severity=Severity::Suspicious;d.hits=1;
                d.baseAddress=one.base;d.address=one.base;
                d.evidence="PE-sieve passive observation repeated in two passes on the retained process handle. "
                    "Matching region metadata and sampled bytes are not an atomic snapshot or proof of injection. "
                    "Legitimate libraries, instrumentation, overlays and security software can cause these observations.";
                summary.detections.push_back(std::move(d));++confirmed;
            }
        }
        summary.activity.push_back({"native_memory",limited?"limited":"observed",firstSummary.scanned});
        summary.notes.emplace_back("Passive native review: "+std::to_string(confirmed)+
            " repeated observations. Hollowing checks, execution and dumping are excluded. "
            "Only executable memory is considered; changes between passes and unreadable regions limit coverage.");
    } catch(const std::exception&) {
        unavailable("Passive native review could not complete; this is a coverage limitation, not a cheat finding.");
    }
}
}
