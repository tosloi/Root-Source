#pragma once
#include "scanner/MemoryScanner.hpp"
#include "scanner/ExecutionReview.hpp"
#include <Windows.h>
namespace scanner {
// A signed host never transfers trust to its loaded libraries. Unsigned
// plugins alone are not sufficient: require a verified OS basename collision
// or an OS-protected file whose own trust verification fails.
inline bool SideloadTrustAnomaly(FileSignatureState host,FileSignatureState module,
    bool imageBacked,bool stable,bool protectedFile,bool outsideSystem,bool signedSystemPeer){
    if(host!=FileSignatureState::Signed||!imageBacked||!stable||
       (module!=FileSignatureState::Unsigned&&module!=FileSignatureState::Invalid))return false;
    return protectedFile||(outsideSystem&&signedSystemPeer);
}
void ReviewProcessTrust(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel);
void ReviewRunningProcessTrust(ScanSummary& summary,const std::atomic<bool>& cancel);
}
