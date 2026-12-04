#pragma once
#include <cstdint>
#include <string>
#include <algorithm>

namespace scanner {
struct RemoteThreadEvidence {
    uint32_t selectedPid{}, targetPid{}, sourcePid{}, liveThreadPid{};
    uint64_t processCreated{}, eventTime{}, threadCreated{};
    std::string selectedImage, targetImage;
    bool executablePrivatePe{};
};
__declspec(noinline) inline bool CorrelatedRemoteThread(const RemoteThreadEvidence& e) {
    if (!e.selectedPid || e.selectedPid != e.targetPid || e.liveThreadPid != e.selectedPid ||
        !e.sourcePid || e.sourcePid == e.selectedPid || !e.processCreated ||
        e.eventTime < e.processCreated || e.threadCreated < e.processCreated ||
        !e.executablePrivatePe || e.selectedImage.empty() || e.targetImage.empty()) return false;
    const auto normalize=[](std::string s) {
        for(auto& c:s) { if(c>='A'&&c<='Z')c+=32; if(c=='/')c='\\'; }
        return s;
    };
    if(normalize(e.selectedImage)!=normalize(e.targetImage))return false;
    const auto difference=e.eventTime>e.threadCreated ? e.eventTime-e.threadCreated : e.threadCreated-e.eventTime;
    // FILETIME units; reject recycled thread IDs and stale process IDs.
    return difference <= 2ULL*10000000;
}
}
