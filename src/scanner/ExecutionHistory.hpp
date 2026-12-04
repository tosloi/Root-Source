#pragma once
#include <cstddef>
#include <string>
#include <vector>
namespace scanner {
// Windows keeps a record of programs that ran in Prefetch (written by the
// SysMain service) and in the Program Compatibility Assistant (PcaSvc).
// Reviewers use both to see what ran before a screenshare, so a PC where both
// are switched off or empty hides that history. Each signal alone is common:
// "gaming tweak" guides disable Prefetch and SysMain. Two or more together
// are what the check reports.
struct ExecutionHistoryState {
    bool prefetchSettingKnown{false};
    unsigned prefetchSetting{3};     // EnablePrefetcher: 0 off, 1 apps, 2 boot, 3 both
    bool prefetchFolderKnown{false}; // folder could be listed
    size_t prefetchRecords{0};
    bool sysMainKnown{false},sysMainRunning{false};
    bool pcaKnown{false},pcaRunning{false};
};
inline std::vector<std::string> ExecutionHistorySignals(const ExecutionHistoryState& state) {
    std::vector<std::string> signals;
    if(state.prefetchSettingKnown&&state.prefetchSetting==0)signals.push_back("Prefetch is switched off in the registry (EnablePrefetcher=0)");
    else if(state.prefetchFolderKnown&&state.prefetchRecords==0)signals.push_back("the Prefetch folder holds no execution records although Prefetch is enabled");
    if(state.sysMainKnown&&!state.sysMainRunning)signals.push_back("the SysMain service, which writes Prefetch, is not running");
    if(state.pcaKnown&&!state.pcaRunning)signals.push_back("the Program Compatibility Assistant service (PcaSvc), which records launched programs, is not running");
    return signals;
}
inline bool ExecutionHistoryLooksDisabled(const ExecutionHistoryState& state) {
    return ExecutionHistorySignals(state).size()>=2;
}
}
