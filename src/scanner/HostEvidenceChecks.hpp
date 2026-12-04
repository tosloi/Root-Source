#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
// Read-only Windows evidence that does not depend on the game process:
// Code Integrity blocks (3001/3004/3023/3032/3033/3034/3036/3064/3065/3076/
// 3077/3082/3112), optional Sysmon driver loads (event 6), running or
// recently named tools, and bounded cache-only domain review. Missing logs are
// recorded as coverage notes, never as clean results.
void CheckCodeIntegrityEvents(ScanSummary& summary, const std::atomic<bool>& cancel);
void CheckSysmonDriverLoads(ScanSummary& summary, const std::atomic<bool>& cancel);
void CheckDnsCacheIndicators(ScanSummary& summary, const std::atomic<bool>& cancel);
// Prefetch / SysMain / PcaSvc state: reports when two or more of the execution-history
// sources reviewers rely on are switched off, stopped or empty.
void CheckExecutionHistoryHealth(ScanSummary& summary, const std::atomic<bool>& cancel);
// Running processes and Prefetch records of autoclickers, injectors and client loaders.
void CheckToolProcesses(uint32_t gamePid, ScanSummary& summary, const std::atomic<bool>& cancel);
// Hashes listed module files against known native component identities.
void CheckKnownNativeModules(uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel);
}
