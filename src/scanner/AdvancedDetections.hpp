#pragma once

#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace scanner {

// Runs the comprehensive suite of advanced forensic and injection detections:
// - Generic Clicker (JNativeHook)
// - Suspicious Unloaded Module
// - Rendering-library text observations (context only)
// - Generic Detour Hooking & Subsystem Hooking (Network, Input, Memory, Thread, Render)
// - Game Hooking (IAT)
// - Generic Region Hooking (Trampolines/Relays)
// - Generic VA Injection (Near-module allocation)
// - Generic ManualMap Injection
// - Generic Cheat Injection / Generic Cheat A / Generic Cheat C
// - Game Process Injection (Thread in unbacked memory)
// - Generic Modifications
// - Generic JVM/JVMTI Injection
// - Generic Internal SelfDestruct [Type C]
// - Jnic Obfuscator Functions
// - Generic Shellcode Injection
// - Generic Cheat T (RUIN invasive bytecode)
// - Generic VP Cheat (Suspicious RWX permission changes)
// - Anomalous Class Detected
// Heuristic for probable JVM CodeCache; does not establish JVM ownership and
// must not suppress independent PE/container evidence.
bool IsJvmCodeCacheRegion(HANDLE process, PVOID allocBase);

// Decodes detour hooks and breakpoints in function prologues
bool AnalyzeFunctionPrologue(HANDLE process, uintptr_t funcAddr, uintptr_t& destAddr, std::string& hookType, bool* unavailable = nullptr);

// Bounded in-session attach-name observations tied to process creation identity.
void StartAttachWatcher();
void StopAttachWatcher();
// Artifact presence only; never attests an accepted attach or agent load.
bool HasAttachArtifactForPid(uint32_t pid);
void RecordAttachEvent(uint32_t pid, const std::string& source, const std::string& detail);
std::vector<std::string> GetAttachHistoryForPid(uint32_t pid);

__declspec(noinline) void RunAdvancedDetections(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel);

} // namespace scanner
