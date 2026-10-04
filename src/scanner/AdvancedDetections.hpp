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
// - Generic Cheat Render / Generic Game Cheat Render / Generic UI A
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
// Validates whether an unbacked executable allocation belongs to genuine JVM CodeCache (HotSpot JIT)
bool IsJvmCodeCacheRegion(HANDLE process, PVOID allocBase);

// Decodes detour hooks and breakpoints in function prologues
bool AnalyzeFunctionPrologue(HANDLE process, uintptr_t funcAddr, uintptr_t& destAddr, std::string& hookType);

void RunAdvancedDetections(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel);

} // namespace scanner
