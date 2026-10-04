#pragma once

#include "scanner/MemoryScanner.hpp"
#include "scanner/JournalChecks.hpp"
#include <Windows.h>
#include <atomic>
#include <string>
#include <vector>

namespace scanner {

// Advanced DLL injection and unloading forensic engine for javaw.exe:
// 1. Injected DLL Detections:
//    - Unlinked PEB module detection (Ghost modules hidden from InLoadOrderModuleList)
//    - Headerless / Wiped PE header manual map detection
//    - Module Stomping / Overwritten .text code section detection
//    - Active threads executing in unbacked private memory
//    - Ghost DLLs (modules loaded whose disk files were deleted)
//    - Modules loaded from untrusted/temporary paths
//
// 2. Unloaded DLL Detections:
//    - NT Loader unloaded module history trace (LdrpUnloadedModuleList / RtlGetUnloadEventTraceEx)
//    - Dangling function hook pointers pointing to unmapped / freed memory
//    - Residual unloaded DLL paths & export signatures in JVM heap
//    - Module snapshot discrepancies (loaded initially, unloaded finally)
//    - USN Journal correlation with unloaded DLLs
std::string DevicePathToDrivePath(const std::string& devPath);
std::string ResolveDllLocationFromMemory(HANDLE process, uintptr_t base);

void RunDllForensics(HANDLE process, uint32_t pid, const std::vector<UsnJournalRecord>& journalRecords,
                     ScanSummary& summary, const std::atomic<bool>& cancel);

} // namespace scanner
