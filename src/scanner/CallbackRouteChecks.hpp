#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
// x64 PE metadata inspections. Never invokes a callback or target function.
void ReviewImageCallbackRoutes(HANDLE process,uintptr_t base,size_t extent,const std::string& path,
    ScanSummary& summary,const std::atomic<bool>& cancel);
void ReviewCallbackRoutes(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel);
}
