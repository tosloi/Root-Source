#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
struct JvmCodeCacheBounds {uintptr_t low{},high{},lowSlot{},highSlot{};bool valid{};std::string reason;};
JvmCodeCacheBounds ReadJvmCodeCacheBounds(HANDLE process,const std::atomic<bool>& cancel);
void ReviewNativeThreadEntries(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel);
bool OutsideDeclaredCodeCache(uintptr_t address,const JvmCodeCacheBounds& cache);
}
