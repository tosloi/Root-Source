#pragma once
#include <Windows.h>
#include "scanner/MemoryScanner.hpp"
#include <filesystem>
namespace scanner {
// Local observer files are untrusted diagnostic input, never a live-memory verdict.
bool ValidateRecordedHookCapture(const std::filesystem::path&,DWORD,uint64_t,const std::atomic<bool>&);
void ReviewCapturedHookHistoryAt(HANDLE,const std::filesystem::path&,ScanSummary&,const std::atomic<bool>&);
void ReviewCapturedHookHistory(HANDLE,ScanSummary&,const std::atomic<bool>&);
}
