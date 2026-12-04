#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
// Passive scan of the retained target handle. Does not reopen by PID or execute files.
void ReviewNativeMemory(HANDLE process, ScanSummary& summary, const std::atomic<bool>& cancel);
}
