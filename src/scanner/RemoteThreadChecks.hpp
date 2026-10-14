#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
void CheckRemoteThreadEvents(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel);
void CheckProcessAccessEvents(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel);
void CheckInjectionChainEvents(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel);
}
