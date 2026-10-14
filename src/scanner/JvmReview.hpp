#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
void ReviewJvmRuntime(HANDLE process,const std::string& commandLine,ScanSummary& summary,const std::atomic<bool>& cancel);
void ReviewSupportingHistory(ScanSummary& summary,const std::atomic<bool>& cancel);
}
