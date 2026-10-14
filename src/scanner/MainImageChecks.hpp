#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
void ReviewMainImageIdentity(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel);
// Exact native-path comparison only; incomplete data never counts as mismatch.
bool MainImagePathMismatch(std::wstring expected,std::wstring mapped,bool stable,bool imageBacked);
}
