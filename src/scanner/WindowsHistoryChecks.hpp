#pragma once
#include "scanner/MemoryScanner.hpp"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
namespace scanner {
// Bounded Windows Prefetch decompression; no payload bytes are executed.
std::vector<unsigned char> DecodePrefetchForReview(std::vector<unsigned char> data);
// Read-only, bounded supplemental history. Missing data is a coverage gap.
void RunWindowsHistoryChecks(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel);
}
