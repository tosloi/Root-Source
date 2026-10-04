#pragma once
#include "scanner/MemoryScanner.hpp"
#include <filesystem>
#include <vector>
#include <string>
#include <Windows.h>

namespace scanner {
std::vector<std::filesystem::path> DiscoverModPaths(const std::string& commandLine, HANDLE process = nullptr);
void ScanMods(const std::string& commandLine, ScanSummary& summary, const std::atomic<bool>& cancel, HANDLE process = nullptr);
}
