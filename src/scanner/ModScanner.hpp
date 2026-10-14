#pragma once
#include "scanner/MemoryScanner.hpp"
#include <filesystem>
#include <vector>
#include <string>
#include <Windows.h>

namespace scanner {
struct RuntimeJarInventory;
std::vector<std::filesystem::path> DiscoverModPaths(const std::string& commandLine, HANDLE process = nullptr);
void ScanMods(const std::string& commandLine, ScanSummary& summary, const std::atomic<bool>& cancel, HANDLE process = nullptr, const RuntimeJarInventory* earlier = nullptr,const std::vector<std::filesystem::path>* launchArchives=nullptr);
}
