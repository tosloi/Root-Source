#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
#include <functional>
#include <map>
namespace scanner {
struct ModuleSnapshot { bool available{}; std::map<std::wstring,std::string> files; };
ModuleSnapshot SnapshotModules(uint32_t pid);
void CheckModuleChanges(uint32_t pid,const ModuleSnapshot& before,ScanSummary& summary,const std::function<std::string(HANDLE)>& commandLine);
}
