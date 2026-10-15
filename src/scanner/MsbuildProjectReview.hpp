#pragma once
#include <atomic>
#include <string>
#include <string_view>
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
struct MsbuildProjectEvidence {bool valid{},complete{true},inlineTask{},inputAutomation{},nativeInjection{},managedPayload{};size_t tasks{};std::string reason;};
MsbuildProjectEvidence InspectMsbuildProject(std::string_view bytes,const std::atomic<bool>& cancel);
void ReviewActiveMsbuildProject(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel);
}
