#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>
namespace scanner::captured_hook {
using Reader=std::function<bool(uintptr_t,void*,size_t)>;
struct ExportIdentity { bool valid{}; uintptr_t directory{},name{},exportedData{}; };
// Validates an export directory around an independently observed DLL name.
ExportIdentity ValidateExportIdentity(const Reader&,uintptr_t allocation,size_t extent,uintptr_t name);
struct Hook { std::string module,symbol;uintptr_t entry{},relay{},callback{},allocation{};std::array<unsigned char,24> entryBytes{};std::array<unsigned char,192> relayBytes{}; };
struct Evidence { uintptr_t allocation{};size_t extent{};bool limited{},confirmed{};ExportIdentity identity;std::vector<Hook> hooks; };
struct HookSite { std::string module,symbol;uintptr_t entry{}; };
bool CompleteEvidence(const Evidence&);
// Low-level collector for explicit source sites; Inspect resolves real DLL exports for production.
Evidence InspectSites(HANDLE,const std::vector<HookSite>&,const std::atomic<bool>&);
Evidence Inspect(HANDLE process,const std::atomic<bool>& cancel);
}
