#pragma once
#include "scanner/MemoryScanner.hpp"
#include "scanner/ExecutionReview.hpp"
#include <span>
#include <functional>
namespace scanner {
struct DriverHashRule {
    const char* sha256;
    const char* id;
    const char* name;
    const char* kind;
    const char* source;
};
enum class DriverScope { Loaded, Installed };
struct DriverRecord {
    std::wstring path;
    std::wstring service;
    uintptr_t base{};
    DriverScope scope{DriverScope::Installed};
};
struct DriverEnumerationState {
    bool success{};
    size_t requiredBytes{};
    size_t capacity{};
    size_t nonNull{};
};
std::string DriverEnumerationProblem(const DriverEnumerationState& state);
std::wstring NormalizeDriverPath(const std::wstring& raw);
std::span<const DriverHashRule> BundledDriverRules();
// File collector shared by production and the inert fixture tests. Caller must
// supply the scope observed by a real provider, or label injected test metadata.
bool ReviewDriverFile(const DriverRecord& record,ScanSummary& summary,const std::atomic<bool>& cancel,
    std::span<const DriverHashRule> rules,const std::string& version,
    const std::function<bool()>& stillPresent = {});
void ReviewSystemDrivers(ScanSummary& summary,const std::atomic<bool>& cancel);
}
