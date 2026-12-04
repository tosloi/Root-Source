#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace scanner {

enum class Severity {
    Detect,
    Warning,
    Suspicious
};
#ifdef ROOT_TECHNICAL_REPORT
struct TechnicalMemoryMatch {
    uintptr_t address{};
    std::string pattern,bytesHex;
    size_t matchedBytes{};
};
#endif

struct Detection {
    std::string timestamp;
    std::string message;
    Severity severity{Severity::Detect};
    uintptr_t address{0};
    uintptr_t baseAddress{0};
    std::vector<uintptr_t> hitAddresses;
    std::size_t hits{0};
    std::string sourceFile;
    std::string evidence;
    std::string fileHash;
    std::string ruleId,ruleSource,ruleVersion;
    std::string signatureState,publisher,issuer,evidenceScope;
#ifdef ROOT_TECHNICAL_REPORT
    std::vector<TechnicalMemoryMatch> memoryMatches;
#endif
};

struct ScanOptions {
    std::string generatedBy;
};

struct AccountReference {
    std::string service; // minecraft or discord
    std::string name;
    std::string id;
    std::string source; // Explicit provenance, never an authentication claim.
};
struct ScanActivity {
    std::string code;
    std::string status; // observed, limited, unavailable, not_checked
    size_t count{};
};
struct ScanSummary {
    uint32_t pid{0};
    std::string processStartTime;
    std::string scanType;
    std::string generatedBy;
    std::vector<Detection> detections;
    std::size_t detectCount{0};
    std::size_t warningCount{0};
    std::size_t suspiciousCount{0};
    std::size_t bytesPlanned{0};
    std::size_t bytesRead{0};
    std::size_t bytesSkipped{0};
    std::size_t signatureCount{0};
    std::vector<std::string> notes;
    std::vector<AccountReference> accountReferences;
    std::vector<ScanActivity> activity;
#ifdef ROOT_TECHNICAL_REPORT
    std::vector<Detection> technicalObservations;
#endif
};

class MemoryScanner {
public:
    MemoryScanner();
    ~MemoryScanner();

    void Start(uint32_t pid, const ScanOptions& options, std::string processStartTime);
    void Cancel();
    bool IsRunning() const;
    float Progress() const;
    const char* Status() const;
    const ScanSummary& Summary() const;
    std::string LastError() const;

private:
    void Worker(uint32_t pid, ScanOptions options, std::string processStartTime);
    Detection& RegisterDetection(ScanSummary& summary, std::string key, Severity severity, uintptr_t address, uintptr_t baseAddress);
    static std::string NowTimestamp();
    static std::string ToLower(std::string value);
    static std::vector<std::string> CheckWindowsServices();

    std::atomic<bool> m_running{false};
    std::atomic<bool> m_cancel{false};
    std::atomic<float> m_progress{0.0f};
    std::atomic<size_t> m_examinedBytes{0};
    std::atomic<size_t> m_plannedBytes{0};
    enum class Stage { Opening, Preparing, Reading, Combining, Jvm, Mods, Modules, Journal, MemoryInjections, Advanced, System, Dll, Fileless, Services, Finished };
    std::atomic<Stage> m_stage{Stage::Opening};
    std::thread m_worker;
    ScanSummary m_summary;
    std::string m_lastError;
};

const std::vector<std::string>& NormalScanStrings();
const std::vector<std::string>& DeepScanStrings();

}
