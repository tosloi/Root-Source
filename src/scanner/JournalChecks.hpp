#pragma once

#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace scanner {

struct UsnJournalRecord {
    std::string volume;
    std::string fileName;
    std::string extension;
    uint32_t reason{0};
    uint64_t timestamp{0};
    std::string timestampStr;
    std::string parentPath; // Resolved from the journal parent file ID when available.
    bool isDeleted{false};
    bool isRenamed{false};
};

struct UsnJournalResult {
    bool available{false};
    bool journalActive{true};
    bool journalTampered{false};
    std::vector<UsnJournalRecord> records;
    std::vector<std::string> notes;
};

// Bounded, read-only journal history on supported local fixed drive letters.
UsnJournalResult ScanUsnJournal(const std::string& processStartTime, const std::atomic<bool>& cancel);

// Inspects process memory for unbacked executable PE/DLL images and in-memory injected JAR archives
void CheckMemoryInjections(HANDLE process, uint32_t pid, const std::vector<UsnJournalRecord>& journalRecords,
                           ScanSummary& summary, const std::atomic<bool>& cancel);

// Combined entry point for journal usage and memory injection checks
void CheckJournalAndInjections(HANDLE process, uint32_t pid, const std::string& processStartTime,
                               ScanSummary& summary, const std::atomic<bool>& cancel);

} // namespace scanner
