#pragma once

#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
#include <atomic>
#include <string>
#include <vector>

namespace scanner {

// Runs full-spectrum screenshare bypass, EFI, hardware, driver, network, and execution forensic detections:
// - Generic Cheat Loader
// - Keyauth Connection / eAuth Connection
// - Generic Packed File
// - Process Injection / System Hooking
// - UI Application Executed and Deleted
// - Generic External Injection
// - ADS Execution
// - DMA Fuser active / Untrusted Fuser vendor / Fuser Detection
// - Fileless Execution
// - Generic Streamproof Application
// - Suspicious GUI DLL
// - Driver-name catalog context (hash/version and abuse not established)
// - Execution Discrepancy
// - Generic Cheat GUI / Generic GUI Renderer
// - Generic Bypass Method (Trace prevention)
// - Bypass Method (VirtualDisk)
// - Bypass Method (Importcode)
// - Bypass Method (Python ImportCode)
// - Bypass Method (Volume)
// - VeraCrypt Bypass Method
// - OSFMount Bypass Method
// - Bypass Method (Fake Signature)
// - Bypass Method (Drive Formatting)
// - Bypass Method (Service Restarted)
// - Bypass Method (Prefetch Deletion)
// - Bypass Method (Data Usage Clear)
// - Bypass Method (Data change) / Bypass Method (Time Change)
// - Bypass Method (Service manipulation)
// - Journal deletion
// - Regedit Deletion
// - Board Detection
// - Fake GUI Usage
// - Generic Screenshot Residue
// - Manual Mapped Kernel Driver
// - Boot Integrity TYPE V Suite (Hardware, Configuration, Sequence, Tampering, Address, Chain Discrepancies)
struct EmbeddedPayload {
    std::string type; // "Embedded DLL (PE image)", "Embedded JAR archive", "Embedded Java Class (.class)"
    std::string location; // "PE Section [.rsrc]", "PE Overlay", etc.
    size_t fileOffset{0};
    size_t size{0};
    std::string detail;
};

struct EmbeddedScanResult {
    bool found{false};
    std::vector<EmbeddedPayload> payloads;
};

// Scans an on-disk executable's .rsrc section, data sections, and overlay data for embedded PE images (MZ/PE) and JAR archives (PK\x03\x04)
EmbeddedScanResult ScanExecutableForEmbeddedPayloads(const std::wstring& exePath);

void RunSystemForensics(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel);

} // namespace scanner
