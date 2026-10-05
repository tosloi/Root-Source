#include "scanner/JournalChecks.hpp"
#include "scanner/ContextObservations.hpp"
#include "scanner/DllForensics.hpp"
#include "scanner/AdvancedDetections.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winioctl.h>
#include <TlHelp32.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <unordered_set>

namespace scanner {
namespace {

std::string Utf8FromWChar(const wchar_t* wstr, size_t length) {
    if (!wstr || length == 0) return {};
    int count = WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(length), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return {};
    std::string out(count, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(length), out.data(), count, nullptr, nullptr);
    return out;
}

std::string ToLowerStr(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string FormatTimestamp(uint64_t fileTimeRaw) {
    FILETIME ft;
    ft.dwLowDateTime = static_cast<DWORD>(fileTimeRaw & 0xFFFFFFFF);
    ft.dwHighDateTime = static_cast<DWORD>(fileTimeRaw >> 32);

    SYSTEMTIME stUtc, stLocal;
    if (!FileTimeToSystemTime(&ft, &stUtc)) return "Unknown";
    SystemTimeToTzSpecificLocalTime(nullptr, &stUtc, &stLocal);

    std::ostringstream oss;
    oss << std::setfill('0')
        << std::setw(4) << stLocal.wYear << "-"
        << std::setw(2) << stLocal.wMonth << "-"
        << std::setw(2) << stLocal.wDay << " "
        << std::setw(2) << stLocal.wHour << ":"
        << std::setw(2) << stLocal.wMinute << ":"
        << std::setw(2) << stLocal.wSecond;
    return oss.str();
}

std::string HexStr(uintptr_t val) {
    std::ostringstream oss;
    oss << "0x" << std::hex << val;
    return oss.str();
}

} // namespace

UsnJournalResult ScanUsnJournal(const std::string& processStartTime, const std::atomic<bool>& cancel) {
    (void)processStartTime;
    UsnJournalResult result;

    const wchar_t* volumePath = L"\\\\.\\C:";
    HANDLE hVol = CreateFileW(volumePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    if (hVol == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            result.notes.push_back("NTFS USN Change Journal inspection requires administrator privileges; journal check incomplete.");
        } else {
            result.notes.push_back("Unable to open volume C: for USN Journal inspection (error " + std::to_string(err) + ").");
        }
        return result;
    }

    USN_JOURNAL_DATA_V0 journalData{};
    DWORD bytesReturned = 0;
    BOOL queryOk = DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, nullptr, 0,
                                   &journalData, sizeof(journalData), &bytesReturned, nullptr);

    if (!queryOk) {
        DWORD err = GetLastError();
        CloseHandle(hVol);
        if (err == ERROR_JOURNAL_NOT_ACTIVE || err == ERROR_JOURNAL_DELETE_IN_PROGRESS) {
            result.journalTampered = true;
            result.journalActive = false;
            result.notes.push_back("USN Change Journal is inactive or being deleted (anti-forensic tampering indicator).");
        } else {
            result.notes.push_back("Querying USN Change Journal failed (error " + std::to_string(err) + ").");
        }
        return result;
    }

    result.available = true;

    if (journalData.LowestValidUsn == 0 && journalData.NextUsn < 2 * 1024 * 1024) {
        result.journalTampered = true;
        result.notes.push_back("USN Change Journal has a near-zero size; journal may have been recently reset (fsutil usn deletejournal).");
    }

    READ_USN_JOURNAL_DATA_V0 readData{};
    const USN lookback = 40 * 1024 * 1024;
    readData.StartUsn = (journalData.NextUsn > lookback) ? (journalData.NextUsn - lookback) : journalData.LowestValidUsn;
    readData.ReasonMask = USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE |
                          USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME |
                          USN_REASON_DATA_OVERWRITE | USN_REASON_CLOSE;
    readData.ReturnOnlyOnClose = 0;
    readData.Timeout = 0;
    readData.BytesToWaitFor = 0;
    readData.UsnJournalID = journalData.UsnJournalID;

    std::vector<BYTE> buffer(64 * 1024);
    size_t recordsExamined = 0;
    size_t targetRecordsFound = 0;

    while (!cancel.load() && targetRecordsFound < 500) {
        DWORD bytesRead = 0;
        BOOL readOk = DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, &readData, sizeof(readData),
                                      buffer.data(), static_cast<DWORD>(buffer.size()), &bytesRead, nullptr);

        if (!readOk || bytesRead <= sizeof(USN)) {
            break;
        }

        USN nextUsn = *reinterpret_cast<USN*>(buffer.data());
        readData.StartUsn = nextUsn;

        BYTE* ptr = buffer.data() + sizeof(USN);
        BYTE* end = buffer.data() + bytesRead;

        while (ptr < end && !cancel.load() && targetRecordsFound < 500) {
            if (static_cast<size_t>(end - ptr) < sizeof(USN_RECORD_COMMON_HEADER)) break;
            auto* commonHeader = reinterpret_cast<USN_RECORD_COMMON_HEADER*>(ptr);
            const DWORD recordLength = commonHeader->RecordLength;
            if (recordLength < sizeof(USN_RECORD_COMMON_HEADER) ||
                recordLength > static_cast<DWORD>(end - ptr)) break;

            if (commonHeader->MajorVersion == 2) {
                if (recordLength < sizeof(USN_RECORD_V2)) {
                    ptr += recordLength;
                    continue;
                }
                auto* record = reinterpret_cast<USN_RECORD_V2*>(ptr);
                recordsExamined++;

                const size_t nameOffset = record->FileNameOffset;
                const size_t nameLength = record->FileNameLength;
                if (nameLength > 0 && nameLength % sizeof(wchar_t) == 0 &&
                    nameOffset >= sizeof(USN_RECORD_COMMON_HEADER) &&
                    nameOffset <= recordLength && nameLength <= recordLength - nameOffset) {
                    const wchar_t* wName = reinterpret_cast<const wchar_t*>(
                        reinterpret_cast<const BYTE*>(record) + nameOffset);
                    size_t wLen = nameLength / sizeof(wchar_t);

                    std::string rawName = Utf8FromWChar(wName, wLen);
                    std::string lowerName = ToLowerStr(rawName);

                    bool isDll = lowerName.ends_with(".dll");
                    bool isJar = lowerName.ends_with(".jar");
                    bool isPng = lowerName.ends_with(".png");
                    bool isExe = lowerName.ends_with(".exe");
                    bool isXml = lowerName.ends_with(".xml");
                    bool isAttachPid = lowerName.starts_with(".attach_pid");
                    bool isStagerNamed = lowerName.find("elypvp") != std::string::npos ||
                                         lowerName.find("wazovski") != std::string::npos ||
                                         lowerName.find("bypass") != std::string::npos ||
                                         lowerName.find("gen_jar") != std::string::npos ||
                                         lowerName.find("make_dll") != std::string::npos ||
                                         lowerName.find("notifyicongenerated") != std::string::npos ||
                                         lowerName.find("client.proxy") != std::string::npos;

                    if (isDll || isJar || isPng || isExe || isAttachPid || (isXml && isStagerNamed)) {
                        bool isDeleted = (record->Reason & USN_REASON_FILE_DELETE) != 0;
                        bool isRenamed = (record->Reason & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME)) != 0;
                        bool isCreated = (record->Reason & USN_REASON_FILE_CREATE) != 0;

                        if (isDeleted || isRenamed || (isAttachPid && isCreated)) {
                            UsnJournalRecord rec;
                            rec.fileName = rawName;
                            if (isDll) rec.extension = ".dll";
                            else if (isJar) rec.extension = ".jar";
                            else if (isPng) rec.extension = ".png";
                            else if (isExe) rec.extension = ".exe";
                            else if (isXml) rec.extension = ".xml";
                            else if (isAttachPid) rec.extension = ".attach_pid";
                            rec.reason = record->Reason;
                            rec.timestamp = static_cast<uint64_t>(record->TimeStamp.QuadPart);
                            rec.timestampStr = FormatTimestamp(rec.timestamp);
                            rec.isDeleted = isDeleted;
                            rec.isRenamed = isRenamed;

                            result.records.push_back(std::move(rec));
                            targetRecordsFound++;
                        }
                    }
                }
            }

            ptr += commonHeader->RecordLength;
        }

        if (nextUsn >= journalData.NextUsn) break;
    }

    CloseHandle(hVol);
    result.notes.push_back("USN Change Journal inspection: evaluated " + std::to_string(recordsExamined) +
                          " records; identified " + std::to_string(result.records.size()) +
                          " deleted/renamed payload and stager events in recent journal logs.");
    return result;
}

void CheckMemoryInjections(HANDLE process, uint32_t pid, const std::vector<UsnJournalRecord>& journalRecords,
                           ScanSummary& summary, const std::atomic<bool>& cancel) {
    if (!process) return;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    uintptr_t addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t maxAddr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    std::unordered_set<uintptr_t> reportedUnbackedPes;
    std::unordered_set<std::string> detectedInjectedJars;
    std::unordered_set<uintptr_t> checkedAllocBases;
    size_t ordinaryClasses = 0;

    // 1. Scan memory for unbacked executable PE images (Manual Mapping / Reflective DLL injection)
    while (addr < maxAddr && !cancel.load()) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) {
            break;
        }

        const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t allocBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        const size_t regionSize = mbi.RegionSize;

        // Advance before processing so every skip path makes forward progress.
        // In particular, skipping a normal JVM code cache must not revisit it.
        const uintptr_t next = base + regionSize;
        if (next <= addr || next < base) break;
        addr = next;

        bool isCommitted = (mbi.State == MEM_COMMIT);
        bool isExecutable = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
        bool isNotGuard = (mbi.Protect & PAGE_GUARD) == 0;
        bool isUnbacked = (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED);

        // Check AllocationBase for PE headers in unbacked allocations (catches manual mappers where header page is PAGE_READONLY/PAGE_READWRITE)
        // Must verify that the allocation actually contains executable sections; data-mapped files (PAGE_READONLY / MEM_MAPPED) are benign file mappings.
        if (isCommitted && isUnbacked && isNotGuard && allocBase != 0 && checkedAllocBases.insert(allocBase).second) {
            bool allocHasExecutablePages = false;
            {
                MEMORY_BASIC_INFORMATION subMbi{};
                uintptr_t probeAddr = allocBase;
                while (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(probeAddr), &subMbi, sizeof(subMbi)) == sizeof(subMbi) &&
                       reinterpret_cast<uintptr_t>(subMbi.AllocationBase) == allocBase) {
                    if (subMbi.State == MEM_COMMIT &&
                        (subMbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0) {
                        allocHasExecutablePages = true;
                        break;
                    }
                    probeAddr += subMbi.RegionSize;
                    if (probeAddr < allocBase || probeAddr - allocBase > 64 * 1024 * 1024) break;
                }
            }

            if (allocHasExecutablePages) {
                std::vector<BYTE> allocHdr(4096, 0);
                SIZE_T brAlloc = 0;
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(allocBase), allocHdr.data(), allocHdr.size(), &brAlloc) && brAlloc >= 512) {
                    auto* dosAlloc = reinterpret_cast<PIMAGE_DOS_HEADER>(allocHdr.data());
                    if (dosAlloc->e_magic == IMAGE_DOS_SIGNATURE &&
                        dosAlloc->e_lfanew > 0 &&
                        static_cast<size_t>(dosAlloc->e_lfanew) + sizeof(IMAGE_NT_HEADERS) <= brAlloc) {
                        auto* ntAlloc = reinterpret_cast<PIMAGE_NT_HEADERS>(allocHdr.data() + dosAlloc->e_lfanew);
                        if (ntAlloc->Signature == IMAGE_NT_SIGNATURE) {
                            if (reportedUnbackedPes.insert(allocBase).second) {
                                Detection d;
                                d.message = "Injected DLL: Unbacked executable PE image in memory (Manual Map / Reflective Injection)";
                                d.severity = Severity::Detect;
                                d.address = allocBase;
                                d.baseAddress = allocBase;
                                d.sourceFile = ResolveDllLocationFromMemory(process, allocBase);
                                d.hits = 1;
                                d.evidence = "Unbacked memory at " + HexStr(allocBase) +
                                             " (Type: " + (mbi.Type == MEM_PRIVATE ? "MEM_PRIVATE" : "MEM_MAPPED") +
                                             ", Protect: " + HexStr(mbi.Protect) +
                                             ") contains a valid PE header (MZ/PE). Legitimate modules are MEM_IMAGE backed by on-disk files. Location: " + d.sourceFile;
                                summary.detections.push_back(std::move(d));
                            }
                        }
                    }
                }
            }
        }

        if (isCommitted && isExecutable && isNotGuard && isUnbacked && regionSize >= 4096) {
            // This is a heuristic, not verified JVM ownership. Suppress only
            // weak JIT-like patterns; retain PE and container evidence checks
            // for every committed region in the allocation.
            const bool probableCodeCache = scanner::IsJvmCodeCacheRegion(process, mbi.AllocationBase);

            // Read up to 64KB across initial sections to cover relocated .text / .rdata / .pdata
            std::vector<BYTE> regionBuf(std::min<size_t>(regionSize, 65536), 0);
            SIZE_T bytesRead = 0;
            if (ReadProcessMemory(process, mbi.BaseAddress, regionBuf.data(), regionBuf.size(), &bytesRead) && bytesRead >= 512) {
                bool peDetected = false;
                auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(regionBuf.data());
                if (dos->e_magic == IMAGE_DOS_SIGNATURE &&
                    dos->e_lfanew > 0 &&
                    static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) <= bytesRead) {
                    
                    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(regionBuf.data() + dos->e_lfanew);
                    if (nt->Signature == IMAGE_NT_SIGNATURE) {
                        peDetected = true;
                        if (reportedUnbackedPes.insert(base).second) {
                            Detection d;
                            d.message = "Injected DLL: Unbacked executable PE image in memory (Manual Map / Reflective Injection)";
                            d.severity = Severity::Detect;
                            d.address = base;
                            d.baseAddress = base;
                            d.sourceFile = ResolveDllLocationFromMemory(process, base);
                            d.hits = 1;
                            d.evidence = "Executable memory at " + HexStr(base) +
                                         " (Type: " + (mbi.Type == MEM_PRIVATE ? "MEM_PRIVATE" : "MEM_MAPPED") +
                                         ", Protect: " + HexStr(mbi.Protect) +
                                         ") contains a valid PE header (MZ/PE). Legitimate modules are MEM_IMAGE backed by on-disk files. Location: " + d.sourceFile;
                            summary.detections.push_back(std::move(d));
                        }
                    }
                }

                // Evasion Defense: Header-Stripped Manual-Mapped DLL (MZ/PE wiped or not mapped, but PE section table intact)
                // Scans page-aligned offsets and initial buffer up to 32KB to catch relocated section tables
                if (!peDetected && bytesRead >= 1024) {
                    auto isValidSec = [](const IMAGE_SECTION_HEADER& s) {
                        const BYTE* n = s.Name;
                        if (n[0] != '.' && n[0] != 't' && n[0] != 'r' && n[0] != 'd' && n[0] != 'p') return false;
                        for (int k = 0; k < 8 && n[k] != 0; ++k) {
                            if (!isalnum(n[k]) && n[k] != '.') return false;
                        }
                        if (s.VirtualAddress < 0x1000 || s.VirtualAddress > 0x10000000) return false;
                        if (s.Misc.VirtualSize == 0 || s.Misc.VirtualSize > 0x10000000) return false;
                        if ((s.Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_CNT_CODE | IMAGE_SCN_CNT_INITIALIZED_DATA)) == 0) return false;
                        return true;
                    };

                    for (size_t pageOff = 0; !peDetected && pageOff + sizeof(IMAGE_SECTION_HEADER) * 2 <= bytesRead && pageOff <= 32768; pageOff += 0x1000) {
                        for (size_t off = pageOff; !peDetected && off + sizeof(IMAGE_SECTION_HEADER) * 2 <= bytesRead && off <= pageOff + 1024; off += 4) {
                            auto* s1 = reinterpret_cast<PIMAGE_SECTION_HEADER>(&regionBuf[off]);
                            auto* s2 = reinterpret_cast<PIMAGE_SECTION_HEADER>(&regionBuf[off + sizeof(IMAGE_SECTION_HEADER)]);

                            if (isValidSec(*s1) && isValidSec(*s2) && s2->VirtualAddress > s1->VirtualAddress) {
                                std::string s1Name(reinterpret_cast<char*>(s1->Name), strnlen(reinterpret_cast<char*>(s1->Name), 8));
                                std::string s2Name(reinterpret_cast<char*>(s2->Name), strnlen(reinterpret_cast<char*>(s2->Name), 8));

                                if (reportedUnbackedPes.insert(base).second) {
                                    Detection d;
                                    d.message = "Injected DLL: Header-Stripped Manual-Mapped PE (Wiped PE Headers)";
                                    d.severity = Severity::Detect;
                                    d.address = base;
                                    d.baseAddress = base;
                                    d.sourceFile = "In-Memory Module @ " + HexStr(base) + " (Wiped Headers)";
                                    d.hits = 1;
                                    d.evidence = "Executable memory at " + HexStr(base) +
                                                 " (Type: " + (mbi.Type == MEM_PRIVATE ? "MEM_PRIVATE" : "MEM_MAPPED") +
                                                 ", Protect: " + HexStr(mbi.Protect) +
                                                 ") has zeroed/wiped DOS/NT headers, but contains an intact PE section header table (" +
                                                 s1Name + ", " + s2Name + ") at offset " + HexStr(off) +
                                                 ". Injector converted DLL into raw bytes and wiped MZ/PE headers to evade signature checks.";
                                    summary.detections.push_back(std::move(d));
                                }
                                peDetected = true;
                                break;
                            }
                        }
                    }
                }

                // Check for x64 exception unwind table (.pdata / RUNTIME_FUNCTION array) across first 32KB
                if (!peDetected && !probableCodeCache && bytesRead >= 120) {
                    for (size_t pageOff = 0; !peDetected && pageOff + 12 * 5 <= bytesRead && pageOff <= 32768; pageOff += 0x1000) {
                        for (size_t off = pageOff; !peDetected && off + 12 * 5 <= bytesRead && off <= pageOff + 2048; off += 4) {
                            bool validTable = true;
                            DWORD lastEnd = 0;
                            for (int k = 0; k < 5; ++k) {
                                DWORD begin = *reinterpret_cast<const DWORD*>(&regionBuf[off + k * 12]);
                                DWORD end = *reinterpret_cast<const DWORD*>(&regionBuf[off + k * 12 + 4]);
                                DWORD unwind = *reinterpret_cast<const DWORD*>(&regionBuf[off + k * 12 + 8]);
                                if (begin < 0x1000 || begin >= end || end > regionSize || begin < lastEnd || unwind > regionSize) {
                                    validTable = false;
                                    break;
                                }
                                lastEnd = end;
                            }
                            if (validTable) {
                                if (reportedUnbackedPes.insert(base).second) {
                                    Detection d;
                                    d.message = "Injected DLL: Native PE Unwind Metadata in Unbacked Memory (.pdata table)";
                                    d.severity = Severity::Detect;
                                    d.address = base + off;
                                    d.baseAddress = base;
                                    d.sourceFile = "In-Memory Code @ " + HexStr(base);
                                    d.hits = 1;
                                    d.evidence = "Unbacked executable memory at " + HexStr(base) +
                                                 " contains valid x64 exception unwind tables (.pdata / RUNTIME_FUNCTION array at offset " +
                                                 HexStr(off) + "). Native compiled code loaded directly into process memory without backing DLL file.";
                                    summary.detections.push_back(std::move(d));
                                }
                                peDetected = true;
                                break;
                            }
                        }
                    }
                }

                // Native compiled machine code heuristic: Detect headerless, table-stripped code (.text section)
                if (!peDetected && !probableCodeCache && bytesRead >= 128) {
                    size_t prologueCount = 0;
                    for (size_t p = 0; p + 4 <= bytesRead; ++p) {
                        if (regionBuf[p] == 0x48 && regionBuf[p + 1] == 0x89 && regionBuf[p + 2] == 0x5C && regionBuf[p + 3] == 0x24) {
                            prologueCount++; p += 3;
                        } else if (regionBuf[p] == 0x48 && regionBuf[p + 1] == 0x83 && regionBuf[p + 2] == 0xEC) {
                            prologueCount++; p += 2;
                        } else if (regionBuf[p] == 0x48 && regionBuf[p + 1] == 0x81 && regionBuf[p + 2] == 0xEC) {
                            prologueCount++; p += 2;
                        } else if (regionBuf[p] == 0x55 && regionBuf[p + 1] == 0x48 && regionBuf[p + 2] == 0x89 && regionBuf[p + 3] == 0xE5) {
                            prologueCount++; p += 3;
                        } else if (p + 5 <= bytesRead && regionBuf[p] == 0x40 && regionBuf[p + 1] == 0x53 && regionBuf[p + 2] == 0x48 && regionBuf[p + 3] == 0x83 && regionBuf[p + 4] == 0xEC) {
                            prologueCount++; p += 4;
                        }
                    }

                    if (prologueCount >= 5) {
                        RecordContextObservation(summary, "Executable memory at " + HexStr(base) +
                            " contains " + std::to_string(prologueCount) +
                            " common x64 function-entry byte patterns. JIT compilers, native callbacks and runtime stubs can generate these patterns; no PE image or DLL origin was established");
                    }
                }
            }
        }

        // 1b. Scan memory for disguised polyglot PNG payloads & fileless DLLs (\x89PNG\r\n\x1a\n + embedded PE, post-IEND overlay, or executable permissions)
        if (isCommitted && isNotGuard && (isExecutable || isUnbacked) && regionSize >= 512) {
            std::vector<BYTE> polyBuf(std::min<size_t>(regionSize, 65536), 0);
            SIZE_T polyRead = 0;
            if (ReadProcessMemory(process, mbi.BaseAddress, polyBuf.data(), polyBuf.size(), &polyRead) && polyRead >= 16) {
                // Find PNG signature within the first 4KB of the buffer
                size_t pngOff = std::string::npos;
                for (size_t k = 0; k + 8 <= std::min<size_t>(polyRead, 4096); ++k) {
                    if (polyBuf[k] == 0x89 && polyBuf[k + 1] == 'P' && polyBuf[k + 2] == 'N' && polyBuf[k + 3] == 'G' &&
                        polyBuf[k + 4] == 0x0D && polyBuf[k + 5] == 0x0A && polyBuf[k + 6] == 0x1A && polyBuf[k + 7] == 0x0A) {
                        pngOff = k;
                        break;
                    }
                }

                if (pngOff != std::string::npos) {
                    bool hasEmbeddedPe = false;
                    uintptr_t peOffsetInBuf = 0;
                    for (size_t i = pngOff + 8; i + sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS) <= polyRead; ++i) {
                        if (polyBuf[i] == 'M' && polyBuf[i + 1] == 'Z') {
                            auto* dosEmb = reinterpret_cast<PIMAGE_DOS_HEADER>(&polyBuf[i]);
                            if (dosEmb->e_lfanew > 0 && i + dosEmb->e_lfanew + sizeof(IMAGE_NT_HEADERS) <= polyRead) {
                                auto* ntEmb = reinterpret_cast<PIMAGE_NT_HEADERS>(&polyBuf[i + dosEmb->e_lfanew]);
                                if (ntEmb->Signature == IMAGE_NT_SIGNATURE) {
                                    hasEmbeddedPe = true;
                                    peOffsetInBuf = i;
                                    break;
                                }
                            }
                        }
                    }

                    // Check for PNG IEND chunk (00 00 00 00 49 45 4E 44 AE 42 60 82)
                    bool hasIend = false;
                    bool hasPostIendOverlay = false;
                    size_t overlaySize = 0;
                    for (size_t i = pngOff + 8; i + 8 <= polyRead; ++i) {
                        if (polyBuf[i] == 'I' && polyBuf[i + 1] == 'E' && polyBuf[i + 2] == 'N' && polyBuf[i + 3] == 'D') {
                            hasIend = true;
                            // IEND chunk is 4 bytes 'IEND' + 4 bytes CRC = 8 bytes
                            size_t nominalEnd = i + 8;
                            if (nominalEnd < polyRead) {
                                overlaySize = polyRead - nominalEnd;
                                size_t nonZeroCount = 0;
                                for (size_t z = nominalEnd; z < polyRead; ++z) {
                                    if (polyBuf[z] != 0) nonZeroCount++;
                                    if (nonZeroCount >= 32) break;
                                }
                                if (nonZeroCount >= 32) {
                                    // Scan post-IEND overlay for embedded PE (MZ/PE headers)
                                    for (size_t ov = nominalEnd; ov + sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS) <= polyRead; ++ov) {
                                        if (polyBuf[ov] == 'M' && polyBuf[ov + 1] == 'Z') {
                                            auto* dosOv = reinterpret_cast<PIMAGE_DOS_HEADER>(&polyBuf[ov]);
                                            if (dosOv->e_lfanew > 0 && ov + dosOv->e_lfanew + sizeof(IMAGE_NT_HEADERS) <= polyRead) {
                                                auto* ntOv = reinterpret_cast<PIMAGE_NT_HEADERS>(&polyBuf[ov + dosOv->e_lfanew]);
                                                if (ntOv->Signature == IMAGE_NT_SIGNATURE) {
                                                    hasEmbeddedPe = true;
                                                    peOffsetInBuf = ov;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    hasPostIendOverlay = true;
                                }
                            }
                            break;
                        }
                    }

                    // Check for cheat tokens inside the PNG buffer
                    static const char* const kPngCheatTokens[] = {
                        "vape", "slinky", "driplite", "drip", "kura", "aimassist",
                        "velocity", "reach", "autoclicker", "ReflectiveLoader",
                        "VirtualAllocEx", "LoadLibraryA", "javaw.exe"
                    };
                    std::string pngBufStr(reinterpret_cast<char*>(polyBuf.data()), polyRead);
                    std::string pngBufLower = ToLowerStr(pngBufStr);
                    bool hasCheatTokens = false;
                    std::string matchedToken;
                    for (const auto* tok : kPngCheatTokens) {
                        if (pngBufLower.find(tok) != std::string::npos) {
                            hasCheatTokens = true;
                            matchedToken = tok;
                            break;
                        }
                    }

                    // A PNG is only a fileless/steganographic DLL injection if:
                    // 1) The buffer contains an embedded PE (MZ/PE headers in the image or post-IEND overlay)
                    // 2) The memory region has executable permissions (PAGE_EXECUTE_...)
                    // 3) The buffer contains recognized cheat signatures
                    // Non-executable memory with benign sequential assets (e.g. CEF .pak files, asset packs) must never be flagged.
                    bool isFilelessInjection = hasEmbeddedPe || isExecutable || hasCheatTokens;

                    if (isFilelessInjection) {
                        std::string resolvedLoc = ResolveDllLocationFromMemory(process, base + pngOff);
                        std::string lowerLoc = ToLowerStr(resolvedLoc);
                        bool isBenignContainer = (lowerLoc.ends_with(".pak") || lowerLoc.ends_with(".assets") || lowerLoc.ends_with(".jar") || lowerLoc.ends_with(".zip"));

                        if (!isBenignContainer || hasEmbeddedPe || isExecutable || hasCheatTokens) {
                            if (reportedUnbackedPes.insert(base).second) {
                                Detection d;
                                if (hasEmbeddedPe) {
                                    d.message = isExecutable ?
                                        "Disguised DLL Injection: Executable memory payload disguised with PNG image header (.png)" :
                                        "Fileless DLL Injection: In-memory .png image buffer contains embedded executable PE (MZ/PE polyglot payload)";
                                } else if (hasPostIendOverlay && isExecutable) {
                                    d.message = "Fileless DLL Injection: In-memory .png image contains hidden payload overlay appended after IEND chunk (Steganographic DLL)";
                                } else if (hasCheatTokens) {
                                    d.message = "Fileless DLL Injection: In-memory .png image contains cheat payload tokens ('" + matchedToken + "')";
                                } else {
                                    d.message = "Disguised DLL Injection: Executable memory allocation with PNG image magic (.png)";
                                }
                                d.severity = Severity::Detect;
                                d.address = base + pngOff;
                                d.baseAddress = base;
                                d.sourceFile = resolvedLoc;
                                d.hits = 1;

                                std::string ev = (isExecutable ? "Executable memory at " : "Unbacked committed memory at ") +
                                                 HexStr(base) + " (Protect: " + HexStr(mbi.Protect) +
                                                 ") contains PNG image signature (\\x89PNG)";
                                if (hasEmbeddedPe) {
                                    ev += " and an embedded PE executable image (MZ/PE at offset +" + HexStr(peOffsetInBuf) + ").";
                                } else if (hasPostIendOverlay && isExecutable) {
                                    ev += " with " + std::to_string(overlaySize) + " bytes of hidden payload data appended after terminal IEND chunk (steganographic overlay).";
                                } else if (hasCheatTokens) {
                                    ev += " referencing cheat token: '" + matchedToken + "'.";
                                } else {
                                    ev += ". Image assets are never executable; memory contains disguised executable payload.";
                                }
                                d.evidence = ev;
                                summary.detections.push_back(std::move(d));
                            }
                        }
                    }
                }
            }
        }

        // 1c. Inspect memory-mapped files (.png, .jpg, .tmp, .dat, .bin) for executable permissions or concealed PE headers
        if (isCommitted && (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE)) {
            char mappedPath[MAX_PATH] = {0};
            if (GetMappedFileNameA(process, mbi.BaseAddress, mappedPath, sizeof(mappedPath)) > 0) {
                std::string lowerMap = ToLowerStr(mappedPath);
                bool isDisguisedMapped = (lowerMap.ends_with(".png") || lowerMap.ends_with(".jpg") ||
                    lowerMap.ends_with(".jpeg") || lowerMap.ends_with(".bmp") || lowerMap.ends_with(".gif") ||
                    lowerMap.ends_with(".tmp") || lowerMap.ends_with(".dat") || lowerMap.ends_with(".bin") ||
                    lowerMap.ends_with(".log") || lowerMap.ends_with(".txt") || lowerMap.ends_with(".bak"));

                if (isDisguisedMapped) {
                    if (isExecutable) {
                        if (reportedUnbackedPes.insert(base).second) {
                            Detection d;
                            d.message = "Disguised DLL Injection: Memory-mapped .png image with executable permissions";
                            d.severity = Severity::Detect;
                            d.address = base;
                            d.baseAddress = base;
                            d.sourceFile = DevicePathToDrivePath(mappedPath);
                            d.hits = 1;
                            d.evidence = "Disguised file '" + d.sourceFile + "' mapped at " + HexStr(base) +
                                         " with executable protection (" + HexStr(mbi.Protect) +
                                         "). Non-executable assets must not have executable memory permissions.";
                            summary.detections.push_back(std::move(d));
                        }
                    } else {
                        BYTE peHeader[4096] = {0};
                        SIZE_T peRead = 0;
                        if (ReadProcessMemory(process, mbi.BaseAddress, peHeader, sizeof(peHeader), &peRead) && peRead >= sizeof(IMAGE_DOS_HEADER)) {
                            bool foundPe = false;
                            for (size_t off = 0; off + sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS) <= peRead; ++off) {
                                auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(peHeader + off);
                                if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                                    off + static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) <= peRead) {
                                    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(peHeader + off + dos->e_lfanew);
                                    if (nt->Signature == IMAGE_NT_SIGNATURE) {
                                        foundPe = true;
                                        if (reportedUnbackedPes.insert(base).second) {
                                            Detection d;
                                            d.message = "Disguised DLL Injection: Memory-mapped .png image containing executable PE headers";
                                            d.severity = Severity::Detect;
                                            d.address = base + off;
                                            d.baseAddress = base;
                                            d.sourceFile = DevicePathToDrivePath(mappedPath);
                                            d.hits = 1;
                                            d.evidence = "Disguised file '" + d.sourceFile + "' mapped at " + HexStr(base) +
                                                         " contains valid PE executable headers (MZ/PE at offset " + HexStr(off) +
                                                         "). The file on disk is an executable DLL disguised with a non-executable extension.";
                                            summary.detections.push_back(std::move(d));
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Scan MEM_PRIVATE committed memory for in-memory injected JAR archives (PK\x03\x04) and bare .class files (0xCAFEBABE)
        if (isCommitted && mbi.Type == MEM_PRIVATE && isNotGuard && regionSize >= 1024 && regionSize <= 32 * 1024 * 1024) {
            bool isExecutable = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
            bool isJvmCodeCache = scanner::IsJvmCodeCacheRegion(process, mbi.AllocationBase);
            bool isJvmHeap = false;
            if (!isExecutable && mbi.AllocationBase) {
                SIZE_T totalAlloc = 0;
                uintptr_t curP = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
                MEMORY_BASIC_INFORMATION qmbi{};
                while (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(curP), &qmbi, sizeof(qmbi)) == sizeof(qmbi)) {
                    if (qmbi.AllocationBase != mbi.AllocationBase) break;
                    totalAlloc += qmbi.RegionSize;
                    curP += qmbi.RegionSize;
                    if (totalAlloc >= 64 * 1024 * 1024) break;
                }
                // HotSpot JVM Java heap on x64 is a non-executable contiguous reservation >= 64MB (default >= 1GB)
                if (totalAlloc >= 64 * 1024 * 1024) {
                    isJvmHeap = true;
                }
            }

            // Whitelist benign standard Minecraft/Fabric/Java/library classes
            static const char* const kBenignClassPrefixes[] = {
                "net/minecraft/", "com/mojang/", "org/lwjgl/", "net/fabricmc/",
                "org/spongepowered/", "com/google/", "it/unimi/", "org/objectweb/",
                "java/", "javax/", "sun/", "com/sun/", "jdk/", "org/apache/",
                "org/slf4j/", "ch/qos/logback/", "com/github/", "io/netty/",
                "org/joml/", "com/google/gson/", "net/java/games/", "oshi/",
                "me/jellysquid/", "net/coderbot/", "ca/spottedleaf/", "com/misterpemodder/"
            };

            static const char* const kCheatJarPatterns[] = {
                "whoami", "arctic", "reachadjust", "modzik",
                "pub/vape", "vape/", "vapeclient", "pub.vape",
                "driplite", "drip/", "dripclient", "com/drip",
                "skidfuscator", "aimassist", "triggerbot", "autoclicker",
                "killaura", "modules/velocity", "velocitymodule", "cancelvelocity",
                "zerovelocity", "grimvelocity", "velocityspoof", "bhop", "fastplacemodule"
            };

            const size_t scanLimit = std::min<size_t>(regionSize, 64 * 1024);
            std::vector<BYTE> chunk(scanLimit);
            SIZE_T bytesRead = 0;
            if (ReadProcessMemory(process, mbi.BaseAddress, chunk.data(), chunk.size(), &bytesRead) && bytesRead >= 30) {
                for (size_t i = 0; i + 30 < bytesRead; ++i) {
                    // 2a. In-Memory JAR archive check (PK\x03\x04)
                    if (chunk[i] == 0x50 && chunk[i + 1] == 0x4B && chunk[i + 2] == 0x03 && chunk[i + 3] == 0x04) {
                        uint16_t nameLen = *reinterpret_cast<uint16_t*>(&chunk[i + 26]);
                        if (nameLen > 0 && nameLen < 256 && i + 30 + nameLen <= bytesRead) {
                            std::string entryName(reinterpret_cast<char*>(&chunk[i + 30]), nameLen);
                            std::string lowerEntry = ToLowerStr(entryName);

                            bool isManifest = (lowerEntry == "meta-inf/manifest.mf");
                            bool isClass = lowerEntry.ends_with(".class");

                            bool isBenign = false;
                            for (const auto* pfx : kBenignClassPrefixes) {
                                if (lowerEntry.starts_with(pfx)) { isBenign = true; break; }
                            }
                            if (isBenign) continue;

                            bool hasCheatIndicator = false;
                            for (const auto* pat : kCheatJarPatterns) {
                                if (lowerEntry.find(pat) != std::string::npos) {
                                    hasCheatIndicator = true; break;
                                }
                            }

                            if ((!isJvmHeap && (isManifest || isClass)) || hasCheatIndicator) {
                                std::string key = entryName + "@" + HexStr(base + i);
                                if (detectedInjectedJars.insert(key).second) {
                                    Detection d;
                                    d.message = "Injected JAR: In-memory JAR archive detected in private memory";
                                    d.severity = Severity::Detect;
                                    d.address = base + i;
                                    d.baseAddress = base;
                                    d.sourceFile = "In-Memory JAR @ " + HexStr(base + i) + " (" + entryName + ")";
                                    d.hits = 1;
                                    d.evidence = "In-memory ZIP/JAR archive header (PK\\x03\\x04) detected in private committed memory at " +
                                                 HexStr(base + i) + " containing entry: " + entryName +
                                                 " (unbacked injected archive).";
                                    summary.detections.push_back(std::move(d));
                                    break;
                                }
                            }
                        }
                    }

                    // 2b. Bare in-memory .class file check (0xCAFEBABE) loaded via defineClass() without a JAR container
                    if (i + 10 <= bytesRead &&
                        chunk[i] == 0xCA && chunk[i + 1] == 0xFE && chunk[i + 2] == 0xBA && chunk[i + 3] == 0xBE) {
                        uint16_t minorVer = (static_cast<uint16_t>(chunk[i + 4]) << 8) | chunk[i + 5];
                        uint16_t majorVer = (static_cast<uint16_t>(chunk[i + 6]) << 8) | chunk[i + 7];
                        uint16_t cpCount  = (static_cast<uint16_t>(chunk[i + 8]) << 8) | chunk[i + 9];

                        // Plausible major/minor version (minor: 0 or preview 0xFFFF; major: Java 8 (52 / 0x34) through Java 28 (72 / 0x48))
                        // Sane constant-pool-count value (5 to 16384)
                        if ((minorVer == 0x0000 || minorVer == 0xFFFF) &&
                            (majorVer >= 52 && majorVer <= 72) &&
                            (cpCount >= 5 && cpCount < 16384)) {
                            size_t cpOff = i + 10;
                            std::string detectedClassName;
                            std::vector<std::string> cpStrings;
                            bool hasCheatToken = false;
                            bool hasHiddenClassRef = false;
                            std::string matchedCheat;

                            for (uint16_t cpi = 1; cpi < cpCount && cpOff + 3 <= bytesRead; ++cpi) {
                                uint8_t tag = chunk[cpOff++];
                                if (tag == 1) { // CONSTANT_Utf8
                                    if (cpOff + 2 > bytesRead) break;
                                    uint16_t strLen = (static_cast<uint16_t>(chunk[cpOff]) << 8) | chunk[cpOff + 1];
                                    cpOff += 2;
                                    if (cpOff + strLen > bytesRead) break;
                                    if (strLen > 0 && strLen < 1024) {
                                        std::string s(reinterpret_cast<const char*>(&chunk[cpOff]), strLen);
                                        std::string lowerS = ToLowerStr(s);
                                        cpStrings.push_back(s);
                                        if (lowerS.find("definehiddenclass") != std::string::npos) {
                                            hasHiddenClassRef = true;
                                        }
                                        for (const auto* pat : kCheatJarPatterns) {
                                            if (lowerS.find(pat) != std::string::npos) {
                                                hasCheatToken = true;
                                                matchedCheat = pat;
                                                break;
                                            }
                                        }
                                        if (detectedClassName.empty() && s.find('/') != std::string::npos && !s.starts_with("[")) {
                                            detectedClassName = s;
                                        }
                                    }
                                    cpOff += strLen;
                                } else if (tag == 3 || tag == 4 || tag == 9 || tag == 10 || tag == 11 || tag == 12 || tag == 17 || tag == 18) {
                                    cpOff += 4;
                                } else if (tag == 5 || tag == 6) {
                                    cpOff += 8;
                                    ++cpi;
                                } else if (tag == 7 || tag == 8 || tag == 16 || tag == 19 || tag == 20) {
                                    cpOff += 2;
                                } else if (tag == 15) {
                                    cpOff += 3;
                                } else {
                                    break;
                                }
                            }

                            if (detectedClassName.empty()) {
                                detectedClassName = "InMemoryClass@" + HexStr(base + i);
                            }

                            bool isBenignClass = false;
                            std::string lowerClass = ToLowerStr(detectedClassName);
                            // JVM object descriptors may wrap a class name as Lpackage/Class;.
                            if (lowerClass.starts_with("l") && lowerClass.ends_with(";"))
                                lowerClass = lowerClass.substr(1, lowerClass.size() - 2);
                            for (const auto* pfx : kBenignClassPrefixes) {
                                if (lowerClass.starts_with(pfx)) { isBenignClass = true; break; }
                            }

                            bool attachOccurred = scanner::DidAttachOccurForPid(pid);

                            // Flag defineHiddenClass usage ONLY when an external attach happened in the same session
                            if (hasHiddenClassRef && attachOccurred) {
                                std::string hiddenKey = "hidden@" + detectedClassName + "@" + HexStr(base + i);
                                if (detectedInjectedJars.insert(hiddenKey).second) {
                                    Detection d;
                                    d.message = "Injected Hidden Class Definition via HotSpot Attach API (defineHiddenClass)";
                                    d.severity = Severity::Detect;
                                    d.address = base + i;
                                    d.baseAddress = base;
                                    d.sourceFile = "Hidden Class @ " + HexStr(base + i) + " (" + detectedClassName + ")";
                                    d.hits = 1;
                                    d.evidence = "External process performed HotSpot dynamic attach on PID " + std::to_string(pid) +
                                                 " followed by dynamic hidden class definition (defineHiddenClass) in private memory at " +
                                                 HexStr(base + i) + " [Class: " + detectedClassName +
                                                 "]. Classes defined via defineHiddenClass bypass standard classloader enumeration.";
                                    summary.detections.push_back(std::move(d));
                                }
                            }

                            if (!hasCheatToken) ++ordinaryClasses;
                            // Class bytes and runtime-generated lambdas are normal JVM data.
                            // Their memory location cannot establish an absent backing JAR.
                            if (!isBenignClass && hasCheatToken) {
                                std::string key = detectedClassName + "@" + HexStr(base + i);
                                if (detectedInjectedJars.insert(key).second) {
                                    Detection d;
                                    if (hasCheatToken) {
                                        d.message = "Injected Bare Class: Runtime-defined cheat class (" + detectedClassName + ")";
                                        d.severity = Severity::Detect;
                                    } else if (attachOccurred) {
                                        d.message = "Injected Bare Class: Class injected via HotSpot Attach API (" + detectedClassName + ")";
                                        d.severity = Severity::Detect;
                                    } else {
                                        d.message = "Injected Bare Class: Unbacked runtime-defined class (" + detectedClassName + ")";
                                        d.severity = Severity::Suspicious;
                                    }
                                    d.address = base + i;
                                    d.baseAddress = base;
                                    d.sourceFile = "In-Memory Class @ " + HexStr(base + i) + " (" + detectedClassName + ")";
                                    d.hits = 1;
                                    d.evidence = "Runtime-defined bare class file (0xCAFEBABE, Java v" + std::to_string(majorVer) +
                                                 ", " + std::to_string(cpCount) + " CP entries) detected in private memory at " +
                                                 HexStr(base + i) + " [Class: " + detectedClassName + "]" +
                                                 (hasCheatToken ? (" matching cheat signature: " + matchedCheat) :
                                                  attachOccurred ? (" correlated with external HotSpot Attach API activity on PID " + std::to_string(pid)) :
                                                  " without backing JAR/disk image.");
                                    summary.detections.push_back(std::move(d));
                                }
                            }
                        }
                    }
                }
            }
        }

    }

    if (ordinaryClasses)
        summary.notes.push_back("Context only: observed " + std::to_string(ordinaryClasses) +
            " Java class records without a specific cheat marker. Class bytes in private memory are normal JVM activity and are not counted as injected classes.");

    // 3. Scan loaded modules for Ghost DLLs (modules mapped into process whose on-disk file was removed)
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W mod{};
        mod.dwSize = sizeof(mod);
        if (Module32FirstW(snap, &mod)) {
            do {
                std::wstring modPath = mod.szExePath;
                std::string utf8Path = Utf8FromWChar(modPath.c_str(), modPath.size());
                std::string lowerPath = ToLowerStr(utf8Path);

                if (lowerPath.ends_with(".dll")) {
                    DWORD attr = GetFileAttributesW(mod.szExePath);
                    if (attr == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND) {
                        Detection d;
                        d.message = "Injected DLL: Module loaded into process but deleted from disk (Ghost DLL)";
                        d.severity = Severity::Detect;
                        d.address = reinterpret_cast<uintptr_t>(mod.modBaseAddr);
                        d.baseAddress = reinterpret_cast<uintptr_t>(mod.modBaseAddr);
                        d.sourceFile = utf8Path;
                        d.hits = 1;
                        d.evidence = "DLL module is mapped into process memory, but the underlying disk file has been deleted: " + utf8Path;
                        summary.detections.push_back(std::move(d));
                    }
                }
            } while (Module32NextW(snap, &mod));
        }
        CloseHandle(snap);
    }

    // 4. Report deleted and renamed records from the USN Journal
    for (const auto& rec : journalRecords) {
        if (rec.extension == ".attach_pid" || rec.fileName.starts_with(".attach_pid")) {
            uint32_t attachedPid = 0;
            try {
                std::string numPart = rec.fileName.substr(11);
                if (!numPart.empty() && std::isdigit(static_cast<unsigned char>(numPart[0]))) {
                    attachedPid = static_cast<uint32_t>(std::stoul(numPart));
                }
            } catch (...) {}

            if (attachedPid != 0 && (pid == 0 || attachedPid == pid)) {
                scanner::RecordAttachEvent(attachedPid, "USN_JOURNAL", rec.fileName);
                Detection d;
                d.message = "JVM Dynamic Attach Injection Artifact (USN Journal: " + rec.fileName + ")";
                d.severity = Severity::Detect;
                d.sourceFile = rec.fileName;
                d.hits = 1;
                d.evidence = "HotSpot JVM dynamic attach IPC indicator file '" + rec.fileName +
                             "' creation/deletion was logged in NTFS USN Change Journal at " + rec.timestampStr +
                             " (USN Reason: " + HexStr(rec.reason) + "). Confirms an external process attached an agent to target PID " +
                             std::to_string(attachedPid) + " via Attach API prior to cleanup.";
                summary.detections.push_back(std::move(d));
            }
            continue;
        }

        if (rec.isDeleted) {
            Detection d;
            d.message = "USN Journal: Deleted " + rec.extension + " file record: " + rec.fileName;
            d.severity = Severity::Suspicious;
            d.sourceFile = rec.fileName;
            d.hits = 1;
            d.evidence = "Deletion of " + rec.extension + " file logged in NTFS USN Change Journal at " +
                         rec.timestampStr + " (USN Reason: " + HexStr(rec.reason) + "). " +
                         (rec.extension == ".png" ?
                          "Fileless / polyglot cheat payloads disguised as PNG images are frequently downloaded and deleted immediately after in-memory injection." :
                          rec.extension == ".exe" ?
                          "External stager / injector executables launched via Win+R or scripts are commonly deleted after injection." :
                          "Fileless / injected cheats are commonly deleted from disk immediately after launch.");
            summary.detections.push_back(std::move(d));
        } else if (rec.isRenamed) {
            Detection d;
            d.message = "USN Journal: Renamed " + rec.extension + " file record: " + rec.fileName;
            d.severity = Severity::Suspicious;
            d.sourceFile = rec.fileName;
            d.hits = 1;
            d.evidence = "Rename of " + rec.extension + " file logged in NTFS USN Change Journal at " +
                         rec.timestampStr + " (USN Reason: " + HexStr(rec.reason) + "). " +
                         "Extension disguising/renaming is commonly used prior to injection.";
            summary.detections.push_back(std::move(d));
        }

        // Correlate journal deleted/renamed file with active in-memory injection
        if (!reportedUnbackedPes.empty() || !detectedInjectedJars.empty()) {
            Detection d;
            d.message = "Journal-correlated injection: Deleted/renamed " + rec.extension +
                        " record (" + rec.fileName + ") matches active in-memory injection";
            d.severity = Severity::Detect;
            d.sourceFile = rec.fileName;
            d.hits = 1;
            d.evidence = "NTFS USN Change Journal recorded activity for " + rec.fileName + " at " +
                         rec.timestampStr + ", correlated with unbacked executable PE / in-memory JAR / fileless PNG payload artifacts detected in process memory.";
            summary.detections.push_back(std::move(d));
        }
    }
}

void CheckJournalAndInjections(HANDLE process, uint32_t pid, const std::string& processStartTime,
                               ScanSummary& summary, const std::atomic<bool>& cancel) {
    UsnJournalResult journalResult = ScanUsnJournal(processStartTime, cancel);

    if (journalResult.journalTampered) {
        Detection d;
        d.message = "USN Change Journal deleted or disabled (system tampering)";
        d.severity = Severity::Suspicious;
        d.hits = 1;
        d.evidence = "The NTFS USN Change Journal is disabled, in deletion progress, or was recently wiped. "
                     "Tampering with the journal via 'fsutil usn deletejournal' is an anti-forensics evasion technique.";
        summary.detections.push_back(std::move(d));
    }

    for (const auto& note : journalResult.notes) {
        summary.notes.push_back(note);
    }

    CheckMemoryInjections(process, pid, journalResult.records, summary, cancel);
}

} // namespace scanner
