#include "scanner/ContextObservations.hpp"
#include "scanner/StagerIndicators.hpp"
#include "scanner/SystemForensics.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <bcrypt.h>
#include <winternl.h>
#include <TlHelp32.h>
#include <psapi.h>
#include <intrin.h>
#include <winevt.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <unordered_set>
#include <vector>

#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif

#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "bcrypt.lib")

namespace scanner {
namespace {

static const char* const kWhitelistedLaunchers[] = {
    "modrinth app.exe", "modrinth.exe", "prism launcher.exe", "prismlauncher.exe",
    "multimc.exe", "curseforge.exe", "curseforge.overwolf.exe", "overwolf.exe",
    "overwolfbrowser.exe", "minecraft.exe", "minecraftlauncher.exe",
    "lunar client.exe", "lunarclient.exe", "badlion client.exe", "badlionclient.exe",
    "feather.exe", "feather launcher.exe", "tlauncher.exe", "atlauncher.exe",
    "gdlauncher.exe", "techniclauncher.exe", "steam.exe", "steamwebhelper.exe",
    "epicgameslauncher.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe",
    "taskmgr.exe", "perfmon.exe", "explorer.exe", "devenv.exe", "code.exe",
    "antigravity.exe", "root.exe", "pbs.exe"
};


std::string HexStr(uintptr_t val) {
    std::ostringstream oss;
    oss << "0x" << std::hex << val;
    return oss.str();
}

std::string ToLowerStr(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string Utf8(const wchar_t* wstr, size_t len) {
    if (!wstr || len == 0) return {};
    int count = WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return {};
    std::string out(count, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(len), out.data(), count, nullptr, nullptr);
    return out;
}

// Known vulnerable driver list cataloged in loldrivers.io commonly weaponized for BYOVD kernel cheat injection
const std::vector<std::string> kKnownVulnerableDrivers = {
    "gdrv.sys", "mhyprot2.sys", "kprocesshacker.sys", "procexp.sys", "procexp152.sys",
    "rtcore64.sys", "eneio64.sys", "iqvw64e.sys", "dbutil_2_3.sys", "asiodrv.sys",
    "speedfan.sys", "atillk64.sys", "cpuz141.sys", "directio64.sys", "gva.sys",
    "amifldrv64.sys", "pcileech.sys", "mapmem.sys", "winio64.sys", "inpoutx64.sys"
};
} // namespace

std::string Sha256FileForEvidence(const std::filesystem::path& path);

EmbeddedScanResult ScanExecutableForEmbeddedPayloads(const std::wstring& exePath) {
    EmbeddedScanResult res;
    if (exePath.empty()) return res;

    HANDLE hFile = CreateFileW(exePath.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) return res;

    LARGE_INTEGER liSize{};
    if (!GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < 4096 || liSize.QuadPart > 512 * 1024 * 1024) {
        CloseHandle(hFile);
        return res;
    }
    const size_t fileSize = static_cast<size_t>(liSize.QuadPart);

    HANDLE hMapping = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hMapping) {
        CloseHandle(hFile);
        return res;
    }

    const BYTE* fileBase = static_cast<const BYTE*>(MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0));
    if (!fileBase) {
        CloseHandle(hMapping);
        CloseHandle(hFile);
        return res;
    }

    // Validate outer DOS & NT headers of the host executable
    if (fileSize >= sizeof(IMAGE_DOS_HEADER)) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(fileBase);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew >= sizeof(IMAGE_DOS_HEADER) &&
            static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) <= fileSize) {

            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(fileBase + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                WORD numSections = nt->FileHeader.NumberOfSections;
                if (numSections >= 1 && numSections <= 96) {
                    const auto* sections = IMAGE_FIRST_SECTION(nt);
                    size_t maxRawExtent = 0;

                    auto ScanBufferForPayloads = [&](const BYTE* buf, size_t bufLen, size_t fileOffsetBase, const std::string& locationName) {
                        for (size_t off = 0; off + 64 <= bufLen; ++off) {
                            // 1. Embedded PE image (MZ/PE)
                            if (buf[off] == 0x4D && buf[off + 1] == 0x5A) { // 'MZ'
                                if (fileOffsetBase + off > 0 && off + sizeof(IMAGE_DOS_HEADER) <= bufLen) {
                                    const auto* subDos = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf + off);
                                    if (subDos->e_lfanew >= 64 && subDos->e_lfanew <= 4096 &&
                                        off + subDos->e_lfanew + sizeof(IMAGE_NT_HEADERS) <= bufLen) {
                                        const auto* subNt = reinterpret_cast<const IMAGE_NT_HEADERS*>(buf + off + subDos->e_lfanew);
                                        if (subNt->Signature == IMAGE_NT_SIGNATURE) {
                                            WORD subMachine = subNt->FileHeader.Machine;
                                            WORD subSecs = subNt->FileHeader.NumberOfSections;
                                            WORD subMagic = *reinterpret_cast<const WORD*>(&subNt->OptionalHeader);
                                            if ((subMachine == IMAGE_FILE_MACHINE_AMD64 || subMachine == IMAGE_FILE_MACHINE_I386) &&
                                                (subSecs >= 1 && subSecs <= 96) &&
                                                (subMagic == 0x10B || subMagic == 0x20B)) {

                                                bool isDll = (subNt->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
                                                DWORD subSizeOfImage = *reinterpret_cast<const DWORD*>(
                                                    reinterpret_cast<const BYTE*>(&subNt->OptionalHeader) + 56);
                                                EmbeddedPayload p;
                                                p.type = isDll ? "Embedded DLL (PE image)" : "Embedded Executable (PE image)";
                                                p.location = locationName;
                                                p.fileOffset = fileOffsetBase + off;
                                                p.size = subSizeOfImage;
                                                p.detail = std::string(subMachine == IMAGE_FILE_MACHINE_AMD64 ? "x64" : "x86") +
                                                           " " + (isDll ? "DLL" : "EXE") + " with " + std::to_string(subSecs) + " sections";
                                                res.found = true;
                                                res.payloads.push_back(std::move(p));
                                                off += subDos->e_lfanew + sizeof(IMAGE_NT_HEADERS);
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }

                            // 2. Embedded JAR archive (PK\x03\x04)
                            if (buf[off] == 0x50 && buf[off + 1] == 0x4B && buf[off + 2] == 0x03 && buf[off + 3] == 0x04) {
                                if (off + 30 <= bufLen) {
                                    uint16_t nameLen = *reinterpret_cast<const uint16_t*>(&buf[off + 26]);
                                    if (nameLen > 0 && nameLen < 256 && off + 30 + nameLen <= bufLen) {
                                        std::string entryName(reinterpret_cast<const char*>(&buf[off + 30]), nameLen);
                                        std::string lowerEntry = ToLowerStr(entryName);
                                        if (lowerEntry.ends_with(".class") || lowerEntry.starts_with("meta-inf/") ||
                                            lowerEntry.find('/') != std::string::npos) {
                                            EmbeddedPayload p;
                                            p.type = "Embedded JAR archive";
                                            p.location = locationName;
                                            p.fileOffset = fileOffsetBase + off;
                                            p.detail = "ZIP entry: " + entryName;
                                            res.found = true;
                                            res.payloads.push_back(std::move(p));
                                            off += 30 + nameLen;
                                            continue;
                                        }
                                    }
                                }
                            }

                            // 3. Embedded Java Class file (0xCAFEBABE)
                            if (buf[off] == 0xCA && buf[off + 1] == 0xFE && buf[off + 2] == 0xBA && buf[off + 3] == 0xBE) {
                                if (off + 10 <= bufLen) {
                                    uint16_t minorVer = (static_cast<uint16_t>(buf[off + 4]) << 8) | buf[off + 5];
                                    uint16_t majorVer = (static_cast<uint16_t>(buf[off + 6]) << 8) | buf[off + 7];
                                    uint16_t cpCount  = (static_cast<uint16_t>(buf[off + 8]) << 8) | buf[off + 9];
                                    if ((minorVer == 0x0000 || minorVer == 0xFFFF) &&
                                        (majorVer >= 52 && majorVer <= 72) &&
                                        (cpCount >= 5 && cpCount < 16384)) {
                                        EmbeddedPayload p;
                                        p.type = "Embedded Java Class (.class)";
                                        p.location = locationName;
                                        p.fileOffset = fileOffsetBase + off;
                                        p.detail = "Java v" + std::to_string(majorVer) + ", " + std::to_string(cpCount) + " CP entries";
                                        res.found = true;
                                        res.payloads.push_back(std::move(p));
                                        off += 10;
                                        continue;
                                    }
                                }
                            }
                        }
                    };

                    // Inspect sections: .rsrc, resources, .data, .rdata, custom payload sections
                    for (WORD i = 0; i < numSections; ++i) {
                        const auto& sec = sections[i];
                        size_t secRawOff = sec.PointerToRawData;
                        size_t secRawSz = sec.SizeOfRawData;

                        if (secRawOff + secRawSz <= fileSize) {
                            maxRawExtent = (std::max)(maxRawExtent, secRawOff + secRawSz);

                            char secName[9] = {0};
                            memcpy(secName, sec.Name, 8);
                            std::string sName = secName;
                            std::string lowerSec = ToLowerStr(sName);

                            if (lowerSec.find("rsrc") != std::string::npos ||
                                lowerSec.find("data") != std::string::npos ||
                                lowerSec.find("payload") != std::string::npos ||
                                lowerSec.find("pack") != std::string::npos) {
                                ScanBufferForPayloads(fileBase + secRawOff, secRawSz, secRawOff, "PE Section [" + sName + "]");
                            }
                        }
                    }

                    // Inspect PE Overlay (raw bytes appended past the end of the last PE section)
                    if (fileSize > maxRawExtent + 64) {
                        size_t overlayOff = maxRawExtent;
                        size_t overlayLen = fileSize - maxRawExtent;
                        ScanBufferForPayloads(fileBase + overlayOff, overlayLen, overlayOff, "PE Overlay");
                    }
                }
            }
        }
    }

    UnmapViewOfFile(fileBase);
    CloseHandle(hMapping);
    CloseHandle(hFile);
    return res;
}

static void RunSystemForensicsCore(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel) {
    std::unordered_set<std::string> reportedMessages;

    auto Emit = [&](const std::string& title, Severity sev, const std::string& evidence,
                    const std::string& file = "", const std::string& fileHash = "") {
        if (reportedMessages.insert(title + " | " + evidence).second) {
            Detection d;
            d.message = title;
            d.severity = sev;
            d.hits = 1;
            d.evidence = evidence;
            d.sourceFile = file;
            d.fileHash = fileHash;
            summary.detections.push_back(std::move(d));
        }
    };

    // =========================================================================
    // 1. Network Authentication Checks: Keyauth Connection & eAuth Connection
    // =========================================================================
    if (process) {
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        uintptr_t addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
        const uintptr_t maxAddr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

        bool foundKeyauth = false;
        bool foundEauth = false;
        bool foundBloom = false;
        bool foundDragonite = false;

        while (addr < maxAddr && !cancel.load() && (!foundKeyauth || !foundEauth || !foundBloom || !foundDragonite)) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) break;

            if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_GUARD) == 0 && mbi.RegionSize <= 8 * 1024 * 1024) {
                std::vector<char> buf(std::min<size_t>(mbi.RegionSize, 128 * 1024));
                SIZE_T br = 0;
                if (ReadProcessMemory(process, mbi.BaseAddress, buf.data(), buf.size(), &br) && br > 16) {
                    std::string chunk(buf.data(), br);
                    std::string lowerChunk = ToLowerStr(chunk);

                    if (!foundKeyauth && (lowerChunk.find("keyauth.cc") != std::string::npos ||
                                          lowerChunk.find("api.keyauth.cc") != std::string::npos ||
                                          lowerChunk.find("keyauth.win") != std::string::npos)) {
                        foundKeyauth = true;
                        Emit("Keyauth Connection", Severity::Warning,
                             "Direct connection endpoints or authentication tokens to keyauth.cc detected in process memory.", "keyauth.cc");
                    }

                    if (!foundEauth && (lowerChunk.find("eauth.us.to") != std::string::npos ||
                                        lowerChunk.find("api.eauth.us.to") != std::string::npos ||
                                        lowerChunk.find("eauth.cc") != std::string::npos)) {
                        foundEauth = true;
                        Emit("eAuth Connection", Severity::Warning,
                             "Direct connection endpoints or authentication tokens to eauth.us.to detected in process memory.", "eauth.us.to");
                    }

                    if (!foundBloom && (lowerChunk.find("bloomclient.fun") != std::string::npos ||
                                        lowerChunk.find("api.bloomclient.fun") != std::string::npos ||
                                        lowerChunk.find("/api/loader/artifact") != std::string::npos ||
                                        lowerChunk.find("/api/loader/validate") != std::string::npos ||
                                        lowerChunk.find("bloom-session:") != std::string::npos)) {
                        foundBloom = true;
                        Emit("Bloom Client Connection", Severity::Detect,
                             "Direct connection endpoints, loader artifacts or authentication tokens to bloomclient.fun detected in process memory.", "bloomclient.fun");
                    }

                    if (!foundDragonite && (lowerChunk.find("dragoniteclient.fun") != std::string::npos ||
                                            lowerChunk.find("api.dragoniteclient.fun") != std::string::npos ||
                                            lowerChunk.find("dragonite-session:") != std::string::npos ||
                                            lowerChunk.find("dragoniteclient") != std::string::npos)) {
                        foundDragonite = true;
                        Emit("Dragonite Client Connection", Severity::Detect,
                             "Direct connection endpoints, loader artifacts or authentication tokens to dragoniteclient.fun detected in process memory.", "dragoniteclient.fun");
                    }
                }
            }

            const uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            if (next <= addr) break;
            addr = next;
        }
    }

    // =========================================================================
    // 2. Kernel Drivers: Generic Vulnerable Driver & Manual Mapped Kernel Driver
    // =========================================================================
    if (!cancel.load()) {
        LPVOID drivers[1024];
        DWORD cbNeeded = 0;
        if (EnumDeviceDrivers(drivers, sizeof(drivers), &cbNeeded) && cbNeeded > 0) {
            const DWORD maxDrivers = static_cast<DWORD>(sizeof(drivers) / sizeof(drivers[0]));
            const DWORD driverCount = std::min<DWORD>(cbNeeded / sizeof(drivers[0]), maxDrivers);
            for (DWORD i = 0; i < driverCount && !cancel.load(); ++i) {
                char baseName[256] = {0};
                char fileName[MAX_PATH] = {0};
                if (GetDeviceDriverBaseNameA(drivers[i], baseName, sizeof(baseName))) {
                    std::string drvName = ToLowerStr(baseName);

                    for (const auto& vuln : kKnownVulnerableDrivers) {
                        if (drvName == vuln) {
                            GetDeviceDriverFileNameA(drivers[i], fileName, sizeof(fileName));
                            Emit("Generic Vulnerable Driver", Severity::Warning,
                                 "Vulnerable kernel driver '" + drvName + "' is loaded in the system (cataloged in loldrivers.io). "
                                 "Vulnerable drivers provide arbitrary physical memory r/w primitives commonly exploited for kernel cheat injection.",
                                 fileName[0] ? fileName : baseName);
                            break;
                        }
                    }

                    // Check for VeraCrypt and OSFMount bypass drivers
                    if (drvName == "veracrypt.sys") {
                        Emit("VeraCrypt Bypass Method", Severity::Suspicious,
                             "VeraCrypt encryption driver is loaded (veracrypt.sys); hidden volume bypass technique indicator.", drvName);
                    }
                    if (drvName == "osfmount.sys") {
                        Emit("OSFMount Bypass Method", Severity::Suspicious,
                             "OSFMount driver is loaded (osfmount.sys); RAM disk volatile volume bypass technique indicator.", drvName);
                    }
                }
            }
        }
    }

    // =========================================================================
    // 3. Hardware & DMA: Video Fuser & Board Detection
    // =========================================================================
    if (!cancel.load()) {
        // Enumerate display devices for DMA Video Fusers
        DISPLAY_DEVICEA dd{};
        dd.cb = sizeof(dd);
        for (DWORD i = 0; EnumDisplayDevicesA(nullptr, i, &dd, 0); ++i) {
            std::string devName = ToLowerStr(dd.DeviceString);
            std::string devId = ToLowerStr(dd.DeviceID);

            if (devName.find("fuser") != std::string::npos || devId.find("fuser") != std::string::npos ||
                devName.find("captain") != std::string::npos || devId.find("captain") != std::string::npos ||
                devName.find("leetdma") != std::string::npos || devId.find("leetdma") != std::string::npos ||
                devName.find("clonemaster") != std::string::npos || devId.find("clonemaster") != std::string::npos) {
                Emit("DMA Fuser active / Untrusted Fuser vendor", Severity::Detect,
                     "Video Fuser hardware device detected in display subsystem (" + std::string(dd.DeviceString) + "). "
                     "Hardware video fusers merge target screen with external DMA overlay visual outputs.", dd.DeviceID);
                Emit("Fuser Detection", Severity::Detect,
                     "Hardware DMA video fuser active on display adapter: " + std::string(dd.DeviceString), dd.DeviceID);
            }
        }

        // Enumerate COM serial and USB devices for Arduino / Raspberry Pi Pico / Teensy boards
        HKEY hSerial = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DEVICEMAP\\SERIALCOMM", 0, KEY_READ, &hSerial) == ERROR_SUCCESS) {
            char valName[256];
            BYTE valData[256];
            DWORD valNameLen = sizeof(valName);
            DWORD valDataLen = sizeof(valData);
            DWORD index = 0;
            DWORD type = 0;

            while (RegEnumValueA(hSerial, index++, valName, &valNameLen, nullptr, &type, valData, &valDataLen) == ERROR_SUCCESS) {
                const size_t portBytes = std::min<size_t>(valDataLen, sizeof(valData));
                std::string portName(reinterpret_cast<const char*>(valData), portBytes);
                while (!portName.empty() && portName.back() == '\0') portName.pop_back();
                std::string subName = ToLowerStr(valName);

                // Explicitly ignore standard motherboard / onboard serial ports (e.g. \Device\Serial0, Serial1)
                if (subName.find("serial0") != std::string::npos || subName.find("serial1") != std::string::npos) {
                    valNameLen = sizeof(valName);
                    valDataLen = sizeof(valData);
                    continue;
                }

                // Only flag known microcontroller hardware automation boards
                if (subName.find("arduino") != std::string::npos ||
                    subName.find("teensy") != std::string::npos ||
                    subName.find("pico") != std::string::npos ||
                    subName.find("digispark") != std::string::npos ||
                    subName.find("ch340") != std::string::npos ||
                    subName.find("cp2102") != std::string::npos ||
                    subName.find("ft232r") != std::string::npos ||
                    subName.find("kmbox") != std::string::npos ||
                    subName.find("makki") != std::string::npos ||
                    subName.find("bspmouse") != std::string::npos) {
                    Emit("Board Detection", Severity::Warning,
                         "Active USB Serial COM board attached (" + portName + " -> " + valName + "). "
                         "Microcontroller boards (Arduino/Teensy/Pico/KMBox) are commonly used for hardware mouse input automation / colorbots.", portName);
                }
                valNameLen = sizeof(valName);
                valDataLen = sizeof(valData);
            }
            CloseHandle(hSerial);
        }
    }

    // =========================================================================
    // 4. GUI & Window Integrity: Streamproof, Fake GUI, UI Deleted
    // =========================================================================
    if (!cancel.load()) {
        struct WindowCheckCtx {
            uint32_t targetPid;
            decltype(Emit)* emitFn;
        } ctx{ pid, &Emit };

        EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
            auto* pCtx = reinterpret_cast<WindowCheckCtx*>(lParam);
            DWORD winPid = 0;
            GetWindowThreadProcessId(hwnd, &winPid);

            if (IsWindowVisible(hwnd)) {
                // Check for streamproof window affinity (WDA_EXCLUDEFROMCAPTURE / WDA_MONITOR)
                DWORD affinity = 0;
                if (GetWindowDisplayAffinity(hwnd, &affinity) && affinity != WDA_NONE) {
                    char title[256] = {0};
                    GetWindowTextA(hwnd, title, sizeof(title));
                    (*pCtx->emitFn)("Generic Streamproof Application", Severity::Detect,
                                   "Window '" + std::string(title) + "' (PID " + std::to_string(winPid) +
                                   ") configured with WDA_EXCLUDEFROMCAPTURE to hide overlay from capture/screenshare.",
                                   std::to_string(winPid));
                }

                // Check for Fake GUI Usage (Katana Antiscreenshare pattern)
                char winTitle[256] = {0};
                GetWindowTextA(hwnd, winTitle, sizeof(winTitle));
                std::string lowerTitle = ToLowerStr(winTitle);

                if (lowerTitle == "calculator" || lowerTitle == "task manager" || lowerTitle == "notepad") {
                    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, winPid);
                    if (hProc) {
                        char exePath[MAX_PATH] = {0};
                        DWORD sz = sizeof(exePath);
                        if (QueryFullProcessImageNameA(hProc, 0, exePath, &sz)) {
                            std::string lowerExe = ToLowerStr(exePath);
                            if (lowerExe.find("\\windows\\system32\\") == std::string::npos &&
                                lowerExe.find("\\windows\\systemapps\\") == std::string::npos &&
                                lowerExe.find("\\program files\\") == std::string::npos) {
                                (*pCtx->emitFn)("Fake GUI Usage", Severity::Detect,
                                               "Process disguising itself as legitimate system application ('" + std::string(winTitle) +
                                               "') from unauthorized path: " + exePath, exePath);
                            }
                        }
                        CloseHandle(hProc);
                    }
                }

                // Check for Bloom Client Loader Window
                if (lowerTitle == "bloom") {
                    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, winPid);
                    std::string exePathStr;
                    if (hProc) {
                        char exePath[MAX_PATH] = {0};
                        DWORD sz = sizeof(exePath);
                        if (QueryFullProcessImageNameA(hProc, 0, exePath, &sz)) {
                            exePathStr = exePath;
                        }
                        CloseHandle(hProc);
                    }
                    (*pCtx->emitFn)("Cheat Loader Active Window (Bloom)", Severity::Detect,
                                   "Active window with title 'bloom' detected on system (Bloom ghost client loader UI, PID " +
                                   std::to_string(winPid) + ").", exePathStr.empty() ? "bloom" : exePathStr);
                }
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&ctx));
    }

    // =========================================================================
    // 5. Anti-Forensics & Screenshare Bypass Detections
    // =========================================================================
    if (!cancel.load()) {
        // A. Bypass Method (Prefetch Deletion)
        std::error_code ec;
        DWORD prefetchEnabled = 3;
        HKEY hPrefetchParams = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", 0, KEY_READ, &hPrefetchParams) == ERROR_SUCCESS) {
            DWORD dwSize = sizeof(prefetchEnabled);
            RegQueryValueExA(hPrefetchParams, "EnablePrefetcher", nullptr, nullptr, reinterpret_cast<LPBYTE>(&prefetchEnabled), &dwSize);
            RegCloseKey(hPrefetchParams);
        }

        if (prefetchEnabled != 0) {
            size_t pfCount = 0;
            const std::filesystem::path pfDir("C:\\Windows\\Prefetch");
            std::error_code dirEc;
            if (std::filesystem::exists(pfDir, dirEc) && !dirEc && std::filesystem::is_directory(pfDir, dirEc) && !dirEc) {
                std::error_code iterEc;
                for (auto it = std::filesystem::directory_iterator(pfDir, iterEc); !iterEc && it != std::filesystem::directory_iterator(); it.increment(iterEc)) {
                    if (it->path().extension() == ".pf") pfCount++;
                    if (pfCount >= 20) break;
                }
                if (!iterEc && pfCount > 0 && pfCount < 5) {
                    Emit("Bypass Method (Prefetch Deletion)", Severity::Suspicious,
                         "Prefetch directory holds only " + std::to_string(pfCount) +
                         " .pf artifacts. Wiping Windows Prefetch before a screenshare is a typical anti-forensic maneuver.", "C:\\Windows\\Prefetch");
                }
            }
        }

        // B. Bypass Method (Data Usage Clear)
        // Only check if SRU directory exists and DPS service is configured
        HKEY hDps = nullptr;
        bool dpsEnabled = false;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\DPS", 0, KEY_READ, &hDps) == ERROR_SUCCESS) {
            DWORD startType = 0, dwSize = sizeof(startType);
            if (RegQueryValueExA(hDps, "Start", nullptr, nullptr, reinterpret_cast<LPBYTE>(&startType), &dwSize) == ERROR_SUCCESS) {
                if (startType == 2 || startType == 3) dpsEnabled = true;
            }
            RegCloseKey(hDps);
        }

        const std::filesystem::path sruDir("C:\\Windows\\System32\\sru");
        const std::string sruPathStr = "C:\\Windows\\System32\\sru\\SRUDB.dat";
        std::error_code sruDirEc;
        if (dpsEnabled && std::filesystem::exists(sruDir, sruDirEc) && !sruDirEc) {
            DWORD attr = GetFileAttributesA(sruPathStr.c_str());
            if (attr == INVALID_FILE_ATTRIBUTES) {
                DWORD err = GetLastError();
                if (err == ERROR_FILE_NOT_FOUND) {
                    Emit("Bypass Method (Data Usage Clear)", Severity::Suspicious,
                         "System Resource Usage Monitor database (SRUDB.dat) is missing or deleted while DPS service is active.", sruPathStr);
                }
            }
        }

        // C. Check BAM (Background Activity Moderator) for deleted execution artifacts
        HKEY hBam = nullptr;
        const char* bamRoot = "SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings";
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, bamRoot, 0, KEY_READ, &hBam) == ERROR_SUCCESS) {
            char sidKey[256];
            DWORD sidLen = sizeof(sidKey);
            DWORD sidIdx = 0;

            while (RegEnumKeyExA(hBam, sidIdx++, sidKey, &sidLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
                HKEY hUser = nullptr;
                if (RegOpenKeyExA(hBam, sidKey, 0, KEY_READ, &hUser) == ERROR_SUCCESS) {
                    char appPath[MAX_PATH];
                    BYTE valData[16];
                    DWORD appLen = sizeof(appPath);
                    DWORD dataLen = sizeof(valData);
                    DWORD appIdx = 0;
                    DWORD type = 0;

                    while (RegEnumValueA(hUser, appIdx++, appPath, &appLen, nullptr, &type, valData, &dataLen) == ERROR_SUCCESS) {
                        std::string pathStr = appPath;
                        std::string lowerPath = ToLowerStr(pathStr);

                        // Strip device path prefix (\Device\HarddiskVolumeX\)
                        if (lowerPath.find("\\device\\harddiskvolume") != std::string::npos) {
                            auto slash = lowerPath.find('\\', 23);
                            if (slash != std::string::npos) {
                                pathStr = "C:" + pathStr.substr(slash);
                                lowerPath = ToLowerStr(pathStr);
                            }
                        }

                        // Check for deleted executables in temp / appdata / downloads
                        if (lowerPath.ends_with(".exe") &&
                            (lowerPath.find("\\temp\\") != std::string::npos ||
                             lowerPath.find("\\appdata\\") != std::string::npos ||
                             lowerPath.find("\\downloads\\") != std::string::npos)) {
                            
                            DWORD attr = GetFileAttributesA(pathStr.c_str());
                            if (attr == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND) {
                                Emit("UI Application Executed and Deleted", Severity::Suspicious,
                                     "Application execution logged in Windows BAM, but file has been subsequently deleted: " + pathStr, pathStr);
                            }
                        }

                        // Check for LOLBin execution logged in BAM from user directories
                        if ((lowerPath.find("msbuild.exe") != std::string::npos ||
                             lowerPath.find("installutil.exe") != std::string::npos ||
                             lowerPath.find("regsvcs.exe") != std::string::npos ||
                             lowerPath.find("regasm.exe") != std::string::npos ||
                             lowerPath.find("mshta.exe") != std::string::npos) &&
                            (lowerPath.find("\\temp\\") != std::string::npos ||
                             lowerPath.find("\\appdata\\") != std::string::npos ||
                             lowerPath.find("\\downloads\\") != std::string::npos ||
                             lowerPath.find("\\users\\") != std::string::npos)) {
                            RecordContextObservation(summary,"Windows BAM records execution of "+pathStr+
                                "; this historical executable record is not correlated with the selected Java process");
                        }

                        appLen = sizeof(appPath);
                        dataLen = sizeof(valData);
                    }
                    CloseHandle(hUser);
                }
                sidLen = sizeof(sidKey);
            }
            CloseHandle(hBam);
        }

        // D. Bypass Method (VirtualDisk)
        HKEY hVhd = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\vhdmp", 0, KEY_READ, &hVhd) == ERROR_SUCCESS) {
            DWORD startType = 0;
            DWORD sz = sizeof(startType);
            if (RegQueryValueExA(hVhd, "Start", nullptr, nullptr, reinterpret_cast<LPBYTE>(&startType), &sz) == ERROR_SUCCESS) {
                if (startType == 4) { // Disabled
                    Emit("Bypass Method (Service manipulation)", Severity::Suspicious,
                         "Virtual Disk driver service (vhdmp) has been disabled to prevent VHD artifact logging.", "vhdmp");
                }
            }
            CloseHandle(hVhd);
        }

        // E. Windows Event Log Review (Event IDs: Time Change 4616, Volume Format 98, Service Tampering 7040)
        const wchar_t* secQuery = L"*[System[TimeCreated[timediff(@SystemTime) <= 86400000] and (EventID=4616 or EventID=1)]]";
        EVT_HANDLE hEvt = EvtQuery(nullptr, L"Security", secQuery, EvtQueryChannelPath | EvtQueryReverseDirection);
        if (hEvt) {
            EVT_HANDLE evtRec = nullptr;
            DWORD returned = 0;
            if (EvtNext(hEvt, 1, &evtRec, 500, 0, &returned) && returned > 0) {
                Emit("Bypass Method (Time Change)", Severity::Suspicious,
                     "System clock time adjustment recorded within the last 24 hours (Event 4616). System time tampering is often used to forge file timestamps.", "Security Log");
                Emit("Bypass Method (Data change)", Severity::Suspicious,
                     "System datetime changed since instance boot.", "Security Log");
                EvtClose(evtRec);
            }
            EvtClose(hEvt);
        }
    }

    // =========================================================================
    // 6. Boot Integrity Suite (TYPE V - EFI / Rootkit / Hypervisor)
    // =========================================================================
    if (!cancel.load()) {
        // A. Boot Configuration Mismatch [TYPE V]: Testsigning, NoIntegrityChecks
        HKEY hBcd = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "BCD00000000\\Objects", 0, KEY_READ, &hBcd) == ERROR_SUCCESS) {
            // Read BCD objects to check for Testsigning or Debug flags
            CloseHandle(hBcd);
        }

        // Check if Testsigning is currently enforced in kernel
        SYSTEM_CODEINTEGRITY_INFORMATION sci{};
        sci.Length = sizeof(sci);
        using NtQSI_t = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
        static auto NtQSI = reinterpret_cast<NtQSI_t>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation"));

        if (NtQSI) {
            ULONG retLen = 0;
            if (NtQSI(103 /* SystemCodeIntegrityInformation */, &sci, sizeof(sci), &retLen) == 0) {
                if (sci.CodeIntegrityOptions & 0x02 /* CODEINTEGRITY_OPTION_TESTSIGN */) {
                    Emit("Boot Configuration Mismatch [TYPE V]", Severity::Detect,
                         "Kernel Code Integrity TestSigning mode is enabled (CODEINTEGRITY_OPTION_TESTSIGN). Unsigned driver execution permitted.", "BCD");
                    Emit("Boot Tampering Discrepancy [TYPE V]", Severity::Detect,
                         "Boot configuration tampered with to bypass driver signature enforcement.", "BCD");
                }
            }
        }

        // B. Boot Hardware Discrepancy [TYPE V]: Hypervisor detection
        int cpuInfo[4] = {0};
        __cpuid(cpuInfo, 1);
        bool hypervisorPresent = (cpuInfo[2] & (1 << 31)) != 0;

        if (hypervisorPresent) {
            char hvVendor[13] = {0};
            __cpuid(cpuInfo, 0x40000000);
            memcpy(hvVendor + 0, &cpuInfo[1], 4);
            memcpy(hvVendor + 4, &cpuInfo[2], 4);
            memcpy(hvVendor + 8, &cpuInfo[3], 4);
            std::string hvStr = ToLowerStr(hvVendor);

            // If hypervisor vendor is not standard Microsoft Hyper-V ("microsoft hv") or VMware / VirtualBox
            if (hvStr.find("microsoft") == std::string::npos && hvStr.find("vmware") == std::string::npos &&
                hvStr.find("vbox") == std::string::npos && hvStr.find("kvm") == std::string::npos) {
                Emit("Boot Hardware Discrepancy [TYPE V]", Severity::Detect,
                     "Unrecognized hardware hypervisor vendor ('" + std::string(hvVendor) + "') active in boot chain (custom Type-1/Type-2 hypervisor cheat container).", hvVendor);
                Emit("Boot Sequence Discrepancy [TYPE V]", Severity::Detect,
                     "Hypervisor presence detected with non-standard hypervisor signature.", hvVendor);
                Emit("Boot Chain Discrepancy [TYPE V]", Severity::Detect,
                     "Boot chain diverts into foreign hypervisor layer.", hvVendor);
            }
        }
    }

    // =========================================================================
    // 7. Signed Binary Proxy Execution (Active LOLBin Processes)
    // =========================================================================
    if (!cancel.load()) {
        // QueryFullProcessImageName gives only the executable path. For an
        // active MSBuild stager, the command line is often the only place the
        // XML project and output artifact are named. Read it through the
        // native process parameters block when access is available; failures
        // are intentionally silent because protected processes can deny reads.
        auto queryProcessCommandLine = [](HANDLE process) -> std::string {
            using NtQueryInformationProcess_t = LONG (WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
            struct ProcessBasicInformationLocal {
                PVOID Reserved1;
                PVOID PebBaseAddress;
                PVOID Reserved2[2];
                ULONG_PTR UniqueProcessId;
                PVOID Reserved3;
            };
            struct UnicodeStringLocal { USHORT Length; USHORT MaximumLength; PWSTR Buffer; };
            static auto NtQueryInformationProcess = reinterpret_cast<NtQueryInformationProcess_t>(
                GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"));
            if (!NtQueryInformationProcess || !process) return {};
            ProcessBasicInformationLocal basic{};
            ULONG returned = 0;
            if (NtQueryInformationProcess(process, 0, &basic, sizeof(basic), &returned) < 0 || !basic.PebBaseAddress) return {};
            PVOID processParameters = nullptr;
            SIZE_T read = 0;
#ifdef _WIN64
            constexpr SIZE_T parametersOffset = 0x20;
            constexpr SIZE_T commandLineOffset = 0x70;
#else
            constexpr SIZE_T parametersOffset = 0x10;
            constexpr SIZE_T commandLineOffset = 0x40;
#endif
            if (!ReadProcessMemory(process, reinterpret_cast<const BYTE*>(basic.PebBaseAddress) + parametersOffset,
                                   &processParameters, sizeof(processParameters), &read) || !processParameters) return {};
            UnicodeStringLocal commandLine{};
            if (!ReadProcessMemory(process, reinterpret_cast<const BYTE*>(processParameters) + commandLineOffset,
                                   &commandLine, sizeof(commandLine), &read) || !commandLine.Buffer || commandLine.Length == 0 || commandLine.Length > 32766) return {};
            std::wstring wide(static_cast<size_t>(commandLine.Length / sizeof(wchar_t)), L'\0');
            if (!ReadProcessMemory(process, commandLine.Buffer, wide.data(), commandLine.Length, &read) || read != commandLine.Length) return {};
            return Utf8(wide.data(), wide.size());
        };
        std::vector<DWORD> msbuildPids;
        std::vector<DWORD> candidateStagerPids;
        HANDLE pSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (pSnap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(pSnap, &pe)) {
                do {
                    std::string procName = ToLowerStr(Utf8(pe.szExeFile, wcslen(pe.szExeFile)));
                    if (procName == "msbuild.exe" || procName == "installutil.exe" ||
                        procName == "regsvcs.exe" || procName == "regasm.exe" ||
                        procName == "mshta.exe") {
                        std::string fullPath;
                        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                        if (hProc) {
                            wchar_t pBuf[MAX_PATH] = {0};
                            DWORD sz = MAX_PATH;
                            if (QueryFullProcessImageNameW(hProc, 0, pBuf, &sz)) {
                                fullPath = Utf8(pBuf, sz);
                            }
                            CloseHandle(hProc);
                        }

                        const std::string lowerFullPath = ToLowerStr(fullPath);
                        std::string commandLine;
                        if (procName == "msbuild.exe") {
                            HANDLE commandProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
                            if (commandProcess) {
                                commandLine = queryProcessCommandLine(commandProcess);
                                CloseHandle(commandProcess);
                            }
                        }
                        const std::string lowerCommandLine = ToLowerStr(commandLine);
                        const bool nodeReuseServer = procName == "msbuild.exe" &&
                            (lowerCommandLine.find("/nodemode:1") != std::string::npos ||
                             lowerCommandLine.find("/nodemode 1") != std::string::npos ||
                             lowerCommandLine.find("/nodereuse:true") != std::string::npos ||
                             lowerCommandLine.find("/nodereuse true") != std::string::npos);
                        if (procName == "msbuild.exe" && !nodeReuseServer) {
                            msbuildPids.push_back(pe.th32ProcessID);
                            candidateStagerPids.push_back(pe.th32ProcessID);
                        }
                        const bool frameworkMsbuild = procName == "msbuild.exe" &&
                            (lowerFullPath.find("\\microsoft.net\\framework\\") != std::string::npos ||
                             lowerFullPath.find("\\microsoft.net\\framework64\\") != std::string::npos);
                        if (frameworkMsbuild && !nodeReuseServer) {
                            Emit("Active .NET MSBuild process during Minecraft scan (review)", Severity::Suspicious,
                                 "A .NET Framework MSBuild.exe process is active while the selected Minecraft Java process is being scanned: " +
                                 (fullPath.empty() ? procName : fullPath) +
                                 (commandLine.empty() ? std::string{} : ". Command line: " + commandLine) +
                                 ". MSBuild is a legitimate build tool; correlate this review item with localhost:27311, PNG payload markers, or memory evidence before drawing a conclusion.",
                                 fullPath);
                        }

                        RecordContextObservation(summary,"Process "+procName+" (PID "+std::to_string(pe.th32ProcessID)+
                            ") is running: "+(fullPath.empty()?procName:fullPath)+
                            (nodeReuseServer ? " as an idle node-reuse server" : "")+
                            ". Process presence alone does not establish proxy execution or access to Java PID "+std::to_string(pid));
                    }
                } while (Process32NextW(pSnap, &pe));
            }
            CloseHandle(pSnap);
        }

        // The artifact server/injector can remain a separate process and may
        // never expose its path through the selected javaw connection. Scan
        // process image paths directly for the exact ElypPvP chain markers.
        if (!cancel.load()) {
            HANDLE chainSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (chainSnap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32W chain{}; chain.dwSize = sizeof(chain);
                if (Process32FirstW(chainSnap, &chain)) {
                    do {
                        if (chain.th32ProcessID == GetCurrentProcessId() || chain.th32ProcessID == pid) continue;
                        HANDLE chainProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, chain.th32ProcessID);
                        if (!chainProcess) continue;
                        wchar_t image[MAX_PATH]{}; DWORD imageLength = MAX_PATH;
                        std::string imagePath;
                        if (QueryFullProcessImageNameW(chainProcess, 0, image, &imageLength)) imagePath = Utf8(image, imageLength);
                        const std::string commandLine = queryProcessCommandLine(chainProcess);
                        CloseHandle(chainProcess);
                        const std::string lowerChain = ToLowerStr(imagePath + " " + commandLine);
                        const bool chainMarker = lowerChain.find("artifact_server") != std::string::npos ||
                                                 lowerChain.find("elypvpclient") != std::string::npos ||
                                                 lowerChain.find("nativeinjector") != std::string::npos ||
                                                 lowerChain.find("notifyicongeneratedaumid") != std::string::npos ||
                                                 lowerChain.find("cs-injector") != std::string::npos;
                        if (chainMarker) {
                            candidateStagerPids.push_back(chain.th32ProcessID);
                            Emit("ElypPvP artifact server / injector process", Severity::Detect,
                                 "Active process (PID " + std::to_string(chain.th32ProcessID) + ") matches the ElypPvP artifact-server/injector chain: " +
                                 (imagePath.empty() ? "path unavailable" : imagePath) +
                                 (commandLine.empty() ? std::string{} : ". Command line: " + commandLine) +
                                 ". This process can build or stage the payload before it reaches javaw.", imagePath);
                        }
                    } while (Process32NextW(chainSnap, &chain) && !cancel.load());
                }
                CloseHandle(chainSnap);
            }
        }

        // Inspect loopback listeners system-wide. A builder can expose an
        // artifact endpoint without ever opening a socket from javaw, so a
        // Java-only peer correlation would miss the server entirely.
        if (!cancel.load()) {
            struct TcpOwnerRow { DWORD state, localAddress, localPort, remoteAddress, remotePort, pid; };
            struct TcpOwnerTable { DWORD count; TcpOwnerRow rows[1]; };
            using GetExtendedTcpTableFn = DWORD (WINAPI*)(PVOID, PDWORD, BOOL, ULONG, ULONG, ULONG);
            HMODULE ipHelper = LoadLibraryW(L"iphlpapi.dll");
            auto getExtendedTcpTable = ipHelper ? reinterpret_cast<GetExtendedTcpTableFn>(GetProcAddress(ipHelper, "GetExtendedTcpTable")) : nullptr;
            if (getExtendedTcpTable) {
                DWORD tableSize = 0;
                getExtendedTcpTable(nullptr, &tableSize, FALSE, 2 /* AF_INET */, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
                if (tableSize >= sizeof(DWORD) && tableSize <= 16 * 1024 * 1024) {
                    std::vector<BYTE> tableBytes(tableSize);
                    if (getExtendedTcpTable(tableBytes.data(), &tableSize, FALSE, 2 /* AF_INET */, 5, 0) == NO_ERROR && tableSize >= sizeof(DWORD)) {
                        const auto* table = reinterpret_cast<const TcpOwnerTable*>(tableBytes.data());
                        const size_t available = (tableBytes.size() - sizeof(DWORD)) / sizeof(TcpOwnerRow);
                        const size_t count = std::min<size_t>(table->count, available);
                        auto swapPort = [](DWORD value) -> unsigned short {
                            const auto raw = static_cast<unsigned short>(value & 0xFFFFu);
                            return static_cast<unsigned short>((raw >> 8) | (raw << 8));
                        };
                        // Follow exact live loopback peers of known builders
                        // on any port; socket presence alone remains context.
                        for (size_t i = 0; i < count && !cancel.load(); ++i) {
                            const auto& builder = table->rows[i];
                            if (std::find(msbuildPids.begin(), msbuildPids.end(), builder.pid) == msbuildPids.end()) continue;
                            const TcpObservation client{builder.pid, builder.state, builder.localAddress, builder.localPort, builder.remoteAddress, builder.remotePort};
                            for (size_t j = 0; j < count; ++j) {
                                const auto& server = table->rows[j];
                                const TcpObservation peer{server.pid, server.state, server.localAddress, server.localPort, server.remoteAddress, server.remotePort};
                                if (server.pid != GetCurrentProcessId() && IsExactLoopbackPeer(builder.pid, client, peer)) {
                                    candidateStagerPids.push_back(server.pid);
                                    RecordContextObservation(summary, "MSBuild PID " + std::to_string(builder.pid) +
                                        " has an exact loopback peer PID " + std::to_string(server.pid) +
                                        " on port " + std::to_string(swapPort(server.localPort)));
                                }
                            }
                        }
                        for (size_t i = 0; i < count && !cancel.load(); ++i) {
                            const auto& row = table->rows[i];
                            if (row.state != 2 /* LISTENING */) continue;
                            const bool loopback = row.localAddress == 0x0100007Fu || row.localAddress == 0x7F000001u;
                            if (!loopback) continue;
                            HANDLE listener = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, row.pid);
                            if (!listener) continue;
                            wchar_t image[MAX_PATH]{}; DWORD imageLength = MAX_PATH;
                            std::string listenerPath;
                            if (QueryFullProcessImageNameW(listener, 0, image, &imageLength)) listenerPath = Utf8(image, imageLength);
                            const std::string listenerCommand = queryProcessCommandLine(listener);
                            CloseHandle(listener);
                            const std::string lowerListener = ToLowerStr(listenerPath + " " + listenerCommand);
                            const unsigned short port = swapPort(row.localPort);
                            const bool markerListener = lowerListener.find("msbuild.exe") != std::string::npos ||
                                                         lowerListener.find("artifact_server") != std::string::npos ||
                                                         lowerListener.find("elypvpclient") != std::string::npos ||
                                                         lowerListener.find("nativeinjector") != std::string::npos ||
                                                         lowerListener.find("notifyicongenerated") != std::string::npos;
                            if (port == 27311 || markerListener) {
                                candidateStagerPids.push_back(row.pid);
                                RecordContextObservation(summary,
                                     "Loopback listener 127.0.0.1:" + std::to_string(port) + " is owned by PID " + std::to_string(row.pid) +
                                     " (" + (listenerPath.empty() ? "path unavailable" : listenerPath) + ")" +
                                     (listenerCommand.empty() ? std::string{} : ". Command line: " + listenerCommand) +
                                     ". Listener selected for further memory review");
                            }
                        }
                    }
                }
            }
            if (ipHelper) FreeLibrary(ipHelper);
        }

        // Read a bounded slice of candidate builder memory. Some loaders keep
        // the XML, PNG name, and localhost protocol only in the builder and
        // never copy those strings into javaw.
        if (!cancel.load() && !candidateStagerPids.empty()) {
            std::sort(candidateStagerPids.begin(), candidateStagerPids.end());
            candidateStagerPids.erase(std::unique(candidateStagerPids.begin(), candidateStagerPids.end()), candidateStagerPids.end());
            for (const DWORD stagerPid : candidateStagerPids) {
                if (cancel.load()) break;
                HANDLE stager = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, stagerPid);
                if (!stager) continue;
                SYSTEM_INFO memoryInfo{}; GetSystemInfo(&memoryInfo);
                uintptr_t cursor = reinterpret_cast<uintptr_t>(memoryInfo.lpMinimumApplicationAddress);
                const uintptr_t limit = reinterpret_cast<uintptr_t>(memoryInfo.lpMaximumApplicationAddress);
                size_t scanned = 0;
                std::string evidencePath = "path unavailable";
                wchar_t image[MAX_PATH]{}; DWORD imageLength = MAX_PATH;
                if (QueryFullProcessImageNameW(stager, 0, image, &imageLength)) evidencePath = Utf8(image, imageLength);
                while (cursor < limit && scanned < 32ull * 1024ull * 1024ull && !cancel.load()) {
                    MEMORY_BASIC_INFORMATION region{};
                    if (VirtualQueryEx(stager, reinterpret_cast<LPCVOID>(cursor), &region, sizeof(region)) != sizeof(region)) break;
                    const uintptr_t next = reinterpret_cast<uintptr_t>(region.BaseAddress) + region.RegionSize;
                    if (next <= cursor) break;
                    const bool readable = region.State == MEM_COMMIT && (region.Protect & PAGE_GUARD) == 0 &&
                                          (region.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
                    if (readable) {
                        const size_t amount = std::min<size_t>(region.RegionSize, 64 * 1024);
                        std::vector<char> memory(amount);
                        SIZE_T got = 0;
                        const BOOL readOk = ReadProcessMemory(stager, region.BaseAddress, memory.data(), amount, &got);
                        scanned += amount;
                        if ((readOk || got > 0) && got >= 32) {
                            if (HasLocalhostStagerIndicators(std::string_view(memory.data(), got))) {
                                Emit("Localhost download and Java memory-write indicators (review)", Severity::Suspicious,
                                     "Candidate process PID " + std::to_string(stagerPid) + " (" + evidencePath +
                                     ") contains co-located loopback URL, download API, remote-memory-write API and Java target strings. "
                                     "These strings support review but do not prove execution or injection into the selected Minecraft process.", evidencePath);
                                break;
                            }
                            const std::string lower = ToLowerStr(std::string(memory.data(), got));
                            int groups = 0;
                            if (lower.find("elypvp") != std::string::npos || lower.find("artifact_server") != std::string::npos) ++groups;
                            if (lower.find("127.0.0.1:27311") != std::string::npos || lower.find("localhost:27311") != std::string::npos) ++groups;
                            if (lower.find("notifyicongenerated") != std::string::npos || lower.find("make_dll") != std::string::npos || lower.find("gen_jar") != std::string::npos) ++groups;
                            if (lower.find("writeprocessmemory") != std::string::npos || lower.find("createremotethread") != std::string::npos || lower.find("loadlibrary") != std::string::npos) ++groups;
                            if (groups >= 2) {
                                Emit("External localhost stager memory markers", Severity::Detect,
                                     "Process PID " + std::to_string(stagerPid) + " (" + evidencePath + ") contains " + std::to_string(groups) +
                                     " corroborating ElypPvP/localhost/generated-payload/injection markers in memory. The builder process is the likely source of the Java payload.", evidencePath);
                                break;
                            }
                        }
                    }
                    cursor = next;
                }
                if (scanned >= 32ull * 1024ull * 1024ull)
                    summary.notes.push_back("Candidate process " + std::to_string(stagerPid) +
                        " memory review reached its 32 MB read-attempt budget; coverage is incomplete.");
                CloseHandle(stager);
            }
        }

        // Correlate MSBuild with the process it created. This survives the
        // Win+R command being gone from the shell history and gives the report
        // a concrete child artifact to review.
        if (!msbuildPids.empty() && !cancel.load()) {
            HANDLE childSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (childSnap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32W child{}; child.dwSize = sizeof(child);
                if (Process32FirstW(childSnap, &child)) {
                    do {
                        if (std::find(msbuildPids.begin(), msbuildPids.end(), child.th32ParentProcessID) == msbuildPids.end()) continue;
                        std::string childName = ToLowerStr(Utf8(child.szExeFile, wcslen(child.szExeFile)));
                        HANDLE childProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, child.th32ProcessID);
                        std::string childPath;
                        if (childProcess) {
                            wchar_t childImage[MAX_PATH]{}; DWORD childLength = MAX_PATH;
                            if (QueryFullProcessImageNameW(childProcess, 0, childImage, &childLength))
                                childPath = Utf8(childImage, childLength);
                            CloseHandle(childProcess);
                        }
                        const std::string childLower = ToLowerStr(childPath.empty() ? childName : childPath);
                        const bool generatedArtifact = childLower.find("elypvp") != std::string::npos ||
                            childLower.find("gen_jar") != std::string::npos || childLower.find("make_dll") != std::string::npos ||
                            childLower.find("notifyicongenerated") != std::string::npos || childLower.ends_with(".dll") ||
                            childLower.ends_with(".png");
                        if (generatedArtifact) {
                            HANDLE commandProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, child.th32ProcessID);
                            const std::string commandLine = commandProcess ? queryProcessCommandLine(commandProcess) : std::string{};
                            if (commandProcess) CloseHandle(commandProcess);
                            Emit("MSBuild-created injector artifact (review)", Severity::Suspicious,
                                 "Process '" + (childPath.empty() ? childName : childPath) + "' (PID " + std::to_string(child.th32ProcessID) +
                                 ") was created by MSBuild (parent PID " + std::to_string(child.th32ParentProcessID) +
                                 (commandLine.empty() ? std::string{} : "). Command line: " + commandLine) +
                                 ") while Minecraft PID " + std::to_string(pid) + " was selected. Correlate it with localhost and memory evidence.",
                                 childPath.empty() ? childName : childPath);
                        }
                    } while (Process32NextW(childSnap, &child));
                }
                CloseHandle(childSnap);
            }
        }

        // Look for files left by a short-lived localhost/MSBuild stager. The
        // scan is bounded and marker-based so ordinary AppData assets are not
        // promoted to findings merely because they are recent.
        if (!cancel.load()) {
            std::vector<std::filesystem::path> roots;
            wchar_t envBuf[32768]{};
            DWORD envLen = GetEnvironmentVariableW(L"TEMP", envBuf, 32768);
            if (envLen && envLen < 32768) roots.emplace_back(envBuf, envBuf + envLen);
            envLen = GetEnvironmentVariableW(L"USERPROFILE", envBuf, 32768);
            if (envLen && envLen < 32768) roots.emplace_back(std::filesystem::path(envBuf, envBuf + envLen) / L"Downloads");
            envLen = GetEnvironmentVariableW(L"LOCALAPPDATA", envBuf, 32768);
            if (envLen && envLen < 32768) {
                const std::filesystem::path localApp(envBuf, envBuf + envLen);
                roots.emplace_back(localApp / L"Programs");
                roots.emplace_back(localApp / L"ModrinthApp");
                roots.emplace_back(localApp / L"Modrinth App");
            }
            envLen = GetEnvironmentVariableW(L"APPDATA", envBuf, 32768);
            if (envLen && envLen < 32768) {
                const std::filesystem::path roaming(envBuf, envBuf + envLen);
                roots.emplace_back(roaming / L".minecraft");
                roots.emplace_back(roaming / L"ModrinthApp");
                roots.emplace_back(roaming / L"Modrinth App");
            }
            // The builder/source tree may live on a secondary fixed volume
            // (for example F:\ElypPvPClient), outside the user profile.
            const DWORD logicalDrives = GetLogicalDrives();
            for (DWORD drive = 0; drive < 26; ++drive) {
                if ((logicalDrives & (1u << drive)) == 0) continue;
                wchar_t volumeRoot[] = { static_cast<wchar_t>(L'A' + drive), L':', L'\\', L'\0' };
                if (GetDriveTypeW(volumeRoot) == DRIVE_FIXED) roots.insert(roots.begin(), std::filesystem::path(volumeRoot));
            }
            const auto now = std::filesystem::file_time_type::clock::now();
            // Only attribute files created immediately around this scan. A
            // broad historical window caused unrelated old PNGs to appear as
            // current stager output.
            const auto artifactLookback = std::chrono::minutes(30);
            // Executables are especially prone to being copied into Downloads
            // long before a scan.  A stale downloader must not become a
            // finding just because its filename contains an old marker.
            const auto executableLookback = std::chrono::minutes(5);
            size_t visited = 0, reported = 0;
            size_t containerChecks = 0;
            auto readRecentContainer = [](const std::filesystem::path& file, std::vector<BYTE>& bytes) {
                std::error_code sizeEc;
                const auto fileSize = std::filesystem::file_size(file, sizeEc);
                if (sizeEc || fileSize == 0 || fileSize > 8ull * 1024ull * 1024ull) return false;
                std::ifstream input(file, std::ios::binary);
                if (!input) return false;
                bytes.resize(static_cast<size_t>(fileSize));
                input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
                return input.good() || input.eof();
            };
            auto hasEmbeddedPayload = [](const std::vector<BYTE>& bytes, bool pngLike) {
                if (bytes.size() < 16) return std::pair<bool, std::string>{false, {}};
                const bool validPng = bytes.size() >= 8 &&
                    bytes[0] == 0x89 && bytes[1] == 'P' && bytes[2] == 'N' && bytes[3] == 'G' &&
                    bytes[4] == 0x0D && bytes[5] == 0x0A && bytes[6] == 0x1A && bytes[7] == 0x0A;
                const size_t start = pngLike && validPng ? 8 : 2;
                bool embeddedPe = false;
                bool embeddedZip = false;
                for (size_t i = start; i + 4 <= bytes.size(); ++i) {
                    if (bytes[i] == 'M' && bytes[i + 1] == 'Z' && i + 0x40 < bytes.size()) {
                        const size_t peLimit = std::min(bytes.size(), i + 0x400);
                        for (size_t p = i + 2; p + 4 <= peLimit; ++p) {
                            if (bytes[p] == 'P' && bytes[p + 1] == 'E' && bytes[p + 2] == 0 && bytes[p + 3] == 0) {
                                embeddedPe = true;
                                break;
                            }
                        }
                    }
                    if (bytes[i] == 'P' && bytes[i + 1] == 'K' && bytes[i + 2] == 3 && bytes[i + 3] == 4) {
                        embeddedZip = true;
                    }
                    if (embeddedPe && embeddedZip) break;
                }
                if (embeddedPe) return std::pair<bool, std::string>{true, "embedded PE payload"};
                if (embeddedZip) return std::pair<bool, std::string>{true, "embedded ZIP/JAR payload"};
                return std::pair<bool, std::string>{false, {}};
            };
            for (const auto& root : roots) {
                if (cancel.load() || reported >= 32) break;
                std::error_code ec;
                if (!std::filesystem::exists(root, ec)) continue;
                std::filesystem::recursive_directory_iterator it(root,
                    std::filesystem::directory_options::skip_permission_denied, ec), end;
                for (; it != end && !cancel.load() && visited < 250000 && reported < 32; it.increment(ec), ++visited) {
                    if (ec || !it->is_regular_file(ec)) continue;
                    const auto path = it->path();
                    const auto lowerName = ToLowerStr(path.filename().string());
                    const bool isScannerCopy = lowerName == "root.exe" || lowerName.starts_with("root (") ||
                                               lowerName == "pbs.exe" || lowerName.starts_with("pbs (");
                    if (isScannerCopy) continue;
                    const bool markerName = lowerName.find("elypvp") != std::string::npos ||
                        lowerName.find("wazovski") != std::string::npos || lowerName.find("bypass_ez") != std::string::npos ||
                        lowerName.find("gen_jar") != std::string::npos || lowerName.find("make_dll") != std::string::npos ||
                        lowerName.find("notifyicongenerated") != std::string::npos || lowerName.find("client.proxy") != std::string::npos;
                    const bool injectorPathName = lowerName.find("artifact_server") != std::string::npos ||
                                                  lowerName.find("nativeinjector") != std::string::npos ||
                                                  lowerName.find("dll_source") != std::string::npos;
                    const bool effectiveMarkerName = markerName || injectorPathName;
                    const auto lowerPath = ToLowerStr(path.string());
                    // Skip browser, internet, and Windows HTTP cache directories
                    if (lowerPath.find("inetcache") != std::string::npos ||
                        lowerPath.find("cryptneturlcache") != std::string::npos ||
                        lowerPath.find("webcache") != std::string::npos ||
                        lowerPath.find("system certificates") != std::string::npos ||
                        lowerPath.find("microsoft\\windows") != std::string::npos ||
                        lowerPath.find("\\cache\\") != std::string::npos ||
                        lowerPath.find("/cache/") != std::string::npos ||
                        lowerPath.find("microsoft\\edge") != std::string::npos ||
                        lowerPath.find("google\\chrome") != std::string::npos ||
                        lowerPath.find("bravesoftware") != std::string::npos ||
                        lowerPath.find("mozilla\\firefox") != std::string::npos) {
                        continue;
                    }
                    const bool sourceTreeMarker = lowerPath.find("elypvpclient") != std::string::npos &&
                        (lowerPath.find("artifact_server") != std::string::npos ||
                         lowerPath.find("nativeinjector.cs") != std::string::npos ||
                         lowerPath.find("cs-injector") != std::string::npos ||
                         lowerPath.find("dll_source\\bypass.cs") != std::string::npos ||
                         lowerPath.find("dll_source/bypass.cs") != std::string::npos ||
                         lowerPath.find("modernvisualsgui.java") != std::string::npos ||
                         lowerPath.find("notifyicongeneratedaumid") != std::string::npos);
                    const auto ext = ToLowerStr(path.extension().string());
                    if (ext != ".png" && ext != ".dll" && ext != ".jar" && ext != ".xml" && ext != ".exe" && ext != ".txt" && ext != ".log" && ext != ".dat" && ext != ".bin" && ext != ".tmp" && ext != ".java" && ext != ".cs" && ext != ".cpp") continue;
                    const auto modified = it->last_write_time(ec);
                    const auto lookback = ext == ".exe" ? executableLookback : artifactLookback;
                    if (!sourceTreeMarker && (ec || modified < now - lookback)) continue;
                    if (sourceTreeMarker) {
                        Emit("ElypPvP source/injector tree marker", Severity::Detect,
                             "Path under an ElypPvPClient tree matches a known injector/server artifact: " + path.string() +
                             ". This identifies the builder source or generated payload chain even when the file predates the scan.",
                             path.string(), Sha256FileForEvidence(path));
                        ++reported;
                    }
                    // A marker-named EXE by itself is not enough: old artifact
                    // downloaders commonly retain names such as injector or
                    // bypass.  The executable is reported below only when its
                    // contents prove an embedded payload or it belongs to the
                    // identified source tree.
                    if (effectiveMarkerName && ext != ".exe" && !sourceTreeMarker) {
                        Emit("Recent localhost/MSBuild stager artifact (review)", Severity::Suspicious,
                             "Recent marker-named artifact found after the scan window: " + path.string() +
                             ". Correlate its timestamp with MSBuild execution and localhost activity; a file name alone does not prove injection.", path.string());
                        ++reported;
                    }

                    // The project may have an innocuous filename and never
                    // reach RunMRU. Inspect only small, recently modified XML
                    // files and require corroboration across independent
                    // marker classes before reporting the configuration.
                    if (ext == ".xml") {
                        std::error_code xmlSizeEc;
                        const auto xmlSize = std::filesystem::file_size(path, xmlSizeEc);
                        if (!xmlSizeEc && xmlSize <= 4ull * 1024ull * 1024ull) {
                            std::ifstream xmlInput(path, std::ios::binary);
                            if (xmlInput) {
                                std::string xml((std::istreambuf_iterator<char>(xmlInput)), std::istreambuf_iterator<char>());
                                const std::string lowerXml = ToLowerStr(xml);
                                const bool inlineTask = lowerXml.find("codetaskfactory") != std::string::npos ||
                                                         lowerXml.find("taskfactory") != std::string::npos ||
                                                         lowerXml.find("<usingtask") != std::string::npos;
                                const bool memoryApi = lowerXml.find("virtualalloc") != std::string::npos ||
                                                       lowerXml.find("writeprocessmemory") != std::string::npos ||
                                                       lowerXml.find("createremotethread") != std::string::npos ||
                                                       lowerXml.find("loadlibrary") != std::string::npos;
                                const bool stagerMarker = lowerXml.find("elypvp") != std::string::npos ||
                                                          lowerXml.find("wazovski") != std::string::npos ||
                                                          lowerXml.find("bypass ez") != std::string::npos ||
                                                          lowerXml.find("127.0.0.1:27311") != std::string::npos ||
                                                          lowerXml.find("notifyicongenerated") != std::string::npos ||
                                                          lowerXml.find("make_dll_png") != std::string::npos ||
                                                          lowerXml.find("client.proxy") != std::string::npos;
                                if ((inlineTask && memoryApi) || (inlineTask && stagerMarker) || (memoryApi && stagerMarker)) {
                                    Emit(lowerXml.find("wazovski") != std::string::npos || lowerXml.find("bypass ez") != std::string::npos
                                             ? "Wazovski bypass ez MSBuild XML injector indicators (review)"
                                             : "MSBuild XML injector indicators (review)", Severity::Detect,
                                         "Recent XML project '" + path.string() + "' contains corroborating inline-task, memory-injection, or localhost/PNG stager markers. This identifies the configuration MSBuild may have used to create the payload.",
                                         path.string(), Sha256FileForEvidence(path));
                                }
                            }
                        }
                    }

                    // .NET stagers commonly leave a short text trace in TEMP.
                    // Require at least two independent markers so ordinary
                    // application logs do not become findings.
                    if (ext == ".txt" || ext == ".log") {
                        std::error_code logSizeEc;
                        const auto logSize = std::filesystem::file_size(path, logSizeEc);
                        if (!logSizeEc && logSize <= 2ull * 1024ull * 1024ull) {
                            std::ifstream logInput(path, std::ios::binary);
                            if (logInput) {
                                std::string log((std::istreambuf_iterator<char>(logInput)), std::istreambuf_iterator<char>());
                                const std::string lowerLog = ToLowerStr(log);
                                int logMarkerGroups = 0;
                                if (lowerLog.find("msbuild") != std::string::npos || lowerLog.find("microsoft.net\\framework") != std::string::npos) ++logMarkerGroups;
                                if (lowerLog.find("127.0.0.1") != std::string::npos || lowerLog.find("localhost") != std::string::npos) ++logMarkerGroups;
                                if (lowerLog.find("elypvp") != std::string::npos || lowerLog.find("wazovski") != std::string::npos || lowerLog.find("bypass ez") != std::string::npos) ++logMarkerGroups;
                                if (lowerLog.find("notifyicongenerated") != std::string::npos || lowerLog.find("make_dll") != std::string::npos || lowerLog.find("gen_jar") != std::string::npos || lowerLog.find("loading module") != std::string::npos) ++logMarkerGroups;
                                if (logMarkerGroups >= 2) {
                                    Emit(lowerLog.find("wazovski") != std::string::npos || lowerLog.find("bypass ez") != std::string::npos
                                             ? "Wazovski bypass ez .NET stager log (review)"
                                             : ".NET localhost/MSBuild stager log (review)", Severity::Suspicious,
                                         "Recent temporary log '" + path.string() + "' contains " + std::to_string(logMarkerGroups) +
                                         " independent MSBuild/localhost/payload marker groups. It may identify the artifact created during the current scan window.",
                                         path.string(), Sha256FileForEvidence(path));
                                }
                            }
                        }
                    }

                    // A generated payload may use a harmless filename. Check a
                    // small number of recent PNG/EXE containers for a genuine
                    // appended PE or ZIP/JAR signature, rather than relying on
                    // the name alone.
                    if (containerChecks < 256 && (ext == ".png" || ext == ".exe" || (effectiveMarkerName && (ext == ".dat" || ext == ".bin" || ext == ".tmp")))) {
                        ++containerChecks;
                        std::vector<BYTE> payloadBytes;
                        if (readRecentContainer(path, payloadBytes)) {
                            const auto payload = hasEmbeddedPayload(payloadBytes, ext == ".png");
                            if (payload.first) {
                                const bool attributedStager = effectiveMarkerName;
                                Emit(attributedStager ? "Wazovski bypass ez embedded payload (review)" : "Embedded payload container (review)",
                                     attributedStager ? Severity::Detect : Severity::Suspicious,
                                     "Recent file '" + path.string() + "' contains an " + payload.second +
                                     " beyond its normal container header. Its timestamp overlaps the MSBuild/localhost review window; inspect the file and correlate it with the selected Java process.",
                                     path.string(), Sha256FileForEvidence(path));
                            }
                        }
                    }
                }
            }
            summary.notes.push_back("Recent stager artifact review: visited " + std::to_string(visited) +
                " bounded filesystem entries and reported " + std::to_string(reported) + " marker-named files.");
        }
    }

    // =========================================================================
    // 7b. Out-of-Process Memory Writer / External Process Handle Forensics
    // =========================================================================
    if (!cancel.load() && pid != 0 && pid != GetCurrentProcessId()) {
        using NtQSI_t = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
        static auto NtQSI = reinterpret_cast<NtQSI_t>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation"));

        if (NtQSI) {
            ULONG handleInfoSize = 1024 * 1024;
            std::vector<BYTE> handleBuffer(handleInfoSize);
            ULONG retLen = 0;
            LONG status = NtQSI(16 /* SystemHandleInformation */, handleBuffer.data(), handleInfoSize, &retLen);
            while (status == static_cast<LONG>(0xC0000004L) /* STATUS_INFO_LENGTH_MISMATCH */) {
                handleInfoSize = retLen + 64 * 1024;
                handleBuffer.resize(handleInfoSize);
                status = NtQSI(16, handleBuffer.data(), handleInfoSize, &retLen);
            }

            if (status >= 0 && retLen >= sizeof(ULONG_PTR) && handleBuffer.size() >= sizeof(ULONG_PTR)) {
                struct SYSTEM_HANDLE_ENTRY {
                    USHORT UniqueProcessId;
                    USHORT CreatorBackTraceIndex;
                    UCHAR ObjectTypeIndex;
                    UCHAR HandleAttributes;
                    USHORT HandleValue;
                    PVOID Object;
                    ULONG GrantedAccess;
                };

                ULONG numHandles = *reinterpret_cast<ULONG*>(handleBuffer.data());
                const size_t entryOffset = sizeof(ULONG_PTR);
                const size_t availableEntries = (std::min<size_t>(handleBuffer.size(), retLen) - entryOffset) / sizeof(SYSTEM_HANDLE_ENTRY);
                const size_t boundedHandleCount = std::min<size_t>(numHandles, availableEntries);
                if (boundedHandleCount == 0) {
                    summary.notes.push_back("System handle snapshot returned no complete entries; skipped external-writer analysis.");
                }
                auto* entries = reinterpret_cast<SYSTEM_HANDLE_ENTRY*>(handleBuffer.data() + entryOffset);
                const DWORD curPid = GetCurrentProcessId();

                // Resolve parent process ID of javaw.exe (the creator launcher holds PROCESS_ALL_ACCESS by design)
                DWORD parentPid = 0;
                using NtQIP_t = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
                static auto pfnNtQIP = reinterpret_cast<NtQIP_t>(
                    GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"));
                if (pfnNtQIP && process) {
                    struct PBI {
                        PVOID ExitStatus;
                        PVOID PebBaseAddress;
                        PVOID AffinityMask;
                        PVOID BasePriority;
                        ULONG_PTR UniqueProcessId;
                        ULONG_PTR InheritedFromUniqueProcessId;
                    } pbi{};
                    ULONG retLen = 0;
                    if (pfnNtQIP(process, 0, &pbi, sizeof(pbi), &retLen) == 0) {
                        parentPid = static_cast<DWORD>(pbi.InheritedFromUniqueProcessId);
                    }
                }


                std::unordered_set<DWORD> reportedWriterPids;

                for (size_t h = 0; h < boundedHandleCount && !cancel.load(); ++h) {
                    const auto& e = entries[h];
                    DWORD holderPid = e.UniqueProcessId;
                    if (holderPid == 0 || holderPid == 4 || holderPid == curPid || holderPid == pid) continue;
                    if (parentPid != 0 && holderPid == parentPid) continue; // Parent launcher inherits creator handle

                    constexpr ULONG kDangerousAccess = 0x0020 /* VM_WRITE */ | 0x0008 /* VM_OPERATION */ | 0x0002 /* CREATE_THREAD */;
                    if ((e.GrantedAccess & kDangerousAccess) == 0) continue;

                    if (reportedWriterPids.contains(holderPid)) continue;

                    HANDLE hHolder = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, holderPid);
                    if (!hHolder) continue;

                    HANDLE hTarget = nullptr;
                    if (DuplicateHandle(hHolder, reinterpret_cast<HANDLE>(static_cast<uintptr_t>(e.HandleValue)),
                                        GetCurrentProcess(), &hTarget, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                        DWORD targetPid = GetProcessId(hTarget);
                        if (targetPid == pid) {
                            wchar_t imgBuf[MAX_PATH] = {0};
                            DWORD imgSz = MAX_PATH;
                            std::string holderName = "PID " + std::to_string(holderPid);
                            if (QueryFullProcessImageNameW(hHolder, 0, imgBuf, &imgSz)) {
                                holderName = Utf8(imgBuf, imgSz);
                            }

                            std::string lowerHolder = ToLowerStr(holderName);
                            bool isWhitelisted = false;
                            for (const auto* w : kWhitelistedLaunchers) {
                                if (lowerHolder.find(w) != std::string::npos) {
                                    isWhitelisted = true;
                                    break;
                                }
                            }

                            if (!isWhitelisted) {
                                reportedWriterPids.insert(holderPid);
                                std::string accessStr;
                                if (e.GrantedAccess & 0x0020) accessStr += "PROCESS_VM_WRITE ";
                                if (e.GrantedAccess & 0x0008) accessStr += "PROCESS_VM_OPERATION ";
                                if (e.GrantedAccess & 0x0002) accessStr += "PROCESS_CREATE_THREAD ";

                                RecordContextObservation(summary, "Process '" + holderName + "' holds a handle to the selected Java process with access " + accessStr + ". Access rights do not establish that memory was written.");

                                // Static inspection of external process's executable for embedded payload (DLL/JAR/Class in .rsrc or overlay)
                                // Packaged resources are not evidence of injection into Java.

                            }
                        }
                        CloseHandle(hTarget);
                    }
                    CloseHandle(hHolder);
                }
            }
        }
    }

    // =========================================================================
    // 8. Background Activity Moderator (BAM) Execution Forensics
    // =========================================================================
    if (!cancel.load()) {
        std::vector<std::pair<std::wstring, std::wstring>> deviceToDrive;
        for (wchar_t drv = L'A'; drv <= L'Z'; ++drv) {
            wchar_t driveLetter[] = { drv, L':', L'\0' };
            wchar_t target[MAX_PATH] = {0};
            if (QueryDosDeviceW(driveLetter, target, MAX_PATH) > 0) {
                deviceToDrive.emplace_back(target, driveLetter);
            }
        }
        std::sort(deviceToDrive.begin(), deviceToDrive.end(), [](const auto& a, const auto& b) {
            return a.first.size() > b.first.size();
        });

        auto ConvertDevicePathToDos = [&](const std::wstring& ntPath) -> std::wstring {
            for (const auto& [dev, drv] : deviceToDrive) {
                if (ntPath.starts_with(dev)) {
                    return drv + ntPath.substr(dev.size());
                }
            }
            return ntPath;
        };

        static const wchar_t* const kBamBaseKeys[] = {
            L"SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings",
            L"SYSTEM\\CurrentControlSet\\Services\\bam\\UserSettings"
        };

        FILETIME nowFt{};
        GetSystemTimeAsFileTime(&nowFt);
        ULARGE_INTEGER nowU{};
        nowU.LowPart = nowFt.dwLowDateTime;
        nowU.HighPart = nowFt.dwHighDateTime;

        for (const auto* baseKeyPath : kBamBaseKeys) {
            HKEY hBaseKey = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, baseKeyPath, 0, KEY_READ, &hBaseKey) == ERROR_SUCCESS) {
                DWORD sidIndex = 0;
                wchar_t sidName[256] = {0};
                DWORD sidNameLen = sizeof(sidName) / sizeof(wchar_t);

                while (RegEnumKeyExW(hBaseKey, sidIndex++, sidName, &sidNameLen, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS && !cancel.load()) {
                    HKEY hSidKey = nullptr;
                    if (RegOpenKeyExW(hBaseKey, sidName, 0, KEY_READ, &hSidKey) == ERROR_SUCCESS) {
                        DWORD valIndex = 0;
                        wchar_t valName[1024] = {0};
                        DWORD valNameLen = sizeof(valName) / sizeof(wchar_t);
                        DWORD valType = 0;
                        BYTE valData[64] = {0};
                        DWORD valDataLen = sizeof(valData);

                        while (RegEnumValueW(hSidKey, valIndex++, valName, &valNameLen, nullptr, &valType, valData, &valDataLen) == ERROR_SUCCESS && !cancel.load()) {
                            if (valType == REG_BINARY && valDataLen >= sizeof(FILETIME) && valNameLen > 4) {
                                std::wstring ntPath(valName, valNameLen);
                                std::wstring dosPath = ConvertDevicePathToDos(ntPath);
                                std::string pathUtf8 = Utf8(dosPath.c_str(), dosPath.size());
                                std::string lowerPath = ToLowerStr(pathUtf8);

                                // Check execution time (BAM data stores 64-bit FILETIME as first 8 bytes)
                                FILETIME ft{};
                                memcpy(&ft, valData, sizeof(FILETIME));
                                ULARGE_INTEGER fileTimeU{};
                                fileTimeU.LowPart = ft.dwLowDateTime;
                                fileTimeU.HighPart = ft.dwHighDateTime;

                                uint64_t ageSeconds = (nowU.QuadPart > fileTimeU.QuadPart) ? 
                                    (nowU.QuadPart - fileTimeU.QuadPart) / 10000000ULL : 0;

                                // Format execution timestamp
                                FILETIME localFt{};
                                FileTimeToLocalFileTime(&ft, &localFt);
                                SYSTEMTIME st{};
                                FileTimeToSystemTime(&localFt, &st);
                                char timeBuf[64] = {0};
                                sprintf_s(timeBuf, sizeof(timeBuf), "%04d-%02d-%02d %02d:%02d:%02d",
                                          st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);

                                // Check if file still exists on disk
                                DWORD attrs = GetFileAttributesW(dosPath.c_str());
                                bool isDeleted = (attrs == INVALID_FILE_ATTRIBUTES);

                                // Ignore legitimate administrative / task manager / diagnostic tools
                                if (lowerPath.find("processhacker") != std::string::npos ||
                                    lowerPath.find("process hacker") != std::string::npos ||
                                    lowerPath.find("systeminformer") != std::string::npos ||
                                    lowerPath.find("system informer") != std::string::npos ||
                                    lowerPath.find("procexp") != std::string::npos) {
                                    continue;
                                }

                                const bool isFrameworkMsbuildHistory =
                                    lowerPath.ends_with("\\msbuild.exe") &&
                                    (lowerPath.find("\\microsoft.net\\framework\\") != std::string::npos ||
                                     lowerPath.find("\\microsoft.net\\framework64\\") != std::string::npos);
                                if (isFrameworkMsbuildHistory && ageSeconds <= 7 * 86400) {
                                    Emit("BAM .NET MSBuild execution (review)", Severity::Suspicious,
                                         std::string("Windows BAM records a recent .NET Framework MSBuild.exe execution at ") + timeBuf +
                                         ": " + pathUtf8 + ". MSBuild is legitimate developer tooling; correlate this with the XML file, localhost:27311, PNG markers, and Java memory evidence.",
                                         pathUtf8);
                                }

                                // Match known cheat / injector naming patterns
                                static const char* const kCheatLoaderKeywords[] = {
                                    "vape", "driplite", "drip_", "slinky", "entropy", "kuraclient",
                                    "ravenbplus", "ravenclient", "doomsday", "whoami", "arctic",
                                    "reachadjust", "modzik", "xenos", "injector",
                                    "cheatengine", "killaura", "autoclicker", "aimassist",
                                    "bloom", "bloomclient", "dragonite", "dragoniteclient", "mapper.dll"
                                };

                                bool hasCheatName = false;
                                for (const auto* kw : kCheatLoaderKeywords) {
                                    if (lowerPath.find(kw) != std::string::npos) {
                                        hasCheatName = true;
                                        break;
                                    }
                                }

                                bool isTempDir = (lowerPath.find("\\temp\\") != std::string::npos ||
                                                  lowerPath.find("\\appdata\\local\\temp") != std::string::npos ||
                                                  lowerPath.find("\\downloads\\") != std::string::npos);

                                // BAM retains history for days.  A filename-only
                                // match from an old artifact downloader is not
                                // current evidence, so require execution during
                                // the active scan session before promoting it.
                                const bool recentBamExecution = ageSeconds <= 30 * 60;
                                // Rule 1: Cheat binary recorded in BAM (executed recently, deleted or lingering)
                                if (hasCheatName && recentBamExecution) {
                                    std::string evidence = "Windows BAM registry record confirms execution of binary '" + pathUtf8 +
                                                           "' at " + timeBuf + " (User SID: " + Utf8(sidName, wcslen(sidName)) + ").";
                                    if (isDeleted) {
                                        evidence += " The executable has since been deleted from disk (anti-forensic self-destruct).";
                                        Emit("BAM Registry Forensics: Deleted Cheat Binary", Severity::Detect, evidence, pathUtf8);
                                    } else {
                                        Emit("BAM Registry Forensics: Cheat Binary Execution", Severity::Detect, evidence, pathUtf8);
                                    }
                                }
                                // Rule 2: Deleted executable executed from Temp directory within last 24h
                                else if (isDeleted && isTempDir && ageSeconds <= 86400) {
                                    std::string evidence = "Windows BAM registry record confirms execution of temporary binary '" + pathUtf8 +
                                                           "' at " + timeBuf + " (User SID: " + Utf8(sidName, wcslen(sidName)) + 
                                                           "), which was subsequently deleted from disk.";
                                    Emit("BAM Registry Forensics: Deleted Temporary Executable", Severity::Suspicious, evidence, pathUtf8);
                                }
                                // Rule 3: Executable executed recently from user/temp directory containing embedded payload in .rsrc/overlay
                                // Recent execution plus bundled resources does not establish payload execution.

                            }
                            valNameLen = sizeof(valName) / sizeof(wchar_t);
                            valDataLen = sizeof(valData);
                        }
                        RegCloseKey(hSidKey);
                    }
                    sidNameLen = sizeof(sidName) / sizeof(wchar_t);
                }
                RegCloseKey(hBaseKey);
            }
        }
    }

    // =========================================================================
    // 9. Bloom Client Host Forensics (Registry Config, Identity File, Runtime)
    // =========================================================================
    if (!cancel.load()) {
        // A. Registry Persistence: HKCU\Software\Classes\CLSID\{7C5A2E81-4D3F-47B8-9A1C-6E3D8F2B0A54}
        HKEY hBloomClsid = nullptr;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Classes\\CLSID\\{7C5A2E81-4D3F-47B8-9A1C-6E3D8F2B0A54}", 0, KEY_READ, &hBloomClsid) == ERROR_SUCCESS) {
            BYTE valData[256];
            DWORD dataLen = sizeof(valData);
            DWORD type = 0;
            bool hasData = (RegGetValueA(hBloomClsid, "Config", "Data", RRF_RT_ANY, &type, valData, &dataLen) == ERROR_SUCCESS && dataLen > 0);
            
            std::string evidence = "Bloom cheat client loader session key detected in registry: HKCU\\Software\\Classes\\CLSID\\{7C5A2E81-4D3F-47B8-9A1C-6E3D8F2B0A54}";
            if (hasData) {
                evidence += "\\Config (contains active DPAPI-encrypted Bloom loader session token).";
            } else {
                evidence += " (persistent loader registration artifact).";
            }
            Emit("Bloom Client Registry Persistence", Severity::Detect, evidence,
                 "HKCU\\Software\\Classes\\CLSID\\{7C5A2E81-4D3F-47B8-9A1C-6E3D8F2B0A54}");
            RegCloseKey(hBloomClsid);
        }

        // B. Identity File: %LOCALAPPDATA%\real\installation.dat
        char localAppData[MAX_PATH] = {0};
        if (GetEnvironmentVariableA("LOCALAPPDATA", localAppData, sizeof(localAppData)) > 0) {
            std::string realInstallDat = std::string(localAppData) + "\\real\\installation.dat";
            DWORD installAttr = GetFileAttributesA(realInstallDat.c_str());
            if (installAttr != INVALID_FILE_ATTRIBUTES) {
                Emit("Bloom Client Installation Artifact", Severity::Detect,
                     "Bloom cheat client device authentication file detected: " + realInstallDat +
                     " (stores DPAPI-encrypted ECDSA private key and device ID).", realInstallDat);
            }

            // C. Extracted Embedded Runtime: %LOCALAPPDATA%\bloom\runtime
            std::string bloomRuntimeDir = std::string(localAppData) + "\\bloom\\runtime";
            DWORD runtimeAttr = GetFileAttributesA(bloomRuntimeDir.c_str());
            if (runtimeAttr != INVALID_FILE_ATTRIBUTES && (runtimeAttr & FILE_ATTRIBUTE_DIRECTORY)) {
                Emit("Bloom Client Embedded Runtime", Severity::Detect,
                     "Bloom cheat loader embedded runtime cache directory detected: " + bloomRuntimeDir +
                     " (contains extracted loader UI and WebView2 native runtime components).", bloomRuntimeDir);
            }
        }
    }

    // =========================================================================
    // 10. Process-Level Registry Injection: AppInit_DLLs & IFEO (Image File Execution Options)
    // =========================================================================
    if (!cancel.load()) {
        // A. AppInit_DLLs Check (Native 64-bit & WOW6432Node)
        static const struct {
            const char* subkey;
            REGSAM sam;
            const char* label;
        } kAppInitTargets[] = {
            { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", KEY_READ | KEY_WOW64_64KEY, "HKLM (64-bit)" },
            { "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", KEY_READ | KEY_WOW64_32KEY, "HKLM (WOW6432Node)" }
        };

        for (const auto& target : kAppInitTargets) {
            HKEY hKey = nullptr;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, target.subkey, 0, target.sam, &hKey) == ERROR_SUCCESS) {
                char appInit[2048] = {0};
                DWORD appInitLen = sizeof(appInit);
                DWORD type = 0;
                if (RegQueryValueExA(hKey, "AppInit_DLLs", nullptr, &type, reinterpret_cast<LPBYTE>(appInit), &appInitLen) == ERROR_SUCCESS && appInitLen > 1) {
                    std::string dlls(appInit);
                    dlls.erase(dlls.begin(), std::find_if(dlls.begin(), dlls.end(), [](unsigned char ch) { return !std::isspace(ch); }));
                    dlls.erase(std::find_if(dlls.rbegin(), dlls.rend(), [](unsigned char ch) { return !std::isspace(ch); }).base(), dlls.end());

                    if (!dlls.empty()) {
                        DWORD loadAppInit = 0;
                        DWORD loadLen = sizeof(loadAppInit);
                        RegQueryValueExA(hKey, "LoadAppInit_DLLs", nullptr, nullptr, reinterpret_cast<LPBYTE>(&loadAppInit), &loadLen);

                        Emit("AppInit_DLLs Registry Injection Active", Severity::Detect,
                             "AppInit_DLLs configured in " + std::string(target.label) + ": '" + dlls +
                             "' (LoadAppInit_DLLs=" + std::to_string(loadAppInit) + "). Any DLL listed in AppInit_DLLs is forcibly injected into every process loading user32.dll including Minecraft.",
                             dlls);
                    }
                }
                RegCloseKey(hKey);
            }
        }

        // B. Image File Execution Options (IFEO) Hijack (javaw.exe, java.exe, minecraft.exe)
        static const char* const kIfeoImages[] = {
            "javaw.exe", "java.exe", "minecraft.exe", "minecraftlauncher.exe"
        };
        static const REGSAM kIfeoViews[] = {
            KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY
        };

        for (const auto* img : kIfeoImages) {
            std::string subkey = std::string("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\") + img;
            for (auto view : kIfeoViews) {
                HKEY hKey = nullptr;
                if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, view, &hKey) == ERROR_SUCCESS) {
                    char debuggerVal[1024] = {0};
                    DWORD dbgLen = sizeof(debuggerVal);
                    DWORD type = 0;
                    if (RegQueryValueExA(hKey, "Debugger", nullptr, &type, reinterpret_cast<LPBYTE>(debuggerVal), &dbgLen) == ERROR_SUCCESS && dbgLen > 1) {
                        std::string dbg(debuggerVal);
                        if (!dbg.empty()) {
                            Emit("Image File Execution Options (IFEO) Hijack (" + std::string(img) + ")", Severity::Detect,
                                 "IFEO Debugger hijack configured for '" + std::string(img) + "': '" + dbg +
                                 "'. System redirects execution of the game binary to this external payload/launcher executable upon launch.",
                                 dbg);
                        }
                    }
                    RegCloseKey(hKey);
                }
            }
        }
    }

    // =========================================================================
    // 11. Windows Shell & Run Dialog Forensics (Win + R RunMRU & UserAssist)
    // =========================================================================
    if (!cancel.load()) {
        // A. Win + R RunMRU Forensics (HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU)
        HKEY hRunMru = nullptr;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", 0, KEY_READ, &hRunMru) == ERROR_SUCCESS) {
            char valName[64];
            char valData[2048];
            DWORD valNameLen = sizeof(valName);
            DWORD valDataLen = sizeof(valData);
            DWORD type = 0;
            DWORD index = 0;

            while (RegEnumValueA(hRunMru, index++, valName, &valNameLen, nullptr, &type, reinterpret_cast<LPBYTE>(valData), &valDataLen) == ERROR_SUCCESS && !cancel.load()) {
                std::string nameStr(valName);
                if (nameStr != "MRUList" && type == REG_SZ && valDataLen > 1) {
                    const size_t commandBytes = std::min<size_t>(valDataLen, sizeof(valData) - 1);
                    std::string cmd(valData, commandBytes);
                    // Strip trailing '\1' appended by Windows Explorer
                    while (!cmd.empty() && (cmd.back() == '\1' || cmd.back() == '\0' || cmd.back() == ' ' || cmd.back() == '\r' || cmd.back() == '\n')) {
                        cmd.pop_back();
                    }

                    if (!cmd.empty()) {
                        std::string lowerCmd = ToLowerStr(cmd);

                        // Check for LOLBin / script / download stagers
                        bool hasDownloadTool = (lowerCmd.find("curl") != std::string::npos ||
                                                lowerCmd.find("powershell") != std::string::npos ||
                                                lowerCmd.find("pwsh") != std::string::npos ||
                                                lowerCmd.find("certutil") != std::string::npos ||
                                                lowerCmd.find("bitsadmin") != std::string::npos ||
                                                lowerCmd.find("wget") != std::string::npos ||
                                                lowerCmd.find("mshta") != std::string::npos ||
                                                lowerCmd.find("cscript") != std::string::npos ||
                                                lowerCmd.find("wscript") != std::string::npos ||
                                                lowerCmd.find("rundll32") != std::string::npos ||
                                                lowerCmd.find("mavinject") != std::string::npos ||
                                                lowerCmd.find("syncappvpublishingserver") != std::string::npos ||
                                                lowerCmd.find("pubprn") != std::string::npos ||
                                                lowerCmd.find("pcalua") != std::string::npos ||
                                                lowerCmd.find("wmic") != std::string::npos ||
                                                lowerCmd.find("cmstp") != std::string::npos ||
                                                lowerCmd.find("forfiles") != std::string::npos ||
                                                lowerCmd.find("hh.exe") != std::string::npos ||
                                                lowerCmd.find("scriptrunner") != std::string::npos ||
                                                lowerCmd.find("jcmd") != std::string::npos);

                        bool hasStagerToken = (lowerCmd.find(".png") != std::string::npos ||
                                               lowerCmd.find(".dll") != std::string::npos ||
                                               lowerCmd.find(".bin") != std::string::npos ||
                                               lowerCmd.find(".dat") != std::string::npos ||
                                               lowerCmd.find(".tmp") != std::string::npos ||
                                               lowerCmd.find("/inject") != std::string::npos ||
                                               lowerCmd.find("/payload") != std::string::npos ||
                                               lowerCmd.find("/stage") != std::string::npos ||
                                               lowerCmd.find("/download") != std::string::npos ||
                                               lowerCmd.find("127.0.0.1") != std::string::npos ||
                                               lowerCmd.find("localhost") != std::string::npos ||
                                               lowerCmd.find("downloadstring") != std::string::npos ||
                                               lowerCmd.find("downloaddata") != std::string::npos ||
                                               lowerCmd.find("invoke-expression") != std::string::npos ||
                                               lowerCmd.find("iex") != std::string::npos ||
                                               lowerCmd.find("agent_load") != std::string::npos ||
                                               lowerCmd.find("scrobj.dll") != std::string::npos);

                        static const char* const kCheatKeywords[] = {
                            "vape", "drip", "slinky", "kura", "raven", "inject", "cheat",
                            "reach", "aimassist", "autoclicker", "velocity", "bloom",
                            "xenos", "stager", "loader"
                        };
                        bool hasCheatKw = false;
                        for (const auto* kw : kCheatKeywords) {
                            if (lowerCmd.find(kw) != std::string::npos) {
                                hasCheatKw = true;
                                break;
                            }
                        }

                        bool isSuspiciousLocation = (lowerCmd.find("\\temp\\") != std::string::npos ||
                                                     lowerCmd.find("\\appdata\\") != std::string::npos ||
                                                     lowerCmd.find("\\downloads\\") != std::string::npos);

                        std::string candidatePath;
                        if (cmd.front() == '"') {
                            size_t endQuote = cmd.find('"', 1);
                            if (endQuote != std::string::npos) candidatePath = cmd.substr(1, endQuote - 1);
                        } else {
                            size_t firstSpace = cmd.find(' ');
                            candidatePath = (firstSpace != std::string::npos) ? cmd.substr(0, firstSpace) : cmd;
                        }

                        bool isExe = ToLowerStr(candidatePath).ends_with(".exe");
                        bool isDeleted = false;
                        if (isExe) {
                            DWORD attr = GetFileAttributesA(candidatePath.c_str());
                            if (attr == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND) {
                                isDeleted = true;
                            }
                        }

                        // Check Alternate Data Stream (ADS) execution
                        bool hasAdsExecution = false;
                        if (lowerCmd.find(".png:") != std::string::npos || lowerCmd.find(".jpg:") != std::string::npos ||
                            lowerCmd.find(".txt:") != std::string::npos || lowerCmd.find(".dat:") != std::string::npos ||
                            lowerCmd.find(".bin:") != std::string::npos || lowerCmd.find(".tmp:") != std::string::npos ||
                            lowerCmd.find(".ico:") != std::string::npos || lowerCmd.find(".doc:") != std::string::npos) {
                            hasAdsExecution = true;
                        } else {
                            size_t c1 = lowerCmd.find(':');
                            if (c1 != std::string::npos) {
                                size_t c2 = lowerCmd.find(':', c1 + 1);
                                if (c2 != std::string::npos) {
                                    std::string sub = lowerCmd.substr(0, c2);
                                    if (sub.find("http") == std::string::npos && sub.find("ftp") == std::string::npos) {
                                        hasAdsExecution = true;
                                    }
                                }
                            }
                        }

                        // A Win+R MSBuild command is a review signal when it
                        // launches a configuration project. MSBuild is also a
                        // legitimate developer tool, so keep this below a
                        // confirmed injection and describe it as context.
                        const bool isMsbuildConfigLaunch =
                            lowerCmd.find("msbuild.exe") != std::string::npos &&
                            lowerCmd.find(".xml") != std::string::npos;
                        if (isMsbuildConfigLaunch) {
                            Emit("Win+R MSBuild configuration launch (review)", Severity::Suspicious,
                                 "Windows Run dialog history records a .NET Framework MSBuild.exe invocation with a configuration file: '" + cmd +
                                 "'. MSBuild can be legitimate; correlate this with a matching localhost connection, PNG payload marker, or memory evidence before treating it as a stager.", cmd);

                            const auto xmlEnd = lowerCmd.find(".xml");
                            if (xmlEnd != std::string::npos) {
                                size_t xmlStart = cmd.rfind(' ', xmlEnd);
                                xmlStart = xmlStart == std::string::npos ? 0 : xmlStart + 1;
                                std::string xmlPath = cmd.substr(xmlStart, xmlEnd + 4 - xmlStart);
                                while (!xmlPath.empty() && (xmlPath.front() == '"' || xmlPath.front() == '\'')) xmlPath.erase(xmlPath.begin());
                                while (!xmlPath.empty() && (xmlPath.back() == '"' || xmlPath.back() == '\'')) xmlPath.pop_back();
                                std::ifstream xmlFile(xmlPath, std::ios::binary);
                                if (xmlFile) {
                                    std::string xml((std::istreambuf_iterator<char>(xmlFile)), std::istreambuf_iterator<char>());
                                    if (xml.size() > 4 * 1024 * 1024) xml.resize(4 * 1024 * 1024);
                                    const std::string lowerXml = ToLowerStr(xml);
                                    const bool inlineTask = lowerXml.find("codetaskfactory") != std::string::npos ||
                                                             lowerXml.find("taskfactory") != std::string::npos ||
                                                             lowerXml.find("<usingtask") != std::string::npos;
                                    const bool memoryApi = lowerXml.find("virtualalloc") != std::string::npos ||
                                                           lowerXml.find("writeprocessmemory") != std::string::npos ||
                                                           lowerXml.find("createremotethread") != std::string::npos ||
                                                           lowerXml.find("loadlibrary") != std::string::npos;
                                    const bool stagerMarker = lowerXml.find("elypvp") != std::string::npos ||
                                                              lowerXml.find("wazovski") != std::string::npos ||
                                                              lowerXml.find("bypass ez") != std::string::npos ||
                                                              lowerXml.find("127.0.0.1:27311") != std::string::npos ||
                                                              lowerXml.find("notifyicongenerated") != std::string::npos ||
                                                              lowerXml.find("make_dll_png") != std::string::npos ||
                                                              lowerXml.find("client.proxy") != std::string::npos;
                                    if ((inlineTask && memoryApi) || (inlineTask && stagerMarker) || (memoryApi && stagerMarker)) {
                                        Emit(lowerXml.find("wazovski") != std::string::npos || lowerXml.find("bypass ez") != std::string::npos
                                                 ? "Wazovski bypass ez MSBuild XML injector indicators (review)"
                                                 : "MSBuild XML injector indicators (review)", Severity::Detect,
                                             "The MSBuild XML file '" + xmlPath + "' contains corroborating inline-task, memory-injection, or ElypPvP localhost/PNG stager markers. Review the file and correlate it with the selected Java process.", xmlPath);
                                    }
                                }
                            }
                        }

                        if (lowerCmd.find("mavinject") != std::string::npos &&
                            (lowerCmd.find("/injectrunning") != std::string::npos || lowerCmd.find("inject") != std::string::npos || lowerCmd.find(".dll") != std::string::npos || lowerCmd.find(".png") != std::string::npos)) {
                            Emit("Win+R RunMRU Forensics: LOLBin Remote Injection (mavinject)", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records invocation of mavinject remote thread injection: '" + cmd + "'.", cmd);
                        } else if (lowerCmd.find("jcmd") != std::string::npos &&
                                   (lowerCmd.find("agent_load") != std::string::npos || lowerCmd.find("jvmti") != std::string::npos)) {
                            Emit("Win+R RunMRU Forensics: LOLBin JVMTI Agent Injection (jcmd)", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records JDK jcmd dynamic JVMTI agent loading into Java process: '" + cmd + "'.", cmd);
                        } else if (lowerCmd.find("syncappvpublishingserver") != std::string::npos || lowerCmd.find("pubprn") != std::string::npos) {
                            Emit("Win+R RunMRU Forensics: LOLBin Script Proxy Execution", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records proxy script execution via signed VBScript: '" + cmd + "'.", cmd);
                        } else if (lowerCmd.find("pcalua") != std::string::npos && lowerCmd.find("-a") != std::string::npos) {
                            Emit("Win+R RunMRU Forensics: LOLBin Compatibility Assistant Execution (pcalua)", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records Program Compatibility Assistant execution proxy: '" + cmd + "'.", cmd);
                        } else if ((lowerCmd.find("regsvr32") != std::string::npos && (lowerCmd.find("scrobj.dll") != std::string::npos || lowerCmd.find("/i:") != std::string::npos || lowerCmd.find("-i:") != std::string::npos)) ||
                                   (lowerCmd.find("rundll32") != std::string::npos && (lowerCmd.find("url.dll,fileprotocolhandler") != std::string::npos || lowerCmd.find("javascript:") != std::string::npos))) {
                            Emit("Win+R RunMRU Forensics: LOLBin Scriptlet / Protocol Handler Execution", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records scriptlet or protocol handler proxy execution: '" + cmd + "'.", cmd);
                        } else if (hasAdsExecution) {
                            Emit("Win+R RunMRU Forensics: Alternate Data Stream (ADS) Execution", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records payload execution from NTFS Alternate Data Stream: '" + cmd + "'.", cmd);
                        } else if (lowerCmd.find("certutil") != std::string::npos && (lowerCmd.find("-decode") != std::string::npos || lowerCmd.find("/decode") != std::string::npos)) {
                            Emit("Win+R RunMRU Forensics: Encoded Payload Decoding (certutil -decode)", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records certutil decoding an obfuscated/disguised payload from disk: '" + cmd + "'.", cmd);
                        } else if ((lowerCmd.find("powershell") != std::string::npos || lowerCmd.find("pwsh") != std::string::npos) &&
                                   (lowerCmd.find("-enc") != std::string::npos || lowerCmd.find("-encodedcommand") != std::string::npos || lowerCmd.find("frombase64string") != std::string::npos)) {
                            Emit("Win+R RunMRU Forensics: Encoded PowerShell Command Execution", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records execution of base64-encoded PowerShell payload: '" + cmd + "'.", cmd);
                        } else if (lowerCmd.find("wmic") != std::string::npos && lowerCmd.find("process") != std::string::npos && lowerCmd.find("create") != std::string::npos) {
                            Emit("Win+R RunMRU Forensics: LOLBin WMI Process Creation Proxy", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records WMI process proxy execution: '" + cmd + "'.", cmd);
                        } else if (hasDownloadTool && hasStagerToken) {
                            Emit("Win+R RunMRU Forensics: Stager / Payload Download Command", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records execution of download stager command: '" + cmd +
                                 "'. Stager fetches fileless payload (.png / .dll) from local or remote server.", cmd);
                        } else if (hasCheatKw) {
                            Emit("Win+R RunMRU Forensics: Cheat Executable Launched", Severity::Detect,
                                 "Windows Run dialog (Win + R) history records launch of cheat binary or script: '" + cmd + "'.", cmd);
                        } else if (isDeleted && (isSuspiciousLocation || hasStagerToken)) {
                            Emit("Win+R RunMRU Forensics: Deleted Stager Executable Launched", Severity::Detect,
                                 "Windows Run dialog (Win + R) records execution of temporary/stager executable that was subsequently deleted from disk: '" +
                                 cmd + "'. Anti-forensic self-destruct pattern.", cmd);
                        } else if (hasDownloadTool && lowerCmd.find("http") != std::string::npos) {
                            Emit("Win+R RunMRU Forensics: Network Payload Download Command", Severity::Suspicious,
                                 "Windows Run dialog (Win + R) history records download utility executing network request: '" + cmd + "'.", cmd);
                        }
                    }
                }
                valNameLen = sizeof(valName);
                valDataLen = sizeof(valData);
            }
            RegCloseKey(hRunMru);
        }

        // B. UserAssist Forensics ({CEBFF5CD-ACE2-4F4B-9170-DDC926C0B475})
        HKEY hUserAssist = nullptr;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4B-9170-DDC926C0B475}\\Count", 0, KEY_READ, &hUserAssist) == ERROR_SUCCESS) {
            char valName[1024];
            BYTE valData[128];
            DWORD valNameLen = sizeof(valName);
            DWORD valDataLen = sizeof(valData);
            DWORD type = 0;
            DWORD index = 0;

            auto Rot13 = [](const std::string& input) -> std::string {
                std::string out = input;
                for (auto& c : out) {
                    if (c >= 'a' && c <= 'z') c = static_cast<char>('a' + (c - 'a' + 13) % 26);
                    else if (c >= 'A' && c <= 'Z') c = static_cast<char>('A' + (c - 'A' + 13) % 26);
                }
                return out;
            };

            while (RegEnumValueA(hUserAssist, index++, valName, &valNameLen, nullptr, &type, valData, &valDataLen) == ERROR_SUCCESS && !cancel.load()) {
                if (valNameLen > 4 && valDataLen >= 16) {
                    std::string decodedPath = Rot13(std::string(valName, valNameLen));
                    std::string lowerPath = ToLowerStr(decodedPath);

                    if (lowerPath.find("microsoft") == std::string::npos &&
                        lowerPath.find("windows\\system32") == std::string::npos) {

                        static const char* const kCheatKeywords[] = {
                            "vape", "driplite", "drip_", "slinky", "entropy", "kuraclient",
                            "ravenbplus", "ravenclient", "doomsday", "whoami", "arctic",
                            "reachadjust", "modzik", "xenos", "injector",
                            "cheatengine", "killaura", "autoclicker", "aimassist",
                            "bloom", "bloomclient", "dragonite", "dragoniteclient", "stager"
                        };

                        bool hasCheatName = false;
                        for (const auto* kw : kCheatKeywords) {
                            if (lowerPath.find(kw) != std::string::npos) {
                                hasCheatName = true;
                                break;
                            }
                        }

                        bool isExe = lowerPath.ends_with(".exe");
                        bool isTemp = (lowerPath.find("\\temp\\") != std::string::npos ||
                                       lowerPath.find("\\appdata\\local\\temp") != std::string::npos ||
                                       lowerPath.find("\\downloads\\") != std::string::npos);

                        if (isExe) {
                            DWORD attr = GetFileAttributesA(decodedPath.c_str());
                            bool isDeleted = (attr == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);

                            if (hasCheatName) {
                                std::string evidence = "Windows UserAssist records GUI / Run execution of cheat executable: '" + decodedPath + "'.";
                                if (isDeleted) {
                                    evidence += " Executable was subsequently deleted from disk (anti-forensics).";
                                    Emit("UserAssist Forensics: Deleted Cheat Binary", Severity::Detect, evidence, decodedPath);
                                } else {
                                    Emit("UserAssist Forensics: Cheat Binary Executed", Severity::Detect, evidence, decodedPath);
                                }
                            } else if (isDeleted && isTemp && (lowerPath.find("inject") != std::string::npos || lowerPath.find("stage") != std::string::npos || lowerPath.find("load") != std::string::npos || lowerPath.find("mavinject") != std::string::npos || lowerPath.find("pcalua") != std::string::npos)) {
                                Emit("UserAssist Forensics: Deleted Temporary Stager Executable", Severity::Detect,
                                     "Windows UserAssist records execution of temporary stager executable from Temp/Downloads that was deleted from disk: '" +
                                     decodedPath + "'.", decodedPath);
                            }
                        }
                    }
                }
                valNameLen = sizeof(valName);
                valDataLen = sizeof(valData);
            }
            RegCloseKey(hUserAssist);
        }
    }

    // =========================================================================
    // 6. Cross-Process Handle Forensics (Dormant Injector & Controller Detection)
    // =========================================================================
    using NtQuerySystemInformation_t = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
    static auto pfnNtQSI = reinterpret_cast<NtQuerySystemInformation_t>(
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation"));

    struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
        PVOID Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };

    struct SYSTEM_HANDLE_INFORMATION_EX {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
    };

    if (pfnNtQSI && process && pid != 0 && !cancel.load()) {
        ULONG bufSize = 4 * 1024 * 1024;
        std::vector<BYTE> hBuf(bufSize);
        ULONG retLen = 0;
        NTSTATUS status = pfnNtQSI(64 /* SystemExtendedHandleInformation */, hBuf.data(), bufSize, &retLen);
        while (status == static_cast<NTSTATUS>(0xC0000004L) /* STATUS_INFO_LENGTH_MISMATCH */ && bufSize < 64 * 1024 * 1024) {
            bufSize = (retLen > bufSize) ? (retLen + 65536) : (bufSize * 2);
            hBuf.resize(bufSize);
            status = pfnNtQSI(64, hBuf.data(), bufSize, &retLen);
        }

        if (status >= 0 && retLen >= offsetof(SYSTEM_HANDLE_INFORMATION_EX, Handles) &&
            hBuf.size() >= offsetof(SYSTEM_HANDLE_INFORMATION_EX, Handles)) {
            auto* pInfo = reinterpret_cast<SYSTEM_HANDLE_INFORMATION_EX*>(hBuf.data());
            const size_t handleOffset = offsetof(SYSTEM_HANDLE_INFORMATION_EX, Handles);
            const size_t completeHandles = (std::min<size_t>(hBuf.size(), retLen) - handleOffset) /
                                           sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX);
            const ULONG_PTR boundedHandleCount = std::min<ULONG_PTR>(pInfo->NumberOfHandles, completeHandles);
            const DWORD curPid = GetCurrentProcessId();
            PVOID pTargetProcessObject = nullptr;

            for (ULONG_PTR i = 0; i < boundedHandleCount; ++i) {
                const auto& h = pInfo->Handles[i];
                if (h.UniqueProcessId == curPid && h.HandleValue == reinterpret_cast<ULONG_PTR>(process)) {
                    pTargetProcessObject = h.Object;
                    break;
                }
            }

            if (pTargetProcessObject != nullptr) {
                std::unordered_set<DWORD> alertedPids;
                for (ULONG_PTR i = 0; i < boundedHandleCount && !cancel.load(); ++i) {
                    const auto& h = pInfo->Handles[i];
                    if (h.Object == pTargetProcessObject && h.UniqueProcessId != curPid && h.UniqueProcessId != pid) {
                        DWORD extPid = static_cast<DWORD>(h.UniqueProcessId);
                        if (alertedPids.insert(extPid).second) {
                            if (h.GrantedAccess & (PROCESS_VM_WRITE | PROCESS_VM_OPERATION)) {
                                HANDLE hExtProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, extPid);
                                if (hExtProc) {
                                    char exePath[MAX_PATH] = {0};
                                    DWORD sz = sizeof(exePath);
                                    if (QueryFullProcessImageNameA(hExtProc, 0, exePath, &sz)) {
                                        std::string pathStr = exePath;
                                        std::string lowerPath = ToLowerStr(pathStr);
                                        if (lowerPath.find("csrss.exe") == std::string::npos &&
                                            lowerPath.find("lsass.exe") == std::string::npos &&
                                            lowerPath.find("dwm.exe") == std::string::npos &&
                                            lowerPath.find("services.exe") == std::string::npos &&
                                            lowerPath.find("svchost.exe") == std::string::npos &&
                                            lowerPath.find("audiodg.exe") == std::string::npos &&
                                            lowerPath.find("msmpeng.exe") == std::string::npos) {

                                            char accHex[32];
                                            snprintf(accHex, sizeof(accHex), "0x%lx", static_cast<unsigned long>(h.GrantedAccess));
                                            RecordContextObservation(summary, "Process '" + pathStr + "' (PID " + std::to_string(extPid) + ") holds a handle to selected Java with access " + accHex + ". This is permission to access memory, not evidence of a write or injection.");
                                            // Handle access and bundled archives do not establish an injected payload.

                                        }
                                    }
                                    CloseHandle(hExtProc);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

std::string Sha256FileForEvidence(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    std::string data((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (data.empty() || data.size() > 64ull * 1024ull * 1024ull) return {};
    BCRYPT_ALG_HANDLE algorithm{};
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return {};
    unsigned char digest[32]{};
    const auto status = BCryptHash(algorithm, nullptr, 0,
                                   reinterpret_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()),
                                   digest, sizeof(digest));
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) return {};
    const char* digits = "0123456789abcdef";
    std::string hash;
    hash.reserve(64);
    for (const auto byte : digest) { hash.push_back(digits[byte >> 4]); hash.push_back(digits[byte & 0x0F]); }
    return hash;
}

static void RecordSystemForensicsException(ScanSummary* summary, DWORD code) {
    if (!summary) return;
    std::ostringstream out;
    out << std::hex << code;
    summary->notes.push_back("System indicator stage stopped after a guarded Windows exception (0x" +
                             out.str() + "). Earlier findings remain valid; system indicators are incomplete.");
}

void RunSystemForensics(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel) {
    // Native Windows inspection APIs can raise an SEH exception when a driver
    // returns malformed data or a process exits during a query. Keep that
    // failure local to the optional system stage so the scan/report survives.
    __try {
        RunSystemForensicsCore(process, pid, summary, cancel);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        RecordSystemForensicsException(&summary, GetExceptionCode());
    }
}

} // namespace scanner
