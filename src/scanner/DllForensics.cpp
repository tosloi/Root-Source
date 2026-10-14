// C++, src/scanner/DllForensics.cpp, MSVC x64 Native / Windows 10 & 11
#include "scanner/DllForensics.hpp"
#include "scanner/ContextObservations.hpp"
#include "scanner/ModuleIndicators.hpp"
#include "scanner/UnloadEvidence.hpp"
#include "scanner/ImageCodeEvidence.hpp"
#include "scanner/ThreadSnapshot.hpp"
#include "scanner/AdvancedDetections.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winternl.h>
#include <TlHelp32.h>
#include <psapi.h>
#include <wintrust.h>
#include <softpub.h>
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "wintrust.lib")

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <unordered_set>
#include <vector>

namespace scanner {
namespace {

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

std::string Utf8FromWChar(const wchar_t* wstr, size_t len) {
    if (!wstr || len == 0) return {};
    int count = WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(len), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return {};
    std::string out(count, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(len), out.data(), count, nullptr, nullptr);
    return out;
}

// Unified JIT CodeCache validation (#3 remediation)
bool IsJvmCodeCacheAllocation(HANDLE process, PVOID allocBase) {
    return scanner::IsJvmCodeCacheRegion(process, allocBase);
}

struct RTL_UNLOAD_EVENT_TRACE {
    PVOID BaseAddress;
    SIZE_T SizeOfImage;
    ULONG Sequence;
    ULONG TimeDateStamp;
    ULONG CheckSum;
    WCHAR ImageName[32];
};

using RtlGetUnloadEventTraceEx_t = void(NTAPI*)(PULONG*, PULONG*, PVOID*);

typedef NTSTATUS(NTAPI* NtQueryInformationThread_t)(
    HANDLE ThreadHandle,
    ULONG ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength
);
constexpr ULONG kThreadQuerySetWin32StartAddress = 9;

bool HasCheatNamingPattern(const std::string& lowerName) {
    const auto filename=ModuleFilename(lowerName);
    static const char* const kCheatPatterns[] = {
        "vape", "driplite", "drip_", "slinky", "dreamclient", "entropy", "kuraclient", "ravenbplus", "ravenclient", "doomsday",
        "autoclicker", "cheat", "hack", "injected", "hook_x64", "payload", "aimassist",
        "autocrystal", "crystalaura", "grimvelocity", "velocityspoof", "reachadjust", "customreach", "reachmodule",
        "bape_", "xenos", "injector", "bloom", "bloomclient", "dragonite", "dragoniteclient", "mapper.dll", "javainjector"
    };
    for (const auto* pat : kCheatPatterns) {
        if (filename.find(pat) != std::string::npos) return true;
    }
    return false;
}

bool VerifyAuthenticodeSignature(const std::wstring& filePath) {
    if (filePath.empty()) return false;
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = filePath.c_str();

    GUID actionGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA trustData{};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;

    LONG status = WinVerifyTrust(nullptr, &actionGuid, &trustData);

    trustData.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &actionGuid, &trustData);

    return status == ERROR_SUCCESS;
}

bool IsKnownSystemOrDriverDll(const std::string& lowerName, const std::string& lowerPath = "") {
    if (HasCheatNamingPattern(lowerName)) return false;

    // Evasion fix #7: Never trust unverified user-writable paths merely by filename
    if (!lowerPath.empty()) {
        if (lowerPath.find("\\temp\\") != std::string::npos ||
            lowerPath.find("\\users\\public\\") != std::string::npos ||
            lowerPath.find("\\downloads\\") != std::string::npos ||
            lowerPath.find("\\desktop\\") != std::string::npos ||
            lowerPath.find("\\appdata\\") != std::string::npos) {
            return false;
        }
    }

    char sysDir[MAX_PATH] = {0};
    if (GetSystemDirectoryA(sysDir, sizeof(sysDir))) {
        std::string sysFile = std::string(sysDir) + "\\" + lowerName;
        if (GetFileAttributesA(sysFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
        std::string wbemFile = std::string(sysDir) + "\\wbem\\" + lowerName;
        if (GetFileAttributesA(wbemFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    }
    char winDir[MAX_PATH] = {0};
    if (GetWindowsDirectoryA(winDir, sizeof(winDir))) {
        std::string winFile = std::string(winDir) + "\\" + lowerName;
        if (GetFileAttributesA(winFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
        std::string wowFile = std::string(winDir) + "\\SysWOW64\\" + lowerName;
        if (GetFileAttributesA(wowFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
        std::string wowWbemFile = std::string(winDir) + "\\SysWOW64\\wbem\\" + lowerName;
        if (GetFileAttributesA(wowWbemFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    }

    if (!lowerPath.empty() && lowerPath.find("driverstore") != std::string::npos) {
        return true;
    }

    return false;
}

bool IsKnownBenignExtractedNative(const std::string& lowerName, const std::string& lowerPath) {
    if (HasCheatNamingPattern(lowerName)) return false;

    static const char* const kBenignExtractedLibs[] = {
        "speex", "libspeex", "opus", "libopus", "rnnoise", "soundtouch",
        "voicechat", "plasmo", "discord", "sqlite", "jna", "jnidispatch",
        "jinput", "lwjgl", "jemalloc", "openal", "glfw", "tritonus",
        "webp", "avif", "freetype", "oshi", "jffi", "pty4j", "winpty",
        "simplevoicechat", "plasmovoice", "audioplayer", "authlib",
        "lz4", "zstd", "snappy", "sqlitejdbc", "discord-rpc", "discord_game_sdk", "jansi",
        "lame", "liblame", "lame4j", "liblame4j"
    };

    // Evasion fix #7: Name must genuinely match an expected native library token.
    // Substring in path alone does NOT grant trust.
    bool nameMatches = false;
    for (const auto* lib : kBenignExtractedLibs) {
        if (lowerName.find(lib) != std::string::npos) {
            nameMatches = true;
            break;
        }
    }
    if (!nameMatches) return false;

    // Check that path is within expected game natives or extraction directories
    if (!lowerPath.empty()) {
        bool inExpectedDir = (lowerPath.find("natives") != std::string::npos ||
                              lowerPath.find("extracted") != std::string::npos ||
                              lowerPath.find(".minecraft") != std::string::npos ||
                              lowerPath.find("prism") != std::string::npos ||
                              lowerPath.find("curseforge") != std::string::npos ||
                              lowerPath.find("feather") != std::string::npos ||
                              lowerPath.find("lunar") != std::string::npos ||
                              lowerPath.find("badlion") != std::string::npos ||
                              lowerPath.find("modrinth") != std::string::npos ||
                              lowerPath.find("temp") != std::string::npos);
        if (!inExpectedDir) return false;
    }

    return true;
}

bool IsJdkOrJreModule(const std::string& lowerName, const std::string& lowerPath) {
    static const char* const kJdkDlls[] = {
        "jvm.dll", "java.dll", "awt.dll", "nio.dll", "net.dll", "zip.dll",
        "verify.dll", "management.dll", "management_ext.dll", "sunec.dll",
        "fontmanager.dll", "jawt.dll", "instrument.dll", "prefs.dll", "jaas.dll",
        "w2k_lsa_auth.dll", "sspi_bridge.dll", "le.dll", "attach.dll", "jsound.dll",
        "lcms.dll", "javajpeg.dll", "splashscreen.dll", "jsvml.dll", "dt_socket.dll",
        "jdwp.dll", "dt_shmem.dll", "saproc.dll", "extnet.dll", "jimage.dll",
        "jli.dll", "sunmscapi.dll", "syslookup.dll", "management_agent.dll",
        "rmi.dll", "jaas_nt.dll", "windowsaccessbridge-64.dll", "jawtrenderer.dll"
    };
    bool isKnownJdkName = false;
    for (const auto* dll : kJdkDlls) {
        if (lowerName == dll) { isKnownJdkName = true; break; }
    }
    if (!isKnownJdkName) return false;

    if (lowerPath.empty()) return true;

    if (lowerPath.find("\\bin\\") != std::string::npos || lowerPath.find("/bin/") != std::string::npos ||
        lowerPath.find("java") != std::string::npos || lowerPath.find("jdk") != std::string::npos ||
        lowerPath.find("jre") != std::string::npos || lowerPath.find("zulu") != std::string::npos ||
        lowerPath.find("adoptium") != std::string::npos || lowerPath.find("corretto") != std::string::npos ||
        lowerPath.find("bellsoft") != std::string::npos || lowerPath.find("microsoft") != std::string::npos ||
        lowerPath.find("eclipse") != std::string::npos || lowerPath.find("meta\\java_versions") != std::string::npos ||
        lowerPath.find("meta/java_versions") != std::string::npos) {
        return true;
    }
    return false;
}

bool IsWindowsSystemLocation(const std::string& lowerPath) {
    return lowerPath.starts_with("c:\\windows\\") || lowerPath.starts_with("c:\\winnt\\");
}

bool IsSideloadableSystemDllName(const std::string& lowerName) {
    static const char* const kSysDlls[] = {
        "version.dll", "winmm.dll", "dxgi.dll", "d3d11.dll", "d3d9.dll",
        "d3d12.dll", "opengl32.dll", "glu32.dll", "dbghelp.dll", "uxtheme.dll",
        "dwmapi.dll", "cryptbase.dll", "bcrypt.dll", "ws2_32.dll", "userenv.dll",
        "hid.dll", "setupapi.dll", "iphlpapi.dll", "msvcp140.dll", "vcruntime140.dll",
        "vcruntime140_1.dll", "netapi32.dll", "wldp.dll", "amsi.dll", "xinput1_3.dll",
        "xinput1_4.dll", "xinput9_1_0.dll", "dsound.dll", "dinput8.dll", "dinput.dll",
        "midimap.dll", "msacm32.dll", "imm32.dll", "usp10.dll", "propsys.dll",
        "comctl32.dll", "wbemprox.dll", "cryptsp.dll", "wtsapi32.dll", "dbgcore.dll"
    };
    for (const auto* sys : kSysDlls) {
        if (lowerName == sys) return true;
    }
    return false;
}

bool ScanModuleMemoryForCheats(HANDLE process, uintptr_t base, std::string& matchedPattern) {
    if (!process || !base) return false;
    MODULEINFO info{};
    if (!GetModuleInformation(process, reinterpret_cast<HMODULE>(base), &info, sizeof(info)) || !info.SizeOfImage)
        return false;
    std::vector<BYTE> buf(std::min<size_t>(info.SizeOfImage, 2 * 1024 * 1024), 0);
    SIZE_T br = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), buf.data(), buf.size(), &br) || br < 512) {
        buf.resize(std::min<size_t>(info.SizeOfImage, 64 * 1024));
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), buf.data(), buf.size(), &br) || br < 512) {
            return false;
        }
    }
    std::string memStr(reinterpret_cast<char*>(buf.data()), br);
    std::string lowerMem = ToLowerStr(memStr);

    auto marker = SpecificModuleIndicator(lowerMem);
    matchedPattern = std::string(marker);
    return !marker.empty();
}

bool CheckModuleExports(HANDLE process, uintptr_t modBase, bool& hasAgentOnAttach, bool& hasAgentOnLoad, bool& hasJniGetCreatedVMs) {
    hasAgentOnAttach = false;
    hasAgentOnLoad = false;
    hasJniGetCreatedVMs = false;

    BYTE hdrBuf[4096] = {0};
    SIZE_T br = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(modBase), hdrBuf, sizeof(hdrBuf), &br) || br < 512) {
        return false;
    }

    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(hdrBuf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > br) {
        return false;
    }

    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(hdrBuf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }

    DWORD exportRva = 0;
    DWORD exportSize = 0;
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        auto* opt64 = reinterpret_cast<PIMAGE_OPTIONAL_HEADER64>(&nt->OptionalHeader);
        exportRva = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        exportSize = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    } else if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        auto* opt32 = reinterpret_cast<PIMAGE_OPTIONAL_HEADER32>(&nt->OptionalHeader);
        exportRva = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        exportSize = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    }

    if (exportRva == 0 || exportSize == 0) return false;

    std::vector<BYTE> expBuf(std::min<DWORD>(exportSize, 512 * 1024));
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(modBase + exportRva), expBuf.data(), expBuf.size(), &br) || br < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return false;
    }

    auto* expDir = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(expBuf.data());
    DWORD numNames = expDir->NumberOfNames;
    if (numNames == 0 || numNames > 8192) return false;

    DWORD namesRva = expDir->AddressOfNames;
    if (namesRva < exportRva || namesRva >= exportRva + exportSize) return false;

    size_t namesOffsetInBuf = namesRva - exportRva;
    if (namesOffsetInBuf + numNames * sizeof(DWORD) > expBuf.size()) return false;

    auto* pNames = reinterpret_cast<const DWORD*>(expBuf.data() + namesOffsetInBuf);
    for (DWORD i = 0; i < numNames; ++i) {
        DWORD nameRva = pNames[i];
        if (nameRva >= exportRva && nameRva < exportRva + exportSize) {
            size_t nameOffset = nameRva - exportRva;
            const char* nameStr = reinterpret_cast<const char*>(expBuf.data() + nameOffset);
            size_t maxLen = expBuf.size() - nameOffset;
            size_t len = strnlen(nameStr, maxLen);
            std::string exportName(nameStr, len);
            if (exportName == "Agent_OnAttach") hasAgentOnAttach = true;
            if (exportName == "Agent_OnLoad") hasAgentOnLoad = true;
            if (exportName == "JNI_GetCreatedJavaVMs") hasJniGetCreatedVMs = true;
        }
    }
    return true;
}

uintptr_t GetRemoteProcAddress(HANDLE process, uintptr_t modBase, const char* procName) {
    BYTE hdrBuf[4096] = {0};
    SIZE_T br = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(modBase), hdrBuf, sizeof(hdrBuf), &br) || br < 512) {
        return 0;
    }
    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(hdrBuf);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > br) {
        return 0;
    }
    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(hdrBuf + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;

    DWORD exportRva = 0;
    DWORD exportSize = 0;
    if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        auto* opt64 = reinterpret_cast<PIMAGE_OPTIONAL_HEADER64>(&nt->OptionalHeader);
        exportRva = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        exportSize = opt64->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    } else if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        auto* opt32 = reinterpret_cast<PIMAGE_OPTIONAL_HEADER32>(&nt->OptionalHeader);
        exportRva = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
        exportSize = opt32->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    }
    if (exportRva == 0 || exportSize == 0) return 0;

    std::vector<BYTE> expBuf(std::min<DWORD>(exportSize, 512 * 1024));
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(modBase + exportRva), expBuf.data(), expBuf.size(), &br) || br < sizeof(IMAGE_EXPORT_DIRECTORY)) {
        return 0;
    }
    auto* expDir = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(expBuf.data());
    DWORD numNames = expDir->NumberOfNames;
    DWORD numFunctions = expDir->NumberOfFunctions;
    if (numNames == 0 || numFunctions == 0 || numNames > 8192) return 0;

    DWORD namesRva = expDir->AddressOfNames;
    DWORD funcsRva = expDir->AddressOfFunctions;
    DWORD ordsRva = expDir->AddressOfNameOrdinals;
    if (namesRva < exportRva || namesRva >= exportRva + exportSize) return 0;
    if (funcsRva < exportRva || funcsRva >= exportRva + exportSize) return 0;
    if (ordsRva < exportRva || ordsRva >= exportRva + exportSize) return 0;

    size_t namesOff = namesRva - exportRva;
    size_t funcsOff = funcsRva - exportRva;
    size_t ordsOff = ordsRva - exportRva;

    if (namesOff + numNames * 4 > expBuf.size() || ordsOff + numNames * 2 > expBuf.size() || funcsOff + numFunctions * 4 > expBuf.size()) return 0;

    auto* pNames = reinterpret_cast<const DWORD*>(expBuf.data() + namesOff);
    auto* pOrds = reinterpret_cast<const WORD*>(expBuf.data() + ordsOff);
    auto* pFuncs = reinterpret_cast<const DWORD*>(expBuf.data() + funcsOff);

    for (DWORD i = 0; i < numNames; ++i) {
        DWORD nameRva = pNames[i];
        if (nameRva >= exportRva && nameRva < exportRva + exportSize) {
            size_t nOffset = nameRva - exportRva;
            const char* nStr = reinterpret_cast<const char*>(expBuf.data() + nOffset);
            if (strcmp(nStr, procName) == 0) {
                WORD ordinal = pOrds[i];
                if (ordinal < numFunctions) {
                    DWORD funcRva = pFuncs[ordinal];
                    return modBase + funcRva;
                }
            }
        }
    }
    return 0;
}

bool DecodePrologueHook(HANDLE process, uintptr_t funcAddr, uintptr_t& destAddr, std::string& hookType) {
    return scanner::AnalyzeFunctionPrologue(process, funcAddr, destAddr, hookType);
}

bool ContainsEmbeddedPeSections(const BYTE* data, size_t len) {
    if (len < 512) return false;
    static const char* const kSections[] = { ".text", ".rdata", ".data", ".reloc", ".pdata" };
    int matchCount = 0;
    for (size_t i = 0; i + 40 <= len; ++i) {
        for (const auto* secName : kSections) {
            if (memcmp(data + i, secName, strlen(secName)) == 0) {
                DWORD chars = *reinterpret_cast<const DWORD*>(data + i + 36);
                if ((chars & 0x20000000) != 0 || (chars & 0x40000000) != 0 || (chars & 0x80000000) != 0) {
                    matchCount++;
                    break;
                }
            }
        }
    }
    return (matchCount >= 2);
}

} // namespace

std::string DevicePathToDrivePath(const std::string& devPath) {
    if (devPath.empty()) return {};
    char driveLetters[512] = {0};
    if (GetLogicalDriveStringsA(sizeof(driveLetters) - 1, driveLetters)) {
        char drive[3] = " :";
        for (const char* d = driveLetters; *d; d += strlen(d) + 1) {
            drive[0] = d[0];
            char targetPath[MAX_PATH] = {0};
            if (QueryDosDeviceA(drive, targetPath, MAX_PATH)) {
                size_t targetLen = strlen(targetPath);
                if (_strnicmp(devPath.c_str(), targetPath, targetLen) == 0 &&
                    (devPath.size() == targetLen || devPath[targetLen] == '\\')) {
                    std::string result = std::string(drive) + devPath.substr(targetLen);
                    return result;
                }
            }
        }
    }
    return devPath;
}

std::string ResolveDllLocationFromMemory(HANDLE process, uintptr_t base) {
    if (!process || !base) return {};

    char mappedPath[MAX_PATH] = {0};
    if (GetMappedFileNameA(process, reinterpret_cast<LPVOID>(base), mappedPath, sizeof(mappedPath)) > 0) {
        std::string drivePath = DevicePathToDrivePath(mappedPath);
        if (!drivePath.empty()) return drivePath;
    }

    BYTE hdr[4096] = {0};
    SIZE_T br = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), hdr, sizeof(hdr), &br) || br < 512) {
        return "In-Memory Module @ " + HexStr(base);
    }

    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(hdr);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > br) {
        return "In-Memory Module @ " + HexStr(base);
    }

    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(hdr + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return "In-Memory Module @ " + HexStr(base);
    }

    std::string originalName;

    DWORD exportRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD exportSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (exportRva > 0 && exportSize > 0) {
        IMAGE_EXPORT_DIRECTORY expDir{};
        if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base + exportRva), &expDir, sizeof(expDir), &br) && br == sizeof(expDir)) {
            if (expDir.Name > 0) {
                char nameBuf[260] = {0};
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base + expDir.Name), nameBuf, sizeof(nameBuf) - 1, &br) && br > 0) {
                    nameBuf[sizeof(nameBuf) - 1] = '\0';
                    std::string s(nameBuf);
                    if (!s.empty()) {
                        originalName = s;
                    }
                }
            }
        }
    }

    DWORD debugRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
    DWORD debugSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
    if (debugRva > 0 && debugSize >= sizeof(IMAGE_DEBUG_DIRECTORY)) {
        size_t count = std::min<size_t>(debugSize / sizeof(IMAGE_DEBUG_DIRECTORY), 16);
        std::vector<IMAGE_DEBUG_DIRECTORY> debDirs(count);
        if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base + debugRva), debDirs.data(), count * sizeof(IMAGE_DEBUG_DIRECTORY), &br)) {
            for (const auto& deb : debDirs) {
                if (deb.Type == IMAGE_DEBUG_TYPE_CODEVIEW && deb.AddressOfRawData > 0 && deb.SizeOfData > 24) {
                    std::vector<char> cvBuf(std::min<size_t>(deb.SizeOfData, 1024));
                    if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base + deb.AddressOfRawData), cvBuf.data(), cvBuf.size(), &br) && br > 24) {
                        if (memcmp(cvBuf.data(), "RSDS", 4) == 0) {
                            const char* pdbPath = cvBuf.data() + 24;
                            size_t maxLen = br - 24;
                            size_t actualLen = strnlen(pdbPath, maxLen);
                            if (actualLen > 0 && actualLen < maxLen) {
                                std::string pdb(pdbPath, actualLen);
                                if (!originalName.empty()) {
                                    return originalName + " (In-Memory @ " + HexStr(base) + ", PDB: " + pdb + ")";
                                }
                                return "In-Memory Module @ " + HexStr(base) + " (PDB: " + pdb + ")";
                            }
                        }
                    }
                }
            }
        }
    }

    if (!originalName.empty()) {
        return originalName + " (In-Memory Module @ " + HexStr(base) + ")";
    }

    return "In-Memory Module @ " + HexStr(base);
}

void RunDllForensics(HANDLE process, uint32_t pid, const std::vector<UsnJournalRecord>& journalRecords,
                     ScanSummary& summary, const std::atomic<bool>& cancel) {
    if (!process) return;

    std::unordered_set<std::string> reported;
    auto Emit = [&](const std::string& title, Severity sev, const std::string& evidence, uintptr_t addr = 0, const std::string& file = "") {
        if (reported.insert(title + "@" + HexStr(addr) + ":" + file).second) {
            Detection d;
            d.message = title;
            d.severity = sev;
            d.address = addr;
            d.baseAddress = addr;
            d.sourceFile = file;
            d.hits = 1;
            d.evidence = evidence;
            summary.detections.push_back(std::move(d));
        }
    };

    // 1. Snapshot PEB Loaded Modules & Ghost DLLs
    std::unordered_set<uintptr_t> pebModuleBases;
    std::vector<std::pair<uintptr_t, uintptr_t>> pebModuleRanges;
    std::vector<std::string> loadedModulePaths;
    std::vector<std::pair<std::string, uintptr_t>> loadedModules;
    bool moduleInventoryComplete=false;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                uintptr_t base = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                pebModuleBases.insert(base);
                pebModuleRanges.emplace_back(base, base + me.modBaseSize);

                std::string path = Utf8FromWChar(me.szExePath, wcslen(me.szExePath));
                std::string name = Utf8FromWChar(me.szModule, wcslen(me.szModule));
                loadedModulePaths.push_back(path);
                loadedModules.emplace_back(name, base);

                // Check exports: JVMTI agents (Agent_OnAttach / Agent_OnLoad) and JNI VM acquisition
                bool hasAgentOnAttach = false;
                bool hasAgentOnLoad = false;
                bool hasJniGetCreatedVMs = false;
                CheckModuleExports(process, base, hasAgentOnAttach, hasAgentOnLoad, hasJniGetCreatedVMs);

                std::string lowerPath = ToLowerStr(path);
                std::string lowerName = ToLowerStr(name);

                if (lowerName.ends_with(".exe")) {
                    continue; // Skip main process executable
                }

                if (hasAgentOnAttach || hasAgentOnLoad) {
                    bool isJdkInstrument = (lowerName == "instrument.dll" &&
                        (lowerPath.find("bin") != std::string::npos || lowerPath.find("java") != std::string::npos ||
                         lowerPath.find("jdk") != std::string::npos || lowerPath.find("jre") != std::string::npos ||
                         lowerPath.find("zulu") != std::string::npos || lowerPath.find("adoptium") != std::string::npos ||
                         lowerPath.find("corretto") != std::string::npos || lowerPath.find("bellsoft") != std::string::npos));
                    if (!isJdkInstrument) {
                        Emit("Injected JVMTI Agent (Agent_OnAttach)",
                             Severity::Detect,
                             "Module '" + name + "' mapped at " + HexStr(base) +
                             " exports JVMTI attach entrypoints (" + (hasAgentOnAttach ? "Agent_OnAttach " : "") +
                             (hasAgentOnLoad ? "Agent_OnLoad" : "") +
                             ") to hook JVM internals. Injected dynamic Java instrumentation agent: " + path,
                             base, path);
                        Emit("Generic Cheat Injection",
                             Severity::Detect,
                             "JVMTI dynamic agent injected into javaw.exe: " + path,
                             base, path);
                    }
                }

                if (hasJniGetCreatedVMs && lowerName != "jvm.dll") {
                    Emit("JNI Proxy / Imposter DLL (JNI_GetCreatedJavaVMs)",
                         Severity::Detect,
                         "Module '" + name + "' mapped at " + HexStr(base) +
                         " exports JNI_GetCreatedJavaVMs but is not jvm.dll. Imposter/proxy DLL hijacking JVM functions: " + path,
                         base, path);
                }

                // Ghost DLLs: module entry active in PEB but disk file deleted
                DWORD attr = GetFileAttributesW(me.szExePath);
                if (attr == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND) {
                    Emit("Suspicious Unloaded Module",
                         Severity::Detect,
                         "Module '" + name + "' is mapped at " + HexStr(base) + ", but the underlying file has been deleted from disk: " + path,
                         base, path);
                    Emit("Generic Cheat Injection",
                         Severity::Detect,
                         "Ghost DLL: Module '" + name + "' was loaded into javaw.exe and deleted from disk to evade forensic inspection: " + path,
                         base, path);
                }

                // Disguised DLL injection: Loaded PE module disguised with non-executable extension (.png, .tmp, .dat, .bin, etc.)
                bool isDisguisedExt = (lowerPath.ends_with(".png") || lowerPath.ends_with(".jpg") ||
                    lowerPath.ends_with(".jpeg") || lowerPath.ends_with(".gif") ||
                    lowerPath.ends_with(".bmp") || lowerPath.ends_with(".webp") ||
                    lowerPath.ends_with(".ico") || lowerPath.ends_with(".tmp") ||
                    lowerPath.ends_with(".dat") || lowerPath.ends_with(".bin") ||
                    lowerPath.ends_with(".log") || lowerPath.ends_with(".txt") ||
                    lowerPath.ends_with(".bak") || lowerName.ends_with(".png") ||
                    lowerName.ends_with(".jpg") || lowerName.ends_with(".tmp") ||
                    lowerName.ends_with(".dat") || lowerName.ends_with(".bin"));
                if (isDisguisedExt) {
                    Emit("Disguised DLL Injection (.png/.image)",
                         Severity::Detect,
                         "Loaded PE module '" + name + "' mapped at " + HexStr(base) +
                         " has non-executable/temporary file extension, secretly executing as native code in javaw.exe: " + path,
                         base, path);
                    Emit("Generic Cheat Injection",
                         Severity::Detect,
                         "Disguised DLL Injection: PE module loaded with suspicious file extension: " + path,
                         base, path);
                }

                // Authenticode Signature Validation for DLL Sideloading / Proxy DLLs
                // Only inspect non-system, non-JDK external binaries (e.g. proxy DLLs loaded from game/user directories)
                if (!IsWindowsSystemLocation(lowerPath) &&
                    !IsKnownSystemOrDriverDll(lowerName, lowerPath) &&
                    !IsKnownBenignExtractedNative(lowerName, lowerPath) &&
                    !IsJdkOrJreModule(lowerName, lowerPath)) {
                    if (attr != INVALID_FILE_ATTRIBUTES && !VerifyAuthenticodeSignature(me.szExePath)) {
                        RecordContextObservation(summary,
                            "Loaded module has no verified Authenticode signature: " + path +
                            ". Unsigned native libraries are also used by legitimate applications.");
                    }
                }

                // In-Process .NET CLR Injection (Assembly.Load / Native AOT in Java process)
                if (lowerName == "clr.dll" || lowerName == "coreclr.dll" ||
                    lowerName == "mscoree.dll" || lowerName == "mscorwks.dll" ||
                    lowerName == "clrjit.dll") {
                    Emit("In-Process .NET CLR Injection (Assembly.Load / Native AOT)",
                         Severity::Detect,
                         "Microsoft .NET Common Language Runtime module '" + name + "' mapped at " + HexStr(base) +
                         " inside javaw.exe process space. Legitimate Minecraft runs on JVM; hosting the CLR indicates in-memory C# assembly execution (Assembly.Load).",
                         base, path);
                }

                // Check for polyglot PNG on disk (\x89PNG with embedded PE)
                if (attr != INVALID_FILE_ATTRIBUTES) {
                    std::ifstream f(me.szExePath, std::ios::binary);
                    if (f) {
                        char magic[8] = {0};
                        if (f.read(magic, sizeof(magic)) && f.gcount() == 8) {
                            if (static_cast<unsigned char>(magic[0]) == 0x89 && magic[1] == 'P' && magic[2] == 'N' && magic[3] == 'G') {
                                Emit("Disguised DLL Injection (.png/.image)",
                                     Severity::Detect,
                                     "Loaded module '" + name + "' disk file is a polyglot PNG starting with '\\x89PNG' image magic: " + path,
                                     base, path);
                            }
                        }
                    }
                }

                // A. Check for DLL Sideloading / Proxy Injection (system DLL name outside C:\Windows)
                bool isJreRuntimeDir = (lowerPath.find("java_versions") != std::string::npos ||
                                        lowerPath.find("zulu") != std::string::npos ||
                                        lowerPath.find("adoptium") != std::string::npos ||
                                        lowerPath.find("corretto") != std::string::npos ||
                                        lowerPath.find("jdk") != std::string::npos ||
                                        lowerPath.find("jre") != std::string::npos ||
                                        lowerPath.find("\\bin\\") != std::string::npos ||
                                        lowerPath.find("/bin/") != std::string::npos);
                bool isCrtDll = (lowerName.starts_with("vcruntime140") || lowerName.starts_with("msvcp140") ||
                                 lowerName.starts_with("ucrtbase") || lowerName.starts_with("concrt140") ||
                                 lowerName.starts_with("vcomp140"));

                if (IsSideloadableSystemDllName(lowerName) && !IsWindowsSystemLocation(lowerPath)) {
                    if (!(isCrtDll && isJreRuntimeDir)) {
                        Emit("DLL Sideloading / Hijacked System DLL",
                             Severity::Detect,
                             "System module name '" + name + "' loaded from non-system location (" + path +
                             "), hijacking process execution via DLL proxying/sideloading.",
                             base, path);
                        Emit("Generic Cheat Injection",
                             Severity::Detect,
                             "Hijacked system DLL sideloaded into javaw.exe: " + path,
                             base, path);
                    }
                }

                // B. Check for explicit cheat naming patterns in loaded module path/name
                if (HasCheatNamingPattern(lowerName)) {
                    RecordContextObservation(summary,"Loaded module filename matches a configured naming pattern: "+path+
                        ". Filename resemblance does not identify its contents or prove injection");
                }

                // Module presence and installation/extraction paths are inventory, not
                // injection evidence. Do not exempt these modules from the independent
                // client-marker scan below or the process-memory mapping checks.
                if (!IsWindowsSystemLocation(lowerPath) &&
                    !IsJdkOrJreModule(lowerName, lowerPath)) {
                    RecordNativeModuleObservation(summary, path);
                }

                // D. In-Memory Module Cheat String Scan for Any Non-System Module
                if (!IsWindowsSystemLocation(lowerPath)) {
                    std::string matchedPattern;
                    if (ScanModuleMemoryForCheats(process, base, matchedPattern)) {
                        Emit("Cheat Signatures in Loaded Module Memory",
                             Severity::Detect,
                             "Module '" + name + "' mapped at " + HexStr(base) +
                             " contains a client-specific marker '" + matchedPattern + "' in virtual memory: " + path,
                             base, path);

                    }
                }
            } while (Module32NextW(snap, &me));
            moduleInventoryComplete=GetLastError()==ERROR_NO_MORE_FILES;
        }
        CloseHandle(snap);
    }
    if(!moduleInventoryComplete)summary.notes.push_back("Module inventory incomplete; absence from this inventory cannot establish an unlisted image.");

    // Thread sampling is centralized in RunAdvancedDetections to avoid
    // duplicate suspensions, stale-context checks, and duplicate verdicts.

    // 3. Bounded native unload history, attributed to this process.
    if (!cancel.load()) {
        auto localNtdll=GetModuleHandleW(L"ntdll.dll");
        auto query=reinterpret_cast<RtlGetUnloadEventTraceEx_t>(GetProcAddress(localNtdll,"RtlGetUnloadEventTraceEx"));
        BOOL wow64=FALSE;MODULEINFO localInfo{};uintptr_t remoteNtdll=0;
        for(const auto& [name,base]:loadedModules)if(ToLowerStr(name)=="ntdll.dll")remoteNtdll=base;
        bool available=false;
        if(query&&IsWow64Process(process,&wow64)&&!wow64&&remoteNtdll&&GetModuleInformation(GetCurrentProcess(),localNtdll,&localInfo,sizeof(localInfo))) {
            PULONG localSize=nullptr,localCount=nullptr;PVOID localTrace=nullptr;
            query(&localSize,&localCount,&localTrace);
            const auto localBase=reinterpret_cast<uintptr_t>(localInfo.lpBaseOfDll);
            auto remoteVariable=[&](const void* address,size_t bytes)->uintptr_t {
                const auto p=reinterpret_cast<uintptr_t>(address);
                if(p<localBase||p-localBase>localInfo.SizeOfImage||bytes>localInfo.SizeOfImage-(p-localBase))return 0;
                return remoteNtdll+(p-localBase);
            };
            auto read=[&](uintptr_t address,void* output,size_t bytes) {
                SIZE_T got=0;return address&&ReadProcessMemory(process,reinterpret_cast<void*>(address),output,bytes,&got)&&got==bytes;
            };
            ULONG stride=0,count=0;uintptr_t trace=0;
            if(read(remoteVariable(localSize,sizeof(stride)),&stride,sizeof(stride))&&
               read(remoteVariable(localCount,sizeof(count)),&count,sizeof(count))&&
               read(remoteVariable(localTrace,sizeof(trace)),&trace,sizeof(trace))&&trace&&
               ValidUnloadTraceDimensions(count,stride,sizeof(RTL_UNLOAD_EVENT_TRACE))) {
                std::vector<BYTE> buffer(size_t(count)*stride);
                if(read(trace,buffer.data(),buffer.size())) {
                    available=true;size_t seen=0,context=0;
                    FILETIME created{},exit{},kernel{},user{},current{};uint64_t start=0;
                    if(GetProcessTimes(process,&created,&exit,&kernel,&user))start=(uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime;
                    GetSystemTimeAsFileTime(&current);const uint64_t now=(uint64_t(current.dwHighDateTime)<<32)|current.dwLowDateTime;
                    std::unordered_set<std::string> records;
                    for(ULONG i=0;i<count&&!cancel.load();++i) {
                        RTL_UNLOAD_EVENT_TRACE entry{};memcpy(&entry,buffer.data()+size_t(i)*stride,sizeof(entry));
                        const auto length=wcsnlen(entry.ImageName,32);
                        if(!entry.BaseAddress||!entry.SizeOfImage||!length)continue;
                        const auto name=Utf8FromWChar(entry.ImageName,length),lower=ToLowerStr(name);
                        const auto base=reinterpret_cast<uintptr_t>(entry.BaseAddress);
                        if(!records.insert(lower+":"+HexStr(base)+":"+std::to_string(entry.Sequence)).second)continue;
                        ++seen;
                        std::string evidence="Target process native loader unload history records '"+name+"' at "+HexStr(base)+
                            ", size "+std::to_string(entry.SizeOfImage)+", sequence "+std::to_string(entry.Sequence)+
                            ". PE build timestamp "+HexStr(entry.TimeDateStamp)+" is not an unload time. The bounded loader ring does not cover all manually mapped images.";
                        if(!SpecificModuleIndicator(lower).empty()) {
                            Emit("Unloaded module with client-specific name (review)",Severity::Suspicious,evidence+
                                " The name matches a configured client identifier; names can be spoofed and do not establish self-destruction.",base,name);
                        } else if(lower.ends_with(".png")||lower.ends_with(".jpg")||lower.ends_with(".jpeg")) {
                            Emit("Unloaded native image with picture extension (review)",Severity::Suspicious,evidence,base,name);
                        } else ++context;
                        for(const auto& record:journalRecords) {
                            if(UnloadDeletionCandidate(name,record,start,now)) {
                                Emit("Unloaded module and matching deletion name (review)",Severity::Suspicious,evidence+
                                    " NTFS also recorded deletion of the exact basename during this process lifetime at "+record.timestampStr+
                                    ". The unload ring has no full path or unload timestamp, so this does not prove it is the same file or malicious cleanup.",base,name);
                                break;
                            }
                        }
                    }
                    summary.notes.push_back("Native unload history: "+std::to_string(seen)+" records read, "+std::to_string(context)+
                        " ordinary unloads retained as context only. Unloading alone is normal application behavior; truncated names are not joined to deletions.");
                }
            }
        }
        if(!available)summary.notes.push_back("Native unload history unavailable, empty, unsupported architecture, or malformed; unload coverage incomplete.");
    }

    // 4. Dangling Function Detour Hooks
    if (!cancel.load()) {
        struct HookCheckTarget {
            const char* mod;
            const char* fn;
        };
        static const HookCheckTarget kCriticalApis[] = {
            // User input & cursor
            { "user32.dll", "GetAsyncKeyState" },
            { "user32.dll", "GetKeyState" },
            { "user32.dll", "GetCursorPos" },
            { "user32.dll", "SetCursorPos" },
            // Windows message loops & dispatch
            { "user32.dll", "PeekMessageA" },
            { "user32.dll", "PeekMessageW" },
            { "user32.dll", "GetMessageA" },
            { "user32.dll", "GetMessageW" },
            // Loader & protection
            { "kernel32.dll", "VirtualProtect" },
            { "ntdll.dll", "LdrLoadDll" },
            { "ntdll.dll", "NtProtectVirtualMemory" },
            // OpenGL & GDI rendering
            { "opengl32.dll", "wglSwapBuffers" },
            { "gdi32.dll", "SwapBuffers" },
            // GLFW rendering and input
            { "glfw.dll", "glfwSwapBuffers" },
            { "glfw.dll", "glfwPollEvents" },
            { "glfw.dll", "glfwGetCursorPos" },
            { "glfw3.dll", "glfwSwapBuffers" },
            { "glfw3.dll", "glfwPollEvents" },
            // JVM & JNI hooks
            { "jvm.dll", "JNI_GetCreatedJavaVMs" },
            { "jvm.dll", "JVM_DefineClassWithSource" },
            { "jvm.dll", "JVM_DefineClass" },
            { "jvm.dll", "JVM_DefineClassWithSourceCond" },
            { "jvm.dll", "JVM_FindClassFromCaller" },
            { "jvm.dll", "JVM_GetClassDeclaredMethods" },
            { "jvm.dll", "JVM_DoPrivileged" },
            { "jvm.dll", "JVM_FindClassFromClass" },
            // WinSock packet filtering
            { "ws2_32.dll", "send" },
            { "ws2_32.dll", "WSASend" }
        };

        for (const auto& api : kCriticalApis) {
            if (cancel.load()) break;

            uintptr_t funcAddr = 0;
            for (const auto& [mName, mBase] : loadedModules) {
                if (ToLowerStr(mName) == api.mod) {
                    funcAddr = GetRemoteProcAddress(process, mBase, api.fn);
                    break;
                }
            }
            if (funcAddr == 0) {
                HMODULE hMod = GetModuleHandleA(api.mod);
                if (hMod) {
                    FARPROC proc = GetProcAddress(hMod, api.fn);
                    if (proc) {
                        funcAddr = reinterpret_cast<uintptr_t>(proc);
                    }
                }
            }
            if (funcAddr == 0) continue;

            uintptr_t destAddr = 0;
            std::string hookType;

            if (DecodePrologueHook(process, funcAddr, destAddr, hookType)) {
                // If destination points to a loaded PE module, it is a legitimate module hook
                bool inLoadedModule = false;
                for (const auto& range : pebModuleRanges) {
                    if (destAddr >= range.first && destAddr < range.second) {
                        inLoadedModule = true; break;
                    }
                }
                if (inLoadedModule) continue;

                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(destAddr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
                    if (mbi.State == MEM_FREE) {
                        Emit("Suspicious Unloaded Module",
                             Severity::Detect,
                             "Critical API '" + std::string(api.fn) + "' in " + api.mod + " contains a detour hook (" + hookType +
                             ") jumping to deallocated memory at " + HexStr(destAddr) +
                             " (MEM_FREE). An injected DLL hooked this function and subsequently unloaded without restoring the prologue.",
                             funcAddr);
                        Emit("Generic Detour Hooking",
                             Severity::Detect,
                             "Dangling detour in '" + std::string(api.fn) + "' jumping into unmapped memory " + HexStr(destAddr) + ".",
                             funcAddr);
                    } else if (mbi.State == MEM_COMMIT && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)) {
                        // Follow multi-hop trampolines to check if hook targets a loaded module (e.g. Discord, OBS, RTSS)
                        bool isOverlayTrampoline = false;
                        uintptr_t curr = destAddr;
                        for (int hop = 0; hop < 5; ++hop) {
                            for (const auto& range : pebModuleRanges) {
                                if (curr >= range.first && curr < range.second) {
                                    isOverlayTrampoline = true; break;
                                }
                            }
                            if (isOverlayTrampoline) break;
                            uintptr_t nextDest = 0;
                            std::string nextType;
                            if (DecodePrologueHook(process, curr, nextDest, nextType) && nextDest != 0 && nextDest != curr) {
                                curr = nextDest;
                            } else {
                                break;
                            }
                        }

                        if (!isOverlayTrampoline) {
                            std::string hookTarget = std::string(api.mod) + "!" + api.fn + " -> " + HexStr(destAddr);
                            Emit("Generic Detour Hooking",
                                 Severity::Detect,
                                 "Critical API '" + std::string(api.fn) + "' in " + api.mod + " is detoured via " + hookType +
                                 " to unbacked private memory at " + HexStr(destAddr) + " (Injected DLL / manual-map hook).",
                                 funcAddr, hookTarget);

                            // Only emit Generic Cheat Injection if the target region contains confirmed payload/PE artifacts
                            BYTE destCode[64] = {0};
                            SIZE_T brCode = 0;
                            bool hasPayload = false;
                            if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(destAddr), destCode, sizeof(destCode), &brCode) && brCode >= 32) {
                                auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(destCode);
                                if (dos->e_magic == IMAGE_DOS_SIGNATURE) hasPayload = true;
                                for (size_t i = 0; i + 9 <= brCode; ++i) {
                                    if (destCode[i] == 0x65 && destCode[i + 1] == 0x48 && destCode[i + 2] == 0x8B &&
                                        destCode[i + 4] == 0x25 && destCode[i + 5] == 0x60) {
                                        hasPayload = true; break;
                                    }
                                }
                            }
                            if (hasPayload) {
                                Emit("Generic Cheat Injection",
                                     Severity::Detect,
                                     "Function '" + std::string(api.fn) + "' redirected to unbacked payload at " + HexStr(destAddr) + ".",
                                     funcAddr, hookTarget);
                            }
                        }
                    }
                }
            }
        }
    }

    // 5. Virtual Memory Walk: Unlinked PEB, Wiped Headers, Residual Heap DLL Paths
    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    uintptr_t addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t maxAddr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);
    std::unordered_set<uintptr_t> scannedAllocBases;

    while (addr < maxAddr && !cancel.load()) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) {
            break;
        }

        const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t allocBase = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        const size_t size = mbi.RegionSize;

        bool isCommitted = (mbi.State == MEM_COMMIT);
        bool isNotGuard = (mbi.Protect & PAGE_GUARD) == 0;
        bool isExecutable = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

        if (isCommitted && mbi.Type == MEM_IMAGE && base == allocBase) {
            if (moduleInventoryComplete && pebModuleBases.find(base) == pebModuleBases.end()) {
                char headerBuf[512] = {0};
                SIZE_T br = 0;
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), headerBuf, sizeof(headerBuf), &br) && br >= 64) {
                    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(headerBuf);
                    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
                        char modPath[MAX_PATH] = {0};
                        std::string diskPath;
                        if (GetMappedFileNameA(process, reinterpret_cast<LPVOID>(base), modPath, sizeof(modPath)) > 0) {
                            diskPath = ToLowerStr(modPath);
                        }
                        // Path substrings and absent cheat strings cannot establish trust.
                        // Recheck the mapping before reporting an inventory discrepancy.
                        MEMORY_BASIC_INFORMATION verify{};
                        IMAGE_DOS_HEADER secondHeader{}; SIZE_T secondRead{};
                        if (VirtualQueryEx(process, reinterpret_cast<void*>(base), &verify, sizeof(verify)) == sizeof(verify) &&
                            verify.State == MEM_COMMIT && verify.Type == MEM_IMAGE &&
                            reinterpret_cast<uintptr_t>(verify.AllocationBase) == base &&
                            ReadProcessMemory(process, reinterpret_cast<void*>(base), &secondHeader, sizeof(secondHeader), &secondRead) &&
                            secondRead == sizeof(secondHeader) && secondHeader.e_magic == IMAGE_DOS_SIGNATURE) {
                            std::string resolvedLoc = diskPath.empty() ? "Mapped image @ " + HexStr(base) : DevicePathToDrivePath(diskPath);
                            bool executableImage=false;
                            uintptr_t probe=base;
                            for(size_t n=0;n<128&&!cancel.load();++n) {
                                MEMORY_BASIC_INFORMATION page{};
                                if(VirtualQueryEx(process,reinterpret_cast<void*>(probe),&page,sizeof(page))!=sizeof(page)||
                                   reinterpret_cast<uintptr_t>(page.AllocationBase)!=base)break;
                                if(page.State==MEM_COMMIT&&page.Type==MEM_IMAGE&&!(page.Protect&(PAGE_GUARD|PAGE_NOACCESS))&&
                                   (page.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY))) {
                                    executableImage=true;break;
                                }
                                const auto next=reinterpret_cast<uintptr_t>(page.BaseAddress)+page.RegionSize;
                                if(next<=probe)break;
                                probe=next;
                            }
                            RecordUnlistedImage(summary,base,resolvedLoc,executableImage,true);
                        }
                    }
                }
            }
        }

        // UNBACKED (MEM_PRIVATE or MEM_MAPPED) MANUAL-MAP PE HEADERS SCAN AT ALLOCATION BASE
        if (isCommitted && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) && isNotGuard && allocBase != 0 && scannedAllocBases.insert(allocBase).second) {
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
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(allocBase), allocHdr.data(), allocHdr.size(), &brAlloc) && brAlloc >= 64) {
                    auto* dosAlloc = reinterpret_cast<PIMAGE_DOS_HEADER>(allocHdr.data());
                    if (dosAlloc->e_magic == IMAGE_DOS_SIGNATURE && dosAlloc->e_lfanew > 0 &&
                        static_cast<size_t>(dosAlloc->e_lfanew) + sizeof(IMAGE_NT_HEADERS) <= brAlloc) {
                        auto* ntAlloc = reinterpret_cast<PIMAGE_NT_HEADERS>(allocHdr.data() + dosAlloc->e_lfanew);
                        if (ntAlloc->Signature == IMAGE_NT_SIGNATURE) {
                            std::string loc = ResolveDllLocationFromMemory(process, allocBase);
                            Emit("Generic ManualMap Injection",
                                 Severity::Detect,
                                 "Unbacked allocation at " + HexStr(allocBase) + " contains an in-memory mapped PE image header (MZ/PE) in private memory: " + loc,
                                 allocBase, loc);
                            Emit("Generic Cheat Injection",
                                 Severity::Detect,
                                 "Manual-mapped DLL detected at " + HexStr(allocBase) + " executing without backing file: " + loc,
                                 allocBase, loc);
                        }
                    } else {
                        bool headerZeroed = true;
                        for (size_t i = 0; i < 256 && i < brAlloc; ++i) {
                            if (allocHdr[i] != 0) { headerZeroed = false; break; }
                        }
                        if (headerZeroed && brAlloc >= 512) {
                            std::string memStr(reinterpret_cast<char*>(allocHdr.data()), brAlloc);
                            std::string lowerMem = ToLowerStr(memStr);

                            if (lowerMem.find(".dll") != std::string::npos ||
                                lowerMem.find("dllmain") != std::string::npos ||
                                lowerMem.find("disablethreadlibrarycalls") != std::string::npos ||
                                lowerMem.find("getprocaddress") != std::string::npos) {
                                Emit("Generic ManualMap Injection",
                                     Severity::Detect,
                                     "Unbacked allocation at " + HexStr(allocBase) + " has a wiped PE header (zeroed first page) but contains residual DLL code and import strings.",
                                     allocBase, "In-Memory PE Module @ " + HexStr(allocBase) + " (Wiped Headers)");
                            }
                        }

                        if (ContainsEmbeddedPeSections(allocHdr.data(), brAlloc)) {
                            Emit("Generic ManualMap Injection",
                                 Severity::Detect,
                                 "Unbacked allocation at " + HexStr(allocBase) +
                                 " contains multiple structured PE section headers (.text/.rdata/.data) indicating manual-mapped DLL injection.",
                                 allocBase, "In-Memory PE Module @ " + HexStr(allocBase) + " (Section Table)");
                        }
                    }
                }
            }
        }

        if (isCommitted && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) && isNotGuard && size >= 4096) {
            std::vector<BYTE> chunk(std::min<size_t>(size, 64 * 1024), 0);
            SIZE_T br = 0;
            if (ReadProcessMemory(process, mbi.BaseAddress, chunk.data(), chunk.size(), &br) && br >= 512) {
                if (isExecutable) {
                    auto* dosExec = reinterpret_cast<PIMAGE_DOS_HEADER>(chunk.data());
                    if (dosExec->e_magic == IMAGE_DOS_SIGNATURE && dosExec->e_lfanew > 0 &&
                        static_cast<size_t>(dosExec->e_lfanew) + sizeof(IMAGE_NT_HEADERS) <= br) {
                        auto* ntExec = reinterpret_cast<PIMAGE_NT_HEADERS>(chunk.data() + dosExec->e_lfanew);
                        if (ntExec->Signature == IMAGE_NT_SIGNATURE) {
                            std::string loc = ResolveDllLocationFromMemory(process, base);
                            Emit("Generic ManualMap Injection",
                                 Severity::Detect,
                                 "Executable unbacked region at " + HexStr(base) + " contains an in-memory mapped PE image header (MZ/PE): " + loc,
                                 base, loc);
                            Emit("Generic Cheat Injection",
                                 Severity::Detect,
                                 "Manual-mapped DLL detected at " + HexStr(base) + " executing without backing file: " + loc,
                                 base, loc);
                        }
                    }

                    if (ContainsEmbeddedPeSections(chunk.data(), br)) {
                        Emit("Generic ManualMap Injection",
                             Severity::Detect,
                             "Unbacked executable allocation at " + HexStr(base) +
                             " contains multiple structured PE section headers (.text/.rdata/.data) indicating manual-mapped DLL injection.",
                             base, "In-Memory PE Module @ " + HexStr(base) + " (Section Table)");
                    }

                    // Check for headerless manual-mapped DLL code sections (.text)
                    // If an unbacked executable allocation outside JVM CodeCache contains x64 function prologues and DLL/CRT strings or cheat patterns
                    bool isJvmCodeCache = IsJvmCodeCacheAllocation(process, mbi.AllocationBase);

                    if (!isJvmCodeCache) {
                        size_t prologueCount = 0;
                        for (size_t p = 0; p + 4 <= br; ++p) {
                            if (chunk[p] == 0x48 && chunk[p + 1] == 0x89 && chunk[p + 2] == 0x5C && chunk[p + 3] == 0x24) {
                                prologueCount++; p += 3;
                            } else if (chunk[p] == 0x48 && chunk[p + 1] == 0x83 && chunk[p + 2] == 0xEC) {
                                prologueCount++; p += 2;
                            } else if (chunk[p] == 0x48 && chunk[p + 1] == 0x81 && chunk[p + 2] == 0xEC) {
                                prologueCount++; p += 2;
                            } else if (chunk[p] == 0x55 && chunk[p + 1] == 0x48 && chunk[p + 2] == 0x89 && chunk[p + 3] == 0xE5) {
                                prologueCount++; p += 3;
                            } else if (p + 5 <= br && chunk[p] == 0x40 && chunk[p + 1] == 0x53 && chunk[p + 2] == 0x48 && chunk[p + 3] == 0x83 && chunk[p + 4] == 0xEC) {
                                prologueCount++; p += 4;
                            }
                        }

                        std::string chunkStr(reinterpret_cast<char*>(chunk.data()), br);
                        std::string lowerChunk = ToLowerStr(chunkStr);

                        bool hasDllTokens = (lowerChunk.find(".dll") != std::string::npos ||
                                             lowerChunk.find("virtualprotect") != std::string::npos ||
                                             lowerChunk.find("loadlibrary") != std::string::npos ||
                                             lowerChunk.find("getprocaddress") != std::string::npos ||
                                             lowerChunk.find("kernel32") != std::string::npos ||
                                             lowerChunk.find("jvm.dll") != std::string::npos ||
                                             lowerChunk.find("jni_getcreatedjavavms") != std::string::npos);

                        bool hasCheatTokens = false;
                        std::string matchedCheat;
                        static const char* const kCodeCheatSignatures[] = {
                            "vape", "driplite", "slinky", "dreamclient", "entropy", "raven",
                            "aimassist", "crystalaura", "silentaim", "killaura", "velocity",
                            "autoclicker", "triggerbot", "reach", "bhop", "scaffold", "fastplace"
                        };
                        for (const auto* sig : kCodeCheatSignatures) {
                            if (lowerChunk.find(sig) != std::string::npos) {
                                hasCheatTokens = true;
                                matchedCheat = sig;
                                break;
                            }
                        }

                        if (hasCheatTokens || (prologueCount >= 1 && hasDllTokens)) {
                            RecordContextObservation(summary, "Executable memory at " + HexStr(base) +
                                " contains function-entry patterns or generic runtime strings. These do not establish a manual-mapped DLL, wiped headers, or executed cheat code");
                        }

                        // Check for dense stack-string assembly opcodes (mov byte/dword ptr [rsp/rbp+...], imm)
                        size_t stackStringWrites = 0;
                        for (size_t s = 0; s + 5 <= br; ++s) {
                            if (chunk[s] == 0xC6 && (chunk[s + 1] == 0x44 || chunk[s + 1] == 0x45)) {
                                stackStringWrites++; s += 3;
                            } else if (chunk[s] == 0xC7 && (chunk[s + 1] == 0x44 || chunk[s + 1] == 0x45)) {
                                stackStringWrites += 2; s += 5;
                            }
                        }
                        if (stackStringWrites >= 4) {
                            Emit("Stack-String Obfuscation in Unbacked Memory",
                                 Severity::Detect,
                                 "Unbacked executable memory at " + HexStr(base) + " contains dense x64 stack-string construction opcodes (" +
                                 std::to_string(stackStringWrites) + " stack writes). Obfuscated strings assembled at runtime to evade signature scanning.",
                                 base, "In-Memory Code @ " + HexStr(base));
                        }

                        // Check for runtime code decryption XOR loop stub
                        bool hasXorLoop = false;
                        for (size_t x = 0; x + 8 <= br; ++x) {
                            if ((chunk[x] == 0x80 || chunk[x] == 0x81 || chunk[x] == 0x83) &&
                                (chunk[x + 1] == 0x30 || chunk[x + 1] == 0x31 || chunk[x + 1] == 0x32 || chunk[x + 1] == 0x34)) {
                                for (size_t k = x + 2; k < x + 32 && k + 2 <= br; ++k) {
                                    if ((chunk[k] == 0x75 && static_cast<signed char>(chunk[k + 1]) < 0) ||
                                        (chunk[k] == 0xE2 && static_cast<signed char>(chunk[k + 1]) < 0)) {
                                        hasXorLoop = true; break;
                                    }
                                }
                            }
                            if (hasXorLoop) break;
                        }
                        if (hasXorLoop) {
                            Emit("Runtime Code Decryptor / XOR Stub",
                                 Severity::Detect,
                                 "Unbacked executable memory at " + HexStr(base) + " contains a self-decrypting XOR loop stub. Dynamic payload decryption detected.",
                                 base, "In-Memory Code @ " + HexStr(base));
                        }

                        // Check for high Shannon entropy (packed / encrypted unbacked code)
                        if (br >= 1024) {
                            uint32_t freq[256] = {0};
                            for (size_t i = 0; i < br; ++i) freq[chunk[i]]++;
                            double entropy = 0.0;
                            for (int i = 0; i < 256; ++i) {
                                if (freq[i] > 0) {
                                    double p = static_cast<double>(freq[i]) / br;
                                    entropy -= p * (std::log(p) / 0.69314718056);
                                }
                            }
                            if (entropy > 6.8) {
                                size_t printable = 0;
                                for (size_t i = 0; i < br; ++i) {
                                    if (chunk[i] >= 32 && chunk[i] <= 126) printable++;
                                }
                                if (printable * 100 / br < 5) {
                                    Emit("Encrypted / Packed Unbacked Executable Memory",
                                         Severity::Detect,
                                         "Unbacked executable allocation at " + HexStr(base) + " has high Shannon entropy (" +
                                         std::to_string(entropy).substr(0, 4) + ") and no plaintext strings. Encrypted in-memory payload.",
                                         base, "In-Memory Code @ " + HexStr(base));
                                }
                            }
                        }
                    }
                }

                // Residual Unloaded Cheat DLL Paths in Heap
                if (!isExecutable && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED)) {
                    std::string memStr(reinterpret_cast<char*>(chunk.data()), br);
                    size_t pos = 0;
                    while ((pos = memStr.find(".dll", pos)) != std::string::npos) {
                        size_t start = pos;
                        while (start > 0 && memStr[start - 1] >= 32 && memStr[start - 1] <= 126 && memStr[start - 1] != '\"' && memStr[start - 1] != '\'') {
                            start--;
                        }
                        std::string candidate = memStr.substr(start, pos + 4 - start);
                        std::string lowerCand = ToLowerStr(candidate);

                        // ONLY flag if candidate explicitly contains cheat naming patterns
                        if ((lowerCand.starts_with("c:\\") || lowerCand.starts_with("\\\\")) &&
                            HasCheatNamingPattern(lowerCand)) {
                            
                            bool currentlyLoaded = false;
                            for (const auto& lPath : loadedModulePaths) {
                                if (ToLowerStr(lPath) == lowerCand) { currentlyLoaded = true; break; }
                            }

                            if (!currentlyLoaded) {
                                if(!SpecificModuleIndicator(lowerCand).empty()) {
                                    Emit("Client-specific DLL path retained in memory (review)",Severity::Suspicious,
                                        "Process memory contains '"+candidate+"', which matches a configured client identifier and is absent from the loaded-module snapshot. A retained path does not establish that the DLL was ever loaded or self-destructed.",base+start,candidate);
                                } else {
                                    RecordContextObservation(summary,"DLL path retained in memory but not in the module snapshot: "+candidate+
                                        ". A string alone is not an unload event");
                                }
                            }
                        }
                        pos += 4;
                    }
                }
            }
        }

        const uintptr_t next = base + size;
        if (next <= addr) break;
        addr = next;
    }

    // 6. Relocation-aware, bounded image code comparison. Neither writable
    // permissions nor a private working-set page proves external modification.
    const auto imageDeadline=std::chrono::steady_clock::now()+std::chrono::seconds(4);
    size_t imageBytes=0,imageCompared=0,imageSkipped=0,imageChanged=0;
    bool imageLimited=false;
    for(const auto& [modName,modBase]:loadedModules){
        if(cancel.load())break;
        if(imageBytes>=16*1024*1024||std::chrono::steady_clock::now()>=imageDeadline){imageLimited=true;break;}
        wchar_t modPath[32768]{};
        if(!GetModuleFileNameExW(process,reinterpret_cast<HMODULE>(modBase),modPath,32768)){++imageSkipped;continue;}
        std::ifstream file(std::filesystem::path(modPath),std::ios::binary|std::ios::ate);
        if(!file){++imageSkipped;continue;}
        const auto length=file.tellg();
        if(length<=0||length>64*1024*1024){++imageSkipped;continue;}
        std::vector<unsigned char> bytes(static_cast<size_t>(length));file.seekg(0);
        if(!file.read(reinterpret_cast<char*>(bytes.data()),bytes.size())){++imageSkipped;continue;}
        auto plan=PlanImageCode(std::move(bytes),modBase);
        if(!plan.error.empty()){++imageSkipped;continue;}
        imageSkipped+=plan.writableCodeSections;
        IMAGE_NT_HEADERS64 live{};SIZE_T got{};
        if(modBase>UINTPTR_MAX-plan.ntOffset||!ReadProcessMemory(process,reinterpret_cast<void*>(modBase+plan.ntOffset),&live,sizeof(live),&got)||got!=sizeof(live)||
           live.Signature!=plan.nt.Signature||live.FileHeader.TimeDateStamp!=plan.nt.FileHeader.TimeDateStamp||
           live.FileHeader.Machine!=plan.nt.FileHeader.Machine||live.OptionalHeader.SizeOfImage!=plan.nt.OptionalHeader.SizeOfImage||
           live.OptionalHeader.CheckSum!=plan.nt.OptionalHeader.CheckSum){++imageSkipped;continue;}
        size_t moduleBytes=0,stableChunks=0,changedBytes=0;uintptr_t firstChanged=0;
        bool substantial=false,moduleLimited=false;
        size_t totalPages=0;
        for(const auto& range:plan.ranges)totalPages+=(range.size+4095ull)/4096;
        const auto sampledPages=ImageSamplePages(totalPages,256);
        if(sampledPages.size()<totalPages)imageLimited=true;
        size_t pageBase=0,sampleIndex=0;
        for(const auto& range:plan.ranges){
            const size_t rangePages=(range.size+4095ull)/4096;
            while(sampleIndex<sampledPages.size()&&sampledPages[sampleIndex]<pageBase+rangePages){
                const size_t offset=(sampledPages[sampleIndex++]-pageBase)*4096;
                if(cancel.load()||imageBytes>=16*1024*1024||moduleBytes>=1024*1024||std::chrono::steady_clock::now()>=imageDeadline){imageLimited=true;moduleLimited=true;break;}
                const size_t count=std::min<size_t>(4096,range.size-offset);const uint32_t rva=range.rva+uint32_t(offset);
                imageBytes+=count;moduleBytes+=count;
                if(ImageChunkHasLoaderSlots(plan,rva,count)||modBase>UINTPTR_MAX-rva){++imageSkipped;continue;}
                MEMORY_BASIC_INFORMATION m{};const auto address=modBase+rva;
                if(VirtualQueryEx(process,reinterpret_cast<void*>(address),&m,sizeof(m))!=sizeof(m)||m.Type!=MEM_IMAGE||m.State!=MEM_COMMIT||
                   reinterpret_cast<uintptr_t>(m.AllocationBase)!=modBase||(m.Protect&(PAGE_GUARD|PAGE_NOACCESS))||
                   !(m.Protect&(PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY))||
                   address<reinterpret_cast<uintptr_t>(m.BaseAddress)||count>m.RegionSize-(address-reinterpret_cast<uintptr_t>(m.BaseAddress))){++imageSkipped;continue;}
                std::vector<unsigned char> actual(count),again(count);got=0;
                if(!ReadProcessMemory(process,reinterpret_cast<void*>(address),actual.data(),count,&got)||got!=count){++imageSkipped;continue;}
                ++imageCompared;
                const auto different=ImageCodeDifferences(std::span(plan.expected).subspan(range.raw+offset,count),actual);
                if(!different)continue;
                if(imageBytes>16*1024*1024-count||std::chrono::steady_clock::now()>=imageDeadline){imageLimited=true;moduleLimited=true;break;}
                imageBytes+=count; // Confirmation reads also consume the global budget.
                if(!ReadProcessMemory(process,reinterpret_cast<void*>(address),again.data(),count,&got)||got!=count||again!=actual){++imageSkipped;continue;}
                if(!firstChanged)firstChanged=address;
                ++stableChunks;changedBytes+=different;
                substantial|=SubstantialImageCodeChange(different,count);
            }
            pageBase+=rangePages;
            if(moduleLimited||cancel.load())break;
        }
        if(stableChunks){
            ++imageChanged;
            Emit(substantial?"Substantial image code difference (review)":"Small image code difference (review)",Severity::Suspicious,
                "Module '"+modName+"' differs from its current disk image in "+std::to_string(changedBytes)+
                " bytes across "+std::to_string(stableChunks)+" sampled chunks after standard x64 relocation normalization. Two reads agree for each reported chunk; image header identity fields match. "
                "Small changes are retained for review, not attributed to an injector. This is not an attested clean baseline. Legitimate instrumentation, updates, or custom loaders remain possible.",
                firstChanged,Utf8FromWChar(modPath,wcslen(modPath)));
        }
    }
    summary.notes.push_back("Image code comparison: "+std::to_string(imageCompared)+" chunks compared; "+std::to_string(imageChanged)+
        " modules with stable changes; "+std::to_string(imageSkipped)+" unsupported/unavailable observations. Samples span each module's code extent. Limits: 1 MB per module, 16 MB total, 4 seconds; writable code, dynamic/hybrid relocations and loader-owned slots excluded.");
    if(imageSkipped)summary.notes.push_back("Image integrity coverage incomplete: some code could not be compared to a supported baseline.");
    if(imageLimited||cancel.load())summary.notes.push_back("Image code comparison reached a limit or cancellation; coverage incomplete.");

    // 7. Window Procedure Detour Hook Inspection (GWLP_WNDPROC)
    if (!cancel.load() && pid != GetCurrentProcessId()) {
        struct WindowEnumCtx {
            DWORD targetPid;
            std::vector<HWND> windows;
        } wndCtx{ pid, {} };

        EnumWindows([](HWND hwnd, LPARAM lParam) -> BOOL {
            auto* ctx = reinterpret_cast<WindowEnumCtx*>(lParam);
            DWORD wPid = 0;
            GetWindowThreadProcessId(hwnd, &wPid);
            if (wPid == ctx->targetPid && IsWindow(hwnd)) {
                ctx->windows.push_back(hwnd);
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&wndCtx));

        for (HWND hwnd : wndCtx.windows) {
            if (cancel.load()) break;
            LONG_PTR wndProc = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
            if (wndProc != 0) {
                uintptr_t uWndProc = static_cast<uintptr_t>(wndProc);
                MEMORY_BASIC_INFORMATION wMbi{};
                if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(uWndProc), &wMbi, sizeof(wMbi)) == sizeof(wMbi)) {
                    if (wMbi.State == MEM_COMMIT && (wMbi.Type == MEM_PRIVATE || wMbi.Type == MEM_MAPPED) &&
                        (wMbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {
                        bool isJvmCodeCache = IsJvmCodeCacheAllocation(process, wMbi.AllocationBase);
                        if (!isJvmCodeCache) {
                            std::string loc = ResolveDllLocationFromMemory(process, reinterpret_cast<uintptr_t>(wMbi.AllocationBase));
                            Emit("Window Procedure Detour Hook (GWLP_WNDPROC)",
                                 Severity::Detect,
                                 "Game window HWND " + HexStr(reinterpret_cast<uintptr_t>(hwnd)) +
                                 " window procedure (GWLP_WNDPROC) redirected to unbacked memory at " + HexStr(uWndProc) +
                                 ". Injected cheat hooked Minecraft window procedure to capture mouse/keyboard inputs and render GUI. Location: " + loc,
                                 uWndProc, loc);
                            Emit("Generic Cheat Injection",
                                 Severity::Detect,
                                 "Window procedure hook (GWLP_WNDPROC) pointing to unbacked payload at " + HexStr(uWndProc) + ". Location: " + loc,
                                 uWndProc, loc);
                        }
                    } else if (wMbi.State == MEM_COMMIT && wMbi.Type == MEM_IMAGE) {
                        char modPath[MAX_PATH] = {0};
                        if (GetMappedFileNameA(process, wMbi.BaseAddress, modPath, sizeof(modPath)) > 0) {
                            std::string lowerMod = ToLowerStr(modPath);
                            if (lowerMod.find("user32") == std::string::npos &&
                                lowerMod.find("ntdll") == std::string::npos &&
                                lowerMod.find("glfw") == std::string::npos &&
                                lowerMod.find("lwjgl") == std::string::npos &&
                                lowerMod.find("discordhook") == std::string::npos &&
                                lowerMod.find("gameoverlayrenderer") == std::string::npos &&
                                lowerMod.find("graphics-hook") == std::string::npos &&
                                lowerMod.find("rtsshooks") == std::string::npos &&
                                lowerMod.find("medal") == std::string::npos &&
                                lowerMod.find("obs") == std::string::npos &&
                                lowerMod.find("windhawk") == std::string::npos &&
                                lowerMod.find("mactype") == std::string::npos) {
                                std::string driveMod = DevicePathToDrivePath(modPath);
                                Emit("Window Procedure Detour Hook (GWLP_WNDPROC)",
                                     Severity::Detect,
                                     "Game window HWND " + HexStr(reinterpret_cast<uintptr_t>(hwnd)) +
                                     " window procedure redirected to third-party module '" + driveMod + "' at " + HexStr(uWndProc),
                                     uWndProc, driveMod);
                                Emit("Generic Cheat Injection",
                                     Severity::Detect,
                                     "Window procedure hooked by third-party module " + driveMod,
                                     uWndProc, driveMod);
                            }
                        }
                    }
                }
            }
        }
    }
}

} // namespace scanner
