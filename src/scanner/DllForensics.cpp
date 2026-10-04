// C++, src/scanner/DllForensics.cpp, MSVC x64 Native / Windows 10 & 11
#include "scanner/DllForensics.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winternl.h>
#include <TlHelp32.h>
#include <psapi.h>
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "user32.lib")

#include <algorithm>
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

bool IsJvmCodeCacheAllocation(HANDLE process, PVOID allocBase) {
    if (!allocBase) return false;
    SIZE_T total = 0;
    uintptr_t cur = reinterpret_cast<uintptr_t>(allocBase);
    MEMORY_BASIC_INFORMATION q{};
    while (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(cur), &q, sizeof(q)) == sizeof(q)) {
        if (q.AllocationBase != allocBase) break;
        total += q.RegionSize;
        cur += q.RegionSize;
        if (total >= 64 * 1024 * 1024) break;
    }
    // HotSpot JVM CodeCache on x64 reserves >= 32MB (default 240MB, minimum 32MB).
    // An arbitrary 4MB - 16MB allocation is not the JVM CodeCache.
    if (total < 32 * 1024 * 1024) {
        return false;
    }

    // Inspect the first 4KB of committed memory in the allocation
    BYTE hdr[4096] = {0};
    SIZE_T r = 0;
    if (ReadProcessMemory(process, allocBase, hdr, sizeof(hdr), &r) && r >= 64) {
        // 1. Direct MZ header rejection
        if (hdr[0] == 'M' && hdr[1] == 'Z') return false;

        // 2. Reject if PE section table headers exist
        for (size_t off = 0; off + sizeof(IMAGE_SECTION_HEADER) <= r && off <= 2048; off += 4) {
            auto* sec = reinterpret_cast<PIMAGE_SECTION_HEADER>(&hdr[off]);
            if (sec->VirtualAddress >= 0x1000 && sec->VirtualAddress <= 0x10000000 &&
                sec->Misc.VirtualSize > 0 && sec->Misc.VirtualSize <= 0x10000000 &&
                (sec->Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE))) {
                const BYTE* n = sec->Name;
                if ((n[0] == '.' || n[0] == 't' || n[0] == 'r' || n[0] == 'd') &&
                    (n[1] == 't' || n[1] == 'e' || n[1] == 'd' || n[1] == 'p' || n[1] == 'a')) {
                    return false;
                }
            }
        }

        // 3. Reject if native Win32 DLL loader strings or CRT strings are present
        std::string s(reinterpret_cast<const char*>(hdr), r);
        std::string lower = ToLowerStr(s);
        if (lower.find("kernel32") != std::string::npos ||
            lower.find("ntdll") != std::string::npos ||
            lower.find("virtualalloc") != std::string::npos ||
            lower.find("virtualprotect") != std::string::npos ||
            lower.find("loadlibrary") != std::string::npos ||
            lower.find("getprocaddress") != std::string::npos ||
            lower.find("bad allocation") != std::string::npos ||
            lower.find(".rdata") != std::string::npos ||
            lower.find(".text") != std::string::npos) {
            return false;
        }
    }
    return true;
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

bool IsKnownSystemOrDriverDll(const std::string& lowerName) {
    static const char* const kKnownPrefixes[] = {
        "api-ms-", "ext-ms-", "d3d", "dxg", "nv", "amd", "atig", "atio", "ig9", "igc",
        "core", "input", "textinput", "mmdevapi", "audioses", "avrt", "dsound", "msacm",
        "openal", "wlan", "dnsapi", "iphlpapi", "crypt", "bcrypt", "cert", "rsaenh",
        "version", "uxtheme", "dwmapi", "comctl", "shell", "shcore", "propsys", "clbcatq",
        "msvcp", "vcruntime", "ucrt", "wldap", "kernel", "ntdll", "user32", "gdi32", "imm32",
        "msctf", "ole32", "oleaut", "combase", "rpcrt", "ws2_32", "mswsock", "advapi", "sechost",
        "sspicli", "profapi", "windows.storage", "wintypes", "opengl32", "glu32", "vulkan",
        "discordhook", "gameoverlayrenderer", "rtsshooks", "graphics-hook", "obs",
        "jvm", "java", "jawt", "zip", "net", "nio", "sunec", "fontmanager", "management",
        "verify", "awt", "lwjgl", "glfw", "jemalloc", "jna", "openal",
        "wbem", "fastprox", "wmi", "wmic", "jimage", "jli", "extnet", "sunmscapi",
        "medal", "steelseries", "outplayed", "shadowplay", "windhawk", "mactype"
    };
    for (const auto* pfx : kKnownPrefixes) {
        if (lowerName.starts_with(pfx)) return true;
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

    return false;
}

bool HasCheatNamingPattern(const std::string& lowerName) {
    static const char* const kCheatPatterns[] = {
        "vape", "driplite", "drip_", "slinky", "dreamclient", "entropy", "kuraclient", "ravenbplus", "ravenclient", "doomsday",
        "autoclicker", "cheat", "hack", "injected", "hook_x64", "payload", "aimassist",
        "autocrystal", "crystalaura", "grimvelocity", "velocityspoof", "reachadjust", "customreach", "reachmodule",
        "bape_", "xenos", "injector", "bloom", "bloomclient", "dragonite", "dragoniteclient", "mapper.dll", "javainjector"
    };
    for (const auto* pat : kCheatPatterns) {
        if (lowerName.find(pat) != std::string::npos) return true;
    }
    return false;
}

bool IsKnownBenignExtractedNative(const std::string& lowerName, const std::string& lowerPath) {
    static const char* const kBenignExtractedLibs[] = {
        "speex", "libspeex", "opus", "libopus", "rnnoise", "soundtouch",
        "voicechat", "plasmo", "discord", "sqlite", "jna", "jnidispatch",
        "jinput", "lwjgl", "jemalloc", "openal", "glfw", "tritonus",
        "webp", "avif", "freetype", "oshi", "jffi", "pty4j", "winpty",
        "simplevoicechat", "plasmovoice", "audioplayer", "authlib",
        "lz4", "zstd", "snappy", "sqlitejdbc", "discord-rpc", "discord_game_sdk", "jansi"
    };
    for (const auto* lib : kBenignExtractedLibs) {
        if (lowerName.find(lib) != std::string::npos || lowerPath.find(lib) != std::string::npos) {
            return true;
        }
    }
    return false;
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
    std::vector<BYTE> buf(2 * 1024 * 1024, 0);
    SIZE_T br = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), buf.data(), buf.size(), &br) || br < 512) {
        buf.resize(64 * 1024);
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), buf.data(), buf.size(), &br) || br < 512) {
            return false;
        }
    }
    std::string memStr(reinterpret_cast<char*>(buf.data()), br);
    std::string lowerMem = ToLowerStr(memStr);

    static const char* const kCheatPatterns[] = {
        "vape", "driplite", "drip_", "slinky", "dreamclient", "entropy", "kuraclient",
        "ravenbplus", "ravenclient", "doomsday", "autoclicker", "aimassist", "crystalaura",
        "silentaim", "killaura", "velocityspoof", "reachadjust", "customreach", "reachmodule",
        "triggerbot", "aimbot", "fastplace", "scaffold", "bhop", "fakelag", "backtrack",
        "selfdestruct", "self_destruct", "destructmodule", "uninject", "whoami", "arctic", "modzik", "pandora",
        "hellion", "xenos", "injector", "keyauth", "eauth", "snapaim", "smoothaim",
        "targettracker", "crystalaurahandler", "autocrystal", "bedesp", "playeresp",
        "bloom", "bloomclient", "dragonite", "dragoniteclient", "dragoniteclient.fun", "mapper.dll", "javainjector", "desirable.cc", "ghosthandhelper",
        "rendercore", "modernvisualsgui", "bloommodulebridge", "unloadbloom", "requestselfdestruct"
    };
    for (const auto* pat : kCheatPatterns) {
        if (lowerMem.find(pat) != std::string::npos) {
            matchedPattern = pat;
            return true;
        }
    }
    return false;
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
    BYTE code[16] = {0};
    SIZE_T br = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(funcAddr), code, sizeof(code), &br) || br < 5) {
        return false;
    }

    if (code[0] == 0xE9) {
        int32_t disp = *reinterpret_cast<const int32_t*>(&code[1]);
        destAddr = funcAddr + 5 + disp;
        hookType = "JMP rel32 (0xE9)";
        return true;
    }
    if (code[0] == 0xEB) {
        int8_t disp = *reinterpret_cast<const int8_t*>(&code[1]);
        destAddr = funcAddr + 2 + disp;
        hookType = "JMP rel8 (0xEB)";
        return true;
    }
    if (code[0] == 0xFF && code[1] == 0x25 && br >= 6) {
        int32_t disp = *reinterpret_cast<const int32_t*>(&code[2]);
        uintptr_t targetPtr = funcAddr + 6 + disp;
        uintptr_t targetVal = 0;
        SIZE_T readTarget = 0;
        if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(targetPtr), &targetVal, sizeof(targetVal), &readTarget) && readTarget == sizeof(targetVal)) {
            destAddr = targetVal;
            hookType = "JMP [rip+disp32] (0xFF 0x25)";
            return true;
        }
    }
    if (code[0] == 0x48 && code[1] == 0xB8 && br >= 12) {
        if ((code[10] == 0xFF && code[11] == 0xE0) || (code[10] == 0x50 && code[11] == 0xC3)) {
            destAddr = *reinterpret_cast<const uint64_t*>(&code[2]);
            hookType = "MOV RAX, imm64 / JMP RAX";
            return true;
        }
    }
    if (code[0] == 0x49 && code[1] == 0xBA && br >= 13) {
        if (code[10] == 0x41 && code[11] == 0xFF && code[12] == 0xE2) {
            destAddr = *reinterpret_cast<const uint64_t*>(&code[2]);
            hookType = "MOV R10, imm64 / JMP R10";
            return true;
        }
    }

    return false;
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
                if (HasCheatNamingPattern(lowerName) || HasCheatNamingPattern(lowerPath)) {
                    Emit("Generic Cheat Injection",
                         Severity::Detect,
                         "Loaded module matches known cheat naming signature: " + path,
                         base, path);
                }

                // C. Modrinth Profile & Suspicious / Third-Party Injected DLL Detections
                bool isModrinth = (lowerPath.find("modrinth") != std::string::npos || lowerPath.find("modrinthapp") != std::string::npos);
                bool isModrinthMetaDir = (lowerPath.find("meta\\java_versions") != std::string::npos ||
                                          lowerPath.find("meta/java_versions") != std::string::npos ||
                                          lowerPath.find("meta\\natives") != std::string::npos ||
                                          lowerPath.find("meta/natives") != std::string::npos);
                bool isUserPath = (lowerPath.find("\\users\\") != std::string::npos || lowerPath.find("\\appdata\\") != std::string::npos ||
                                   lowerPath.find("\\temp\\") != std::string::npos || lowerPath.find("\\downloads\\") != std::string::npos ||
                                   lowerPath.find("\\desktop\\") != std::string::npos || lowerPath.find("\\documents\\") != std::string::npos);
                bool isMinecraftPath = (lowerPath.find(".minecraft") != std::string::npos || lowerPath.find("curseforge") != std::string::npos ||
                                        lowerPath.find("prism") != std::string::npos || lowerPath.find("lunar") != std::string::npos ||
                                        lowerPath.find("feather") != std::string::npos || lowerPath.find("badlion") != std::string::npos);
                bool isKnownOverlay = (lowerName.find("discordhook") != std::string::npos ||
                                       lowerName.find("gameoverlayrenderer") != std::string::npos ||
                                       lowerName.find("graphics-hook") != std::string::npos ||
                                       lowerName.find("rtsshooks") != std::string::npos ||
                                       lowerName.find("obs") != std::string::npos ||
                                       lowerName.find("overwolf") != std::string::npos ||
                                       lowerName.find("bandicam") != std::string::npos ||
                                       lowerName.find("medal") != std::string::npos ||
                                       lowerPath.find("medal") != std::string::npos ||
                                       lowerName.find("steelseries") != std::string::npos ||
                                       lowerPath.find("steelseries") != std::string::npos ||
                                       lowerName.find("outplayed") != std::string::npos ||
                                       lowerPath.find("outplayed") != std::string::npos ||
                                       lowerName.find("geforce") != std::string::npos ||
                                       lowerPath.find("geforce") != std::string::npos ||
                                       lowerName.find("shadowplay") != std::string::npos ||
                                       lowerName.find("windhawk") != std::string::npos ||
                                       lowerPath.find("windhawk") != std::string::npos ||
                                       lowerName.find("mactype") != std::string::npos ||
                                       lowerPath.find("mactype") != std::string::npos ||
                                       lowerName.find("startallback") != std::string::npos ||
                                       lowerName.find("startisback") != std::string::npos ||
                                       lowerName.find("translucenttb") != std::string::npos ||
                                       lowerName.find("wallpaper") != std::string::npos ||
                                       lowerName.find("powertoys") != std::string::npos ||
                                       lowerName.find("lghub") != std::string::npos ||
                                       lowerName.find("rzsynapse") != std::string::npos ||
                                       lowerName.find("icue") != std::string::npos ||
                                       lowerName.find("nahimic") != std::string::npos);
                bool isDriverOrHardware = (lowerName.starts_with("nv") || lowerName.starts_with("amd") ||
                                           lowerName.starts_with("atig") || lowerName.starts_with("atio") ||
                                           lowerName.starts_with("ig9") || lowerName.starts_with("igc") ||
                                           lowerPath.find("nvidia") != std::string::npos ||
                                           lowerPath.find("amd") != std::string::npos ||
                                           lowerPath.find("intel") != std::string::npos ||
                                           lowerPath.find("driverstore") != std::string::npos);
                bool isSecuritySoftware = (lowerPath.find("crowdstrike") != std::string::npos ||
                                           lowerPath.find("sentinelone") != std::string::npos ||
                                           lowerPath.find("windows defender") != std::string::npos ||
                                           lowerPath.find("kaspersky") != std::string::npos ||
                                           lowerPath.find("bitdefender") != std::string::npos ||
                                           lowerPath.find("cylance") != std::string::npos ||
                                           lowerPath.find("sophos") != std::string::npos);

                bool isUnverifiedThirdParty = !IsWindowsSystemLocation(lowerPath) &&
                                              !IsJdkOrJreModule(lowerName, lowerPath) &&
                                              !IsKnownBenignExtractedNative(lowerName, lowerPath) &&
                                              !isKnownOverlay &&
                                              !isDriverOrHardware &&
                                              !isSecuritySoftware &&
                                              !(isCrtDll && isJreRuntimeDir) &&
                                              !isModrinthMetaDir;

                if (isUnverifiedThirdParty) {
                    if (isModrinth) {
                        Emit("Injected Modrinth DLL",
                             Severity::Detect,
                             "Unverified native DLL loaded from Modrinth profile directory: " + path +
                             ". Legitimate Minecraft mods execute as Java bytecode; native DLLs hidden in Modrinth profiles are injected cheat modules.",
                             base, path);
                        Emit("Generic Cheat Injection",
                             Severity::Detect,
                             "Native module loaded from Modrinth profile: " + path,
                             base, path);
                    } else if (isMinecraftPath) {
                        Emit("Injected DLL in Game Directory",
                             Severity::Detect,
                             "Unverified native DLL loaded from Minecraft directory: " + path +
                             ". Legitimate Minecraft mods execute as Java bytecode (.jar); native DLLs residing in game/launcher directories are injected cheat modules.",
                             base, path);
                        Emit("Generic Cheat Injection",
                             Severity::Detect,
                             "Native module loaded from game instance directory: " + path,
                             base, path);
                    } else if (lowerPath.find("\\temp\\") != std::string::npos ||
                               lowerPath.find("\\users\\public\\") != std::string::npos ||
                               lowerPath.find("\\downloads\\") != std::string::npos ||
                               lowerPath.find("\\desktop\\") != std::string::npos ||
                               lowerPath.find("\\documents\\") != std::string::npos ||
                               lowerPath.find("\\appdata\\") != std::string::npos) {
                        Emit("Generic Cheat Injection",
                             Severity::Detect,
                             "DLL loaded from suspicious user-writable path: " + path,
                             base, path);
                    } else {
                        // DLL resides in Program Files or other administrator location
                        std::string matchedPattern;
                        if (ScanModuleMemoryForCheats(process, base, matchedPattern)) {
                            Emit("Generic Cheat Injection",
                                 Severity::Detect,
                                 "Injected native cheat DLL detected in javaw.exe process space: " + path + " (signature: " + matchedPattern + ")",
                                 base, path);
                        } else {
                            summary.notes.push_back("Third-party native DLL in javaw.exe: " + path + " (informational; legitimate application module).");
                        }
                    }
                }

                // D. In-Memory Module Cheat String Scan for Any Non-System / Non-JDK Module
                if (!IsWindowsSystemLocation(lowerPath) &&
                    !IsJdkOrJreModule(lowerName, lowerPath) &&
                    !IsKnownBenignExtractedNative(lowerName, lowerPath)) {
                    std::string matchedPattern;
                    if (ScanModuleMemoryForCheats(process, base, matchedPattern)) {
                        Emit("Cheat Signatures in Loaded Module Memory",
                             Severity::Detect,
                             "Module '" + name + "' mapped at " + HexStr(base) +
                             " contains confirmed cheat signature '" + matchedPattern + "' in virtual memory: " + path,
                             base, path);
                        Emit("Generic Cheat Injection",
                             Severity::Detect,
                             "Loaded module '" + name + "' verified as cheat payload via in-memory signatures: " + path,
                             base, path);
                    }
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    // 2. Thread Win32StartAddress & Dead Thread Execution Analysis
    if (!cancel.load()) {
        static auto pfnNtQueryInformationThread = reinterpret_cast<NtQueryInformationThread_t>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread"));

        if (pfnNtQueryInformationThread) {
            HANDLE thSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (thSnap != INVALID_HANDLE_VALUE) {
                THREADENTRY32 te{};
                te.dwSize = sizeof(te);
                if (Thread32First(thSnap, &te)) {
                    do {
                        if (te.th32OwnerProcessID == pid) {
                            HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
                            if (!hThread) {
                                hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                            }
                            if (!hThread) {
                                hThread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
                            }
                            if (hThread) {
                                DWORD exitCode = 0;
                                // ONLY analyze threads that are ACTUALLY active (STILL_ACTIVE)
                                if (GetExitCodeThread(hThread, &exitCode) && exitCode == STILL_ACTIVE) {
                                    PVOID startAddr = nullptr;
                                    if (pfnNtQueryInformationThread(hThread, kThreadQuerySetWin32StartAddress, &startAddr, sizeof(startAddr), nullptr) >= 0 && startAddr) {
                                        MEMORY_BASIC_INFORMATION mbi{};
                                        if (VirtualQueryEx(process, startAddr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                                            uintptr_t uStart = reinterpret_cast<uintptr_t>(startAddr);

                                            // Condition A: Active thread whose start address was deallocated/freed
                                            if (mbi.State == MEM_FREE) {
                                                Emit("Suspicious Unloaded Module",
                                                     Severity::Detect,
                                                     "Active thread " + std::to_string(te.th32ThreadID) + " start address " + HexStr(uStart) +
                                                     " resides in deallocated/freed virtual memory (MEM_FREE). A module was loaded into javaw.exe, created this worker thread, and was subsequently unloaded while leaving the thread active.",
                                                     uStart);
                                            } else if (mbi.State == MEM_COMMIT && (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) &&
                                                     (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {
                                                bool isJvmCodeCache = IsJvmCodeCacheAllocation(process, mbi.AllocationBase);
                                                if (!isJvmCodeCache) {
                                                    std::string loc = ResolveDllLocationFromMemory(process, reinterpret_cast<uintptr_t>(mbi.AllocationBase));
                                                    Emit("Game Process Injection",
                                                         Severity::Detect,
                                                         "Active thread " + std::to_string(te.th32ThreadID) + " start address " + HexStr(uStart) +
                                                         " is located in unbacked private memory (Manual Map / Shellcode injection). Location: " + loc,
                                                         uStart, loc);
                                                    Emit("Generic Cheat Injection",
                                                         Severity::Detect,
                                                         "Process thread initialized inside unbacked executable allocation " + HexStr(uStart) + " without backing DLL file. Location: " + loc,
                                                         uStart, loc);
                                                    Emit("Injected DLL: Execution thread running in unbacked private memory (Manual Map / In-Memory DLL)",
                                                         Severity::Detect,
                                                         "Active thread " + std::to_string(te.th32ThreadID) + " start address " + HexStr(uStart) +
                                                         " points into unbacked private memory (" + (mbi.Type == MEM_PRIVATE ? "MEM_PRIVATE" : "MEM_MAPPED") +
                                                         ", Protect: " + HexStr(mbi.Protect) + "). Injector converted DLL into raw bytes and spawned thread directly. Injected module: " + loc,
                                                         uStart, loc);
                                                }
                                            }
                                        }
                                    }

                                    // Condition B: Thread Context (RIP & Stack Return Addresses) Check
                                    // Catches thread hijacking (SetThreadContext) where Win32StartAddress looks clean (e.g. jvm.dll)
                                    // but thread Rip is executing inside unbacked private memory / manual-mapped DLL.
                                    if (pid != GetCurrentProcessId()) {
                                        DWORD prevSuspend = SuspendThread(hThread);
                                        if (prevSuspend != static_cast<DWORD>(-1)) {
                                            CONTEXT ctx{};
                                            ctx.ContextFlags = CONTEXT_CONTROL;
                                            if (GetThreadContext(hThread, &ctx)) {
#if defined(_M_X64) || defined(__x86_64__)
                                                uintptr_t rip = ctx.Rip;
                                                uintptr_t rsp = ctx.Rsp;
                                                if (rip > 0x10000 && rip < 0x7FFFFFFFFFFF) {
                                                    MEMORY_BASIC_INFORMATION ripMbi{};
                                                    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(rip), &ripMbi, sizeof(ripMbi)) == sizeof(ripMbi)) {
                                                        if (ripMbi.State == MEM_FREE) {
                                                            Emit("Suspicious Unloaded Module",
                                                                 Severity::Detect,
                                                                 "Active thread " + std::to_string(te.th32ThreadID) + " instruction pointer RIP (" + HexStr(rip) +
                                                                 ") is inside deallocated memory (MEM_FREE). Injected code was executed and unmapped.",
                                                                 rip);
                                                        } else if (ripMbi.State == MEM_COMMIT && (ripMbi.Type == MEM_PRIVATE || ripMbi.Type == MEM_MAPPED) &&
                                                                   (ripMbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {
                                                            bool isJvmCodeCache = IsJvmCodeCacheAllocation(process, ripMbi.AllocationBase);
                                                            if (!isJvmCodeCache) {
                                                                std::string loc = ResolveDllLocationFromMemory(process, reinterpret_cast<uintptr_t>(ripMbi.AllocationBase));
                                                                Emit("Thread Hijacking / Unbacked Execution (RIP)",
                                                                     Severity::Detect,
                                                                     "Active thread " + std::to_string(te.th32ThreadID) + " instruction pointer RIP (" + HexStr(rip) +
                                                                     ") is executing in unbacked private memory outside JVM CodeCache (Thread Hijacking / Manual Map). Location: " + loc,
                                                                     rip, loc);
                                                                Emit("Generic Cheat Injection",
                                                                     Severity::Detect,
                                                                     "Thread hijacked to execute unbacked shellcode or manual-mapped DLL at " + HexStr(rip) + ". Location: " + loc,
                                                                     rip, loc);
                                                            }
                                                        }
                                                    }
                                                }

                                                if (rsp > 0x10000 && rsp < 0x7FFFFFFFFFFF) {
                                                    uintptr_t stackFrames[16] = {0};
                                                    SIZE_T sbr = 0;
                                                    if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(rsp), stackFrames, sizeof(stackFrames), &sbr) && sbr >= sizeof(uintptr_t)) {
                                                        size_t numFrames = sbr / sizeof(uintptr_t);
                                                        for (size_t f = 0; f < numFrames; ++f) {
                                                            uintptr_t framePtr = stackFrames[f];
                                                            if (framePtr < 0x10000 || framePtr >= 0x7FFFFFFFFFFF) continue;
                                                            MEMORY_BASIC_INFORMATION fMbi{};
                                                            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(framePtr), &fMbi, sizeof(fMbi)) == sizeof(fMbi)) {
                                                                if (fMbi.State == MEM_COMMIT && (fMbi.Type == MEM_PRIVATE || fMbi.Type == MEM_MAPPED) &&
                                                                    (fMbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {
                                                                    bool isJvmCodeCache = IsJvmCodeCacheAllocation(process, fMbi.AllocationBase);
                                                                    if (!isJvmCodeCache) {
                                                                        std::string loc = ResolveDllLocationFromMemory(process, reinterpret_cast<uintptr_t>(fMbi.AllocationBase));
                                                                        Emit("Injected Execution Frame on Thread Call Stack",
                                                                             Severity::Detect,
                                                                             "Active thread " + std::to_string(te.th32ThreadID) + " call stack frame (" + HexStr(framePtr) +
                                                                             ") returns into unbacked private memory outside JVM CodeCache. Location: " + loc,
                                                                             framePtr, loc);
                                                                        Emit("Generic Cheat Injection",
                                                                             Severity::Detect,
                                                                             "Thread call stack contains return address into unbacked manual-mapped DLL: " + HexStr(framePtr) + ". Location: " + loc,
                                                                             framePtr, loc);
                                                                        break;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
#endif
                                            }
                                            ResumeThread(hThread);
                                        }
                                    }
                                }
                                CloseHandle(hThread);
                            }
                        }
                    } while (Thread32Next(thSnap, &te));
                }
                CloseHandle(thSnap);
            }
        }
    }

    // 3. NT Loader Historical Unload Trace (RtlpUnloadEventTrace / LdrpUnloadedModuleList)
    if (!cancel.load()) {
        static auto pfnRtlGetUnloadEventTraceEx = reinterpret_cast<RtlGetUnloadEventTraceEx_t>(
            GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlGetUnloadEventTraceEx"));

        if (pfnRtlGetUnloadEventTraceEx) {
            PULONG pElSize = nullptr;
            PULONG pElCount = nullptr;
            PVOID pTraceBuf = nullptr;
            pfnRtlGetUnloadEventTraceEx(&pElSize, &pElCount, &pTraceBuf);

            if (pElSize && pElCount && pTraceBuf) {
                ULONG elementSize = 0;
                ULONG elementCount = 0;
                PVOID remoteTraceBuf = nullptr;
                SIZE_T br = 0;

                if (ReadProcessMemory(process, pElSize, &elementSize, sizeof(elementSize), &br) &&
                    ReadProcessMemory(process, pElCount, &elementCount, sizeof(elementCount), &br) &&
                    ReadProcessMemory(process, pTraceBuf, &remoteTraceBuf, sizeof(remoteTraceBuf), &br) &&
                    remoteTraceBuf != nullptr && elementCount > 0 && elementCount <= 512 && elementSize >= sizeof(RTL_UNLOAD_EVENT_TRACE)) {

                    std::vector<BYTE> traceBuffer(elementCount * elementSize);
                    if (ReadProcessMemory(process, remoteTraceBuf, traceBuffer.data(), traceBuffer.size(), &br)) {
                        size_t unloadsFound = 0;

                        for (ULONG i = 0; i < elementCount && !cancel.load(); ++i) {
                            auto* entry = reinterpret_cast<RTL_UNLOAD_EVENT_TRACE*>(traceBuffer.data() + i * elementSize);
                            if (entry->BaseAddress != nullptr && entry->ImageName[0] != L'\0') {
                                std::string imageName = Utf8FromWChar(entry->ImageName, wcsnlen(entry->ImageName, 32));
                                std::string lowerImage = ToLowerStr(imageName);
                                uintptr_t unloadedBase = reinterpret_cast<uintptr_t>(entry->BaseAddress);
                                unloadsFound++;

                                // Whitelist standard Windows, graphics, audio, and Java runtime DLLs
                                bool isKnownSystemOrDriver = IsKnownSystemOrDriverDll(lowerImage);
                                bool hasCheatPattern = HasCheatNamingPattern(lowerImage);

                                std::string evidence = "NT Loader internal unload event trace (LdrpUnloadedModuleList) recorded module '" +
                                                       imageName + "' unloaded from base " + HexStr(unloadedBase) +
                                                       " (Image size: " + std::to_string(entry->SizeOfImage) +
                                                       " bytes, CheckSum: " + HexStr(entry->CheckSum) +
                                                       ", TimeDateStamp: " + HexStr(entry->TimeDateStamp) + ").";

                                // Flag any third-party non-system module unloaded from Minecraft javaw.exe
                                if (!isKnownSystemOrDriver && !IsKnownBenignExtractedNative(lowerImage, "") && !IsJdkOrJreModule(lowerImage, "")) {
                                    if (hasCheatPattern) {
                                        Emit("Self-Destructed Cheat DLL (Unloaded)",
                                             Severity::Detect,
                                             evidence + " Module matched cheat signature pattern.",
                                             unloadedBase, imageName);
                                    }
                                    Emit("Suspicious Unloaded Module",
                                         Severity::Detect,
                                         evidence + (hasCheatPattern ? " Module matched cheat signature pattern." :
                                                     " Non-system third-party module was dynamically loaded and subsequently unloaded from Minecraft javaw.exe process."),
                                         unloadedBase, imageName);
                                }

                                if (lowerImage.ends_with(".png") || lowerImage.ends_with(".jpg") || lowerImage.ends_with(".jpeg")) {
                                    Emit("Disguised DLL Injection (.png/.image)",
                                         Severity::Detect,
                                         evidence + " Module was loaded and unloaded with image file extension (.png/.image).",
                                         unloadedBase, imageName);
                                }

                                // Correlate with USN Change Journal deleted files
                                for (const auto& rec : journalRecords) {
                                    std::string lowerRec = ToLowerStr(rec.fileName);
                                    if (lowerRec.find(lowerImage) != std::string::npos || lowerImage.find(lowerRec) != std::string::npos) {
                                        Emit("Suspicious Unloaded Module",
                                             Severity::Detect,
                                             evidence + " Furthermore, NTFS USN Change Journal recorded file deletion of '" + rec.fileName +
                                             "' at " + rec.timestampStr + " (Journal-correlated DLL Unload).", unloadedBase, rec.fileName);
                                        break;
                                    }
                                }
                            }
                        }

                        if (unloadsFound > 0) {
                            summary.notes.push_back("NT Loader Unload Trace: evaluated " + std::to_string(unloadsFound) +
                                                  " historical module unload events in javaw.exe process.");
                        }
                    }
                }
            }
        }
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
            if (pebModuleBases.find(base) == pebModuleBases.end()) {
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
                        bool isKnownBenignDiskImage = false;
                        if (!diskPath.empty()) {
                            if (diskPath.find("\\windows\\") != std::string::npos ||
                                diskPath.find("\\winnt\\") != std::string::npos ||
                                diskPath.find("\\system32\\") != std::string::npos ||
                                diskPath.find("\\syswow64\\") != std::string::npos ||
                                diskPath.find("\\program files") != std::string::npos ||
                                diskPath.find("java") != std::string::npos ||
                                diskPath.find("zulu") != std::string::npos ||
                                diskPath.find("adoptium") != std::string::npos ||
                                diskPath.find("corretto") != std::string::npos ||
                                diskPath.find("medal") != std::string::npos ||
                                diskPath.find("discord") != std::string::npos ||
                                diskPath.find("obs") != std::string::npos ||
                                diskPath.find("driver") != std::string::npos ||
                                diskPath.find("nvidia") != std::string::npos ||
                                diskPath.find("amd") != std::string::npos ||
                                diskPath.find("intel") != std::string::npos ||
                                diskPath.ends_with(".mui")) {
                                isKnownBenignDiskImage = true;
                            }
                        }
                        if (!isKnownBenignDiskImage) {
                            bool hasCheatSig = HasCheatNamingPattern(diskPath);
                            std::string matchedPattern;
                            if (!hasCheatSig) {
                                hasCheatSig = ScanModuleMemoryForCheats(process, base, matchedPattern);
                            }
                            if (hasCheatSig) {
                                std::string resolvedLoc = !diskPath.empty() ? DevicePathToDrivePath(diskPath) : ResolveDllLocationFromMemory(process, base);
                                Emit("Generic ManualMap Injection",
                                     Severity::Detect,
                                     "Committed MEM_IMAGE section at " + HexStr(base) + " (size " + std::to_string(size) +
                                     " bytes) is active in virtual memory but completely unlinked from PEB InLoadOrderModuleList (Ghost Module). Location: " + resolvedLoc,
                                     base, resolvedLoc);
                                Emit("Generic Cheat Injection",
                                     Severity::Detect,
                                     "Unlinked PEB module found at " + HexStr(base) + " attempting stealth execution (" + resolvedLoc + ").",
                                     base, resolvedLoc);
                            }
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
                            std::string loc = "In-Memory Code Section (.text) @ " + HexStr(base) + (hasCheatTokens ? " (" + matchedCheat + ")" : "");
                            Emit("Generic ManualMap Injection",
                                 Severity::Detect,
                                 "Unbacked executable code section (.text) mapped at " + HexStr(base) +
                                 " outside JVM CodeCache (" + std::to_string(size / 1024) + " KB, " +
                                 (mbi.Type == MEM_PRIVATE ? "MEM_PRIVATE" : "MEM_MAPPED") +
                                 ") containing compiled native function prologues (" + std::to_string(prologueCount) +
                                 " prologues)" + (hasCheatTokens ? " and cheat token '" + matchedCheat + "'" : " and DLL runtime imports") +
                                 ". Manual-mapped DLL with wiped headers.",
                                 base, loc);
                            Emit("Generic Cheat Injection",
                                 Severity::Detect,
                                 "Headerless manual-mapped DLL code section executing at " + HexStr(base) + ". Location: " + loc,
                                 base, loc);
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
                                Emit("Suspicious Unloaded Module",
                                     Severity::Detect,
                                     "Process heap holds residual file path for unloaded cheat module '" + candidate + "'.",
                                     base + start, candidate);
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

    // 6. Module Stomping Detection
    for (const auto& [modName, modBase] : loadedModules) {
        if (cancel.load()) break;

        std::string lowerName = ToLowerStr(modName);
        if (lowerName == "ntdll.dll" || lowerName == "kernel32.dll" || lowerName == "kernelbase.dll") {
            continue;
        }

        char modPath[MAX_PATH] = {0};
        if (!GetModuleFileNameExA(process, reinterpret_cast<HMODULE>(modBase), modPath, sizeof(modPath))) {
            continue;
        }

        std::ifstream file(modPath, std::ios::binary);
        if (!file) continue;

        IMAGE_DOS_HEADER diskDos{};
        file.read(reinterpret_cast<char*>(&diskDos), sizeof(diskDos));
        if (diskDos.e_magic != IMAGE_DOS_SIGNATURE) continue;

        file.seekg(diskDos.e_lfanew);
        IMAGE_NT_HEADERS diskNt{};
        file.read(reinterpret_cast<char*>(&diskNt), sizeof(diskNt));
        if (diskNt.Signature != IMAGE_NT_SIGNATURE) continue;

        IMAGE_SECTION_HEADER sec{};
        bool foundText = false;
        for (WORD i = 0; i < diskNt.FileHeader.NumberOfSections; ++i) {
            file.read(reinterpret_cast<char*>(&sec), sizeof(sec));
            if (strncmp(reinterpret_cast<const char*>(sec.Name), ".text", 5) == 0) {
                foundText = true;
                break;
            }
        }

        if (foundText && sec.SizeOfRawData >= 512) {
            MEMORY_BASIC_INFORMATION secMbi{};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(modBase + sec.VirtualAddress), &secMbi, sizeof(secMbi)) == sizeof(secMbi)) {
                if ((secMbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0) {
                    Emit("Module Stomping (RWX Section)",
                         Severity::Detect,
                         "Module '" + modName + "' .text code section at " + HexStr(modBase + sec.VirtualAddress) +
                         " has writable protection (" + HexStr(secMbi.Protect) +
                         "). Clean DLL code sections are mapped PAGE_EXECUTE_READ (0x20). Writable permissions indicate module stomping or in-memory code patching.",
                         modBase, modPath);
                    Emit("Generic ManualMap Injection",
                         Severity::Detect,
                         "Module stomping: Module '" + modName + "' code section tampered with writable permissions.",
                         modBase, modPath);
                }
            }

            std::vector<BYTE> diskCode(std::min<DWORD>(sec.SizeOfRawData, 512));
            file.seekg(sec.PointerToRawData);
            file.read(reinterpret_cast<char*>(diskCode.data()), diskCode.size());

            std::vector<BYTE> memCode(diskCode.size(), 0);
            SIZE_T br = 0;
            if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(modBase + sec.VirtualAddress), memCode.data(), memCode.size(), &br) && br == memCode.size()) {
                size_t diffCount = 0;
                bool hasPatchOpcode = false;
                for (size_t b = 0; b < 64 && b < memCode.size(); ++b) {
                    if (diskCode[b] != memCode[b]) {
                        diffCount++;
                        BYTE m = memCode[b];
                        if (m == 0xE9 || m == 0xEB || m == 0xC3 || m == 0x90 || m == 0xCC) hasPatchOpcode = true;
                        if (b + 1 < memCode.size() && m == 0xFF && memCode[b + 1] == 0x25) hasPatchOpcode = true;
                    }
                }

                if (diffCount > 32) {
                    Emit("Generic ManualMap Injection",
                         Severity::Detect,
                         "Module '" + modName + "' .text code section in memory at " + HexStr(modBase + sec.VirtualAddress) +
                         " differs substantially from clean disk image (" + std::to_string(diffCount) +
                         "/64 initial bytes modified). The module was overwritten/stomped by injected cheat code.",
                         modBase, modPath);
                } else if (hasPatchOpcode || diffCount > 16) {
                    Emit("Inline Memory Patch / Code Tampering",
                         Severity::Detect,
                         "Module '" + modName + "' .text code section at " + HexStr(modBase + sec.VirtualAddress) +
                         " contains inline opcode modifications (" + std::to_string(diffCount) +
                         " bytes altered from disk binary). In-memory patch, hook, or anti-cheat bypass.",
                         modBase + sec.VirtualAddress, modPath);
                }

                PSAPI_WORKING_SET_EX_INFORMATION wsInfo{};
                wsInfo.VirtualAddress = reinterpret_cast<PVOID>(modBase + sec.VirtualAddress);
                if (QueryWorkingSetEx(process, &wsInfo, sizeof(wsInfo)) && wsInfo.VirtualAttributes.Valid) {
                    if (!wsInfo.VirtualAttributes.Shared) {
                        Emit("Inline Memory Patch / Code Tampering (Copy-On-Write)",
                             Severity::Detect,
                             "Module '" + modName + "' executable code page at " + HexStr(modBase + sec.VirtualAddress) +
                             " has been modified in memory (Copy-On-Write private page in image section). Out-of-process WriteProcessMemory or inline detour hook detected.",
                             modBase + sec.VirtualAddress, modPath);
                    }
                }
            }
        }
    }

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
