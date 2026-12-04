// C++, src/scanner/ProcessEnumerator.cpp, MSVC x64 Native / Windows 10 & 11
#include "scanner/ProcessEnumerator.hpp"

#include <Windows.h>
#include <TlHelp32.h>
#include <Psapi.h>

#include <iomanip>
#include <sstream>
#include <algorithm>
#include <cwctype>
#include <map>

namespace scanner {

namespace {

std::string FormatTime(const FILETIME& ft) {
    SYSTEMTIME stUtc{};
    SYSTEMTIME stLocal{};
    if (!FileTimeToSystemTime(&ft, &stUtc)) {
        return "--:--:--";
    }
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &stUtc, &stLocal)) {
        return "--:--:--";
    }

    std::ostringstream oss;
    oss << std::setfill('0') << std::setw(2) << stLocal.wDay << "/"
        << std::setw(2) << stLocal.wMonth << "/" << std::setw(2) << stLocal.wYear << " "
        << std::setw(2) << stLocal.wHour << ":" << std::setw(2) << stLocal.wMinute;
    return oss.str();
}

static std::string ReadProcessCommandLine(HANDLE process) {
    BOOL wow64 = FALSE;
    if (!IsWow64Process(process, &wow64) || wow64) return {};
    using NtQIP_t = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto NtQIP = reinterpret_cast<NtQIP_t>(
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"));
    if (!NtQIP) return {};

    struct PBI {
        PVOID ExitStatus;
        PVOID PebBaseAddress;
        PVOID AffinityMask;
        PVOID BasePriority;
        PVOID UniqueProcessId;
        PVOID InheritedFromUniqueProcessId;
    };
    PBI pbi{};
    ULONG retLen = 0;
    if (NtQIP(process, 0, &pbi, sizeof(pbi), &retLen) != 0 || !pbi.PebBaseAddress)
        return {};

    PVOID procParams = nullptr;
    SIZE_T br = 0;
    if (!ReadProcessMemory(process,
            reinterpret_cast<BYTE*>(pbi.PebBaseAddress) + 0x20,
            &procParams, sizeof(procParams), &br) || !procParams)
        return {};

    struct RemoteUStr {
        USHORT Length;
        USHORT MaximumLength;
        PVOID Buffer;
    };
    RemoteUStr us{};
    if (!ReadProcessMemory(process, reinterpret_cast<BYTE*>(procParams) + 0x70, &us, sizeof(us), &br) ||
        br != sizeof(us) || !us.Buffer || us.Length == 0 || us.Length > 32766 || (us.Length % 2) != 0)
        return {};

    std::wstring w(static_cast<size_t>(us.Length / sizeof(wchar_t)), L'\0');
    if (!ReadProcessMemory(process, us.Buffer, w.data(), us.Length, &br) || br != us.Length)
        return {};

    int size = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (size <= 0) return {};
    std::string out(size, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), size, nullptr, nullptr);
    return out;
}

} // namespace

std::vector<ProcessInfo> EnumerateJavawProcesses() {
    std::vector<ProcessInfo> out;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        return out;
    }

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);

    if (Process32FirstW(snap, &entry)) {
        do {
            if (entry.th32ProcessID <= 4) continue;

            bool isJvm = false;
            // Fast-path: host executable is javaw.exe or java.exe
            if (_wcsicmp(entry.szExeFile, L"javaw.exe") == 0 ||
                _wcsicmp(entry.szExeFile, L"java.exe") == 0) {
                isJvm = true;
            } else {
                // Evasion fix #2: Renamed or wrapped JRE executable.
                // Verify JVM presence structurally via jvm.dll module snapshot.
                HANDLE modSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, entry.th32ProcessID);
                if (modSnap != INVALID_HANDLE_VALUE) {
                    MODULEENTRY32W modEntry{};
                    modEntry.dwSize = sizeof(modEntry);
                    if (Module32FirstW(modSnap, &modEntry)) {
                        do {
                            if (_wcsicmp(modEntry.szModule, L"jvm.dll") == 0) {
                                isJvm = true;
                                break;
                            }
                        } while (Module32NextW(modSnap, &modEntry));
                    }
                    CloseHandle(modSnap);
                }
            }

            if (!isJvm) continue;

            ProcessInfo info{};
            info.pid = entry.th32ProcessID;

            HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, info.pid);
            if (proc) {
                PROCESS_MEMORY_COUNTERS_EX pmc{};
                if (GetProcessMemoryInfo(proc, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc))) {
                    info.memoryBytes = static_cast<std::size_t>(pmc.WorkingSetSize);
                }

                FILETIME createTime{}, exitTime{}, kernelTime{}, userTime{};
                if (GetProcessTimes(proc, &createTime, &exitTime, &kernelTime, &userTime)) {
                    info.startTime = FormatTime(createTime);
                }
                CloseHandle(proc);
            }

            if (info.startTime.empty()) {
                info.startTime = "Unknown";
            }
            out.push_back(info);
        } while (Process32NextW(snap, &entry));
    }

    CloseHandle(snap);
    return out;
}

__declspec(noinline) std::vector<ProcessInfo> EnumerateMinecraftProcesses() {
    // Collect visible window titles as display hints and supplementary context
    std::map<DWORD, std::string> windowTitles;
    EnumWindows([](HWND window, LPARAM context) -> BOOL {
        if (!IsWindowVisible(window)) return TRUE;
        wchar_t title[512]{};
        int len = GetWindowTextW(window, title, 512);
        if (len <= 0) return TRUE;
        DWORD pid = 0;
        GetWindowThreadProcessId(window, &pid);
        if (pid != 0) {
            char utf8[2048]{};
            WideCharToMultiByte(CP_UTF8, 0, title, -1, utf8, sizeof(utf8), nullptr, nullptr);
            auto* titles = reinterpret_cast<std::map<DWORD, std::string>*>(context);
            if (!titles->contains(pid) || (*titles)[pid].empty()) {
                (*titles)[pid] = utf8;
            }
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&windowTitles));

    auto jvmProcesses = EnumerateJavawProcesses();
    std::vector<ProcessInfo> minecraftProcesses;

    for (auto& process : jvmProcesses) {
        bool isMinecraft = false;

        // Evasion fix #1: Structural Minecraft verification instead of fragile window-title gating.
        // 1. Structural Native Module Verification:
        // Minecraft universally links LWJGL / GLFW / jemalloc / OpenAL for its engine
        HANDLE modSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, process.pid);
        if (modSnap != INVALID_HANDLE_VALUE) {
            MODULEENTRY32W mod{};
            mod.dwSize = sizeof(mod);
            if (Module32FirstW(modSnap, &mod)) {
                do {
                    std::wstring mName = mod.szModule;
                    std::transform(mName.begin(), mName.end(), mName.begin(), ::towlower);
                    if (mName.find(L"lwjgl") != std::wstring::npos ||
                        mName.find(L"glfw") != std::wstring::npos ||
                        mName.find(L"jemalloc") != std::wstring::npos ||
                        mName.find(L"openal") != std::wstring::npos) {
                        isMinecraft = true;
                        break;
                    }
                } while (Module32NextW(modSnap, &mod));
            }
            CloseHandle(modSnap);
        }

        // 2. Structural Command-Line Verification:
        // Check JVM args for Minecraft execution signatures (--gameDir, --version, net.minecraft, etc.)
        if (!isMinecraft) {
            HANDLE proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process.pid);
            if (proc) {
                std::string cmd = ReadProcessCommandLine(proc);
                CloseHandle(proc);
                std::string lowerCmd = cmd;
                std::transform(lowerCmd.begin(), lowerCmd.end(), lowerCmd.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (lowerCmd.find("--gamedir") != std::string::npos ||
                    lowerCmd.find("--version") != std::string::npos ||
                    lowerCmd.find("net.minecraft") != std::string::npos ||
                    lowerCmd.find("net/minecraft") != std::string::npos ||
                    lowerCmd.find(".minecraft") != std::string::npos ||
                    lowerCmd.find("launchwrapper") != std::string::npos) {
                    isMinecraft = true;
                }
            }
        }

        // 3. Window title display hint verification (fallback, without gating on 'launcher')
        std::string winTitle;
        auto titleIt = windowTitles.find(process.pid);
        if (titleIt != windowTitles.end()) {
            winTitle = titleIt->second;
            std::string lowerTitle = winTitle;
            std::transform(lowerTitle.begin(), lowerTitle.end(), lowerTitle.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (lowerTitle.find("minecraft") != std::string::npos ||
                lowerTitle.find("lunar client") != std::string::npos ||
                lowerTitle.find("badlion") != std::string::npos ||
                lowerTitle.find("feather") != std::string::npos ||
                lowerTitle.find("labymod") != std::string::npos) {
                isMinecraft = true;
            }
        }

        if (isMinecraft) {
            process.windowTitle = !winTitle.empty() ? winTitle : ("Minecraft / PID " + std::to_string(process.pid));
            minecraftProcesses.push_back(process);
        }
    }

    return minecraftProcesses;
}

} // namespace scanner
