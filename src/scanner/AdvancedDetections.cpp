#include "scanner/ContextObservations.hpp"
#include "scanner/AdvancedDetections.hpp"
#include "scanner/DllForensics.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winternl.h>
#include <TlHelp32.h>
#include <psapi.h>
#ifdef min
#undef min
#endif
#ifdef max
#undef max
#endif

#include <algorithm>
#include <cctype>
#include <cwctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace scanner {
namespace {

inline uint16_t ParsePort(DWORD dwPort) {
    BYTE b1 = static_cast<BYTE>(dwPort & 0xFF);
    BYTE b2 = static_cast<BYTE>((dwPort >> 8) & 0xFF);
    return (static_cast<uint16_t>(b1) << 8) | static_cast<uint16_t>(b2);
}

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

std::string Utf8FromWChar(const wchar_t* wstr, size_t length) {
    if (!wstr || length == 0) return {};
    int count = WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(length), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return {};
    std::string out(count, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wstr, static_cast<int>(length), out.data(), count, nullptr, nullptr);
    return out;
}

} // namespace

namespace {

struct AttachRecord {
    uint32_t pid{0};
    uint64_t timestamp{0};
    std::string timestampStr;
    std::string source;
    std::string detail;
};

std::mutex g_attachMutex;
std::unordered_map<uint32_t, std::vector<AttachRecord>> g_attachEvents;
std::unordered_set<std::string> g_loggedSignatures;
std::atomic<bool> g_watcherRunning{false};
std::thread g_watcherThread;
std::atomic<bool> g_historyLoaded{false};

std::filesystem::path GetAttachLogPath() {
    std::error_code ec;
    auto p = std::filesystem::temp_directory_path(ec) / "RootScanner";
    std::filesystem::create_directories(p, ec);
    return p / "attach_history.log";
}

std::string FormatSystemTimeIso(uint64_t filetime = 0) {
    if (filetime == 0) {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        filetime = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    }
    FILETIME ft;
    ft.dwLowDateTime = static_cast<DWORD>(filetime & 0xFFFFFFFF);
    ft.dwHighDateTime = static_cast<DWORD>(filetime >> 32);
    SYSTEMTIME st;
    FileTimeToSystemTime(&ft, &st);
    char buf[64];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d UTC",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

void LoadAttachHistoryFromDisk() {
    if (g_historyLoaded.exchange(true)) return;
    std::lock_guard<std::mutex> lock(g_attachMutex);
    std::filesystem::path logPath = GetAttachLogPath();
    std::error_code ec;
    if (!std::filesystem::exists(logPath, ec)) return;

    std::ifstream file(logPath);
    if (!file.is_open()) return;

    std::string line;
    while (std::getline(file, line)) {
        if (line.empty()) continue;
        std::stringstream ss(line);
        std::string ts, pidStr, src, det;
        if (std::getline(ss, ts, '|') &&
            std::getline(ss, pidStr, '|') &&
            std::getline(ss, src, '|') &&
            std::getline(ss, det)) {
            try {
                uint32_t pid = static_cast<uint32_t>(std::stoul(pidStr));
                AttachRecord rec;
                rec.pid = pid;
                rec.timestampStr = ts;
                rec.source = src;
                rec.detail = det;
                std::string sig = std::to_string(pid) + "|" + src + "|" + det;
                if (g_loggedSignatures.insert(sig).second) {
                    g_attachEvents[pid].push_back(std::move(rec));
                }
            } catch (...) {}
        }
    }
}

void AttachWatcherWorker() {
    wchar_t tempDir[MAX_PATH] = {0};
    if (!GetTempPathW(MAX_PATH, tempDir)) return;

    HANDLE hChange = FindFirstChangeNotificationW(tempDir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);

    while (g_watcherRunning.load()) {
        // 1. Scan %TEMP% for .attach_pid* files
        std::wstring pattern = std::wstring(tempDir) + L".attach_pid*";
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                std::wstring fname = fd.cFileName;
                if (fname.starts_with(L".attach_pid")) {
                    try {
                        std::wstring pidPart = fname.substr(11);
                        if (!pidPart.empty() && iswdigit(pidPart[0])) {
                            uint32_t pid = static_cast<uint32_t>(std::stoul(pidPart));
                            RecordAttachEvent(pid, "WATCHER_FILE", Utf8FromWChar(fname.c_str(), fname.size()));
                        }
                    } catch (...) {}
                }
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }

        // 2. Scan \\.\pipe\javatool* named pipes
        WIN32_FIND_DATAW pipeFd{};
        HANDLE hPipe = FindFirstFileW(L"\\\\.\\pipe\\javatool*", &pipeFd);
        if (hPipe != INVALID_HANDLE_VALUE) {
            do {
                std::wstring pipeName = pipeFd.cFileName;
                if (pipeName.starts_with(L"javatool")) {
                    try {
                        std::wstring pidPart = pipeName.substr(8);
                        if (!pidPart.empty() && iswdigit(pidPart[0])) {
                            uint32_t pid = static_cast<uint32_t>(std::stoul(pidPart));
                            RecordAttachEvent(pid, "WATCHER_PIPE", Utf8FromWChar(pipeName.c_str(), pipeName.size()));
                        }
                    } catch (...) {}
                }
            } while (FindNextFileW(hPipe, &pipeFd));
            FindClose(hPipe);
        }

        // 3. Wait for directory change notification or 75ms poll timeout
        if (hChange != INVALID_HANDLE_VALUE) {
            DWORD waitRes = WaitForSingleObject(hChange, 75);
            if (waitRes == WAIT_OBJECT_0) {
                FindNextChangeNotification(hChange);
            }
        } else {
            std::this_thread::sleep_for(std::chrono::milliseconds(75));
        }
    }

    if (hChange != INVALID_HANDLE_VALUE) {
        FindCloseChangeNotification(hChange);
    }
}

} // namespace

void RecordAttachEvent(uint32_t pid, const std::string& source, const std::string& detail) {
    if (pid == 0) return;
    LoadAttachHistoryFromDisk();

    std::string sig = std::to_string(pid) + "|" + source + "|" + detail;
    std::string timeStr = FormatSystemTimeIso(0);

    {
        std::lock_guard<std::mutex> lock(g_attachMutex);
        if (!g_loggedSignatures.insert(sig).second) {
            return; // already recorded
        }
        AttachRecord rec;
        rec.pid = pid;
        rec.timestampStr = timeStr;
        rec.source = source;
        rec.detail = detail;
        g_attachEvents[pid].push_back(std::move(rec));
    }

    try {
        std::filesystem::path logPath = GetAttachLogPath();
        std::ofstream logFile(logPath, std::ios::app);
        if (logFile.is_open()) {
            logFile << timeStr << "|" << pid << "|" << source << "|" << detail << "\n";
            logFile.flush();
        }
    } catch (...) {}
}

bool DidAttachOccurForPid(uint32_t pid) {
    if (pid == 0) return false;
    LoadAttachHistoryFromDisk();

    // Check live artifacts in %TEMP%
    wchar_t tempDir[MAX_PATH] = {0};
    if (GetTempPathW(MAX_PATH, tempDir)) {
        std::filesystem::path attachFile = std::filesystem::path(tempDir) / (L".attach_pid" + std::to_wstring(pid));
        std::error_code ec;
        if (std::filesystem::exists(attachFile, ec)) {
            RecordAttachEvent(pid, "LIVE_FILE", ".attach_pid" + std::to_string(pid));
            return true;
        }
    }

    // Check live javatool named pipe
    std::wstring pipeName = L"\\\\.\\pipe\\javatool" + std::to_wstring(pid);
    if (WaitNamedPipeW(pipeName.c_str(), 0)) {
        RecordAttachEvent(pid, "LIVE_PIPE", "\\\\.\\pipe\\javatool" + std::to_string(pid));
        return true;
    } else {
        DWORD err = GetLastError();
        if (err == ERROR_SEM_TIMEOUT || err == ERROR_PIPE_BUSY || err == ERROR_ACCESS_DENIED) {
            RecordAttachEvent(pid, "LIVE_PIPE", "\\\\.\\pipe\\javatool" + std::to_string(pid));
            return true;
        }
    }

    std::lock_guard<std::mutex> lock(g_attachMutex);
    auto it = g_attachEvents.find(pid);
    return (it != g_attachEvents.end() && !it->second.empty());
}

std::vector<std::string> GetAttachHistoryForPid(uint32_t pid) {
    LoadAttachHistoryFromDisk();
    std::lock_guard<std::mutex> lock(g_attachMutex);
    std::vector<std::string> res;
    auto it = g_attachEvents.find(pid);
    if (it != g_attachEvents.end()) {
        for (const auto& ev : it->second) {
            res.push_back("[" + ev.timestampStr + "] (" + ev.source + ") " + ev.detail);
        }
    }
    return res;
}

void StartAttachWatcher() {
    if (g_watcherRunning.exchange(true)) return;
    LoadAttachHistoryFromDisk();
    g_watcherThread = std::thread(AttachWatcherWorker);
}

void StopAttachWatcher() {
    if (!g_watcherRunning.exchange(false)) return;
    if (g_watcherThread.joinable()) {
        g_watcherThread.join();
    }
}

bool IsJvmCodeCacheRegion(HANDLE process, PVOID allocBase) {
    if (!process || !allocBase) return false;
    SIZE_T total = 0;
    uintptr_t cur = reinterpret_cast<uintptr_t>(allocBase);
    MEMORY_BASIC_INFORMATION q{};
    while (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(cur), &q, sizeof(q)) == sizeof(q)) {
        if (q.AllocationBase != allocBase) break;
        if (q.Type != MEM_PRIVATE) return false;
        const uintptr_t next = reinterpret_cast<uintptr_t>(q.BaseAddress) + q.RegionSize;
        if (next <= cur || total + q.RegionSize < total) return false;
        total += q.RegionSize;
        cur = next;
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
    if (!ReadProcessMemory(process, allocBase, hdr, sizeof(hdr), &r) || r != sizeof(hdr)) {
        return false; // Unavailable evidence cannot establish a cache exclusion.
    }
    {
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

namespace {

struct HookTarget {
    const char* moduleName;
    const char* functionName;
    const char* category; // "network", "input", "memory", "thread", "render", "detour"
};

const std::vector<HookTarget> kHookTargets = {
    // Generic Network Hooking
    { "ws2_32.dll", "send", "network" },
    { "ws2_32.dll", "recv", "network" },
    { "ws2_32.dll", "WSASend", "network" },
    { "ws2_32.dll", "WSARecv", "network" },
    { "ws2_32.dll", "connect", "network" },
    { "ws2_32.dll", "sendto", "network" },
    { "ws2_32.dll", "recvfrom", "network" },

    // Generic Input Hooking
    { "user32.dll", "GetCursorPos", "input" },
    { "user32.dll", "SetCursorPos", "input" },
    { "user32.dll", "GetAsyncKeyState", "input" },
    { "user32.dll", "GetKeyState", "input" },
    { "user32.dll", "GetKeyboardState", "input" },
    { "user32.dll", "GetRawInputData", "input" },
    { "user32.dll", "RegisterRawInputDevices", "input" },

    // Generic Memory Hooking
    { "ntdll.dll", "NtProtectVirtualMemory", "memory" },
    { "ntdll.dll", "NtAllocateVirtualMemory", "memory" },
    { "ntdll.dll", "NtWriteVirtualMemory", "memory" },
    { "ntdll.dll", "NtReadVirtualMemory", "memory" },
    { "kernel32.dll", "VirtualProtect", "memory" },
    { "kernel32.dll", "VirtualAlloc", "memory" },

    // Generic Thread Hooking
    { "ntdll.dll", "NtCreateThread", "thread" },
    { "ntdll.dll", "NtCreateThreadEx", "thread" },
    { "ntdll.dll", "NtResumeThread", "thread" },
    { "ntdll.dll", "NtSetInformationThread", "thread" },
    { "kernel32.dll", "CreateRemoteThread", "thread" },

    // Generic Timing Hooking (triggerbot / tick spoofing)
    { "winmm.dll", "timeGetTime", "timing" },
    { "kernel32.dll", "QueryPerformanceCounter", "timing" },
    { "kernel32.dll", "QueryPerformanceFrequency", "timing" },

    // Generic Render Hooking
    { "opengl32.dll", "wglSwapBuffers", "render" },
    { "opengl32.dll", "wglGetProcAddress", "render" },
    { "opengl32.dll", "wglMakeCurrent", "render" },
    { "opengl32.dll", "glDrawElements", "render" },
    { "opengl32.dll", "glDrawArrays", "render" },
    { "opengl32.dll", "glClear", "render" },
    { "gdi32.dll", "SwapBuffers", "render" },
    { "user32.dll", "PeekMessageW", "render" },
    { "user32.dll", "DispatchMessageW", "render" },
    { "dxgi.dll", "CreateDXGIFactory", "render" },
    { "d3d11.dll", "D3D11CreateDeviceAndSwapChain", "render" },

    // Generic Detour & Anti-Analysis Hooking
    { "ntdll.dll", "LdrLoadDll", "detour" },
    { "ntdll.dll", "NtQuerySystemInformation", "detour" },
    { "ntdll.dll", "NtQueryInformationProcess", "detour" },
    { "kernel32.dll", "IsDebuggerPresent", "detour" },
    { "kernel32.dll", "CheckRemoteDebuggerPresent", "detour" }
};

struct ModuleExtent {
    std::string name;
    uintptr_t base;
    uintptr_t end;
};

std::vector<ModuleExtent> GetProcessModuleExtents(uint32_t pid) {
    std::vector<ModuleExtent> list;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return list;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            ModuleExtent ext;
            ext.name = Utf8FromWChar(me.szModule, wcslen(me.szModule));
            ext.base = reinterpret_cast<uintptr_t>(me.modBaseAddr);
            ext.end = ext.base + me.modBaseSize;
            list.push_back(std::move(ext));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return list;
}

bool IsAddressInAnyModule(uintptr_t addr, const std::vector<ModuleExtent>& modules) {
    for (const auto& mod : modules) {
        if (addr >= mod.base && addr < mod.end) return true;
    }
    return false;
}

} // namespace

// Inspect export prologue for detour patterns (E9, EB, FF 25, 48 B8...FF E0, 48 B8...50 C3, 49 BA...41 FF E2, 48 B9...FF E1, 68...C3, CC, 0F 0B)
bool AnalyzeFunctionPrologue(HANDLE process, uintptr_t funcAddr, uintptr_t& destAddr, std::string& hookType) {
    BYTE code[16] = {0};
    SIZE_T br = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(funcAddr), code, sizeof(code), &br) || br < 5) {
        return false;
    }

    // 1. JMP rel32 (0xE9 disp32)
    if (code[0] == 0xE9 && br >= 5) {
        int32_t disp = *reinterpret_cast<const int32_t*>(&code[1]);
        destAddr = funcAddr + 5 + disp;
        hookType = "JMP rel32 (0xE9)";
        return true;
    }

    // 2. JMP rel8 (0xEB disp8)
    if (code[0] == 0xEB && br >= 2) {
        int8_t disp = *reinterpret_cast<const int8_t*>(&code[1]);
        destAddr = funcAddr + 2 + disp;
        hookType = "JMP rel8 (0xEB)";
        return true;
    }

    // 3. JMP [RIP + disp32] (0xFF, 0x25)
    if (code[0] == 0xFF && code[1] == 0x25 && br >= 6) {
        int32_t disp = *reinterpret_cast<const int32_t*>(&code[2]);
        uintptr_t ptrAddr = funcAddr + 6 + disp;
        uintptr_t target = 0;
        SIZE_T readTarget = 0;
        if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(ptrAddr), &target, sizeof(target), &readTarget) && target != 0) {
            destAddr = target;
            hookType = "JMP [RIP+disp32] (0xFF 0x25)";
            return true;
        }
    }

    // 4. MOV RAX, imm64; JMP RAX (0x48, 0xB8 ... 0xFF, 0xE0) or PUSH RAX; RET (0x48, 0xB8 ... 0x50, 0xC3)
    if (code[0] == 0x48 && code[1] == 0xB8 && br >= 12) {
        uintptr_t imm = *reinterpret_cast<const uintptr_t*>(&code[2]);
        if (code[10] == 0xFF && code[11] == 0xE0) {
            destAddr = imm;
            hookType = "MOV RAX, imm64 / JMP RAX";
            return true;
        }
        if (code[10] == 0x50 && code[11] == 0xC3) { // PUSH RAX; RET
            destAddr = imm;
            hookType = "MOV RAX, imm64 / PUSH RAX / RET";
            return true;
        }
    }

    // 5. MOV R10, imm64; JMP R10 (0x49, 0xBA ... 0x41, 0xFF, 0xE2)
    if (code[0] == 0x49 && code[1] == 0xBA && br >= 13) {
        if (code[10] == 0x41 && code[11] == 0xFF && code[12] == 0xE2) {
            destAddr = *reinterpret_cast<const uintptr_t*>(&code[2]);
            hookType = "MOV R10, imm64 / JMP R10";
            return true;
        }
    }

    // 6. MOV RCX, imm64; JMP RCX (0x48, 0xB9 ... 0xFF, 0xE1)
    if (code[0] == 0x48 && code[1] == 0xB9 && br >= 12) {
        if (code[10] == 0xFF && code[11] == 0xE1) {
            destAddr = *reinterpret_cast<const uintptr_t*>(&code[2]);
            hookType = "MOV RCX, imm64 / JMP RCX";
            return true;
        }
    }

    // 7. PUSH imm32 (0x68); RET (0xC3)
    if (code[0] == 0x68 && br >= 6 && code[5] == 0xC3) {
        destAddr = static_cast<uintptr_t>(*reinterpret_cast<const uint32_t*>(&code[1]));
        hookType = "PUSH imm32 / RET (0x68..0xC3)";
        return true;
    }

    // 8. INT3 software breakpoint (0xCC)
    if (code[0] == 0xCC) {
        destAddr = funcAddr;
        hookType = "INT3 Breakpoint (0xCC)";
        return true;
    }

    // 9. UD2 undefined instruction (0x0F 0x0B)
    if (code[0] == 0x0F && code[1] == 0x0B) {
        destAddr = funcAddr;
        hookType = "UD2 Trap (0x0F 0x0B)";
        return true;
    }

    return false;
}

void RunAdvancedDetections(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel) {
    if (!process) return;

    const auto modules = GetProcessModuleExtents(pid);
    std::unordered_set<std::string> registeredTitles;

    auto EmitDetection = [&](const std::string& title, Severity sev, const std::string& evidence, uintptr_t addr = 0, const std::string& file = "") {
        if (registeredTitles.insert(title + "@" + HexStr(addr) + ":" + file).second) {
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

    // =========================================================================
    // 1. Detour Hooking Subsystems:
    //    - Generic Network Hooking
    //    - Generic Input Hooking
    //    - Generic Memory Hooking
    //    - Generic Thread Hooking
    //    - Generic Render Hooking
    //    - Generic Detour Hooking
    // =========================================================================
    for (const auto& target : kHookTargets) {
        if (cancel.load()) break;

        HMODULE hMod = GetModuleHandleA(target.moduleName);
        if (!hMod) continue;

        FARPROC proc = GetProcAddress(hMod, target.functionName);
        if (!proc) continue;

        uintptr_t funcAddr = reinterpret_cast<uintptr_t>(proc);
        uintptr_t destAddr = 0;
        std::string hookType;

        if (AnalyzeFunctionPrologue(process, funcAddr, destAddr, hookType)) {
            // Check if destination points into unbacked memory or outside legitimate source module
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(destAddr), &mbi, sizeof(mbi)) == sizeof(mbi)) {
                bool isUnbacked = (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED);
                bool inModule = IsAddressInAnyModule(destAddr, modules);

                // Check if trampoline chains into a loaded module (e.g. Discord, OBS, RTSS, GPU driver)
                bool chainsToModule = false;
                uintptr_t curr = destAddr;
                for (int hop = 0; hop < 5; ++hop) {
                    if (IsAddressInAnyModule(curr, modules)) {
                        chainsToModule = true; break;
                    }
                    uintptr_t nextDest = 0;
                    std::string nextType;
                    if (AnalyzeFunctionPrologue(process, curr, nextDest, nextType) && nextDest != 0 && nextDest != curr) {
                        curr = nextDest;
                    } else {
                        break;
                    }
                }

                // Legitimate overlay and graphics driver trampolines chain into mapped modules (Discord, OBS, GPU driver)
                if (inModule || chainsToModule) {
                    continue;
                }

                if (isUnbacked) {
                    std::string evidence = "Function '" + std::string(target.functionName) + "' in " + target.moduleName +
                                           " is detoured via " + hookType + " redirecting execution to unbacked memory at " + HexStr(destAddr) +
                                           " (MEM_PRIVATE).";
                    std::string hookTarget = std::string(target.moduleName) + "!" + target.functionName + " -> " + HexStr(destAddr);

                    if (std::string(target.category) == "render") {
                        EmitDetection("OpenGL / Win32 Render Detour Hook", Severity::Detect,
                                      "Graphics/render pipeline function '" + std::string(target.functionName) + "' in " + target.moduleName +
                                      " is hooked via " + hookType + " redirecting execution to unbacked memory at " + HexStr(destAddr) +
                                      " (MEM_PRIVATE). Active in-process cheat overlay / render loop hook detected.", funcAddr, hookTarget);
                        EmitDetection("Generic Render Hooking", Severity::Detect, evidence, funcAddr, hookTarget);
                        EmitDetection("Generic Cheat Render", Severity::Detect,
                                      "Detour on " + std::string(target.functionName) + " pointing to unbacked memory at " + HexStr(destAddr), funcAddr, hookTarget);
                    } else if (std::string(target.category) == "network") {
                        EmitDetection("Generic Network Hooking", Severity::Detect, evidence, funcAddr, hookTarget);
                    } else if (std::string(target.category) == "input") {
                        EmitDetection("Generic Input Hooking", Severity::Detect, evidence, funcAddr, hookTarget);
                    } else if (std::string(target.category) == "memory") {
                        EmitDetection("Generic Memory Hooking", Severity::Detect, evidence, funcAddr, hookTarget);
                    } else if (std::string(target.category) == "thread") {
                        EmitDetection("Generic Thread Hooking", Severity::Detect, evidence, funcAddr, hookTarget);
                    } else {
                        EmitDetection("Generic Detour Hooking", Severity::Detect, evidence, funcAddr, hookTarget);
                    }
                }
            }
        } else {
            // Dormancy & Restored Hook Detection via Working Set Copy-on-Write inspection:
            // When an in-process hook is restored to normal bytes before the scan,
            // Windows Copy-on-Write semantics prevent the private physical page from re-merging with the file cache.
            PSAPI_WORKING_SET_EX_INFORMATION wsInfo{};
            wsInfo.VirtualAddress = reinterpret_cast<PVOID>(funcAddr);
            if (QueryWorkingSetEx(process, &wsInfo, sizeof(wsInfo)) && wsInfo.VirtualAttributes.Valid) {
                if (!wsInfo.VirtualAttributes.Shared) {
                    MEMORY_BASIC_INFORMATION pageMbi{};
                    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(funcAddr), &pageMbi, sizeof(pageMbi)) == sizeof(pageMbi)) {
                        if (pageMbi.Type == MEM_PRIVATE || (pageMbi.Protect & (PAGE_EXECUTE_READWRITE | PAGE_READWRITE))) {
                            std::string hookTarget = std::string(target.moduleName) + "!" + target.functionName;
                            EmitDetection("Dormant / Tampered Function Page (Copy-on-Write Hook Residue)", Severity::Detect,
                                          "Function '" + std::string(target.functionName) + "' in " + target.moduleName +
                                          " at " + HexStr(funcAddr) + " has unshared Copy-on-Write page status (Shared=0, Protect=" +
                                          HexStr(pageMbi.Protect) + "). Code page was modified in-process to install hooks and restored/concealed to evade point-in-time scanning.",
                                          funcAddr, hookTarget);
                        }
                    }
                }
            }
        }
    }

    // =========================================================================
    // 1b. Telemetry Suppression & Patch Checks: EtwEventWrite, AmsiScanBuffer
    // =========================================================================
    struct TelemetryTarget {
        const char* moduleName;
        const char* functionName;
        const char* detectionName;
    };
    static const TelemetryTarget kTelemetryTargets[] = {
        { "ntdll.dll", "EtwEventWrite", "ETW Telemetry Tampering (EtwEventWrite Patch)" },
        { "ntdll.dll", "EtwEventWriteFull", "ETW Telemetry Tampering (EtwEventWriteFull Patch)" },
        { "ntdll.dll", "EtwEventWriteEx", "ETW Telemetry Tampering (EtwEventWriteEx Patch)" },
        { "ntdll.dll", "EtwNotificationRegister", "ETW Telemetry Tampering (EtwNotificationRegister Patch)" },
        { "ntdll.dll", "NtTraceEvent", "ETW Syscall Tampering (NtTraceEvent Patch)" },
        { "ntdll.dll", "KiUserExceptionDispatcher", "Exception Dispatcher Hook (KiUserExceptionDispatcher Patch)" },
        { "ntdll.dll", "KiUserApcDispatcher", "APC Dispatcher Hook (KiUserApcDispatcher Patch)" },
        { "amsi.dll", "AmsiScanBuffer", "AMSI Bypass (AmsiScanBuffer Patch)" },
        { "amsi.dll", "AmsiOpenSession", "AMSI Bypass (AmsiOpenSession Patch)" }
    };

    for (const auto& tt : kTelemetryTargets) {
        if (cancel.load()) break;
        HMODULE hMod = GetModuleHandleA(tt.moduleName);
        if (!hMod) {
            hMod = LoadLibraryA(tt.moduleName);
            if (!hMod) continue;
        }
        FARPROC proc = GetProcAddress(hMod, tt.functionName);
        if (!proc) continue;

        uintptr_t funcAddr = reinterpret_cast<uintptr_t>(proc);
        BYTE code[8] = {0};
        SIZE_T br = 0;
        if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(funcAddr), code, sizeof(code), &br) && br >= 4) {
            bool isPatched = false;
            std::string patchDesc;

            if (code[0] == 0xC3 || code[0] == 0xC2) {
                isPatched = true;
                patchDesc = "Function prologue starts with immediate RET (0x" + HexStr(code[0]) + ")";
            } else if (code[0] == 0x48 && code[1] == 0x31 && code[2] == 0xC0 && code[3] == 0xC3) {
                isPatched = true;
                patchDesc = "Function prologue starts with XOR RAX, RAX ; RET (48 31 C0 C3)";
            } else if ((code[0] == 0x31 || code[0] == 0x33) && code[1] == 0xC0 && code[2] == 0xC3) {
                isPatched = true;
                patchDesc = "Function prologue starts with XOR EAX, EAX ; RET (31 C0 C3)";
            } else if (code[0] == 0xB8 && br >= 6 && code[5] == 0xC3) {
                uint32_t val = *reinterpret_cast<uint32_t*>(&code[1]);
                isPatched = true;
                patchDesc = "Function prologue starts with MOV EAX, 0x" + HexStr(val) + " ; RET";
            }

            if (isPatched) {
                EmitDetection(tt.detectionName, Severity::Detect,
                              std::string(tt.moduleName) + "!" + tt.functionName + " at " + HexStr(funcAddr) +
                              " has been patched in process memory: " + patchDesc +
                              ". Used by fileless injectors and loaders to suppress ETW telemetry and AMSI scanning.",
                              funcAddr);
            }
        }
    }

    // =========================================================================
    // 1c. Process Creation Mitigation Policy (BlockDLLs) & PPID Spoofing Checks
    // =========================================================================
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY sigPolicy{};
    if (GetProcessMitigationPolicy(process, ProcessSignaturePolicy, &sigPolicy, sizeof(sigPolicy))) {
        if (sigPolicy.MicrosoftSignedOnly) {
            EmitDetection("Process Mitigation Tampering (BlockDLLs / Signature Policy)", Severity::Detect,
                          "Game process has MicrosoftSignedOnly (BlockDLLs) mitigation policy enabled. Legitimate Minecraft requires third-party OpenGL and LWJGL native libraries; this policy is weaponized to prevent security tools and recording hooks from loading.",
                          0);
        }
    }

    struct PROCESS_BASIC_INFORMATION_LOCAL {
        PVOID Reserved1;
        PVOID PebBaseAddress;
        PVOID Reserved2[2];
        ULONG_PTR UniqueProcessId;
        ULONG_PTR InheritedFromUniqueProcessId;
    };
    using NtQIP_t = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto pfnNtQIP = reinterpret_cast<NtQIP_t>(
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess"));

    if (pfnNtQIP) {
        PROCESS_BASIC_INFORMATION_LOCAL pbi{};
        ULONG retLen = 0;
        if (pfnNtQIP(process, 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), &retLen) == 0) {
            DWORD parentPid = static_cast<DWORD>(pbi.InheritedFromUniqueProcessId);
            if (parentPid != 0) {
                HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
                if (hSnap != INVALID_HANDLE_VALUE) {
                    PROCESSENTRY32W pe{};
                    pe.dwSize = sizeof(pe);
                    if (Process32FirstW(hSnap, &pe)) {
                        do {
                            if (pe.th32ProcessID == parentPid) {
                                std::string parentName = ToLowerStr(Utf8FromWChar(pe.szExeFile, wcslen(pe.szExeFile)));
                                if (parentName == "lsass.exe" || parentName == "spoolsv.exe" ||
                                    parentName == "services.exe" || parentName == "smss.exe" ||
                                    parentName == "csrss.exe" || parentName == "svchost.exe") {
                                    EmitDetection("PPID Spoofing (Parent Process Masquerading)", Severity::Detect,
                                                  "Game process reports parent PID " + std::to_string(parentPid) +
                                                  " (" + parentName + "). Minecraft is never spawned by system service hosts; indicates PROC_THREAD_ATTRIBUTE_PARENT_PROCESS spoofing to evade detection.",
                                                  parentPid);
                                }
                                break;
                            }
                        } while (Process32NextW(hSnap, &pe));
                    }
                    CloseHandle(hSnap);
                }
            }
        }

        // ProcessInstrumentationCallback check (Syscall exit interception without inline hooks)
        // ProcessInstrumentationCallback check (Syscall exit interception without inline hooks)
        struct PROCESS_INSTRUMENTATION_CALLBACK_INFO {
            ULONG Version;
            ULONG Reserved;
            PVOID Callback;
        };
        PROCESS_INSTRUMENTATION_CALLBACK_INFO pici{};
        ULONG retCbLen = 0;
        if (pfnNtQIP(process, 40 /* ProcessInstrumentationCallback */, &pici, sizeof(pici), &retCbLen) == 0 && pici.Callback) {
            EmitDetection("Syscall Instrumentation Callback Hook (ProcessInstrumentationCallback)", Severity::Detect,
                          "Process has an active ProcessInstrumentationCallback registered at " + HexStr(reinterpret_cast<uintptr_t>(pici.Callback)) +
                          ". Intercepts all syscall returns at kernel-to-user transition without modifying module code.",
                          reinterpret_cast<uintptr_t>(pici.Callback));
        }

        // Debugger-based injection check (ProcessDebugPort / ProcessDebugFlags)
        DWORD_PTR debugPort = 0;
        ULONG retDpLen = 0;
        if (pfnNtQIP(process, 7 /* ProcessDebugPort */, &debugPort, sizeof(debugPort), &retDpLen) == 0 && debugPort != 0) {
            EmitDetection("Active Remote Debugger Attached (ProcessDebugPort)", Severity::Detect,
                          "Target process has an active kernel debug port attached (" + HexStr(debugPort) +
                          "). External injector/debugger attached via DebugActiveProcess or NtDebugActiveProcess to redirect execution.",
                          static_cast<uintptr_t>(debugPort));
            EmitDetection("Generic Cheat Injection", Severity::Detect,
                          "Active debugger attached to game process space: " + HexStr(debugPort),
                          static_cast<uintptr_t>(debugPort));
        }

        BOOL isDebuggerPresent = FALSE;
        if (CheckRemoteDebuggerPresent(process, &isDebuggerPresent) && isDebuggerPresent) {
            EmitDetection("Active Remote Debugger Attached (CheckRemoteDebuggerPresent)", Severity::Detect,
                          "CheckRemoteDebuggerPresent reports an external debugger is actively attached to the game process.",
                          0);
        }
    }

    // =========================================================================
    // 2. Game Hooking (IAT Redirection on Main Modules)
    // =========================================================================
    for (const auto& mod : modules) {
        if (cancel.load()) break;
        std::string lowerMod = ToLowerStr(mod.name);
        if (lowerMod.find("java") == std::string::npos && lowerMod.find("jvm") == std::string::npos &&
            lowerMod.find("minecraft") == std::string::npos && lowerMod.find("lwjgl") == std::string::npos &&
            lowerMod.find("glfw") == std::string::npos && lowerMod.find("opengl") == std::string::npos &&
            lowerMod.find("user32") == std::string::npos && lowerMod.find("gdi32") == std::string::npos &&
            lowerMod.find("ws2_32") == std::string::npos) {
            continue;
        }

        // Read remote PE headers
        IMAGE_DOS_HEADER dos{};
        SIZE_T br = 0;
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(mod.base), &dos, sizeof(dos), &br) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
            continue;
        }

        IMAGE_NT_HEADERS nt{};
        if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(mod.base + dos.e_lfanew), &nt, sizeof(nt), &br) || nt.Signature != IMAGE_NT_SIGNATURE) {
            continue;
        }

        auto importDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (importDir.VirtualAddress == 0 || importDir.Size == 0) continue;

        uintptr_t descAddr = mod.base + importDir.VirtualAddress;
        IMAGE_IMPORT_DESCRIPTOR desc{};

        for (int i = 0; i < 64; ++i) {
            if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(descAddr + i * sizeof(desc)), &desc, sizeof(desc), &br) || desc.FirstThunk == 0) {
                break;
            }

            char impDllBuf[256] = {0};
            if (desc.Name != 0) {
                ReadProcessMemory(process, reinterpret_cast<LPCVOID>(mod.base + desc.Name), impDllBuf, sizeof(impDllBuf) - 1, &br);
            }
            std::string impDllName = ToLowerStr(impDllBuf);

            uintptr_t thunkAddr = mod.base + desc.FirstThunk;
            uintptr_t origThunkAddr = (desc.OriginalFirstThunk != 0) ? (mod.base + desc.OriginalFirstThunk) : 0;
            uintptr_t funcPtr = 0;

            for (int t = 0; t < 256; ++t) {
                if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(thunkAddr + t * sizeof(uintptr_t)), &funcPtr, sizeof(funcPtr), &br) || funcPtr == 0) {
                    break;
                }

                MEMORY_BASIC_INFORMATION thunkMbi{};
                if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(funcPtr), &thunkMbi, sizeof(thunkMbi)) == sizeof(thunkMbi)) {
                    if (thunkMbi.Type == MEM_PRIVATE || thunkMbi.Type == MEM_MAPPED) {
                        std::string fnName = "Ordinal/Import";
                        if (origThunkAddr != 0) {
                            uintptr_t origVal = 0;
                            if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(origThunkAddr + t * sizeof(uintptr_t)), &origVal, sizeof(origVal), &br)) {
                                if ((origVal & IMAGE_ORDINAL_FLAG64) == 0 && origVal != 0) {
                                    char nameBuf[128] = {0};
                                    if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(mod.base + origVal + 2), nameBuf, sizeof(nameBuf) - 1, &br)) {
                                        fnName = nameBuf;
                                    }
                                }
                            }
                        }
                        std::string targetDesc = mod.name + " (" + (impDllName.empty() ? "IAT" : impDllName) + "!" + fnName + ") -> " + HexStr(funcPtr);
                        EmitDetection("Game Hooking (IAT)", Severity::Detect,
                                      "Import Address Table entry in module " + mod.name + " for " +
                                      (impDllName.empty() ? "" : impDllName + "!") + fnName +
                                      " redirected to unbacked memory at " + HexStr(funcPtr) + " (MEM_PRIVATE).",
                                      thunkAddr + t * sizeof(uintptr_t), targetDesc);
                        EmitDetection("Game Hooking", Severity::Detect,
                                      "Import Address Table entry in module " + mod.name + " redirected to unbacked memory at " + HexStr(funcPtr),
                                      thunkAddr + t * sizeof(uintptr_t), targetDesc);
                        EmitDetection("Generic Detour Hooking", Severity::Detect,
                                      "IAT redirection in " + mod.name + " pointing to unbacked memory at " + HexStr(funcPtr),
                                      thunkAddr + t * sizeof(uintptr_t), targetDesc);
                        break;
                    }
                }
            }
        }
    }

    // =========================================================================
    // =========================================================================
    // 3. Thread Start Address & Call Stack Unbacked Execution
    // =========================================================================
    using NtQIT_t = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static auto NtQIT = reinterpret_cast<NtQIT_t>(
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationThread"));

    auto IsJvmCodeCacheRegion = [&](PVOID allocBase) -> bool {
        return scanner::IsJvmCodeCacheRegion(process, allocBase);
    };

    if (NtQIT) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            if (Thread32First(snap, &te)) {
                do {
                    if (te.th32OwnerProcessID == pid) {
                        HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT, FALSE, te.th32ThreadID);
                        if (hThread) {
                            // 3a. Thread creation start address check
                            PVOID startAddr = nullptr;
                            ULONG retLen = 0;
                            if (NtQIT(hThread, 9 /* ThreadQuerySetWin32StartAddress */, &startAddr, sizeof(startAddr), &retLen) == 0 && startAddr) {
                                MEMORY_BASIC_INFORMATION tmbi{};
                                if (VirtualQueryEx(process, startAddr, &tmbi, sizeof(tmbi)) == sizeof(tmbi)) {
                                    bool isUnbacked = (tmbi.Type == MEM_PRIVATE || tmbi.Type == MEM_MAPPED);
                                    bool isExecutable = (tmbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0;
                                    if (isUnbacked && isExecutable && !IsAddressInAnyModule(reinterpret_cast<uintptr_t>(startAddr), modules)) {
                                        bool isJvmJit = IsJvmCodeCacheRegion(tmbi.AllocationBase);
                                        if (!isJvmJit) {
                                            std::string resolvedLoc = ResolveDllLocationFromMemory(process, reinterpret_cast<uintptr_t>(tmbi.AllocationBase));
                                            EmitDetection("Thread Start Address in Unbacked Memory", Severity::Detect,
                                                          "Thread ID " + std::to_string(te.th32ThreadID) + " start address " + HexStr(reinterpret_cast<uintptr_t>(startAddr)) +
                                                          " resides in unbacked executable memory (MEM_PRIVATE). Fileless mapper thread creation detected.",
                                                          reinterpret_cast<uintptr_t>(startAddr), resolvedLoc);
                                            EmitDetection("Game Process Injection", Severity::Detect,
                                                          "Thread created in unbacked executable memory allocation.",
                                                          reinterpret_cast<uintptr_t>(startAddr), resolvedLoc);
                                            EmitDetection("Generic Cheat Injection", Severity::Detect,
                                                          "Thread created in unbacked executable memory allocation.",
                                                          reinterpret_cast<uintptr_t>(startAddr), resolvedLoc);
                                            EmitDetection("Generic Cheat A", Severity::Detect,
                                                          "Injected thread context detected in game process space.",
                                                          reinterpret_cast<uintptr_t>(startAddr), resolvedLoc);
                                            EmitDetection("Generic Cheat C", Severity::Detect,
                                                          "Confirmed external code injection into game instance.",
                                                          reinterpret_cast<uintptr_t>(startAddr), resolvedLoc);
                                        }
                                    }
                                }
                            }

                            // 3b. Active instruction pointer (RIP), call stack frames & hardware debug registers
                            CONTEXT ctx{};
                            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_DEBUG_REGISTERS;
                            if (GetThreadContext(hThread, &ctx)) {
                                // Check for Hardware Breakpoints (DR0-DR3 / VEH Detour Hooking)
                                if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
                                    std::string drList;
                                    if (ctx.Dr0) drList += "DR0=" + HexStr(ctx.Dr0) + " ";
                                    if (ctx.Dr1) drList += "DR1=" + HexStr(ctx.Dr1) + " ";
                                    if (ctx.Dr2) drList += "DR2=" + HexStr(ctx.Dr2) + " ";
                                    if (ctx.Dr3) drList += "DR3=" + HexStr(ctx.Dr3) + " ";
                                    EmitDetection("Hardware Breakpoint Hooking (DR0-DR3 / VEH Detour)", Severity::Detect,
                                                  "Thread ID " + std::to_string(te.th32ThreadID) + " has active hardware debug registers (" +
                                                  drList + "). Hardware breakpoints combined with Vectored Exception Handlers allow cheats to intercept execution without modifying memory bytes.",
                                                  ctx.Dr0 ? ctx.Dr0 : ctx.Dr1);
                                }

                                uintptr_t rip = ctx.Rip;
                                if (rip > 0x10000 && rip < 0x7FFFFFFFFFFF && !IsAddressInAnyModule(rip, modules)) {
                                    MEMORY_BASIC_INFORMATION rmbi{};
                                    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(rip), &rmbi, sizeof(rmbi)) == sizeof(rmbi)) {
                                        bool isUnbacked = (rmbi.Type == MEM_PRIVATE || rmbi.Type == MEM_MAPPED);
                                        bool isExecutable = (rmbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0;
                                        if (isUnbacked && isExecutable) {
                                            bool isJvmJit = IsJvmCodeCacheRegion(rmbi.AllocationBase);
                                            if (!isJvmJit) {
                                                std::string resolvedLoc = ResolveDllLocationFromMemory(process, reinterpret_cast<uintptr_t>(rmbi.AllocationBase));
                                                EmitDetection("Active Thread Execution in Unbacked Memory (RIP)", Severity::Detect,
                                                              "Thread ID " + std::to_string(te.th32ThreadID) + " instruction pointer (" + HexStr(rip) +
                                                              ") is executing in unbacked private memory (MEM_PRIVATE). Hijacked thread or manual-mapped code detected.",
                                                              rip, resolvedLoc);
                                                EmitDetection("Game Process Injection", Severity::Detect,
                                                              "Active thread executing in unbacked private memory.", rip, resolvedLoc);
                                            }
                                        }
                                    }
                                }

                                // 3c. Inspect call stack return addresses (RSP)
                                uintptr_t stackFrames[64] = {0};
                                SIZE_T sbr = 0;
                                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(ctx.Rsp), stackFrames, sizeof(stackFrames), &sbr) && sbr >= sizeof(uintptr_t)) {
                                    size_t numPtrs = sbr / sizeof(uintptr_t);
                                    for (size_t k = 0; k < numPtrs; ++k) {
                                        uintptr_t framePtr = stackFrames[k];
                                        if (framePtr > 0x10000 && framePtr < 0x7FFFFFFFFFFF && !IsAddressInAnyModule(framePtr, modules)) {
                                            MEMORY_BASIC_INFORMATION fmbi{};
                                            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(framePtr), &fmbi, sizeof(fmbi)) == sizeof(fmbi)) {
                                                bool isUnbacked = (fmbi.Type == MEM_PRIVATE || fmbi.Type == MEM_MAPPED);
                                                bool isExecutable = (fmbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0;
                                                if (isUnbacked && isExecutable) {
                                                    bool isJvmJit = IsJvmCodeCacheRegion(fmbi.AllocationBase);
                                                    if (!isJvmJit) {
                                                        std::string resolvedLoc = ResolveDllLocationFromMemory(process, reinterpret_cast<uintptr_t>(fmbi.AllocationBase));
                                                        EmitDetection("Thread Call Stack Execution in Unbacked Memory", Severity::Detect,
                                                                      "Thread ID " + std::to_string(te.th32ThreadID) + " call stack return address (" + HexStr(framePtr) +
                                                                      ") points into unbacked executable memory (MEM_PRIVATE). Manual-mapped injection call frame detected.",
                                                                      framePtr, resolvedLoc);
                                                        EmitDetection("Game Process Injection", Severity::Detect,
                                                                      "Unbacked call stack return address in game thread.", framePtr, resolvedLoc);
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                // 3d. Check thread description for HotSpot "Attach Listener"
                                using GetThreadDescription_t = HRESULT(WINAPI*)(HANDLE, PWSTR*);
                                static auto pfnGetThreadDesc = reinterpret_cast<GetThreadDescription_t>(
                                    GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetThreadDescription"));
                                if (pfnGetThreadDesc) {
                                    PWSTR threadDesc = nullptr;
                                    if (SUCCEEDED(pfnGetThreadDesc(hThread, &threadDesc)) && threadDesc) {
                                        std::wstring wDesc(threadDesc);
                                        LocalFree(threadDesc);
                                        if (wDesc == L"Attach Listener") {
                                            summary.notes.push_back("HotSpot Attach Listener thread active in javaw.exe (PID " + std::to_string(pid) + ")");
                                        }
                                    }
                                }
                            }
                            CloseHandle(hThread);
                        }
                    }
                } while (Thread32Next(snap, &te));
            }
            CloseHandle(snap);
        }
    }

    // 3e. JVM Attach API IPC Sockets & Pipes (.java_pid<pid> / javatool)
    if (pid != 0) {
        wchar_t tempPath[MAX_PATH] = {0};
        if (GetTempPathW(MAX_PATH, tempPath) > 0) {
            std::wstring attachSocket = std::wstring(tempPath) + L".java_pid" + std::to_wstring(pid);
            if (GetFileAttributesW(attachSocket.c_str()) != INVALID_FILE_ATTRIBUTES) {
                EmitDetection("JVM Attach API Socket (.java_pid)", Severity::Detect,
                              "Java Attach API IPC file '.java_pid" + std::to_string(pid) + "' detected in temp directory (" +
                              Utf8FromWChar(attachSocket.c_str(), attachSocket.size()) +
                              "). Confirms dynamic agent attachment into target JVM.", 0);
            }
        }
        std::wstring pipePath = L"\\\\.\\pipe\\javatool" + std::to_wstring(pid);
        if (WaitNamedPipeW(pipePath.c_str(), 0) != 0 || GetLastError() == ERROR_SEM_TIMEOUT || GetLastError() == ERROR_PIPE_BUSY) {
            EmitDetection("JVM Attach API Pipe (javatool)", Severity::Detect,
                          "Java Attach API named pipe '" + Utf8FromWChar(pipePath.c_str(), pipePath.size()) +
                          "' is active. Confirms dynamic agent attachment into target JVM.", 0);
        }
    }

    // =========================================================================
    // 4. Memory Walk Detections:
    //    - Generic ManualMap Injection
    //    - Generic Region Hooking
    //    - Generic VA Injection
    //    - Generic Shellcode Injection
    //    - Generic VP Cheat
    //    - Generic Internal SelfDestruct [Type C]
    // =========================================================================
    SYSTEM_INFO si{};
    GetSystemInfo(&si);

    uintptr_t addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    const uintptr_t maxAddr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    while (addr < maxAddr && !cancel.load()) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) {
            break;
        }

        const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const size_t size = mbi.RegionSize;
        bool isCommitted = (mbi.State == MEM_COMMIT);
        bool isExecutable = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
        bool isRWX = (mbi.Protect & PAGE_EXECUTE_READWRITE) != 0;
        bool isUnbacked = (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED);
        bool isNotGuard = (mbi.Protect & PAGE_GUARD) == 0;

        // Check for PAGE_GUARD memory scan evasion on unbacked allocations
        // Legitimate thread stacks have PAGE_GUARD | PAGE_READWRITE with non-executable AllocationProtect.
        // Cheat sleep obfuscation (Gargoyle/Ekko) protects executable code regions with PAGE_GUARD.
        bool isGuardedCode = ((mbi.Protect & PAGE_GUARD) != 0) &&
                             ((mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0 ||
                              (mbi.AllocationProtect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0);
        if (isCommitted && isGuardedCode && isUnbacked && size >= 4096) {
            EmitDetection("PAGE_GUARD Memory Scan Evasion", Severity::Detect,
                          "Unbacked memory region at " + HexStr(base) + " (size " + std::to_string(size / 1024) +
                          " KB) is marked with PAGE_GUARD attribute to evade memory scanners that skip guarded pages. Used by cheats to sleep stealthily between execution cycles.",
                          base);
        }

        if (isCommitted && isNotGuard && isUnbacked && size >= 1024) {
            std::vector<BYTE> buf(std::min<size_t>(size, 64 * 1024), 0);
            SIZE_T br = 0;
            if (ReadProcessMemory(process, mbi.BaseAddress, buf.data(), buf.size(), &br) && br >= 64) {
                // Check if region contains payload indicators (shellcode pattern or PE header)
                bool hasPayloadOrShellcode = false;
                for (size_t i = 0; i + 9 <= br; ++i) {
                    if (buf[i] == 0x65 && buf[i + 1] == 0x48 && buf[i + 2] == 0x8B &&
                        buf[i + 4] == 0x25 && buf[i + 5] == 0x60 && buf[i + 6] == 0x00 && buf[i + 7] == 0x00 && buf[i + 8] == 0x00) {
                        hasPayloadOrShellcode = true; break;
                    }
                    if (buf[i] == 0x64 && buf[i + 1] == 0xA1 && buf[i + 2] == 0x30 &&
                        buf[i + 3] == 0x00 && buf[i + 4] == 0x00 && buf[i + 5] == 0x00) {
                        hasPayloadOrShellcode = true; break;
                    }
                }
                auto* dosHdr = reinterpret_cast<PIMAGE_DOS_HEADER>(buf.data());
                if (dosHdr->e_magic == IMAGE_DOS_SIGNATURE && dosHdr->e_lfanew > 0 &&
                    static_cast<size_t>(dosHdr->e_lfanew) + sizeof(IMAGE_NT_HEADERS) <= br) {
                    auto* ntHdr = reinterpret_cast<PIMAGE_NT_HEADERS>(buf.data() + dosHdr->e_lfanew);
                    if (ntHdr->Signature == IMAGE_NT_SIGNATURE) {
                        hasPayloadOrShellcode = true;
                    }
                }

                // A. Generic ManualMap Injection (Supports both standard MZ/PE and Header-Stripped / Wiped PEs)
                if (isExecutable && br >= 512) {
                    bool manualMapFound = false;
                    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(buf.data());
                    if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) <= br) {
                        auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS>(buf.data() + dos->e_lfanew);
                        if (nt->Signature == IMAGE_NT_SIGNATURE) {
                            manualMapFound = true;
                            std::string resolvedLoc = ResolveDllLocationFromMemory(process, base);
                            EmitDetection("Generic ManualMap Injection", Severity::Detect,
                                          "Unbacked executable allocation at " + HexStr(base) + " contains a complete manual-mapped PE image header (MZ/PE).",
                                          base, resolvedLoc);
                        }
                    }
                    if (!manualMapFound && br >= 1024) {
                        // Scan for 2+ consecutive valid PE section headers (.text, .rdata, .data, etc.)
                        for (size_t off = 0; off + sizeof(IMAGE_SECTION_HEADER) * 2 <= br && off <= 2048; off += 4) {
                            auto* s1 = reinterpret_cast<PIMAGE_SECTION_HEADER>(&buf[off]);
                            auto* s2 = reinterpret_cast<PIMAGE_SECTION_HEADER>(&buf[off + sizeof(IMAGE_SECTION_HEADER)]);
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
                            if (isValidSec(*s1) && isValidSec(*s2) && s2->VirtualAddress > s1->VirtualAddress) {
                                std::string s1Name(reinterpret_cast<char*>(s1->Name), strnlen(reinterpret_cast<char*>(s1->Name), 8));
                                std::string s2Name(reinterpret_cast<char*>(s2->Name), strnlen(reinterpret_cast<char*>(s2->Name), 8));
                                EmitDetection("Generic ManualMap Injection", Severity::Detect,
                                              "Unbacked executable allocation at " + HexStr(base) + " has stripped/wiped PE headers but retains valid PE section table (" +
                                              s1Name + ", " + s2Name + "). Header-wiped in-memory DLL loading detected.",
                                              base, "In-Memory Module @ " + HexStr(base) + " (Wiped Headers)");
                                break;
                            }
                        }
                    }
                }

                // B. Generic VP Cheat (Suspicious RWX permissions containing shellcode, PE headers, or hooks)
                if (isRWX && size >= 4096) {
                    if (hasPayloadOrShellcode) {
                        EmitDetection("Generic VP Cheat", Severity::Warning,
                                      "Unbacked RWX memory region at " + HexStr(base) + " contains suspicious non-JVM payload / shellcode artifacts.",
                                      base);
                    }
                }

                // C. Generic Region Hooking (Small private executable region with pure jump trampolines and payload artifacts)
                if (isExecutable && size <= 65536) {
                    size_t jmpCount = 0;
                    size_t retCount = 0;
                    for (size_t i = 0; i + 5 <= br; ++i) {
                        if (buf[i] == 0xC3) { // RET
                            retCount++;
                        }
                        if (buf[i] == 0xE9) { // JMP rel32
                            int32_t disp = *reinterpret_cast<int32_t*>(&buf[i + 1]);
                            uintptr_t dest = base + i + 5 + disp;
                            if (dest < base || dest >= base + size) jmpCount++;
                        } else if (buf[i] == 0xFF && buf[i + 1] == 0x25) { // JMP [rip+disp32]
                            jmpCount++;
                        }
                    }
                    // Relay hook tables are pure arrays of jumps with 0 standard function returns and shellcode/payload indicators
                    if (jmpCount >= 3 && retCount == 0 && hasPayloadOrShellcode) {
                        EmitDetection("Generic Region Hooking", Severity::Detect,
                                      "Executable memory region at " + HexStr(base) + " contains " + std::to_string(jmpCount) +
                                      " execution redirection/trampoline patterns characteristic of detour hook relays.",
                                      base);
                    }
                }

                // D. Generic VA Injection (Small isolated executable allocation near opengl/user32 with payload)
                if (isExecutable && size <= 65536 && hasPayloadOrShellcode) {
                    for (const auto& mod : modules) {
                        if (mod.name.find("opengl") != std::string::npos || mod.name.find("user32") != std::string::npos) {
                            int64_t diff = static_cast<int64_t>(base) - static_cast<int64_t>(mod.base);
                            if (diff != 0 && std::abs(diff) < 0x7FFF0000LL) {
                                bool isJvmCodeCache = IsJvmCodeCacheRegion(mbi.AllocationBase);
                                if (!isJvmCodeCache) {
                                    std::string resolvedLoc = ResolveDllLocationFromMemory(process, base);
                                    EmitDetection("Generic VA Injection", Severity::Detect,
                                                  "Executable allocation at " + HexStr(base) + " is allocated at relative displacement (" +
                                                  std::to_string(diff / 1048576) + " MB) from module " + mod.name + " for rel32 detour trampolines.",
                                                  base, resolvedLoc);
                                    break;
                                }
                            }
                        }
                    }
                }

                // E. Generic Shellcode Injection (PEB walking shellcode sequence)
                if (isExecutable) {
                    for (size_t i = 0; i + 9 <= br; ++i) {
                        // 64-bit PEB access: mov reg, gs:[60h] (65 48 8B ... 25 60 00 00 00)
                        if (buf[i] == 0x65 && buf[i + 1] == 0x48 && buf[i + 2] == 0x8B &&
                            buf[i + 4] == 0x25 && buf[i + 5] == 0x60 && buf[i + 6] == 0x00 && buf[i + 7] == 0x00 && buf[i + 8] == 0x00) {
                            std::string resolvedLoc = ResolveDllLocationFromMemory(process, base);
                            EmitDetection("Generic Shellcode Injection", Severity::Detect,
                                          "Unbacked executable memory at " + HexStr(base + i) + " contains 64-bit PEB walking shellcode sequence.",
                                          base + i, resolvedLoc);
                            break;
                        }
                        // 32-bit PEB access: mov eax, fs:[30h] (64 A1 30 00 00 00)
                        if (buf[i] == 0x64 && buf[i + 1] == 0xA1 && buf[i + 2] == 0x30 &&
                            buf[i + 3] == 0x00 && buf[i + 4] == 0x00 && buf[i + 5] == 0x00) {
                            std::string resolvedLoc = ResolveDllLocationFromMemory(process, base);
                            EmitDetection("Generic Shellcode Injection", Severity::Detect,
                                          "Unbacked executable memory at " + HexStr(base + i) + " contains 32-bit PEB walking shellcode sequence.",
                                          base + i, resolvedLoc);
                            break;
                        }
                    }
                }

                // E2. Direct Syscall Evasion (SysWhispers / Hell's Gate / Halo's Gate)
                if (isExecutable) {
                    for (size_t i = 0; i + 8 <= br; ++i) {
                        // Pattern 1: mov r10, rcx; mov eax, <ssn>; ... syscall; ret
                        if (buf[i] == 0x4C && buf[i + 1] == 0x8B && buf[i + 2] == 0xD1 && buf[i + 3] == 0xB8) {
                            for (size_t k = i + 4; k + 3 <= br && k < i + 32; ++k) {
                                if (buf[k] == 0x0F && buf[k + 1] == 0x05 && buf[k + 2] == 0xC3) {
                                    EmitDetection("Direct Syscall Evasion (SysWhispers / HellsGate)", Severity::Detect,
                                                  "Unbacked executable memory at " + HexStr(base + i) +
                                                  " contains direct syscall instruction sequence (mov r10, rcx; mov eax, SSN; ... syscall; ret). Fileless bypass technique to evade userland API hooks and EDR telemetry.",
                                                  base + i);
                                    break;
                                }
                            }
                        }
                        // Pattern 2: Raw syscall; ret (0F 05 C3) in unbacked private memory
                        else if (buf[i] == 0x0F && buf[i + 1] == 0x05 && buf[i + 2] == 0xC3) {
                            EmitDetection("Direct Syscall Evasion (SysWhispers / HellsGate)", Severity::Detect,
                                          "Unbacked executable allocation at " + HexStr(base + i) +
                                          " contains raw 'syscall; ret' opcode (0F 05 C3). System calls in user processes should only reside in ntdll.dll/win32u.dll.",
                                          base + i);
                            break;
                        }
                    }
                }

                // E3. Stack-String Assembly Opcode Construction
                if (isExecutable && br >= 16) {
                    static const char* const kTargetWords[] = {
                        "triggerbot", "aimassist", "autoclicker", "reach", "hitboxes",
                        "selfdestruct", "silentaim", "velocity", "fastplace", "killaura"
                    };
                    for (size_t i = 0; i + 15 <= br; ++i) {
                        // Check for C6 44 24 disp imm8 (mov [rsp+disp], imm8) sequence
                        if (buf[i] == 0xC6 && buf[i + 1] == 0x44 && buf[i + 2] == 0x24 && isalpha(buf[i + 4])) {
                            std::string assembled;
                            size_t cur = i;
                            uint8_t expectedDisp = buf[i + 3];
                            while (cur + 5 <= br && buf[cur] == 0xC6 && buf[cur + 1] == 0x44 && buf[cur + 2] == 0x24 &&
                                   buf[cur + 3] == expectedDisp && isprint(buf[cur + 4])) {
                                assembled += static_cast<char>(buf[cur + 4]);
                                expectedDisp++;
                                cur += 5;
                            }
                            if (assembled.size() >= 4) {
                                std::string assembledLower = ToLowerStr(assembled);
                                for (const auto* target : kTargetWords) {
                                    if (assembledLower.find(target) != std::string::npos) {
                                        EmitDetection("Stack-String Obfuscation: Dynamically constructed cheat string in executable memory", Severity::Detect,
                                                      "Unbacked executable memory at " + HexStr(base + i) +
                                                      " dynamically constructs cheat string '" + assembled + "' onto the stack using unrolled immediate move instructions (C6 44 24). Static string table is completely bypassed.",
                                                      base + i);
                                        i = cur;
                                        break;
                                    }
                                }
                            }
                        }
                        // Check for C6 45 disp imm8 (mov [rbp+disp], imm8) sequence
                        else if (buf[i] == 0xC6 && buf[i + 1] == 0x45 && isalpha(buf[i + 3])) {
                            std::string assembled;
                            size_t cur = i;
                            int8_t curDisp = static_cast<int8_t>(buf[i + 2]);
                            while (cur + 4 <= br && buf[cur] == 0xC6 && buf[cur + 1] == 0x45 &&
                                   static_cast<int8_t>(buf[cur + 2]) == curDisp && isprint(buf[cur + 3])) {
                                assembled += static_cast<char>(buf[cur + 3]);
                                curDisp++;
                                cur += 4;
                            }
                            if (assembled.size() >= 4) {
                                std::string assembledLower = ToLowerStr(assembled);
                                for (const auto* target : kTargetWords) {
                                    if (assembledLower.find(target) != std::string::npos) {
                                        EmitDetection("Stack-String Obfuscation: Dynamically constructed cheat string in executable memory", Severity::Detect,
                                                      "Unbacked executable memory at " + HexStr(base + i) +
                                                      " dynamically constructs cheat string '" + assembled + "' onto the stack using unrolled immediate move instructions (C6 45). Static string table is completely bypassed.",
                                                      base + i);
                                        i = cur;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                // F. Generic Internal SelfDestruct [Type C] (Zeroed code caves / wiped remnants)
                if (size >= 4096) {
                    bool allZeroStart = true;
                    for (size_t i = 0; i < 256 && i < br; ++i) {
                        if (buf[i] != 0) { allZeroStart = false; break; }
                    }
                    if (allZeroStart) {
                        // Check if trailing bytes contain code or string remnants
                        bool hasTrailingContent = false;
                        for (size_t i = 256; i < br; ++i) {
                            if (buf[i] != 0) { hasTrailingContent = true; break; }
                        }
                        if (hasTrailingContent) {
                            std::string memStr(reinterpret_cast<char*>(buf.data()), br);
                            std::string lowerStr = ToLowerStr(memStr);
                            if (lowerStr.find("selfdestruct") != std::string::npos ||
                                lowerStr.find("uninject") != std::string::npos ||
                                lowerStr.find("cleanupmemory") != std::string::npos ||
                                lowerStr.find("unloadbloom") != std::string::npos ||
                                lowerStr.find("requestselfdestruct") != std::string::npos ||
                                lowerStr.find("bloom/shutdown") != std::string::npos ||
                                lowerStr.find("desirable/shutdown") != std::string::npos) {
                                EmitDetection("Generic Internal SelfDestruct [Type C]", Severity::Detect,
                                              "Zeroed memory page with residual self-destruct artifacts detected at " + HexStr(base),
                                              base);
                            }
                        }
                    }
                }

                // F2. Bloom Client & Self-Destruct Residual Artifacts
                {
                    std::string memStr(reinterpret_cast<char*>(buf.data()), br);
                    const std::string lowerMemStr = ToLowerStr(memStr);
                    const bool elypvpGuiTemplate = lowerMemStr.find("elypvp") != std::string::npos &&
                                                   lowerMemStr.find("modernvisualsgui") != std::string::npos &&
                                                   (lowerMemStr.find("new gui template") != std::string::npos ||
                                                    lowerMemStr.find("new_gui_template") != std::string::npos);
                    if (elypvpGuiTemplate) {
                        EmitDetection("ElypPvP GUI template signature", Severity::Detect,
                                      "The same Java memory region contains an ElypPvP client path, the 'new gui template' marker, and ModernVisualsGui metadata. This is a client-specific GUI source/template attribution.",
                                      base);
                    }
                    const bool elypvpClientRoot = lowerMemStr.find("elypvpclient") != std::string::npos ||
                                                  lowerMemStr.find("elypvp\\client") != std::string::npos;
                    const bool artifactServer = lowerMemStr.find("artifact_server") != std::string::npos &&
                                                (lowerMemStr.find("127.0.0.1:27311") != std::string::npos ||
                                                 lowerMemStr.find("localhost:27311") != std::string::npos ||
                                                 lowerMemStr.find("/upload") != std::string::npos);
                    const bool generatedNotifyPng = lowerMemStr.find("notifyicongeneratedaumid") != std::string::npos ||
                                                    lowerMemStr.find("notifyicongenerated") != std::string::npos;
                    const bool nativeInjectorSource = lowerMemStr.find("cs-injector") != std::string::npos ||
                                                      lowerMemStr.find("nativeinjector.cs") != std::string::npos ||
                                                      lowerMemStr.find("dll_source") != std::string::npos;
                    const int elypvpChainMarkers = static_cast<int>(elypvpClientRoot) +
                                                   static_cast<int>(artifactServer) +
                                                   static_cast<int>(generatedNotifyPng) +
                                                   static_cast<int>(nativeInjectorSource);
                    if (elypvpChainMarkers >= 2) {
                        EmitDetection("ElypPvP artifact server / injector chain", Severity::Detect,
                                      "The same Java memory region contains " + std::to_string(elypvpChainMarkers) +
                                      " correlated ElypPvP markers: client source path, localhost artifact_server, generated NotifyIcon PNG, or cs-injector/native injector source.",
                                      base);
                    }
                    if (memStr.find("com/whisper/rendercore/RenderCoreClient") != std::string::npos ||
                        memStr.find("com/whisper/rendercore/gui/ModernVisualsGui") != std::string::npos ||
                        memStr.find("com/whisper/bloom/gui/BloomModuleBridge") != std::string::npos ||
                        memStr.find("com/bloom/lol/bloom") != std::string::npos ||
                        memStr.find("com/bloom/lol/gui/BloomModuleBridge") != std::string::npos ||
                        memStr.find("com/desirable/cc/desirable") != std::string::npos ||
                        memStr.find("desirable-cc.mixins.json") != std::string::npos ||
                        memStr.find("fabric.mod-rendercore.json") != std::string::npos) {
                        EmitDetection("Bloom Client In-Memory Injection (RenderCore / Desirable)", Severity::Detect,
                                      "Bloom client class metadata / mixin definitions detected in memory region at " + HexStr(base) +
                                      ". In-process RenderCore / Bloom cheat client active or lingering in JVM metaspace/heap.",
                                      base);
                        EmitDetection("Generic Cheat Injection", Severity::Detect,
                                      "Bloom cheat client class metadata present in memory: " + HexStr(base),
                                      base);
                    }

                    if (memStr.find("unloadBloom") != std::string::npos ||
                        memStr.find("requestSelfDestruct") != std::string::npos ||
                        memStr.find("Unload Bloom") != std::string::npos ||
                        memStr.find("com/desirable/cc/features/_5") != std::string::npos ||
                        memStr.find("com/bloom/lol/features/_5") != std::string::npos ||
                        (memStr.find("ModMenuIntegration") != std::string::npos && memStr.find("-1481058891") != std::string::npos)) {
                        EmitDetection("Bloom Client Self-Destruct Residual Artifacts", Severity::Detect,
                                      "Bloom client self-destruct / unload artifacts detected in memory at " + HexStr(base) +
                                      " (residual unloadBloom / requestSelfDestruct / _5 handler). Confirms cheat was executed and subsequently self-destructed/unloaded to evade detection.",
                                      base);
                        EmitDetection("Generic Internal SelfDestruct [Type C]", Severity::Detect,
                                      "Self-destruct / unload sequence residual artifacts detected at " + HexStr(base),
                                      base);
                    }
                }

                // G. Generic Cheat Render / Generic Game Cheat Render / Generic UI A (ImGui / Overlay artifacts)
                std::string memStr(reinterpret_cast<char*>(buf.data()), br);
                if (memStr.find("Dear ImGui") != std::string::npos ||
                    memStr.find("ImGui_ImplOpenGL3_") != std::string::npos ||
                    memStr.find("ImGui_ImplWin32_WndProcHandler") != std::string::npos ||
                    memStr.find("ImGui::CreateContext") != std::string::npos) {
                    EmitDetection("Generic Cheat Render", Severity::Detect,
                                  "External ImGui rendering engine detected in game memory at " + HexStr(base), base);
                    EmitDetection("Generic Game Cheat Render", Severity::Detect,
                                  "Injected external overlay graphics pipeline detected at " + HexStr(base), base);
                    EmitDetection("Generic UI A", Severity::Detect,
                                  "External GUI rendering framework injected into game process.", base);
                }

                // H. Generic Clicker (JNativeHook)
                if (memStr.find("org/jnativehook") != std::string::npos ||
                    memStr.find("org.jnativehook") != std::string::npos ||
                    memStr.find("com/github/kwhat/jnativehook") != std::string::npos ||
                    memStr.find("GlobalScreen.registerNativeHook") != std::string::npos) {
                    EmitDetection("Generic Clicker (JNativeHook)", Severity::Detect,
                                  "JNativeHook global input hooking library detected in memory at " + HexStr(base), base);
                }

                // I. Generic JVM/JVMTI Injection
                if (memStr.find("can_retransform_classes") != std::string::npos ||
                    memStr.find("can_redefine_classes") != std::string::npos ||
                    memStr.find("Agent_OnAttach") != std::string::npos ||
                    memStr.find("sun.tools.attach") != std::string::npos ||
                    memStr.find("defineHiddenClass") != std::string::npos ||
                    memStr.find("JVM_LookupDefineClass") != std::string::npos ||
                    memStr.find("JVM_DefineClass") != std::string::npos) {
                    EmitDetection("Generic JVM/JVMTI Injection", Severity::Detect,
                                  "JVMTI agent capabilities / dynamic attach hooks detected at " + HexStr(base), base);
                }

                // J. Jnic Obfuscator Functions
                if (memStr.find("jnic.obf") != std::string::npos ||
                    memStr.find("jnic-obfuscator") != std::string::npos ||
                    memStr.find("Java_jnic_") != std::string::npos ||
                    memStr.find("_jnic") != std::string::npos ||
                    memStr.find("Lorg/cliffc/high_scale_lib/") != std::string::npos) {
                    EmitDetection("Jnic Obfuscator Functions", Severity::Suspicious,
                                  "JNIC native method obfuscator markers detected at " + HexStr(base), base);
                }

                // K. Generic Cheat T (Invasive Minecraft Class Modifications)
                if ((memStr.find("EntityPlayerSP") != std::string::npos || memStr.find("NetHandlerPlayClient") != std::string::npos) &&
                    (memStr.find("$isSprinting") != std::string::npos || memStr.find("silentRotation") != std::string::npos ||
                     memStr.find("hitboxScale") != std::string::npos || memStr.find("reachDistance") != std::string::npos)) {
                    EmitDetection("Generic Cheat T", Severity::Detect,
                                  "Invasive modifications and synthetic cheat fields detected in player/network classes at " + HexStr(base), base);
                }

                // L. Generic Modifications (Class redefinition / synthetic cheat fields)
                if ((memStr.find("EntityPlayerSP") != std::string::npos ||
                     memStr.find("NetHandlerPlayClient") != std::string::npos) &&
                    (memStr.find("$isSprinting") != std::string::npos ||
                     memStr.find("silentRotation") != std::string::npos ||
                     memStr.find("hitboxScale") != std::string::npos ||
                     memStr.find("reachDistance") != std::string::npos ||
                     memStr.find("vape/client") != std::string::npos ||
                     memStr.find("drip/client") != std::string::npos)) {
                    EmitDetection("Generic Modifications", Severity::Detect,
                                  "Invasive bytecode modifications / synthetic cheat methods detected in game player classes at " + HexStr(base), base);
                }

                // M. Obfuscated Cheat String (Delimited / Sparse Character Sequence)
                {
                    static const char* const kCheatKeywords[] = {
                        "triggerbot", "aimassist", "autoclicker", "reach", "hitboxes",
                        "selfdestruct", "silentaim", "fastplace", "killaura",
                        "cheststealer", "scaffold"
                    };
                    for (size_t i = 0; i + 8 < br; ++i) {
                        // Check ASCII single-byte characters with delimiters
                        if (isalpha(buf[i])) {
                            static const char* const kDelims[] = { ", ", ",", " ", ".", "-", "_", "|" };
                            for (const auto* d : kDelims) {
                                size_t dlen = strlen(d);
                                if (i + 1 + dlen < br && memcmp(&buf[i + 1], d, dlen) == 0 && isalpha(buf[i + 1 + dlen])) {
                                    std::string word;
                                    word += static_cast<char>(buf[i]);
                                    size_t cur = i + 1;
                                    while (cur + dlen < br && memcmp(&buf[cur], d, dlen) == 0 && isalpha(buf[cur + dlen])) {
                                        word += static_cast<char>(buf[cur + dlen]);
                                        cur += dlen + 1;
                                    }
                                    if (word.size() >= 4) {
                                        std::string wordLower = ToLowerStr(word);
                                        for (const auto* kw : kCheatKeywords) {
                                            if (wordLower == kw) {
                                                std::string rawSample(reinterpret_cast<char*>(&buf[i]), std::min<size_t>(cur - i, 64));
                                                EmitDetection("Obfuscated Cheat String (Delimited / Sparse Character Sequence): " + wordLower, Severity::Detect,
                                                              "Memory at " + HexStr(base + i) + " contains sparse/delimited character sequence ('" + rawSample +
                                                              "') resolving to cheat token '" + wordLower + "'. Full string is never stored contiguously in memory to evade detection.",
                                                              base + i);
                                                i = cur;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        // Check Wide (UTF-16LE) characters with wide delimiters (e.g. L"T, r, i, g, g, e, r, b, o, t")
                        if (isalpha(buf[i]) && buf[i + 1] == 0) {
                            static const struct WideDelim {
                                const BYTE bytes[4];
                                size_t len;
                            } kWideDelims[] = {
                                { { ',', 0, ' ', 0 }, 4 },
                                { { ',', 0 }, 2 },
                                { { ' ', 0 }, 2 },
                                { { '.', 0 }, 2 },
                                { { '-', 0 }, 2 }
                            };
                            for (const auto& wd : kWideDelims) {
                                if (i + 2 + wd.len < br && memcmp(&buf[i + 2], wd.bytes, wd.len) == 0 &&
                                    isalpha(buf[i + 2 + wd.len]) && buf[i + 3 + wd.len] == 0) {
                                    std::string word;
                                    word += static_cast<char>(buf[i]);
                                    size_t cur = i + 2;
                                    while (cur + wd.len + 1 < br && memcmp(&buf[cur], wd.bytes, wd.len) == 0 &&
                                           isalpha(buf[cur + wd.len]) && buf[cur + wd.len + 1] == 0) {
                                        word += static_cast<char>(buf[cur + wd.len]);
                                        cur += wd.len + 2;
                                    }
                                    if (word.size() >= 4) {
                                        std::string wordLower = ToLowerStr(word);
                                        for (const auto* kw : kCheatKeywords) {
                                            if (wordLower == kw) {
                                                EmitDetection("Obfuscated Cheat String (Delimited / Sparse Character Sequence): " + wordLower, Severity::Detect,
                                                              "Memory at " + HexStr(base + i) + " contains wide-string sparse/delimited character sequence resolving to cheat token '" +
                                                              wordLower + "'. Full string is never stored contiguously in memory to evade detection.",
                                                              base + i);
                                                i = cur;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // N. In-Memory Java Class Injection (Raw 0xCAFEBABE bytecode in private memory)
                for (size_t i = 0; i + 8 < br; ++i) {
                    if (buf[i] == 0xCA && buf[i + 1] == 0xFE && buf[i + 2] == 0xBA && buf[i + 3] == 0xBE) {
                        uint16_t major = (static_cast<uint16_t>(buf[i + 6]) << 8) | buf[i + 7];
                        if (major >= 52 && major <= 75) {
                            size_t classBufLen = std::min<size_t>(br - i, 16384);
                            std::string classData(reinterpret_cast<char*>(&buf[i]), classBufLen);
                            std::string lowerClass = ToLowerStr(classData);

                            static const char* const kCheatClassTokens[] = {
                                "aimassist", "triggerbot", "autoclicker", "killaura",
                                "silentaim", "ghosthand", "cheststealer",
                                "hitboxexpander", "applyhitboxes",
                                "modules/velocity", "module/movement/velocity", "features/velocity",
                                "cheat/velocity", "velocitymodule", "velocityhack", "cancelvelocity",
                                "reducevelocity", "zerovelocity", "grimvelocity", "velocityspoof",
                                "modules/fastplace", "fastplacemodule", "cheat/fastplace",
                                "pub/vape", "vape/vape", "vape/client", "pub.vape", "com/vape",
                                "com/drip/lite", "drip/client", "driplite", "drip.lite", "driplite.cc",
                                "slinky/client", "slinky.gg", "slinkyclient",
                                "entropy/client", "entropy.club", "entropyclient",
                                "kura/client", "kura.client", "kuraclient",
                                "me/foksha/whoami", "whoamiclient",
                                "com/arctic/yourmod", "pandoraclientscreen",
                                "aimassisthandler", "triggerbothandler", "reachadjust",
                                "snapaim", "smoothaim", "targettracker", "legitaura",
                                "crystalaurahandler", "autocrystal", "customreach",
                                "reachdistance", "reachmodule", "hitboxexpand", "expandhitbox",
                                "wtapmodule", "sprintmodule", "autoblock", "shieldbreaker",
                                "shielddisabler", "autototem", "legittotem", "inventorytotem",
                                "popswitch", "airanchormodule", "bhophack", "packetfly", "phasemodule",
                                "phasehack", "packetphase", "strafemodule", "strafehack", "nofallmodule",
                                "nofallhack", "scaffoldmodule", "safewalkmodule", "timerboost",
                                "fakelagmodule", "backtrackmodule", "blinkmodule", "selfdestruct",
                                "self_destruct", "destructmodule", "uninjectmodule", "panicmodule",
                                "unhookall", "cleanunload", "screenshareclean", "hidemods",
                                "ravenbplus", "ravenclient", "doomsday", "anticclient",
                                "yukariclient", "whiteout", "augustus", "novoline",
                                "riseclient", "astolfo", "tenacityclient", "moonclient",
                                "liquidbounce", "rusherhack", "futureclient", "meteorclient",
                                "abyssclient", "pyroclient", "konasclient", "phobosclient",
                                "wurstplus", "bape_", "catlean", "modziksubsystem", "hellionscreen",
                                "com/bloom/lol", "com/whisper/rendercore", "com/whisper/bloom",
                                "com/desirable/cc", "rendercoreclient", "bloommodulebridge",
                                "unloadbloom", "requestselfdestruct"
                            };

                            for (const auto* tok : kCheatClassTokens) {
                                if (lowerClass.find(tok) != std::string::npos) {
                                    EmitDetection("In-Memory Java Class Injection (Unbacked Bytecode)", Severity::Detect,
                                                  "Private memory region at " + HexStr(base + i) +
                                                  " contains raw Java .class bytecode (0xCAFEBABE, Java " + std::to_string(major - 44) +
                                                  ") with cheat payload token '" + tok + "'. Dynamic bytecode injection without backing JAR file.",
                                                  base + i);
                                    EmitDetection("Generic Cheat Injection", Severity::Detect,
                                                  "Unbacked Java bytecode (.class) injected into memory: " + HexStr(base + i),
                                                  base + i);
                                    break;
                                }
                            }

                            // Dynamic Class Mapper Check: Class defining classes via Unsafe or Lookup in memory
                            bool isBenignPkg = (lowerClass.find("net/fabricmc") != std::string::npos ||
                                                lowerClass.find("net/minecraft") != std::string::npos ||
                                                lowerClass.find("org/spongepowered") != std::string::npos ||
                                                lowerClass.find("net/lenni0451") != std::string::npos ||
                                                lowerClass.find("org/embeddedt") != std::string::npos ||
                                                lowerClass.find("com/bawnorton") != std::string::npos ||
                                                lowerClass.find("me/jellysquid") != std::string::npos ||
                                                lowerClass.find("org/objectweb/asm") != std::string::npos ||
                                                lowerClass.find("java/lang/classloader") != std::string::npos ||
                                                lowerClass.find("jdk/internal") != std::string::npos ||
                                                lowerClass.find("sun/reflect") != std::string::npos ||
                                                lowerClass.find("caffeinemc") != std::string::npos ||
                                                lowerClass.find("cpw/mods/fml") != std::string::npos ||
                                                lowerClass.find("net/neoforged") != std::string::npos);

                            bool attachHappened = DidAttachOccurForPid(pid);
                            bool hasHiddenClass = (lowerClass.find("definehiddenclass") != std::string::npos);

                            if (hasHiddenClass && attachHappened && !isBenignPkg) {
                                EmitDetection("Injected Hidden Class Definition via HotSpot Attach API (defineHiddenClass)", Severity::Detect,
                                              "Private memory region at " + HexStr(base + i) +
                                              " defines dynamic hidden classes via defineHiddenClass following an external HotSpot dynamic attach on PID " +
                                              std::to_string(pid) + ". Hidden classes evade normal classloader listings.",
                                              base + i);
                                EmitDetection("Generic Cheat Injection", Severity::Detect,
                                              "In-memory dynamic hidden class definition detected via Attach API: " + HexStr(base + i),
                                              base + i);
                            }

                            bool isMapperRoutine = !isBenignPkg &&
                                ((lowerClass.find("unsafe") != std::string::npos && (lowerClass.find("defineanonymousclass") != std::string::npos || (hasHiddenClass && attachHappened))) ||
                                 (lowerClass.find("jvm_defineclass") != std::string::npos) ||
                                 (lowerClass.find("virtualmachine") != std::string::npos && (lowerClass.find("loadagent") != std::string::npos || lowerClass.find("attach") != std::string::npos)));

                            if (isMapperRoutine) {
                                EmitDetection("In-Memory Java Bytecode Mapper (Dynamic Class Injection)", Severity::Detect,
                                              "Private memory region at " + HexStr(base + i) +
                                              " contains bytecode mapper class defining dynamic classes via Unsafe/Lookup/JVM_DefineClass.",
                                              base + i);
                                EmitDetection("Generic Cheat Injection", Severity::Detect,
                                              "In-memory dynamic class mapper detected: " + HexStr(base + i),
                                              base + i);
                            }
                        }
                    }
                }

                // O. In-Memory JNI Injection (JNI_GetCreatedJavaVMs / AttachCurrentThread in unbacked executable memory)
                if (isExecutable) {
                    if (memStr.find("JNI_GetCreatedJavaVMs") != std::string::npos ||
                        memStr.find("AttachCurrentThread") != std::string::npos ||
                        memStr.find("DetachCurrentThread") != std::string::npos ||
                        memStr.find("JVM_DefineClass") != std::string::npos ||
                        memStr.find("JVM_DefineClassWithSource") != std::string::npos ||
                        memStr.find("JVM_DefineClassWithSourceCond") != std::string::npos ||
                        memStr.find("JVM_FindClassFromCaller") != std::string::npos ||
                        memStr.find("JVM_GetClassDeclaredMethods") != std::string::npos ||
                        memStr.find("JVM_DoPrivileged") != std::string::npos ||
                        memStr.find("sun/misc/Unsafe") != std::string::npos ||
                        memStr.find("defineAnonymousClass") != std::string::npos ||
                        memStr.find("defineHiddenClass") != std::string::npos ||
                        memStr.find("VirtualMachine.attach") != std::string::npos ||
                        memStr.find("RedefineClasses") != std::string::npos ||
                        memStr.find("RetransformClasses") != std::string::npos ||
                        memStr.find("RegisterNatives") != std::string::npos) {
                        std::string resolvedLoc = ResolveDllLocationFromMemory(process, base);
                        EmitDetection("In-Memory JNI Injection (JNI_GetCreatedJavaVMs / AttachCurrentThread)", Severity::Detect,
                                      "Unbacked executable memory at " + HexStr(base) +
                                      " references JNI/JVM injection APIs. Native reflective loader attaching to JVM instance or injecting bytecode in-process.",
                                      base, resolvedLoc);
                        EmitDetection("Generic Cheat Injection", Severity::Detect,
                                      "Native JNI attachment / JVM bytecode injection code running in unbacked executable memory: " + HexStr(base),
                                      base, resolvedLoc);
                    }
                }

                // P. Localhost DLL Stager / Payload Download URLs in Memory
                // P. Localhost DLL / PNG Stager / Payload Download URLs in Memory
                std::string memStrLower = ToLowerStr(memStr);
                static const char* const kLocalhostPrefixes[] = {
                    "http://127.0.0.1:", "http://localhost:",
                    "ws://127.0.0.1:", "ws://localhost:",
                    "https://127.0.0.1:", "https://localhost:"
                };
                static const char* const kStagerPayloadTokens[] = {
                    ".dll", ".png", ".bin", ".dat", ".jpg", "/png", "/image",
                    "/stage.png", "/payload.png", "/cheat.png", "/inject.png",
                    "/inject", "/payload", "/stage", "/download",
                    "/loader", "/loaddll", "/dllpayload", "/cheat", "/vape",
                    "/drip", "/slinky", "/kura", "/auth", "/session", "/api/stage"
                };

                for (const auto* pfx : kLocalhostPrefixes) {
                    size_t pfxPos = memStr.find(pfx);
                    if (pfxPos != std::string::npos) {
                        std::string snippet = memStr.substr(pfxPos, std::min<size_t>(memStr.size() - pfxPos, 256));
                        std::string snippetLower = ToLowerStr(snippet);
                        for (const auto* tok : kStagerPayloadTokens) {
                            if (snippetLower.find(tok) != std::string::npos) {
                                std::string resolvedLoc = ResolveDllLocationFromMemory(process, base + pfxPos);
                                EmitDetection("Localhost DLL Stager / Payload URL in Memory", Severity::Detect,
                                              "Memory region at " + HexStr(base + pfxPos) +
                                              " contains localhost payload staging URL ('" + snippet.substr(0, 80) +
                                              "'). External executable spins up a local server to stream DLL / PNG / bytecode payloads into game memory.",
                                              base + pfxPos, resolvedLoc);
                                EmitDetection("Generic Cheat Injection", Severity::Detect,
                                              "In-memory localhost DLL staging endpoint detected: " + HexStr(base + pfxPos),
                                              base + pfxPos, resolvedLoc);
                                break;
                            }
                        }
                    }
                }

                // ElypPvP-style fileless stager fingerprint.  A single localhost
                // URL, PNG name, or executable name is not enough: require two
                // independent markers from the same memory region before adding
                // a review finding.
                const bool hasWazovski = memStrLower.find("wazovski") != std::string::npos ||
                                         memStrLower.find("bypass ez") != std::string::npos;
                const bool hasElypvp = memStrLower.find("elypvp") != std::string::npos ||
                                       memStrLower.find("elypvpinjector") != std::string::npos;
                const bool hasFixedPort = memStrLower.find("127.0.0.1:27311") != std::string::npos ||
                                          memStrLower.find("localhost:27311") != std::string::npos;
                const bool hasGeneratedArtifact = memStrLower.find("notifyicongenerated") != std::string::npos ||
                                                  memStrLower.find("gen_jar_h.exe") != std::string::npos ||
                                                  memStrLower.find("make_dll_png.exe") != std::string::npos;
                const bool hasProxyMarker = memStrLower.find("client.proxy") != std::string::npos ||
                                             memStrLower.find("/upload") != std::string::npos;
                const int elypvpMarkers = static_cast<int>(hasElypvp || hasWazovski) + static_cast<int>(hasFixedPort) +
                                          static_cast<int>(hasGeneratedArtifact) + static_cast<int>(hasProxyMarker);
                if (elypvpMarkers >= 2) {
                    const std::string resolvedLoc = ResolveDllLocationFromMemory(process, base);
                    EmitDetection(hasWazovski ? "Wazovski bypass ez stager indicators (review)" : "ElypPvP fileless stager indicators (review)", Severity::Suspicious,
                                  "The same memory region contains multiple stager markers (Wazovski bypass ez/ElypPvP, localhost:27311, generated PNG/JAR tooling, or client proxy names). "
                                  "This is an attribution indicator; it does not by itself prove that code was injected or that a cheat was active.",
                                  base, resolvedLoc);
                }

                // P2. Remote Server Payload Stager / Download URLs in Memory
                static const char* const kRemotePrefixes[] = { "http://", "https://" };
                static const char* const kRemoteStagerTokens[] = {
                    "/payload.dll", "/payload.png", "/stage.png", "/stage.dll",
                    "/cheat.dll", "/cheat.png", "/inject.dll", "/inject.png",
                    "/loaddll", "/dllpayload", "/api/loader/artifact", "/bloom-session:",
                    "cheat-server", "bloomclient.fun", "dragoniteclient.fun", "api.keyauth.cc", "api.eauth.us.to"
                };

                for (const auto* pfx : kRemotePrefixes) {
                    size_t pos = 0;
                    while ((pos = memStr.find(pfx, pos)) != std::string::npos) {
                        std::string urlPfx = memStr.substr(pos, std::min<size_t>(20, memStr.size() - pos));
                        if (urlPfx.find("127.0.0.1") == std::string::npos && urlPfx.find("localhost") == std::string::npos) {
                            size_t endUrl = pos;
                            while (endUrl < memStr.size() && static_cast<unsigned char>(memStr[endUrl]) > 0x20 && static_cast<unsigned char>(memStr[endUrl]) < 0x7F) {
                                char ch = memStr[endUrl];
                                if (ch == '"' || ch == '\'' || ch == '<' || ch == '>' || ch == '|' || ch == '`' || ch == '\\' || ch == '^') break;
                                endUrl++;
                            }
                            if (endUrl == pos) { pos += 7; continue; }
                            std::string snippet = memStr.substr(pos, endUrl - pos);
                            std::string snippetLower = ToLowerStr(snippet);

                            bool isBenignDomain = (snippetLower.find("mojang.com") != std::string::npos ||
                                                   snippetLower.find("minecraft.net") != std::string::npos ||
                                                   snippetLower.find("fabricmc.net") != std::string::npos ||
                                                   snippetLower.find("microsoft.com") != std::string::npos ||
                                                   snippetLower.find("oracle.com") != std::string::npos ||
                                                   snippetLower.find("apache.org") != std::string::npos ||
                                                   snippetLower.find("w3.org") != std::string::npos ||
                                                   snippetLower.find("schema.org") != std::string::npos ||
                                                   snippetLower.find("feathercdn.net") != std::string::npos ||
                                                   snippetLower.find("featherclient.com") != std::string::npos ||
                                                   snippetLower.find("lunarclient.com") != std::string::npos ||
                                                   snippetLower.find("badlion.net") != std::string::npos ||
                                                   snippetLower.find("curseforge.com") != std::string::npos ||
                                                   snippetLower.find("modrinth.com") != std::string::npos ||
                                                   snippetLower.find("github.com") != std::string::npos ||
                                                   snippetLower.find("githubusercontent.com") != std::string::npos ||
                                                   snippetLower.find("discord.com") != std::string::npos ||
                                                   snippetLower.find("discordapp.com") != std::string::npos ||
                                                   snippetLower.find("cloudflare.com") != std::string::npos ||
                                                   snippetLower.find("cloudfront.net") != std::string::npos ||
                                                   snippetLower.find("crafatar.com") != std::string::npos ||
                                                   snippetLower.find("minotar.net") != std::string::npos ||
                                                   snippetLower.find("optifine.net") != std::string::npos ||
                                                   snippetLower.find("hypixel.net") != std::string::npos);

                            if (!isBenignDomain) {
                                for (const auto* tok : kRemoteStagerTokens) {
                                    if (snippetLower.find(tok) != std::string::npos) {
                                        std::string resolvedLoc = ResolveDllLocationFromMemory(process, base + pos);
                                        EmitDetection("Remote Payload Stager / Download URL in Memory", Severity::Detect,
                                                      "Memory region at " + HexStr(base + pos) +
                                                      " contains remote payload staging URL ('" + snippet.substr(0, 80) +
                                                      "'). External stager downloads fileless payload (.png / .dll) from remote server into memory.",
                                                      base + pos, resolvedLoc);
                                        EmitDetection("Generic Cheat Injection", Severity::Detect,
                                                      "In-memory remote payload staging URL detected: " + HexStr(base + pos),
                                                      base + pos, resolvedLoc);
                                        break;
                                    }
                                }
                            }
                            pos = endUrl;
                        } else {
                            pos += 7;
                        }
                    }
                }

                // Q. Unbacked Localhost Network Client / Stager
                if (isExecutable) {
                    if ((memStr.find("127.0.0.1") != std::string::npos || memStr.find("localhost") != std::string::npos) &&
                        (memStr.find("connect") != std::string::npos || memStr.find("WSAConnect") != std::string::npos ||
                         memStr.find("WinHttpConnect") != std::string::npos || memStr.find("InternetConnect") != std::string::npos ||
                         memStr.find("socket") != std::string::npos || memStr.find("WSASocket") != std::string::npos) &&
                        (memStr.find("VirtualAlloc") != std::string::npos || memStr.find("VirtualProtect") != std::string::npos ||
                         memStr.find("LoadLibrary") != std::string::npos || memStr.find("ReflectiveLoader") != std::string::npos ||
                         memStr.find("payload") != std::string::npos || memStr.find("dll") != std::string::npos ||
                         memStr.find("png") != std::string::npos)) {
                        std::string resolvedLoc = ResolveDllLocationFromMemory(process, base);
                        EmitDetection("Unbacked Localhost Network Stager (In-Memory DLL Fetcher)", Severity::Detect,
                                      "Unbacked executable memory at " + HexStr(base) +
                                      " contains network client code referencing loopback (127.0.0.1 / localhost) and in-memory execution primitives (VirtualAlloc / ReflectiveLoader / LoadLibrary). Localhost DLL/PNG stager payload detected.",
                                      base, resolvedLoc);
                        EmitDetection("Generic Cheat Injection", Severity::Detect,
                                      "Unbacked localhost network stager detected: " + HexStr(base),
                                      base, resolvedLoc);
                    }
                }
            }
        }

        const uintptr_t next = base + size;
        if (next <= addr) break;
        addr = next;
    }

    // =========================================================================
    // Localhost is connection context, not evidence of DLL loading or injection.
    struct TcpRow { DWORD state,localAddress,localPort,remoteAddress,remotePort,pid; };
    struct TcpTable { DWORD count; TcpRow rows[1]; };
    using GetTcpTable=DWORD(WINAPI*)(PVOID,PDWORD,BOOL,ULONG,DWORD,ULONG);
    static HMODULE ipHelper=LoadLibraryW(L"iphlpapi.dll");
    static auto getTcpTable=ipHelper?reinterpret_cast<GetTcpTable>(GetProcAddress(ipHelper,"GetExtendedTcpTable")):nullptr;
    if(getTcpTable && !cancel.load()) {
        DWORD size=0;getTcpTable(nullptr,&size,FALSE,2,5,0);
        if(size>=sizeof(DWORD) && size<=16*1024*1024) {
            std::vector<BYTE> bytes(size);
            if(getTcpTable(bytes.data(),&size,FALSE,2,5,0)==NO_ERROR) {
                const auto* table=reinterpret_cast<const TcpTable*>(bytes.data());
                const size_t count=std::min<size_t>(table->count,(bytes.size()-sizeof(DWORD))/sizeof(TcpRow));
                auto observation=[](const TcpRow& r){return TcpObservation{r.pid,r.state,r.localAddress,r.localPort,r.remoteAddress,r.remotePort};};
                for(size_t i=0;i<count&&!cancel.load();++i) {
                    const auto& target=table->rows[i];
                    if(target.pid!=pid)continue;
                    for(size_t j=0;j<count;++j) {
                        const auto& peer=table->rows[j];
                        if(!IsExactLoopbackPeer(pid,observation(target),observation(peer)))continue;
                        std::string peerPath="path unavailable";
                        HANDLE handle=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,peer.pid);
                        if(handle) {
                            wchar_t path[32768]{};DWORD length=32768;
                            if(QueryFullProcessImageNameW(handle,0,path,&length))peerPath=Utf8FromWChar(path,length);
                            CloseHandle(handle);
                        }
                        RecordContextObservation(summary,"Selected Java PID "+std::to_string(pid)+
                            " has an established IPv4 loopback connection from port "+std::to_string(ParsePort(target.localPort))+
                            " to peer PID "+std::to_string(peer.pid)+" on port "+std::to_string(ParsePort(peer.localPort))+
                            " ("+peerPath+"). Both endpoints match; socket ownership does not identify a loaded DLL or payload");

                        std::string lowerPeerPath = ToLowerStr(peerPath);
                        bool isCheatPeer = (lowerPeerPath.find("vape") != std::string::npos ||
                                            lowerPeerPath.find("drip") != std::string::npos ||
                                            lowerPeerPath.find("slinky") != std::string::npos ||
                                            lowerPeerPath.find("kura") != std::string::npos ||
                                            lowerPeerPath.find("inject") != std::string::npos ||
                                            lowerPeerPath.find("cheat") != std::string::npos ||
                                            lowerPeerPath.find("stager") != std::string::npos ||
                                            lowerPeerPath.find("bloom") != std::string::npos);
                        const auto peerPort = ParsePort(target.remotePort);
                        const bool isDotNetLocalhostChain =
                            (lowerPeerPath.ends_with("\\msbuild.exe") || lowerPeerPath.ends_with("/msbuild.exe")) &&
                            peerPort == 27311;
                        bool isTempPeer = (lowerPeerPath.find("\\temp\\") != std::string::npos ||
                                           lowerPeerPath.find("\\appdata\\local\\temp") != std::string::npos);

                        if (isCheatPeer) {
                            EmitDetection("Active Localhost Stager Connection to Cheat Process", Severity::Detect,
                                          "Minecraft process (PID " + std::to_string(pid) + ") has an active loopback connection with known cheat process (PID " +
                                          std::to_string(peer.pid) + ", '" + peerPath + "'). Localhost server/client IPC used for payload injection and control.",
                                          0, peerPath);
                            EmitDetection("Generic Cheat Injection", Severity::Detect,
                                          "Active localhost IPC to cheat process: " + peerPath, 0, peerPath);
                        } else if (isDotNetLocalhostChain) {
                            EmitDetection(".NET localhost PNG stager chain (review)", Severity::Suspicious,
                                          "Selected Java PID " + std::to_string(pid) + " has an active loopback connection on port 27311 to MSBuild.exe (PID " +
                                          std::to_string(peer.pid) + ", '" + peerPath + "'). This combination is consistent with a .NET localhost builder/stager, but the connection alone does not prove that a DLL was injected.",
                                          0, peerPath);
                        } else if (isTempPeer) {
                            EmitDetection("Active Localhost Connection to Temporary Executable", Severity::Suspicious,
                                          "Minecraft process (PID " + std::to_string(pid) + ") has an active loopback connection with executable running from Temp directory (PID " +
                                          std::to_string(peer.pid) + ", '" + peerPath + "'). External stagers commonly spin up ephemeral localhost servers to inject payloads.",
                                          0, peerPath);
                        }
                        break;
                    }
                }
            } else summary.notes.push_back("Loopback connection context unavailable; TCP snapshot could not be read.");
        }
    }

    // 5b. HotSpot Dynamic Attach IPC Artifacts (.attach_pid<PID> and Named Pipe javatool)
    if (!cancel.load()) {
        bool attachDetected = DidAttachOccurForPid(pid);
        auto history = GetAttachHistoryForPid(pid);
        if (attachDetected || !history.empty()) {
            std::string historyDetail;
            for (const auto& h : history) {
                if (!historyDetail.empty()) historyDetail += "; ";
                historyDetail += h;
            }
            EmitDetection("JVM Dynamic Attach Injection Artifact (.attach_pid / javatool)", Severity::Detect,
                          "HotSpot JVM dynamic attach IPC indicator recorded for target PID " + std::to_string(pid) +
                          (historyDetail.empty() ? "" : (" [Evidence: " + historyDetail + "]")) +
                          ". Confirms an external process dynamically attached an agent or native DLL to the running Minecraft instance via the HotSpot Attach API.",
                          0);
            EmitDetection("Generic JVM/JVMTI Injection", Severity::Detect,
                          "JVM Dynamic Attach artifact present for PID: " + std::to_string(pid), 0);
            EmitDetection("Generic Cheat Injection", Severity::Detect,
                          "External loader dynamically attached to running JVM instance via HotSpot Attach API.", 0);
        }
    }
}

} // namespace scanner
