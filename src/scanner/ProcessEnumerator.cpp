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
        << std::setw(2) << stLocal.wMonth << "/" << stLocal.wYear << " "
        << std::setw(2) << stLocal.wHour << ":" << std::setw(2) << stLocal.wMinute;
    return oss.str();
}

}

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
            if (_wcsicmp(entry.szExeFile, L"javaw.exe") != 0 &&
                _wcsicmp(entry.szExeFile, L"java.exe") != 0) {
                continue;
            }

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

std::vector<ProcessInfo> EnumerateMinecraftProcesses() {
    // Only visible game windows owned by Java qualify; unrelated Java apps
    // and launchers are not selected just because they use the JVM.
    std::map<DWORD, std::string> games;
    EnumWindows([](HWND window, LPARAM context) -> BOOL {
        if (!IsWindowVisible(window)) return TRUE;
        wchar_t title[512]{};
        GetWindowTextW(window, title, 512);
        std::wstring lower(title);
        std::transform(lower.begin(), lower.end(), lower.begin(),
            [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
        if (lower.find(L"launcher") != std::wstring::npos) return TRUE;
        if (lower.find(L"minecraft") == std::wstring::npos &&
            lower.find(L"lunar client") == std::wstring::npos &&
            lower.find(L"badlion") == std::wstring::npos &&
            lower.find(L"feather") == std::wstring::npos) return TRUE;
        DWORD pid{}; GetWindowThreadProcessId(window, &pid);
        char utf8[2048]{};
        WideCharToMultiByte(CP_UTF8, 0, title, -1, utf8, sizeof(utf8), nullptr, nullptr);
        (*reinterpret_cast<std::map<DWORD, std::string>*>(context))[pid] = utf8;
        return TRUE;
    }, reinterpret_cast<LPARAM>(&games));
    auto processes = EnumerateJavawProcesses();
    processes.erase(std::remove_if(processes.begin(), processes.end(),
        [&](ProcessInfo& process) {
            auto match = games.find(process.pid);
            if (match == games.end()) return true;
            process.windowTitle = match->second;
            return false;
        }), processes.end());
    return processes;
}

}
