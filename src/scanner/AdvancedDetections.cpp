#include "scanner/ContextObservations.hpp"
#include "scanner/NativeBufferOps.hpp"
#include "scanner/AttachArtifactEvidence.hpp"
#include "scanner/DetourEntry.hpp"
#include "scanner/AdvancedDetections.hpp"
#include "scanner/DllForensics.hpp"
#include "scanner/RemoteExports.hpp"
#include "scanner/ThreadSnapshot.hpp"
#include "scanner/MappingChecks.hpp"
#include "scanner/TelemetryEntryEvidence.hpp"
#include "scanner/NativeThreadEntries.hpp"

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
#include <cstdio>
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

#ifdef ROOT_PRIVATE_FORENSICS_TRACE
__declspec(noinline) void OwnedAdvancedPhase(unsigned phase) {
    std::fprintf(stderr,"OWNED_ADVANCED_PHASE %u\n",phase);std::fflush(stderr);
}
#else
inline void OwnedAdvancedPhase(unsigned) {}
#endif

inline uint16_t ParsePort(DWORD dwPort) {
    BYTE b1 = static_cast<BYTE>(dwPort & 0xFF);
    BYTE b2 = static_cast<BYTE>((dwPort >> 8) & 0xFF);
    return (static_cast<uint16_t>(b1) << 8) | static_cast<uint16_t>(b2);
}

__declspec(noinline) std::string HexStr(uintptr_t val) {
    std::ostringstream oss;
    oss << "0x" << std::hex << val;
    return oss.str();
}

__declspec(noinline) std::string ToLowerStr(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

__declspec(noinline) std::string Utf8FromWChar(const wchar_t* wstr, size_t length) {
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
    uint64_t creationIdentity{0};
    std::string timestampStr;
    std::string source;
    std::string detail;
};

std::mutex g_attachMutex;
std::unordered_map<uint32_t, std::vector<AttachRecord>> g_attachEvents;
std::atomic<bool> g_watcherRunning{false};
std::thread g_watcherThread;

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

uint64_t AttachProcessBirth(uint32_t pid) {
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);
    if(!process)return 0;
    FILETIME born{},ended{},kernel{},user{};
    const bool valid=WaitForSingleObject(process,0)==WAIT_TIMEOUT&&GetProcessTimes(process,&born,&ended,&kernel,&user);
    CloseHandle(process);
    return valid?((uint64_t(born.dwHighDateTime)<<32)|born.dwLowDateTime):0;
}

void AttachWatcherWorker() {
    wchar_t tempDir[MAX_PATH] = {0};
    const auto tempLength=GetTempPathW(MAX_PATH,tempDir);
    if(!tempLength||tempLength>=MAX_PATH)return;

    HANDLE hChange = FindFirstChangeNotificationW(tempDir, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME);

    while (g_watcherRunning.load()) {
        // 1. Scan %TEMP% for .attach_pid* files
        std::wstring pattern = std::wstring(tempDir) + L".attach_pid*";
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            size_t observedFiles=0;
            do {
                std::wstring fname = fd.cFileName;
                if(!(fd.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))) {
                    const auto namedPid=ParseAttachArtifactPid(fname,L".attach_pid");
                    if(namedPid)RecordAttachEvent(namedPid,"WATCHER_FILE",Utf8FromWChar(fname.c_str(),fname.size()));
                }
            } while (++observedFiles<256&&g_watcherRunning.load()&&FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }

        // Windows javatool suffixes are random, not target PIDs. Do not infer ownership from them.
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

void RecordAttachEvent(uint32_t pid,const std::string& source,const std::string& detail){
    if(!pid)return;
    const auto born=AttachProcessBirth(pid);if(!born)return;
    const auto time=FormatSystemTimeIso();
    auto bounded=detail.substr(0,512);
    for(auto& c:bounded)if(static_cast<unsigned char>(c)<32||c=='|')c=' ';
    {
        std::lock_guard<std::mutex> lock(g_attachMutex);
        if(!g_attachEvents.contains(pid)&&g_attachEvents.size()>=256)g_attachEvents.erase(g_attachEvents.begin());
        auto& records=g_attachEvents[pid];
        for(const auto& record:records)if(AttachLifetimeMatches(born,record.creationIdentity)&&record.source==source&&record.detail==bounded)return;
        if(records.size()>=32)records.erase(records.begin());
        AttachRecord record;record.pid=pid;record.creationIdentity=born;record.timestampStr=time;record.source=source;record.detail=bounded;
        records.push_back(std::move(record));
    }
    // Human-readable observer log only. Never replay it as current-process evidence.
    try{
        const auto path=GetAttachLogPath();std::error_code error;
        if(std::filesystem::exists(path,error)&&std::filesystem::file_size(path,error)>=1024*1024)return;
        std::ofstream log(path,std::ios::app);
        if(log)log<<time<<"|"<<pid<<"|"<<born<<"|"<<source<<"|"<<bounded<<"\n";
    }catch(...){}
}

bool HasAttachArtifactForPid(uint32_t pid){
    if(!pid||!AttachProcessBirth(pid))return false;
    wchar_t temp[MAX_PATH]{};
    const auto length=GetTempPathW(MAX_PATH,temp);
    if(length&&length<MAX_PATH){
        const auto file=std::filesystem::path(temp)/(L".attach_pid"+std::to_wstring(pid));
        const auto attributes=GetFileAttributesW(file.c_str());
        if(attributes!=INVALID_FILE_ATTRIBUTES&&!(attributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))
            RecordAttachEvent(pid,"LIVE_FILE",".attach_pid"+std::to_string(pid));
    }
    const auto born=AttachProcessBirth(pid);if(!born)return false;
    std::lock_guard<std::mutex> lock(g_attachMutex);
    const auto found=g_attachEvents.find(pid);if(found==g_attachEvents.end())return false;
    return std::any_of(found->second.begin(),found->second.end(),[&](const auto& record){return AttachLifetimeMatches(born,record.creationIdentity);});
}

std::vector<std::string> GetAttachHistoryForPid(uint32_t pid){
    const auto born=AttachProcessBirth(pid);if(!born)return {};
    std::lock_guard<std::mutex> lock(g_attachMutex);std::vector<std::string> history;
    const auto found=g_attachEvents.find(pid);
    if(found!=g_attachEvents.end())for(const auto& record:found->second)
        if(AttachLifetimeMatches(born,record.creationIdentity))history.push_back("["+record.timestampStr+"] ("+record.source+") "+record.detail);
    return history;
}

void StartAttachWatcher() {
    if (g_watcherRunning.exchange(true)) return;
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
        if (detail::FindBufferText(lower, "kernel32") != std::string::npos ||
            detail::FindBufferText(lower, "ntdll") != std::string::npos ||
            detail::FindBufferText(lower, "virtualalloc") != std::string::npos ||
            detail::FindBufferText(lower, "virtualprotect") != std::string::npos ||
            detail::FindBufferText(lower, "loadlibrary") != std::string::npos ||
            detail::FindBufferText(lower, "getprocaddress") != std::string::npos ||
            detail::FindBufferText(lower, "bad allocation") != std::string::npos ||
            detail::FindBufferText(lower, ".rdata") != std::string::npos ||
            detail::FindBufferText(lower, ".text") != std::string::npos) {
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

// Decode only stable executable entry bytes and stable indirect pointer values.
bool AnalyzeFunctionPrologue(HANDLE process,uintptr_t address,uintptr_t& destination,std::string& type,bool* unavailable){
    destination=0;type.clear();if(unavailable)*unavailable=false;
    auto failed=[&]{if(unavailable)*unavailable=true;return false;};
    MEMORY_BASIC_INFORMATION before{},after{};
    if(!address||VirtualQueryEx(process,reinterpret_cast<void*>(address),&before,sizeof(before))!=sizeof(before))return failed();
    auto executable=[](const MEMORY_BASIC_INFORMATION& page){const auto protection=page.Protect&0xff;
        return page.State==MEM_COMMIT&&!(page.Protect&PAGE_GUARD)&&(protection==PAGE_EXECUTE||protection==PAGE_EXECUTE_READ||
            protection==PAGE_EXECUTE_READWRITE||protection==PAGE_EXECUTE_WRITECOPY);};
    const auto base=reinterpret_cast<uintptr_t>(before.BaseAddress);
    if(!executable(before)||address<base||address-base>=before.RegionSize)return failed();
    const auto length=std::min<size_t>(32,before.RegionSize-(address-base));
    std::array<unsigned char,32> bytes{},again{};SIZE_T read{};
    if(!ReadProcessMemory(process,reinterpret_cast<void*>(address),bytes.data(),length,&read)||read!=length||
       !ReadProcessMemory(process,reinterpret_cast<void*>(address),again.data(),length,&read)||read!=length||bytes!=again||
       VirtualQueryEx(process,reinterpret_cast<void*>(address),&after,sizeof(after))!=sizeof(after)||
       before.BaseAddress!=after.BaseAddress||before.AllocationBase!=after.AllocationBase||before.RegionSize!=after.RegionSize||
       before.State!=after.State||before.Protect!=after.Protect||before.Type!=after.Type)return failed();
    const auto decoded=DecodeDetourEntry(std::span<const unsigned char>(bytes.data(),length),address);
    if(decoded.kind==DetourEntryKind::None)return false;
    auto target=decoded.destination;
    if(decoded.kind==DetourEntryKind::Indirect){
        uintptr_t repeated{};
        if(!ReadProcessMemory(process,reinterpret_cast<void*>(decoded.pointerSlot),&target,sizeof(target),&read)||read!=sizeof(target)||
           !ReadProcessMemory(process,reinterpret_cast<void*>(decoded.pointerSlot),&repeated,sizeof(repeated),&read)||read!=sizeof(repeated)||target!=repeated)return failed();
    }
    if(!target)return false;
    destination=target;type=decoded.description;return true;
}

__declspec(noinline) void RunAdvancedDetections(HANDLE process, uint32_t pid, ScanSummary& summary, const std::atomic<bool>& cancel) {
    if (!process) return;
    OwnedAdvancedPhase(0);

    const auto modules = GetProcessModuleExtents(pid);
    size_t unresolvedExports=0;
    auto targetExport=[&](const char* moduleName,const char* functionName){
        const auto address=RemoteExportChain(process,modules,moduleName,functionName);
        if(!address)++unresolvedExports;
        return address;
    };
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
    size_t unavailableEntries=0,reviewedEntries=0;
    for(const auto& target:kHookTargets){
        if(cancel.load())break;
        const auto source=targetExport(target.moduleName,target.functionName);if(!source)continue;
        uintptr_t destination{};std::string transfer;bool unavailable{};
        const bool decoded=AnalyzeFunctionPrologue(process,source,destination,transfer,&unavailable);
        if(unavailable){++unavailableEntries;continue;}++reviewedEntries;
        if(!decoded)continue;
        MEMORY_BASIC_INFORMATION before{},after{};
        if(VirtualQueryEx(process,reinterpret_cast<void*>(destination),&before,sizeof(before))!=sizeof(before)){++unavailableEntries;continue;}
        const auto protection=before.Protect&0xff;
        const bool executable=before.State==MEM_COMMIT&&!(before.Protect&PAGE_GUARD)&&
            (protection==PAGE_EXECUTE||protection==PAGE_EXECUTE_READ||protection==PAGE_EXECUTE_READWRITE||protection==PAGE_EXECUTE_WRITECOPY);
        if(!executable||(before.Type!=MEM_PRIVATE&&before.Type!=MEM_MAPPED))continue;
        uintptr_t repeated{};std::string repeatedType;
        if(targetExport(target.moduleName,target.functionName)!=source||
           !AnalyzeFunctionPrologue(process,source,repeated,repeatedType,&unavailable)||repeated!=destination||repeatedType!=transfer||
           VirtualQueryEx(process,reinterpret_cast<void*>(destination),&after,sizeof(after))!=sizeof(after)||
           before.BaseAddress!=after.BaseAddress||before.AllocationBase!=after.AllocationBase||before.RegionSize!=after.RegionSize||
           before.State!=after.State||before.Protect!=after.Protect||before.Type!=after.Type){++unavailableEntries;continue;}
        const auto route=std::string(target.moduleName)+"!"+target.functionName;
        summary.notes.push_back("Context only: native export redirects to private/mapped executable memory. "
            "Selected-process export "+route+" at "+HexStr(source)+" has stable "+transfer+" entry bytes routing to "+HexStr(destination)+
            ", allocation "+HexStr(reinterpret_cast<uintptr_t>(before.AllocationBase))+
            ". Entry bytes, indirect pointer when applicable, export resolution and destination mapping were reread. Names or plaintext cheat strings were not needed. "
            "Instrumentation, overlays and runtime trampolines may also produce this route; no external writer, prior patch, actual execution or cheating is established. "
            "Only the first transfer is decoded; subsequent routing and image-backed destinations are outside this rule. An uncorroborated route is not a cheat finding.");
    }
    summary.notes.push_back("Native export entry review: "+std::to_string(reviewedEntries)+" stable entries, "+std::to_string(unavailableEntries)+
        " unavailable/unstable reads. Bounded x64 transfers, optional ENDBR64 and up to eight NOP bytes; no arbitrary instruction decoding or execution history. Absent exports and other encodings remain gaps.");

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

    size_t telemetryChecked=0,telemetryUnavailable=0;
    for (const auto& tt : kTelemetryTargets) {
        if (cancel.load()) break;
        const uintptr_t funcAddr=targetExport(tt.moduleName,tt.functionName);
        if(!funcAddr)continue;
        const auto entry=ReadStableTelemetryEntry(process,funcAddr);
        if(!entry.available){++telemetryUnavailable;continue;}
        ++telemetryChecked;
        if(entry.shape.empty())continue;
        if(targetExport(tt.moduleName,tt.functionName)!=funcAddr){++telemetryUnavailable;continue;}
        EmitDetection(std::string(tt.detectionName)+" (review)",Severity::Suspicious,
                      std::string(tt.moduleName)+"!"+tt.functionName+" at "+HexStr(funcAddr)+
                      " has a stable early-return entry shape: "+entry.shape+
                      ". Entry bytes, executable mapping and export address were rechecked; optional entry padding is recognized. "
                      "This is a live function-entry observation, not a PowerShell/string match. No baseline byte comparison established who changed it; legitimate instrumentation or a native short stub may need review. It does not prove a cheat or that telemetry was suppressed.",funcAddr);
    }
    summary.notes.push_back("Telemetry function-entry review: "+std::to_string(telemetryChecked)+
        " stable entries, "+std::to_string(telemetryUnavailable)+" unreadable/unstable. Selected process only; absent modules, restored patches, other processes and kernel telemetry remain gaps.");

    // =========================================================================
    // Missing, forwarded, or unreadable exports must not look like clean checks.
    if(unresolvedExports)summary.notes.push_back("Hook inspection: "+std::to_string(unresolvedExports)+
        " target exports absent, unreadable, or unresolved within the bounded forwarder chain; these checks were unavailable. No local-process addresses were substituted.");

    // 1c. Process Creation Mitigation Policy (BlockDLLs) & PPID Spoofing Checks
    // =========================================================================
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY sigPolicy{};
    if (GetProcessMitigationPolicy(process, ProcessSignaturePolicy, &sigPolicy, sizeof(sigPolicy))) {
        if (sigPolicy.MicrosoftSignedOnly) {
            RecordContextObservation(summary,"Selected Java process has MicrosoftSignedOnly binary-signature mitigation enabled. This can restrict future DLL loading; policy alone does not establish tampering, parent spoofing, injection or cheating");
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
        if (detail::FindBufferText(lowerMod, "java") == std::string::npos && detail::FindBufferText(lowerMod, "jvm") == std::string::npos &&
            detail::FindBufferText(lowerMod, "minecraft") == std::string::npos && detail::FindBufferText(lowerMod, "lwjgl") == std::string::npos &&
            detail::FindBufferText(lowerMod, "glfw") == std::string::npos && detail::FindBufferText(lowerMod, "opengl") == std::string::npos &&
            detail::FindBufferText(lowerMod, "user32") == std::string::npos && detail::FindBufferText(lowerMod, "gdi32") == std::string::npos &&
            detail::FindBufferText(lowerMod, "ws2_32") == std::string::npos) {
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

    if(NtQIT&&!cancel.load()){
        const auto declaredCache=ReadJvmCodeCacheBounds(process,cancel);
        if(!declaredCache.valid)summary.notes.push_back("Native instruction sampling unavailable: "+declaredCache.reason+"; no heuristic code-cache substitution.");
        size_t nativeSamples=0,nativeUnavailable=0,cacheSamples=0;
        const auto threadMappings=CaptureMappedImages(process,cancel);
        for(const auto& note:threadMappings.notes)summary.notes.push_back("Thread correlation: "+note);
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
        size_t inspected=0,unavailable=0;bool limited=false;
        HANDLE snap=CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD,0);
        if(snap!=INVALID_HANDLE_VALUE){
            THREADENTRY32 te{};te.dwSize=sizeof(te);
            if(Thread32First(snap,&te))do{
                if(cancel.load()||inspected>=256||std::chrono::steady_clock::now()>=deadline){limited=true;break;}
                if(te.th32OwnerProcessID!=pid)continue;
                ++inspected;
                HANDLE thread=OpenThread(THREAD_QUERY_INFORMATION|THREAD_GET_CONTEXT|THREAD_SUSPEND_RESUME|SYNCHRONIZE,FALSE,te.th32ThreadID);
                if(!thread)thread=OpenThread(THREAD_QUERY_INFORMATION|SYNCHRONIZE,FALSE,te.th32ThreadID);
                if(!thread){++unavailable;continue;}
                if(GetProcessIdOfThread(thread)!=pid){CloseHandle(thread);++unavailable;continue;}
                PVOID start{};
                if(NtQIT(thread,9,&start,sizeof(start),nullptr)>=0&&start)
                    RecordThreadMemoryObservation(process,te.th32ThreadID,reinterpret_cast<uintptr_t>(start),ThreadObservationKind::Start,threadMappings,summary);
                CONTEXT context{};context.ContextFlags=CONTEXT_CONTROL|CONTEXT_DEBUG_REGISTERS;
                FILETIME created{},exited{},kernel{},user{};
                const uint64_t threadBorn=GetThreadTimes(thread,&created,&exited,&kernel,&user)?(uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime:0;
                const auto capture=CaptureThreadSnapshot(thread,pid,context);
                if(capture==ContextCapture::Success&&declaredCache.valid){
                    const auto result=RecordNativeInstruction(process,thread,threadBorn,context.Rip,declaredCache,summary);
                    ++nativeSamples;if(!OutsideDeclaredCodeCache(context.Rip,declaredCache))++cacheSamples;
                    if(result==NativeInstructionResult::Unavailable)++nativeUnavailable;
                }
                CloseHandle(thread);
                if(capture==ContextCapture::ResumeFailed){summary.notes.push_back("Thread snapshot resume failed; stopping further thread sampling. TID "+std::to_string(te.th32ThreadID));limited=true;break;}
                if(capture!=ContextCapture::Success){++unavailable;continue;}
                RecordThreadMemoryObservation(process,te.th32ThreadID,context.Rip,ThreadObservationKind::Instruction,threadMappings,summary);
                if(HasEnabledHardwareBreakpoint(context))RecordContextObservation(summary,"Thread "+std::to_string(te.th32ThreadID)+" has a DR7-enabled hardware breakpoint. Debugger use is possible; no VEH or cheat conclusion is established");
                uintptr_t words[16]{};SIZE_T read{};
                if(ReadProcessMemory(process,reinterpret_cast<void*>(context.Rsp),words,sizeof(words),&read))
                    for(size_t i=0;i<read/sizeof(uintptr_t);++i)RecordThreadMemoryObservation(process,te.th32ThreadID,words[i],ThreadObservationKind::StackWord,threadMappings,summary);
            }while(Thread32Next(snap,&te));
            CloseHandle(snap);
        }else{++unavailable;}
        summary.notes.push_back("Thread correlation inspected "+std::to_string(inspected)+" threads; "+std::to_string(unavailable)+" context captures unavailable. Raw stack words are context only, not unwound frames.");
        if(limited)summary.notes.push_back("Thread correlation reached its time/count limit or stopped early; coverage incomplete.");
        if(declaredCache.valid)summary.notes.push_back("Native instruction-position review: "+std::to_string(nativeSamples)+" existing control-context samples, "+std::to_string(nativeUnavailable)+
            " unavailable/unstable; "+std::to_string(cacheSamples)+" samples inside declared cache. Unused-segment schema "+
            (declaredCache.layout.valid?std::string("available"):std::string("unavailable"))+
            ". Uses the existing bounded capture pass; no additional suspension. Never-allocated segment metadata is reviewed when available; non-255 map entries do not attest live CodeBlobs. "
            "Short-lived execution, protected code, unsupported JVMs and code in tracked/freed cache blocks remain gaps. Metadata is target-controlled and later than the sample.");
    }

    // 3e. JVM Attach API IPC Sockets & Pipes (.java_pid<pid> / javatool)
    if (pid != 0) {
        wchar_t tempPath[MAX_PATH] = {0};
        if (GetTempPathW(MAX_PATH, tempPath) > 0) {
            std::wstring attachSocket = std::wstring(tempPath) + L".java_pid" + std::to_wstring(pid);
            if (GetFileAttributesW(attachSocket.c_str()) != INVALID_FILE_ATTRIBUTES) {
                RecordContextObservation(summary,"JVM attach endpoint exists: " + Utf8FromWChar(attachSocket.c_str(), attachSocket.size()) +
                              ". Endpoint presence does not establish an agent attachment");
            }
        }
        std::wstring pipePath = L"\\\\.\\pipe\\javatool" + std::to_wstring(pid);
        if (WaitNamedPipeW(pipePath.c_str(), 0) != 0 || GetLastError() == ERROR_SEM_TIMEOUT || GetLastError() == ERROR_PIPE_BUSY) {
            RecordContextObservation(summary,"JVM attach pipe is available: " + Utf8FromWChar(pipePath.c_str(), pipePath.size()) +
                          ". Endpoint presence does not establish an agent attachment");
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
    OwnedAdvancedPhase(1);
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
                    i=detail::FindBufferCandidate({buf.data(),br},i,br - 8,{{0x65,0x48,0x8B,-1,0x25,0x60,0,0,0},{0x64,0xA1,0x30,0,0,0}});
                    if(i==detail::NoBufferCandidate)break;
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
                    i=detail::FindBufferCandidate({buf.data(),br},i,br - 4,{{0xC3},{0xE9},{0xFF,0x25}});
                    if(i==detail::NoBufferCandidate)break;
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
                        if (detail::FindBufferText(mod.name, "opengl") != std::string::npos || detail::FindBufferText(mod.name, "user32") != std::string::npos) {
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
                    i=detail::FindBufferCandidate({buf.data(),br},i,br - 8,{{0x65,0x48,0x8B,-1,0x25,0x60,0,0,0},{0x64,0xA1,0x30,0,0,0}});
                    if(i==detail::NoBufferCandidate)break;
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
                    i=detail::FindBufferCandidate({buf.data(),br},i,br - 7,{{0x4C,0x8B,0xD1,0xB8},{0x0F,0x05,0xC3}});
                    if(i==detail::NoBufferCandidate)break;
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
                    i=detail::FindBufferCandidate({buf.data(),br},i,br - 14,{{0xC6,0x44,0x24},{0xC6,0x45}});
                    if(i==detail::NoBufferCandidate)break;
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
                                    if (detail::FindBufferText(assembledLower, target) != std::string::npos) {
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
                                    if (detail::FindBufferText(assembledLower, target) != std::string::npos) {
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
                    const bool allZeroStart = detail::FindNonzeroByte({buf.data(),br},0,256)==detail::NoBufferCandidate;
                    if (allZeroStart) {
                        // Check if trailing bytes contain code or string remnants
                        const bool hasTrailingContent = detail::FindNonzeroByte({buf.data(),br},256,br)!=detail::NoBufferCandidate;
                        if (hasTrailingContent) {
                            std::string memStr(reinterpret_cast<char*>(buf.data()), br);
                            std::string lowerStr = ToLowerStr(memStr);
                            if (detail::FindBufferText(lowerStr, "selfdestruct") != std::string::npos ||
                                detail::FindBufferText(lowerStr, "uninject") != std::string::npos ||
                                detail::FindBufferText(lowerStr, "cleanupmemory") != std::string::npos ||
                                detail::FindBufferText(lowerStr, "unloadbloom") != std::string::npos ||
                                detail::FindBufferText(lowerStr, "requestselfdestruct") != std::string::npos ||
                                detail::FindBufferText(lowerStr, "bloom/shutdown") != std::string::npos ||
                                detail::FindBufferText(lowerStr, "desirable/shutdown") != std::string::npos) {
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
                    const bool elypvpGuiTemplate = detail::FindBufferText(lowerMemStr, "elypvp") != std::string::npos &&
                                                   detail::FindBufferText(lowerMemStr, "modernvisualsgui") != std::string::npos &&
                                                   (detail::FindBufferText(lowerMemStr, "new gui template") != std::string::npos ||
                                                    detail::FindBufferText(lowerMemStr, "new_gui_template") != std::string::npos);
                    if (elypvpGuiTemplate) {
                        EmitDetection("ElypPvP GUI template signature", Severity::Detect,
                                      "The same Java memory region contains an ElypPvP client path, the 'new gui template' marker, and ModernVisualsGui metadata. This is a client-specific GUI source/template attribution.",
                                      base);
                    }
                    const bool elypvpClientRoot = detail::FindBufferText(lowerMemStr, "elypvpclient") != std::string::npos ||
                                                  detail::FindBufferText(lowerMemStr, "elypvp\\client") != std::string::npos;
                    const bool artifactServer = detail::FindBufferText(lowerMemStr, "artifact_server") != std::string::npos &&
                                                (detail::FindBufferText(lowerMemStr, "127.0.0.1:27311") != std::string::npos ||
                                                 detail::FindBufferText(lowerMemStr, "localhost:27311") != std::string::npos ||
                                                 detail::FindBufferText(lowerMemStr, "/upload") != std::string::npos);
                    const bool generatedNotifyPng = detail::FindBufferText(lowerMemStr, "notifyicongeneratedaumid") != std::string::npos ||
                                                    detail::FindBufferText(lowerMemStr, "notifyicongenerated") != std::string::npos;
                    const bool nativeInjectorSource = detail::FindBufferText(lowerMemStr, "cs-injector") != std::string::npos ||
                                                      detail::FindBufferText(lowerMemStr, "nativeinjector.cs") != std::string::npos ||
                                                      detail::FindBufferText(lowerMemStr, "dll_source") != std::string::npos;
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
                    if (detail::FindBufferText(memStr, "com/whisper/rendercore/RenderCoreClient") != std::string::npos ||
                        detail::FindBufferText(memStr, "com/whisper/rendercore/gui/ModernVisualsGui") != std::string::npos ||
                        detail::FindBufferText(memStr, "com/whisper/bloom/gui/BloomModuleBridge") != std::string::npos ||
                        detail::FindBufferText(memStr, "com/bloom/lol/bloom") != std::string::npos ||
                        detail::FindBufferText(memStr, "com/bloom/lol/gui/BloomModuleBridge") != std::string::npos ||
                        detail::FindBufferText(memStr, "com/desirable/cc/desirable") != std::string::npos ||
                        detail::FindBufferText(memStr, "desirable-cc.mixins.json") != std::string::npos ||
                        detail::FindBufferText(memStr, "fabric.mod-rendercore.json") != std::string::npos) {
                        EmitDetection("Bloom Client In-Memory Injection (RenderCore / Desirable)", Severity::Detect,
                                      "Bloom client class metadata / mixin definitions detected in memory region at " + HexStr(base) +
                                      ". In-process RenderCore / Bloom cheat client active or lingering in JVM metaspace/heap.",
                                      base);
                        EmitDetection("Generic Cheat Injection", Severity::Detect,
                                      "Bloom cheat client class metadata present in memory: " + HexStr(base),
                                      base);
                    }

                    if (detail::FindBufferText(memStr, "unloadBloom") != std::string::npos ||
                        detail::FindBufferText(memStr, "requestSelfDestruct") != std::string::npos ||
                        detail::FindBufferText(memStr, "Unload Bloom") != std::string::npos ||
                        detail::FindBufferText(memStr, "com/desirable/cc/features/_5") != std::string::npos ||
                        detail::FindBufferText(memStr, "com/bloom/lol/features/_5") != std::string::npos ||
                        (detail::FindBufferText(memStr, "ModMenuIntegration") != std::string::npos && detail::FindBufferText(memStr, "-1481058891") != std::string::npos)) {
                        EmitDetection("Bloom Client Self-Destruct Residual Artifacts", Severity::Detect,
                                      "Bloom client self-destruct / unload artifacts detected in memory at " + HexStr(base) +
                                      " (residual unloadBloom / requestSelfDestruct / _5 handler). Confirms cheat was executed and subsequently self-destructed/unloaded to evade detection.",
                                      base);
                        EmitDetection("Generic Internal SelfDestruct [Type C]", Severity::Detect,
                                      "Self-destruct / unload sequence residual artifacts detected at " + HexStr(base),
                                      base);
                    }
                }

                // G. Rendering-library text is context, not evidence of injection or cheating.
                std::string memStr(reinterpret_cast<char*>(buf.data()), br);
                if (detail::FindBufferText(memStr, "Dear ImGui") != std::string::npos ||
                    detail::FindBufferText(memStr, "ImGui_ImplOpenGL3_") != std::string::npos ||
                    detail::FindBufferText(memStr, "ImGui_ImplWin32_WndProcHandler") != std::string::npos ||
                    detail::FindBufferText(memStr, "ImGui::CreateContext") != std::string::npos) {
                    RecordContextObservation(summary,
                        "Rendering-library text observed in game memory at " + HexStr(base) +
                        ". ImGui is a general-purpose UI library used by legitimate mods and tools. "
                        "Text presence does not establish an active renderer, overlay, hook, injection or cheating");
                }

                // H. Generic Clicker (JNativeHook)
                if (detail::FindBufferText(memStr, "org/jnativehook") != std::string::npos ||
                    detail::FindBufferText(memStr, "org.jnativehook") != std::string::npos ||
                    detail::FindBufferText(memStr, "com/github/kwhat/jnativehook") != std::string::npos ||
                    detail::FindBufferText(memStr, "GlobalScreen.registerNativeHook") != std::string::npos) {
                    EmitDetection("Generic Clicker (JNativeHook)", Severity::Detect,
                                  "JNativeHook global input hooking library detected in memory at " + HexStr(base), base);
                }

                // I. Generic JVM/JVMTI Injection
                if (detail::FindBufferText(memStr, "can_retransform_classes") != std::string::npos ||
                    detail::FindBufferText(memStr, "can_redefine_classes") != std::string::npos ||
                    detail::FindBufferText(memStr, "Agent_OnAttach") != std::string::npos ||
                    detail::FindBufferText(memStr, "sun.tools.attach") != std::string::npos ||
                    detail::FindBufferText(memStr, "defineHiddenClass") != std::string::npos ||
                    detail::FindBufferText(memStr, "JVM_LookupDefineClass") != std::string::npos ||
                    detail::FindBufferText(memStr, "JVM_DefineClass") != std::string::npos) {
                    RecordContextObservation(summary,"JVM/JVMTI API text observed in memory at "+HexStr(base)+
                        ". Capability names, agent entry-point text and class-definition API names do not establish an attached agent, executed hook or injection");
                }

                // J. Jnic Obfuscator Functions
                if (detail::FindBufferText(memStr, "jnic.obf") != std::string::npos ||
                    detail::FindBufferText(memStr, "jnic-obfuscator") != std::string::npos ||
                    detail::FindBufferText(memStr, "Java_jnic_") != std::string::npos ||
                    detail::FindBufferText(memStr, "_jnic") != std::string::npos ||
                    detail::FindBufferText(memStr, "Lorg/cliffc/high_scale_lib/") != std::string::npos) {
                    EmitDetection("Jnic Obfuscator Functions", Severity::Suspicious,
                                  "JNIC native method obfuscator markers detected at " + HexStr(base), base);
                }

                // K. Generic Cheat T (Invasive Minecraft Class Modifications)
                if ((detail::FindBufferText(memStr, "EntityPlayerSP") != std::string::npos || detail::FindBufferText(memStr, "NetHandlerPlayClient") != std::string::npos) &&
                    (detail::FindBufferText(memStr, "$isSprinting") != std::string::npos || detail::FindBufferText(memStr, "silentRotation") != std::string::npos ||
                     detail::FindBufferText(memStr, "hitboxScale") != std::string::npos || detail::FindBufferText(memStr, "reachDistance") != std::string::npos)) {
                    EmitDetection("Generic Cheat T", Severity::Detect,
                                  "Invasive modifications and synthetic cheat fields detected in player/network classes at " + HexStr(base), base);
                }

                // L. Generic Modifications (Class redefinition / synthetic cheat fields)
                if ((detail::FindBufferText(memStr, "EntityPlayerSP") != std::string::npos ||
                     detail::FindBufferText(memStr, "NetHandlerPlayClient") != std::string::npos) &&
                    (detail::FindBufferText(memStr, "$isSprinting") != std::string::npos ||
                     detail::FindBufferText(memStr, "silentRotation") != std::string::npos ||
                     detail::FindBufferText(memStr, "hitboxScale") != std::string::npos ||
                     detail::FindBufferText(memStr, "reachDistance") != std::string::npos ||
                     detail::FindBufferText(memStr, "vape/client") != std::string::npos ||
                     detail::FindBufferText(memStr, "drip/client") != std::string::npos)) {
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
                    i=detail::FindBufferCandidate({buf.data(),br},i,br - 8,{{-1,','},{-1,' '},{-1,'.'},{-1,'-'},{-1,'_'},{-1,'|'},{-1,0,',',0},{-1,0,' ',0},{-1,0,'.',0},{-1,0,'-',0}});
                    if(i==detail::NoBufferCandidate)break;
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
                    i=detail::FindBufferCandidate({buf.data(),br},i,br - 8,{{0xCA,0xFE,0xBA,0xBE}});
                    if(i==detail::NoBufferCandidate)break;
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
                                if (detail::FindBufferText(lowerClass, tok) != std::string::npos) {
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
                            bool isBenignPkg = (detail::FindBufferText(lowerClass, "net/fabricmc") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "net/minecraft") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "org/spongepowered") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "net/lenni0451") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "org/embeddedt") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "com/bawnorton") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "me/jellysquid") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "org/objectweb/asm") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "java/lang/classloader") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "jdk/internal") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "sun/reflect") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "caffeinemc") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "cpw/mods/fml") != std::string::npos ||
                                                detail::FindBufferText(lowerClass, "net/neoforged") != std::string::npos);

                            bool attachHappened = HasAttachArtifactForPid(pid);
                            bool hasHiddenClass = (detail::FindBufferText(lowerClass, "definehiddenclass") != std::string::npos);

                            if(hasHiddenClass&&attachHappened&&!isBenignPkg)
                                RecordContextObservation(summary,"Hidden-class API text and attach-related IPC names observed for PID "+std::to_string(pid)+
                                    " near "+HexStr(base+i)+". These independent observations do not establish a call, ordering or a shared payload");

                            bool isMapperRoutine = !isBenignPkg &&
                                ((detail::FindBufferText(lowerClass, "unsafe") != std::string::npos && (detail::FindBufferText(lowerClass, "defineanonymousclass") != std::string::npos || (hasHiddenClass && attachHappened))) ||
                                 (detail::FindBufferText(lowerClass, "jvm_defineclass") != std::string::npos) ||
                                 (detail::FindBufferText(lowerClass, "virtualmachine") != std::string::npos && (detail::FindBufferText(lowerClass, "loadagent") != std::string::npos || detail::FindBufferText(lowerClass, "attach") != std::string::npos)));

                            if(isMapperRoutine)
                                RecordContextObservation(summary,"In-Memory Java Bytecode Mapper API text at "+HexStr(base+i)+
                                    ". API text alone does not establish invocation, a defined class, an external writer or cheating");
                        }
                    }
                }

                // O. In-Memory JNI Injection (JNI_GetCreatedJavaVMs / AttachCurrentThread in unbacked executable memory)
                if (isExecutable) {
                    if (detail::FindBufferText(memStr, "JNI_GetCreatedJavaVMs") != std::string::npos ||
                        detail::FindBufferText(memStr, "AttachCurrentThread") != std::string::npos ||
                        detail::FindBufferText(memStr, "DetachCurrentThread") != std::string::npos ||
                        detail::FindBufferText(memStr, "JVM_DefineClass") != std::string::npos ||
                        detail::FindBufferText(memStr, "JVM_DefineClassWithSource") != std::string::npos ||
                        detail::FindBufferText(memStr, "JVM_DefineClassWithSourceCond") != std::string::npos ||
                        detail::FindBufferText(memStr, "JVM_FindClassFromCaller") != std::string::npos ||
                        detail::FindBufferText(memStr, "JVM_GetClassDeclaredMethods") != std::string::npos ||
                        detail::FindBufferText(memStr, "JVM_DoPrivileged") != std::string::npos ||
                        detail::FindBufferText(memStr, "sun/misc/Unsafe") != std::string::npos ||
                        detail::FindBufferText(memStr, "defineAnonymousClass") != std::string::npos ||
                        detail::FindBufferText(memStr, "defineHiddenClass") != std::string::npos ||
                        detail::FindBufferText(memStr, "VirtualMachine.attach") != std::string::npos ||
                        detail::FindBufferText(memStr, "RedefineClasses") != std::string::npos ||
                        detail::FindBufferText(memStr, "RetransformClasses") != std::string::npos ||
                        detail::FindBufferText(memStr, "RegisterNatives") != std::string::npos) {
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
                    size_t pfxPos = detail::FindBufferText(memStr, pfx);
                    if (pfxPos != std::string::npos) {
                        std::string snippet = memStr.substr(pfxPos, std::min<size_t>(memStr.size() - pfxPos, 256));
                        std::string snippetLower = ToLowerStr(snippet);
                        for (const auto* tok : kStagerPayloadTokens) {
                            if (detail::FindBufferText(snippetLower, tok) != std::string::npos) {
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
                const bool hasWazovski = detail::FindBufferText(memStrLower, "wazovski") != std::string::npos ||
                                         detail::FindBufferText(memStrLower, "bypass ez") != std::string::npos;
                const bool hasElypvp = detail::FindBufferText(memStrLower, "elypvp") != std::string::npos ||
                                       detail::FindBufferText(memStrLower, "elypvpinjector") != std::string::npos;
                const bool hasFixedPort = detail::FindBufferText(memStrLower, "127.0.0.1:27311") != std::string::npos ||
                                          detail::FindBufferText(memStrLower, "localhost:27311") != std::string::npos;
                const bool hasGeneratedArtifact = detail::FindBufferText(memStrLower, "notifyicongenerated") != std::string::npos ||
                                                  detail::FindBufferText(memStrLower, "gen_jar_h.exe") != std::string::npos ||
                                                  detail::FindBufferText(memStrLower, "make_dll_png.exe") != std::string::npos;
                const bool hasProxyMarker = detail::FindBufferText(memStrLower, "client.proxy") != std::string::npos ||
                                             detail::FindBufferText(memStrLower, "/upload") != std::string::npos;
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
                    while ((pos = detail::FindBufferText(memStr, pfx, pos)) != std::string::npos) {
                        std::string urlPfx = memStr.substr(pos, std::min<size_t>(20, memStr.size() - pos));
                        if (detail::FindBufferText(urlPfx, "127.0.0.1") == std::string::npos && detail::FindBufferText(urlPfx, "localhost") == std::string::npos) {
                            size_t endUrl = pos;
                            while (endUrl < memStr.size() && static_cast<unsigned char>(memStr[endUrl]) > 0x20 && static_cast<unsigned char>(memStr[endUrl]) < 0x7F) {
                                char ch = memStr[endUrl];
                                if (ch == '"' || ch == '\'' || ch == '<' || ch == '>' || ch == '|' || ch == '`' || ch == '\\' || ch == '^') break;
                                endUrl++;
                            }
                            if (endUrl == pos) { pos += 7; continue; }
                            std::string snippet = memStr.substr(pos, endUrl - pos);
                            std::string snippetLower = ToLowerStr(snippet);

                            bool isBenignDomain = (detail::FindBufferText(snippetLower, "mojang.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "minecraft.net") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "fabricmc.net") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "microsoft.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "oracle.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "apache.org") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "w3.org") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "schema.org") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "feathercdn.net") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "featherclient.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "lunarclient.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "badlion.net") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "curseforge.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "modrinth.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "github.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "githubusercontent.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "discord.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "discordapp.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "cloudflare.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "cloudfront.net") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "crafatar.com") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "minotar.net") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "optifine.net") != std::string::npos ||
                                                   detail::FindBufferText(snippetLower, "hypixel.net") != std::string::npos);

                            if (!isBenignDomain) {
                                for (const auto* tok : kRemoteStagerTokens) {
                                    if (detail::FindBufferText(snippetLower, tok) != std::string::npos) {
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
                    if ((detail::FindBufferText(memStr, "127.0.0.1") != std::string::npos || detail::FindBufferText(memStr, "localhost") != std::string::npos) &&
                        (detail::FindBufferText(memStr, "connect") != std::string::npos || detail::FindBufferText(memStr, "WSAConnect") != std::string::npos ||
                         detail::FindBufferText(memStr, "WinHttpConnect") != std::string::npos || detail::FindBufferText(memStr, "InternetConnect") != std::string::npos ||
                         detail::FindBufferText(memStr, "socket") != std::string::npos || detail::FindBufferText(memStr, "WSASocket") != std::string::npos) &&
                        (detail::FindBufferText(memStr, "VirtualAlloc") != std::string::npos || detail::FindBufferText(memStr, "VirtualProtect") != std::string::npos ||
                         detail::FindBufferText(memStr, "LoadLibrary") != std::string::npos || detail::FindBufferText(memStr, "ReflectiveLoader") != std::string::npos ||
                         detail::FindBufferText(memStr, "payload") != std::string::npos || detail::FindBufferText(memStr, "dll") != std::string::npos ||
                         detail::FindBufferText(memStr, "png") != std::string::npos)) {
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
    OwnedAdvancedPhase(2);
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

                        // Names, ports and installation paths do not establish injection. The exact socket observation above remains context.
                        break;
                    }
                }
            } else summary.notes.push_back("Loopback connection context unavailable; TCP snapshot could not be read.");
        }
    }

    // IPC names are context; they do not attest agent loading or payload identity.
    if(!cancel.load()){
        HasAttachArtifactForPid(pid);
        RecordAttachArtifactContext(summary,pid,GetAttachHistoryForPid(pid));
    }

}

} // namespace scanner
