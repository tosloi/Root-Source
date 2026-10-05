#include "scanner/JournalChecks.hpp"
#include "scanner/AdvancedDetections.hpp"
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <thread>

int main() {
    // A zero-filled, never-executed allocation models a normal JVM code cache.
    // The old walker repeatedly revisited its executable first page forever.
    void* allocation = VirtualAlloc(nullptr, 64 * 1024 * 1024, MEM_RESERVE, PAGE_NOACCESS);
    if (!allocation || !VirtualAlloc(allocation, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE)) {
        if (allocation) VirtualFree(allocation, 0, MEM_RELEASE);
        std::cerr << "FAIL: fixture allocation failed\n";
        return 1;
    }
    if (!scanner::IsJvmCodeCacheRegion(GetCurrentProcess(), allocation)) {
        VirtualFree(allocation, 0, MEM_RELEASE);
        std::cerr << "FAIL: fixture does not exercise the code-cache skip\n";
        return 1;
    }

    // Inert PE metadata in a separate committed region of a cache-like
    // reservation must still be examined. No fixture bytes are executed.
    auto embeddedImage = static_cast<unsigned char*>(allocation) + 128 * 1024;
    if (!VirtualAlloc(embeddedImage, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE)) return 1;
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(embeddedImage);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 128;
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS*>(embeddedImage + 128);
    nt->Signature = IMAGE_NT_SIGNATURE;
    DWORD previousProtection = 0;
    if (!VirtualProtect(allocation, 4096, PAGE_NOACCESS, &previousProtection)) return 1;
    if (scanner::IsJvmCodeCacheRegion(GetCurrentProcess(), allocation)) {
        std::cerr << "FAIL: unreadable allocation accepted as JVM code cache\n";
        return 1;
    }
    if (!VirtualProtect(allocation, 4096, previousProtection, &previousProtection)) return 1;

    std::atomic<bool> cancel{false};
    void* ordinaryClass = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!ordinaryClass) return 1;
    std::string bytes("\xCA\xFE\xBA\xBE\0\0\0\x41\0\x04", 10);
    for (const std::string value : {"dev/architectury/event/EventHandler", "java/lang/Object", "run"}) {
        bytes.push_back(1);
        bytes.push_back(static_cast<char>(value.size() >> 8));
        bytes.push_back(static_cast<char>(value.size()));
        bytes += value;
    }
    memcpy(ordinaryClass, bytes.data(), bytes.size());
    // Reproduce the reported 4 KB RWX page with seven ordinary prologues.
    // These bytes are never executed and contain no PE metadata.
    auto nativeStubs = static_cast<unsigned char*>(VirtualAlloc(nullptr, 4096,
        MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    if (!nativeStubs) return 1;
    for (size_t i=0;i<7;++i) {
        const unsigned char prologue[]={0x48,0x83,0xEC,0x28};
        memcpy(nativeStubs+i*32,prologue,sizeof(prologue));
    }
    bool done = false;
    std::mutex mutex;
    std::condition_variable cv;
    std::thread watchdog([&] {
        std::unique_lock lock(mutex);
        if (!cv.wait_for(lock, std::chrono::seconds(5), [&] { return done; }))
            cancel.store(true);
    });
    scanner::ScanSummary summary;
    const auto start = std::chrono::steady_clock::now();
    scanner::CheckMemoryInjections(GetCurrentProcess(), GetCurrentProcessId(), {}, summary, cancel);
    {
        std::lock_guard lock(mutex);
        done = true;
    }
    cv.notify_one();
    watchdog.join();
    VirtualFree(allocation, 0, MEM_RELEASE);
    VirtualFree(ordinaryClass, 0, MEM_RELEASE);
    VirtualFree(nativeStubs, 0, MEM_RELEASE);
    bool foundEmbeddedImage = false;
    for (const auto& detection : summary.detections) {
        if (detection.address == reinterpret_cast<uintptr_t>(embeddedImage) &&
            detection.message.find("Unbacked executable PE") != std::string::npos)
            foundEmbeddedImage = true;
        if (detection.address == reinterpret_cast<uintptr_t>(ordinaryClass)) {
            std::cerr << "FAIL: normal Java class bytes reported as injection\n";
            return 1;
        }
        if (detection.address == reinterpret_cast<uintptr_t>(nativeStubs) ||
            detection.baseAddress == reinterpret_cast<uintptr_t>(nativeStubs)) {
            std::cerr << "FAIL: ordinary native stubs reported as an injected DLL\n";
            return 1;
        }
    }
    if (!foundEmbeddedImage) {
        std::cerr << "FAIL: cache-like reservation suppressed executable PE evidence\n";
        return 1;
    }
    bool recordedContext=false;
    for (const auto& note:summary.notes)
        if(note.find("7 common x64 function-entry")!=std::string::npos)recordedContext=true;
    if(!recordedContext){std::cerr<<"FAIL: native-stub fixture was not examined\n";return 1;}
    if (cancel.load()) {
        std::cerr << "FAIL: memory walk required watchdog cancellation after 5 seconds\n";
        return 1;
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    std::cout << "PASS: cache-like PE evidence retained, unreadable cache rejected, benign stubs preserved; walk completed in " << elapsed << " ms\n";
}
