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
    for (const auto& detection : summary.detections) {
        if (detection.address == reinterpret_cast<uintptr_t>(ordinaryClass)) {
            std::cerr << "FAIL: normal Java class bytes reported as injection\n";
            return 1;
        }
    }
    if (cancel.load()) {
        std::cerr << "FAIL: memory walk required watchdog cancellation after 5 seconds\n";
        return 1;
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    std::cout << "PASS: code-cache region skipped and memory walk completed in " << elapsed << " ms\n";
}
