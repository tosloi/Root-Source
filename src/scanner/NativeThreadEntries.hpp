#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
struct JvmCodeHeapLayout {
    uintptr_t heapsSlot{};
    size_t arrayLength{},arrayCapacity{},arrayData{},heapMemory{},heapMap{},heapLog2{},spaceLow{},spaceHigh{};
    bool valid{};
};
struct JvmCodeCacheBounds {uintptr_t low{},high{},lowSlot{},highSlot{};uint32_t pid{};uint64_t processBirth{};bool valid{};std::string reason;JvmCodeHeapLayout layout;};
JvmCodeCacheBounds ReadJvmCodeCacheBounds(HANDLE process,const std::atomic<bool>& cancel);
void ReviewNativeThreadEntries(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel);
bool OutsideDeclaredCodeCache(uintptr_t address,const JvmCodeCacheBounds& cache);
enum class JvmCacheSegmentState { Outside, TrackedSegment, UnusedSegment, Unavailable };
JvmCacheSegmentState ReadJvmCacheSegment(HANDLE process,uintptr_t address,const JvmCodeCacheBounds& cache,std::string* reason=nullptr);
enum class NativeInstructionResult {Ignored,Recorded,Unavailable};
NativeInstructionResult RecordNativeInstruction(HANDLE process,HANDLE thread,uint64_t capturedThreadBirth,
    uintptr_t instruction,const JvmCodeCacheBounds& cache,ScanSummary& summary);
}
