#pragma once
#include <Windows.h>
#include <atomic>
#include <chrono>
#include <functional>
#include <span>
#include <cstdint>
namespace scanner::detail {
// Read-only caller-supplied ranges, chunking, prefix and work limits. No verdicts.
using BufferVisitor=std::function<size_t(std::span<const unsigned char>,size_t,uintptr_t)>;
void WalkZeroPrefixedChunks(HANDLE process,uintptr_t base,size_t extent,size_t chunkBytes,size_t requiredBytes,size_t zeroWords,
 size_t& budget,size_t& unreadable,const size_t& stopCounter,size_t stopAt,std::chrono::steady_clock::time_point deadline,
 const std::atomic<bool>& cancel,const BufferVisitor& visit);
}
