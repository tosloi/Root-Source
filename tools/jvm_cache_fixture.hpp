#pragma once
#include "scanner/NativeThreadEntries.hpp"
#include <algorithm>
#include <array>
#include <chrono>
namespace cache_fixture {
// Read-only discovery inside a disposable JVM owned by the calling test.
inline uintptr_t FindSegment(HANDLE process,const scanner::JvmCodeCacheBounds& cache,scanner::JvmCacheSegmentState wanted){
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(1);
    auto address=cache.low;size_t regions{};
    while(address<cache.high&&regions++<512&&std::chrono::steady_clock::now()<deadline){
        MEMORY_BASIC_INFORMATION page{};
        if(VirtualQueryEx(process,reinterpret_cast<void*>(address),&page,sizeof(page))!=sizeof(page))break;
        const auto base=reinterpret_cast<uintptr_t>(page.BaseAddress);
        if(!page.RegionSize||page.RegionSize>UINTPTR_MAX-base)break;
        const auto end=base+page.RegionSize;
        if(page.State==MEM_COMMIT&&!(page.Protect&(PAGE_GUARD|PAGE_NOACCESS))&&
           page.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY)){
            const auto first=(std::max)(base,cache.low),limit=(std::min)(end,cache.high);
            if(limit-first<16){address=end;continue;}
            const auto last=limit-16;
            // Prefer the far end for unused space, reducing startup allocation races.
            const std::array<uintptr_t,2> candidates=wanted==scanner::JvmCacheSegmentState::UnusedSegment?
                std::array<uintptr_t,2>{last,first}:std::array<uintptr_t,2>{first,last};
            for(const auto candidate:candidates)if(scanner::ReadJvmCacheSegment(process,candidate,cache)==wanted)return candidate;
        }
        if(end<=address)break;address=end;
    }
    return 0;
}
}
