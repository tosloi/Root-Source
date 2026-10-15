#include "scanner/NativeThreadEntries.hpp"
#include <array>
#include <cstddef>
#include <cstring>
#include <iostream>
#include <stdexcept>
int main(){try{
    using namespace scanner;size_t count{};
    auto expect=[&](bool value,const char* label){++count;if(!value)throw std::runtime_error(label);};
    struct Memory {void* code{};unsigned char* map{};~Memory(){if(code)VirtualFree(code,0,MEM_RELEASE);if(map)VirtualFree(map,0,MEM_RELEASE);}} memory;
    memory.code=VirtualAlloc(nullptr,65536,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    memory.map=static_cast<unsigned char*>(VirtualAlloc(nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE));
    expect(memory.code&&memory.map,"owned inert metadata reservations");
    struct Space{uintptr_t low{},high{};};struct Heap{Space memory,map;int32_t log2{};} heap;
    struct Array{int32_t length{},capacity{};uintptr_t data{};} array;
    std::array<uintptr_t,2> pointers{};uintptr_t arrayAddress{},low{},high{};JvmCodeCacheBounds cache;
    FILETIME created{},ended{},kernel{},user{};expect(GetProcessTimes(GetCurrentProcess(),&created,&ended,&kernel,&user)!=FALSE,"owned process creation identity");
    const auto birth=(uint64_t(created.dwHighDateTime)<<32)|created.dwLowDateTime;
    auto reset=[&]{
        low=reinterpret_cast<uintptr_t>(memory.code);high=low+65536;
        heap={{low,high},{reinterpret_cast<uintptr_t>(memory.map),reinterpret_cast<uintptr_t>(memory.map)+4096},6};
        pointers={reinterpret_cast<uintptr_t>(&heap),reinterpret_cast<uintptr_t>(&heap)};
        array={1,1,reinterpret_cast<uintptr_t>(pointers.data())};arrayAddress=reinterpret_cast<uintptr_t>(&array);
        std::memset(memory.map,255,4096);cache={};cache.low=low;cache.high=high;cache.lowSlot=reinterpret_cast<uintptr_t>(&low);cache.highSlot=reinterpret_cast<uintptr_t>(&high);
        cache.pid=GetCurrentProcessId();cache.processBirth=birth;cache.valid=true;
        cache.layout={reinterpret_cast<uintptr_t>(&arrayAddress),offsetof(Array,length),offsetof(Array,capacity),offsetof(Array,data),
            offsetof(Heap,memory),offsetof(Heap,map),offsetof(Heap,log2),offsetof(Space,low),offsetof(Space,high),true};
    };
    auto state=[&]{return ReadJvmCacheSegment(GetCurrentProcess(),cache.low+512,cache);};
    auto reject=[&](auto mutate,const char* label){reset();mutate();expect(state()==JvmCacheSegmentState::Unavailable,label);};
    reset();expect(state()==JvmCacheSegmentState::UnusedSegment,"stable never-allocated sentinel");
    memory.map[8]=0;expect(state()==JvmCacheSegmentState::TrackedSegment,"block-start map byte is tracked, not attested live code");
    memory.map[8]=254;expect(state()==JvmCacheSegmentState::TrackedSegment,"non-sentinel backlink remains tracked");
    expect(ReadJvmCacheSegment(GetCurrentProcess(),cache.high,cache)==JvmCacheSegmentState::Outside,"cache end is exclusive");
    reject([&]{cache.valid=false;},"invalid cache identity");
    reject([&]{++cache.pid;},"wrong selected process");
    reject([&]{++cache.processBirth;},"recycled process identity");
    reject([&]{cache.layout.valid=false;},"missing schema");
    reject([&]{++low;},"changed declared bounds");
    reject([&]{arrayAddress=0;},"missing heap array");
    reject([&]{array.length=0;},"empty heap array");
    reject([&]{array.length=9;array.capacity=9;},"heap count bound");
    reject([&]{array.capacity=0;},"capacity smaller than length");
    reject([&]{array.capacity=17;},"capacity plausibility bound");
    reject([&]{++array.data;},"misaligned pointer inventory");
    reject([&]{array.data=0;},"missing pointer inventory");
    reject([&]{array.length=2;array.capacity=2;},"overlapping heap descriptions");
    reject([&]{heap.memory.low=cache.low-1;},"heap extends before reservation");
    reject([&]{heap.memory.high=cache.high+1;},"heap extends past reservation");
    reject([&]{heap.memory.high=heap.memory.low-1;},"reversed committed extent");
    reject([&]{heap.memory.high=heap.memory.low;},"address outside committed heaps");
    reject([&]{heap.map.low=0;},"missing map");
    reject([&]{heap.map.high=heap.map.low-1;},"reversed map extent");
    reject([&]{heap.map.high=heap.map.low+512ULL*1024*1024+1;},"oversized map");
    reject([&]{heap.map.high=heap.map.low+1;},"map cannot cover code segments");
    reject([&]{heap.log2=2;},"tiny segment shift rejected");
    reject([&]{heap.log2=21;},"oversized segment shift rejected");
    reject([&]{cache.layout.heapMemory=SIZE_MAX;},"wrapped heap offset");
    reject([&]{cache.layout.spaceHigh=SIZE_MAX;},"wrapped space offset");
    reject([&]{cache.layout.arrayLength=SIZE_MAX;},"wrapped array offset");
    reset();DWORD oldProtection{};
    expect(VirtualProtect(memory.map,4096,PAGE_READWRITE|PAGE_GUARD,&oldProtection)!=FALSE,"owned guard fixture");
    expect(state()==JvmCacheSegmentState::Unavailable,"guarded map is unavailable without reading");
    MEMORY_BASIC_INFORMATION page{};VirtualQuery(memory.map,&page,sizeof(page));expect((page.Protect&PAGE_GUARD)!=0,"inspection does not consume guard protection");
    DWORD unused{};VirtualProtect(memory.map,4096,oldProtection,&unused);
    std::cout<<"PASS "<<count<<" owned inert segment-map, identity, range, overflow and guard checks; no code executed\n";
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
