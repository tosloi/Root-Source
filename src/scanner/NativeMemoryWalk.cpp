#ifndef NOMINMAX
#define NOMINMAX
#endif
#include "scanner/NativeMemoryWalk.hpp"
#include "scanner/NativeBufferOps.hpp"
#include <algorithm>
#include <vector>
namespace scanner::detail {
__declspec(noinline) void WalkZeroPrefixedChunks(HANDLE process,uintptr_t base,size_t extent,size_t chunkBytes,size_t requiredBytes,size_t zeroWords,
 size_t& budget,size_t& unreadable,const size_t& stopCounter,size_t stopAt,std::chrono::steady_clock::time_point deadline,
 const std::atomic<bool>& cancel,const BufferVisitor& visit) {
 constexpr size_t word=sizeof(uint64_t);
 if(!chunkBytes||chunkBytes%word||requiredBytes<word||requiredBytes%word||requiredBytes>extent||
    chunkBytes>SIZE_MAX-(requiredBytes-word)||extent>UINTPTR_MAX-base)return;
 for(size_t pos=0;pos<=extent-requiredBytes;){
  if(cancel.load()||std::chrono::steady_clock::now()>deadline||budget<chunkBytes||stopCounter>=stopAt)break;
  const size_t size=std::min(chunkBytes+requiredBytes-word,extent-pos);std::vector<unsigned char> data(size);budget-=chunkBytes;
  SIZE_T got{};
  if(!ReadProcessMemory(process,reinterpret_cast<const void*>(base+pos),data.data(),size,&got)||got!=size)++unreadable;
  else for(size_t n=0;n<chunkBytes&&n<=size-requiredBytes;){
   n=FindZeroU64Prefix(data,n,std::min(chunkBytes,size-requiredBytes+1),zeroWords);if(n==NoBufferCandidate)break;
   const size_t step=visit(data,n,base+pos+n);
   if(step<word||step%word||step>size-n)break;
   n+=step;
  }
  if(chunkBytes>extent-pos)break;pos+=chunkBytes;
 }
}
}
