#include "scanner/NativeThreadEntries.hpp"
#include "jvm_cache_fixture.hpp"
#include "owned_java_job.hpp"
#include "scanner/ThreadSnapshot.hpp"
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <chrono>
int main(int argc,char** argv){try{
    using namespace scanner;unsigned count=0;auto expect=[&](bool ok,const char* label){++count;if(!ok)throw std::runtime_error(label);};
    if(argc!=3)throw std::runtime_error("Requires owned Java executable and laboratory fixture directory");
    auto wide=[](const char* text){int n=MultiByteToWideChar(CP_UTF8,0,text,-1,nullptr,0);std::wstring out(n,0);MultiByteToWideChar(CP_UTF8,0,text,-1,out.data(),n);out.resize(n-1);return out;};
    auto java=wide(argv[1]);auto directory=wide(argv[2]);std::wstring command=L"\""+java+L"\" -Xint -cp \""+directory+L"\" RootCacheFixture";
    wchar_t windows[32768]{};GetWindowsDirectoryW(windows,32768);std::wstring environment=L"SystemRoot="+std::wstring(windows);environment+=L'\0';environment+=L'\0';
    STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION child{};
    expect(CreateProcessW(java.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,environment.data(),nullptr,&startup,&child)!=FALSE,"owned JVM launch");
    struct Owned{PROCESS_INFORMATION p;~Owned(){TerminateProcess(p.hProcess,0);WaitForSingleObject(p.hProcess,3000);CloseHandle(p.hThread);CloseHandle(p.hProcess);}}owned{child};
    owned_java::KillOnCloseJob childJob;expect(childJob.Attach(child.hProcess),"owned JVM is terminated if the test exits or is interrupted");
    std::atomic<bool> cancel=false;JvmCodeCacheBounds cache;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(4);
    do{cache=ReadJvmCodeCacheBounds(child.hProcess,cancel);if(cache.valid)break;Sleep(20);}while(std::chrono::steady_clock::now()<deadline&&WaitForSingleObject(child.hProcess,0)==WAIT_TIMEOUT);
    expect(cache.valid,"owned JVM metadata verified");
    auto born=[](HANDLE thread){FILETIME c{},e{},k{},u{};return GetThreadTimes(thread,&c,&e,&k,&u)?(uint64_t(c.dwHighDateTime)<<32)|c.dwLowDateTime:uint64_t{};};
    CONTEXT normal{};normal.ContextFlags=CONTEXT_CONTROL;
    expect(CaptureThreadSnapshot(child.hThread,child.dwProcessId,normal)==ContextCapture::Success,"existing owned JVM thread context captured and resumed");
    ScanSummary baseline;
    expect(RecordNativeInstruction(child.hProcess,child.hThread,born(child.hThread),normal.Rip,cache,baseline)!=NativeInstructionResult::Recorded,"ordinary JVM instruction sample excluded");
    expect(cache.layout.valid,"owned JVM segment-map schema recovered");
    uintptr_t tracked{},unused{};
    do{tracked=cache_fixture::FindSegment(child.hProcess,cache,JvmCacheSegmentState::TrackedSegment);
       unused=cache_fixture::FindSegment(child.hProcess,cache,JvmCacheSegmentState::UnusedSegment);
       if(tracked&&unused)break;Sleep(10);
    }while(std::chrono::steady_clock::now()<deadline&&WaitForSingleObject(child.hProcess,0)==WAIT_TIMEOUT);
    expect(tracked&&unused,"tracked and unused committed segments found in owned JVM");
    expect(RecordNativeInstruction(child.hProcess,child.hThread,born(child.hThread),tracked,cache,baseline)==NativeInstructionResult::Ignored,"tracked cache segment stays excluded");
    auto wrongLayout=cache;wrongLayout.layout.valid=false;
    expect(ReadJvmCacheSegment(child.hProcess,tracked,wrongLayout)==JvmCacheSegmentState::Unavailable,"missing segment schema is unavailable");
    wrongLayout=cache;wrongLayout.layout.heapMemory=SIZE_MAX;
    expect(ReadJvmCacheSegment(child.hProcess,tracked,wrongLayout)==JvmCacheSegmentState::Unavailable,"wrapped heap offset rejected");
    wrongLayout=cache;++wrongLayout.processBirth;
    expect(ReadJvmCacheSegment(child.hProcess,tracked,wrongLayout)==JvmCacheSegmentState::Unavailable,"segment observation cannot use recycled process identity");
    auto invalid=cache;invalid.valid=false;
    expect(RecordNativeInstruction(child.hProcess,child.hThread,born(child.hThread),1,invalid,baseline)==NativeInstructionResult::Unavailable,"missing metadata is unavailable");
    // The only executed fixture is a four-byte PAUSE/loop inside this disposable
    // owned JVM. No APIs, payload data, external process or network are involved.
    auto page=VirtualAllocEx(child.hProcess,nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);expect(page!=nullptr,"owned laboratory page");
    const unsigned char harmlessLoop[]{0xf3,0x90,0xeb,0xfc};SIZE_T written{};
    expect(WriteProcessMemory(child.hProcess,page,harmlessLoop,sizeof(harmlessLoop),&written)&&written==sizeof(harmlessLoop),"harmless loop bytes written to owned page");
    DWORD old{};expect(VirtualProtectEx(child.hProcess,page,4096,PAGE_EXECUTE_READ,&old)!=FALSE,"owned page made executable");
    expect(FlushInstructionCache(child.hProcess,page,sizeof(harmlessLoop))!=FALSE,"instruction cache synchronized");
    DWORD tid{};HANDLE thread=CreateRemoteThread(child.hProcess,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(page),nullptr,0,&tid);expect(thread!=nullptr,"owned harmless loop started");
    struct Thread{HANDLE h;~Thread(){CloseHandle(h);}}threadOwner{thread};
    CONTEXT sampled{};sampled.ContextFlags=CONTEXT_CONTROL;bool observed=false;
    for(int i=0;i<20;++i){Sleep(5);if(CaptureThreadSnapshot(thread,child.dwProcessId,sampled)==ContextCapture::Success&&sampled.Rip>=reinterpret_cast<uintptr_t>(page)&&sampled.Rip<reinterpret_cast<uintptr_t>(page)+sizeof(harmlessLoop)){observed=true;break;}}
    expect(observed,"actual sampled instruction lies inside harmless private loop");
    ScanSummary result;const auto creation=born(thread);
    expect(RecordNativeInstruction(child.hProcess,thread,creation,sampled.Rip,cache,result)==NativeInstructionResult::Recorded&&result.detections.size()==1,"captured headerless instruction reaches review finding");
    expect(RecordNativeInstruction(child.hProcess,thread,creation+1,sampled.Rip,cache,result)==NativeInstructionResult::Unavailable,"recycled thread identity excluded");
    expect(result.detections[0].severity==Severity::Suspicious,"sample is review evidence, not a cheat verdict");
    // A second harmless loop runs only in the disposable JVM's own currently
    // unused committed cache tail. The segment map itself is never modified.
    expect(ReadJvmCacheSegment(child.hProcess,unused,cache)==JvmCacheSegmentState::UnusedSegment,"owned unused cache tail remains available");
    DWORD cacheProtection{};
    expect(VirtualProtectEx(child.hProcess,reinterpret_cast<void*>(unused),sizeof(harmlessLoop),PAGE_EXECUTE_READWRITE,&cacheProtection)!=FALSE,"owned cache tail temporarily writable");
    const bool wroteCache=WriteProcessMemory(child.hProcess,reinterpret_cast<void*>(unused),harmlessLoop,sizeof(harmlessLoop),&written)&&written==sizeof(harmlessLoop);
    DWORD discarded{};const bool restored=VirtualProtectEx(child.hProcess,reinterpret_cast<void*>(unused),sizeof(harmlessLoop),cacheProtection,&discarded)!=FALSE;
    expect(wroteCache&&restored,"owned harmless cache-tail bytes written and protection restored");
    expect(FlushInstructionCache(child.hProcess,reinterpret_cast<void*>(unused),sizeof(harmlessLoop))!=FALSE,"owned cache-tail instruction cache synchronized");
    HANDLE cacheThread=CreateRemoteThread(child.hProcess,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(unused),nullptr,0,&tid);
    expect(cacheThread!=nullptr,"owned harmless cache-tail loop started");Thread cacheThreadOwner{cacheThread};
    bool cacheObserved=false;CONTEXT cacheSample{};cacheSample.ContextFlags=CONTEXT_CONTROL;
    for(int i=0;i<20;++i){Sleep(5);if(CaptureThreadSnapshot(cacheThread,child.dwProcessId,cacheSample)==ContextCapture::Success&&
        cacheSample.Rip>=unused&&cacheSample.Rip<unused+sizeof(harmlessLoop)){cacheObserved=true;break;}}
    expect(cacheObserved,"actual sampled instruction lies inside owned cache-tail loop");
    ScanSummary cacheResult;
    expect(RecordNativeInstruction(child.hProcess,cacheThread,born(cacheThread),cacheSample.Rip,cache,cacheResult)==NativeInstructionResult::Recorded&&
        cacheResult.detections.size()==1&&cacheResult.detections[0].message=="Sampled Java instruction in declared unused code-cache segment (review)",
        "actual instruction in never-allocated cache segment reaches review");
    std::cout<<"PASS "<<count<<" owned-JVM instruction capture, benign baseline, private-loop positive and lifetime checks; disposable child terminated on exit\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
