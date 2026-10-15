#include "scanner/NativeThreadEntries.hpp"
#include "jvm_cache_fixture.hpp"
#include "owned_java_job.hpp"
#include <iostream>
#include <stdexcept>
#include <filesystem>
#include <chrono>
int main(int argc,char** argv){try{
    using namespace scanner;unsigned count=0;auto expect=[&](bool ok,const char* label){++count;if(!ok)throw std::runtime_error(label);};
    JvmCodeCacheBounds range;range.valid=true;range.low=0x10000;range.high=0x20000;
    expect(!OutsideDeclaredCodeCache(0x10000,range)&&!OutsideDeclaredCodeCache(0x1ffff,range),"declared cache excluded");
    expect(OutsideDeclaredCodeCache(0x20000,range)&&OutsideDeclaredCodeCache(0x9000,range),"range boundaries");range.valid=false;expect(!OutsideDeclaredCodeCache(0x30000,range),"unverified cache disables rule");
    std::atomic<bool> stop=true;ScanSummary cancelled;ReviewNativeThreadEntries(GetCurrentProcess(),cancelled,stop);expect(cancelled.notes.empty(),"early cancellation");stop=false;
    auto unsupported=ReadJvmCodeCacheBounds(GetCurrentProcess(),stop);expect(!unsupported.valid,"non-JVM fixture explicitly unavailable");
    if(argc!=3){std::cout<<"PASS "<<count<<" native thread policy checks; Java integration SKIPPED (requires JAVA_EXE FIXTURE_DIRECTORY)\n";return 0;}
    auto wide=[](const std::string& text){int n=MultiByteToWideChar(CP_UTF8,0,text.data(),int(text.size()),nullptr,0);std::wstring out(n,0);MultiByteToWideChar(CP_UTF8,0,text.data(),int(text.size()),out.data(),n);return out;};
    std::wstring java=wide(argv[1]),directory=wide(argv[2]),command=L"\""+java+L"\" -cp \""+directory+L"\" RootCacheFixture";
    wchar_t windows[32768]{};GetWindowsDirectoryW(windows,32768);std::wstring environment=L"SystemRoot="+std::wstring(windows);environment+=L'\0';environment+=L'\0';
    STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION child{};
    expect(CreateProcessW(java.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,environment.data(),nullptr,&startup,&child)!=FALSE,"owned JVM launch");
    struct Owned{PROCESS_INFORMATION p;~Owned(){if(p.hProcess){TerminateProcess(p.hProcess,0);WaitForSingleObject(p.hProcess,3000);CloseHandle(p.hThread);CloseHandle(p.hProcess);}}}owned{child};
    owned_java::KillOnCloseJob childJob;expect(childJob.Attach(child.hProcess),"owned JVM has kill-on-close cleanup");
    JvmCodeCacheBounds cache;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(4);
    do{cache=ReadJvmCodeCacheBounds(child.hProcess,stop);if(cache.valid)break;if(WaitForSingleObject(child.hProcess,0)!=WAIT_TIMEOUT)break;Sleep(20);}while(std::chrono::steady_clock::now()<deadline);
    if(!cache.valid)throw std::runtime_error("Owned Java CodeCache unavailable: "+cache.reason);
    expect(cache.low<cache.high,"actual HotSpot code-cache reservation recovered");
    expect(cache.layout.valid,"actual HotSpot segment schema recovered");
    uintptr_t tracked{},unused{};
    do{tracked=cache_fixture::FindSegment(child.hProcess,cache,JvmCacheSegmentState::TrackedSegment);
       unused=cache_fixture::FindSegment(child.hProcess,cache,JvmCacheSegmentState::UnusedSegment);
       if(tracked&&unused)break;Sleep(10);
    }while(std::chrono::steady_clock::now()<deadline&&WaitForSingleObject(child.hProcess,0)==WAIT_TIMEOUT);
    expect(tracked&&unused,"tracked and never-allocated committed segments found");
    ScanSummary baseline;ReviewNativeThreadEntries(child.hProcess,baseline,stop);expect(baseline.detections.empty(),"normal JVM native-thread baseline");
    // Negative entry fixtures remain suspended: no instruction is executed.
    void* data=VirtualAllocEx(child.hProcess,nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
    expect(data!=nullptr,"non-executable private entry reservation");
    DWORD dataId{},cacheId{};
    HANDLE dataThread=CreateRemoteThread(child.hProcess,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(data),nullptr,CREATE_SUSPENDED,&dataId);
    HANDLE cacheThread=CreateRemoteThread(child.hProcess,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(tracked),nullptr,CREATE_SUSPENDED,&cacheId);
    expect(dataThread&&cacheThread,"owned suspended negative entries");
    ScanSummary negatives;ReviewNativeThreadEntries(child.hProcess,negatives,stop);
    CloseHandle(dataThread);CloseHandle(cacheThread);
    expect(negatives.detections.empty(),"non-executable private and tracked-cache entries excluded");
    DWORD unusedId{};
    HANDLE unusedThread=CreateRemoteThread(child.hProcess,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(unused),nullptr,CREATE_SUSPENDED,&unusedId);
    expect(unusedThread!=nullptr,"owned unused-cache entry remains suspended");
    ScanSummary unusedReview;ReviewNativeThreadEntries(child.hProcess,unusedReview,stop);CloseHandle(unusedThread);
    bool unusedFound=false;for(const auto& d:unusedReview.detections)unusedFound|=d.address==unused&&
        d.message=="Native thread entry in declared unused JVM cache segment (review)"&&d.severity==Severity::Suspicious;
    expect(unusedFound,"stable registered entry in never-allocated cache segment reaches review");
    // Registered entry fixture only: thread remains suspended and never runs.
    void* inert=VirtualAllocEx(child.hProcess,nullptr,4096,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READ);expect(inert!=nullptr,"inert private entry reservation");
    DWORD id{};HANDLE thread=CreateRemoteThread(child.hProcess,nullptr,0,reinterpret_cast<LPTHREAD_START_ROUTINE>(inert),nullptr,CREATE_SUSPENDED,&id);
    expect(thread!=nullptr,"owned suspended entry fixture");
    ScanSummary observed;ReviewNativeThreadEntries(child.hProcess,observed,stop);CloseHandle(thread);
    bool found=false;for(const auto& d:observed.detections)found|=d.address==reinterpret_cast<uintptr_t>(inert)&&d.message=="Native thread entry outside declared JVM code cache (review)"&&d.severity==Severity::Suspicious;
    expect(found,"headerless registered entry detected without payload strings or PE header");
    // Owned JVM destruction releases the suspended thread and reservation.
    std::cout<<"PASS "<<count<<" native thread checks, actual HotSpot metadata and owned suspended-entry positive; no payload executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}}
