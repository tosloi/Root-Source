#pragma once
#include <Windows.h>
namespace scanner {
enum class ContextCapture { Success, Skipped, SuspendFailed, ReadFailed, ResumeFailed };
// No allocation, logging, stack walking, or memory analysis while suspended.
// One successful suspension is paired with exactly one resume, preserving any
// suspension count already owned by another debugger.
template<class Suspend,class Read,class Resume>
ContextCapture CaptureContextSequence(Suspend suspend,Read read,Resume resume){
    if(suspend()==DWORD(-1))return ContextCapture::SuspendFailed;
    const bool captured=read();
    if(resume()==DWORD(-1))return ContextCapture::ResumeFailed;
    return captured?ContextCapture::Success:ContextCapture::ReadFailed;
}
inline ContextCapture CaptureThreadSnapshot(HANDLE thread,DWORD targetPid,CONTEXT& context){
    if(!targetPid||targetPid==GetCurrentProcessId()||GetProcessIdOfThread(thread)!=targetPid)return ContextCapture::Skipped;
    return CaptureContextSequence([&]{return SuspendThread(thread);},
        [&]{return GetThreadContext(thread,&context)!=FALSE;},[&]{return ResumeThread(thread);});
}
inline bool HasEnabledHardwareBreakpoint(const CONTEXT& context){
#if defined(_M_X64) || defined(__x86_64__)
    const DWORD64 addresses[]{context.Dr0,context.Dr1,context.Dr2,context.Dr3};
    for(unsigned i=0;i<4;++i)if(addresses[i]&&((context.Dr7>>(i*2))&3))return true;
#endif
    return false;
}
}
