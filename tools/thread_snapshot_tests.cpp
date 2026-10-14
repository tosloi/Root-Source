#include "scanner/ThreadSnapshot.hpp"
#include <iostream>
#include <stdexcept>
#include <string>
using namespace scanner;
int main(int argc,char**){
 if(argc>1)return 0;
 unsigned checks=0;auto expect=[&](bool ok,const char* text){++checks;if(!ok)throw std::runtime_error(text);};
 unsigned step=0,resumes=0;
 auto result=CaptureContextSequence([&]{expect(step++==0,"suspend first");return DWORD(2);},
     [&]{expect(step++==1,"read after suspend");return true;},[&]{expect(step++==2,"resume before return");++resumes;return DWORD(3);});
 expect(result==ContextCapture::Success&&resumes==1,"existing suspend count preserved with one resume");
 bool read=false;resumes=0;
 result=CaptureContextSequence([]{return DWORD(-1);},[&]{read=true;return true;},[&]{++resumes;return DWORD(1);});
 expect(result==ContextCapture::SuspendFailed&&!read&&!resumes,"failed suspend does not read or resume");
 result=CaptureContextSequence([]{return DWORD(0);},[]{return false;},[&]{++resumes;return DWORD(1);});
 expect(result==ContextCapture::ReadFailed&&resumes==1,"failed read still resumes exactly once");
 result=CaptureContextSequence([]{return DWORD(0);},[]{return true;},[]{return DWORD(-1);});
 expect(result==ContextCapture::ResumeFailed,"resume failure never reported as valid snapshot");
 CONTEXT context{};context.Dr0=0x1234;
 expect(!HasEnabledHardwareBreakpoint(context),"stale debug address disabled in DR7");
 context.Dr7=1;expect(HasEnabledHardwareBreakpoint(context),"enabled local breakpoint");
 context.Dr7=2;expect(HasEnabledHardwareBreakpoint(context),"enabled global breakpoint");
 context.Dr7=4;expect(!HasEnabledHardwareBreakpoint(context),"enabled different empty slot");
 context.Dr1=0x4567;expect(HasEnabledHardwareBreakpoint(context),"enabled second slot");
 expect(CaptureThreadSnapshot(GetCurrentThread(),GetCurrentProcessId(),context)==ContextCapture::Skipped,"never suspend scanner process");
 expect(CaptureThreadSnapshot(GetCurrentThread(),0,context)==ContextCapture::Skipped,"invalid target skipped");
 wchar_t path[32768]{};expect(GetModuleFileNameW(nullptr,path,32768)!=0,"test executable path");
 std::wstring command=L"\""+std::wstring(path)+L"\" --child";
 STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION child{};
 expect(CreateProcessW(nullptr,command.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW,nullptr,nullptr,&startup,&child)!=FALSE,"controlled child process");
 CONTEXT childContext{};childContext.ContextFlags=CONTEXT_CONTROL;
 const auto liveCapture=CaptureThreadSnapshot(child.hThread,child.dwProcessId,childContext);
 const auto restoredCount=ResumeThread(child.hThread);
 const auto finished=WaitForSingleObject(child.hProcess,5000);
 CloseHandle(child.hThread);CloseHandle(child.hProcess);
 expect(liveCapture==ContextCapture::Success&&childContext.Rip!=0,"real cross-process context captured");
 expect(restoredCount==1,"snapshot preserves child preexisting suspension");
 expect(finished==WAIT_OBJECT_0,"child exits normally after caller resumes");
 std::cout<<"PASS "<<checks<<" thread snapshot tests; no game threads suspended\n";
}
