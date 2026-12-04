#include "scanner/MsbuildProjectReview.hpp"
#include <Windows.h>
#include <objbase.h>
#include <objidl.h>
#include <xmllite.h>
#include <shlwapi.h>
#include <chrono>
#include <map>
#include <set>
#include <vector>
#include <optional>
#pragma comment(lib,"xmllite.lib")
#pragma comment(lib,"shlwapi.lib")
#pragma comment(lib,"ole32.lib")
namespace scanner {namespace {
__declspec(noinline) std::wstring Lower(std::wstring s){for(auto& c:s)if(c>=L'A'&&c<=L'Z')c+=32;return s;}
template<class T>struct Com{T* p{};~Com(){if(p)p->Release();}};
// Native XML transport and structural extraction only; no capability verdicts.
struct ParsedMsbuildTask {std::wstring name,code,factory,language;bool sawCode{};};
struct ParsedMsbuildDocument {MsbuildProjectEvidence evidence;std::vector<ParsedMsbuildTask> tasks;std::set<std::wstring> invoked;};
}
__declspec(noinline) ParsedMsbuildDocument ParseMsbuildDocument(std::string_view bytes,const std::atomic<bool>& cancel){
 ParsedMsbuildDocument document;auto& out=document.evidence;if(bytes.empty()||bytes.size()>2*1024*1024){out.complete=false;out.reason="project input bound";return document;}
 const auto init=CoInitializeEx(nullptr,COINIT_MULTITHREADED);struct Uninit{bool active;~Uninit(){if(active)CoUninitialize();}}uninit{SUCCEEDED(init)};
 Com<IStream> stream{SHCreateMemStream(reinterpret_cast<const BYTE*>(bytes.data()),static_cast<UINT>(bytes.size()))};Com<IXmlReader> reader;
 if(!stream.p||FAILED(CreateXmlReader(__uuidof(IXmlReader),reinterpret_cast<void**>(&reader.p),nullptr))||
    FAILED(reader.p->SetProperty(XmlReaderProperty_DtdProcessing,DtdProcessing_Prohibit))||FAILED(reader.p->SetInput(stream.p))){out.complete=false;out.reason="XML reader unavailable";return document;}
 auto& tasks=document.tasks;auto& invoked=document.invoked;
 std::optional<ParsedMsbuildTask> current;UINT usingDepth=0,codeDepth=0,targetDepth=0;bool inCode=false,inTarget=false,root=false;size_t nodes=0,totalCode=0;
 const auto end=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);XmlNodeType type{};HRESULT status{};
 auto attr=[&](const wchar_t* wanted){std::wstring value;if(reader.p->MoveToAttributeByName(wanted,nullptr)==S_OK){const wchar_t* p{};UINT n{};if(SUCCEEDED(reader.p->GetValue(&p,&n))&&n<=4096)value.assign(p,n);reader.p->MoveToElement();}return value;};
 while((status=reader.p->Read(&type))==S_OK){
  if(cancel.load()||++nodes>100000||std::chrono::steady_clock::now()>=end){out.complete=false;out.reason="XML node/time/cancellation bound";return document;}
  UINT depth{};reader.p->GetDepth(&depth);const wchar_t* raw{};UINT length{};reader.p->GetLocalName(&raw,&length);const std::wstring name(raw?raw:L"",length);
  if(type==XmlNodeType_Element){
   if(!root){root=true;const wchar_t* ns{};UINT n{};reader.p->GetNamespaceUri(&ns,&n);if(name!=L"Project"||(n&&std::wstring_view(ns,n)!=L"http://schemas.microsoft.com/developer/msbuild/2003")){out.reason="not an MSBuild Project";return document;}}
   if(name==L"Target"){inTarget=true;targetDepth=depth;}
   else if(inTarget&&depth==targetDepth+1)invoked.insert(name);
   if(name==L"UsingTask"){
    if(current||tasks.size()>=64){out.complete=false;out.reason="nested/task count bound";return document;}
    current=ParsedMsbuildTask{};usingDepth=depth;current->name=attr(L"TaskName");current->factory=attr(L"TaskFactory");
   }
   if(current&&name==L"Code"&&depth==usingDepth+2){
    if(current->sawCode){out.complete=false;out.reason="multiple Code bodies in one task";return document;}current->sawCode=true;
    current->language=attr(L"Language");inCode=true;codeDepth=depth;
    if(reader.p->IsEmptyElement())inCode=false;
   }
   if(name==L"UsingTask"&&reader.p->IsEmptyElement()){tasks.push_back(std::move(*current));current.reset();}
   if(name==L"Target"&&reader.p->IsEmptyElement())inTarget=false;
  }else if(type==XmlNodeType_EndElement){
   // XmlLite reports end-element depth one greater than the matching start.
   if(inCode&&name==L"Code"&&depth==codeDepth+1)inCode=false;
   if(current&&name==L"UsingTask"&&depth==usingDepth+1){tasks.push_back(std::move(*current));current.reset();}
   if(name==L"Target"&&depth==targetDepth+1)inTarget=false;
  }else if(current&&inCode&&(type==XmlNodeType_Text||type==XmlNodeType_CDATA||type==XmlNodeType_Whitespace)){
   const wchar_t* value{};UINT n{};if(FAILED(reader.p->GetValue(&value,&n))||n>1024*1024-totalCode){out.complete=false;out.reason="inline code byte bound";return document;}totalCode+=n;current->code.append(value,n);
  }
 }
 if(status!=S_FALSE||!root||current){out.complete=false;out.reason="malformed/unsupported XML (status "+std::to_string(static_cast<unsigned long>(status))+")";return document;}out.valid=true;
 return document;
}
__declspec(noinline) MsbuildProjectEvidence InspectMsbuildProject(std::string_view bytes,const std::atomic<bool>& cancel){
 auto document=ParseMsbuildDocument(bytes,cancel);auto out=std::move(document.evidence);
 if(!out.valid||!out.complete)return out;
 const auto& tasks=document.tasks;const auto& invoked=document.invoked;
 for(const auto& task:tasks){
  const auto factory=Lower(task.factory),language=Lower(task.language);
  const bool factoryAccepted=factory==L"codetaskfactory"||factory==L"roslyncodetaskfactory";
  const bool cs=language.empty()||language==L"cs"||language==L"c#";
  if(!factoryAccepted||!cs||task.name.empty()||!invoked.contains(task.name)||task.code.empty())continue;
  ++out.tasks;out.inlineTask=true;auto code=Lower(task.code);auto has=[&](const wchar_t* token){return code.find(token)!=code.npos;};
  const bool nativeDecl=(has(L"dllimport")||has(L"libraryimport"))&&has(L"user32.dll");
  const bool input=has(L"mouse_event")||has(L"sendinput")||has(L"keybd_event");
  const bool keys=has(L"getasynckeystate")||has(L"getkeystate")||has(L"setwindowshookex");
  const bool repeat=has(L"thread")||has(L"timer")||has(L"while (")||has(L"while(");
  out.inputAutomation|=nativeDecl&&input&&keys&&repeat;
  const bool write=has(L"writeprocessmemory")||has(L"ntwritevirtualmemory")||has(L"ntmapviewofsection");
  const bool execute=has(L"createremotethread")||has(L"ntcreatethreadex")||has(L"setthreadcontext")||has(L"queueuserapc")||has(L"resumethread");
  out.nativeInjection|=write&&execute&&(has(L"openprocess")||has(L"ntopenprocess")||has(L"createprocess"));
  out.managedPayload|=(has(L"assembly.load")||has(L"assembly.load("))&&(has(L"frombase64string")||has(L"downloaddata")||has(L"getbytearrayasync"));
 }
 return out;
}
}
