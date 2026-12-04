#include "protection/Integrity.hpp"
#include "protection/ImageLayout.hpp"
#include "RootBuildKey.hpp"
#ifdef ROOT_VMP_COMPAT
#include <VMProtectSDK.h>
#endif
#ifdef ROOT_VMP_DIAGNOSTIC
#include <cstdio>
#endif
#include <bcrypt.h>
#include <atomic>
#include <thread>
#include <mutex>
#include <array>
#include <chrono>
#include <string>
namespace protection {
__declspec(noinline) bool VerifyBuildSignature(Bytes payload,Bytes signature);
namespace integrity_state {
constexpr size_t SealSize=124,PayloadSize=60;
constexpr unsigned char Magic[16]={'R','O','O','T','_','I','N','T','E','G','R','I','T','Y','1',0};
std::atomic<int> state{0};std::atomic<bool> stopping{false};std::timed_mutex mutex;std::mutex lifecycle;
std::thread worker;HANDLE wake{},file=INVALID_HANDLE_VALUE;uintptr_t base{};uint64_t prefixSize{};
ImageLayout layout;std::array<unsigned char,32> expectedFileHash{};std::array<unsigned char,SealSize> expectedSeal{};
struct Pointer {uint32_t rva;uint64_t expected;};std::vector<Pointer> pointers;
std::atomic<unsigned> failure{};
#ifdef ROOT_VMP_COMPAT
std::vector<Range> vendorRegions;
#endif
void Fail(unsigned reason){failure.store(reason);state.store(2);}
bool DebuggerAttached(){
#ifdef ROOT_VMP_COMPAT
 BOOL remote=FALSE;
 return IsDebuggerPresent()!=FALSE || (CheckRemoteDebuggerPresent(GetCurrentProcess(),&remote)!=FALSE && remote!=FALSE);
#else
 return false;
#endif
}
bool Hash(Bytes bytes,std::array<unsigned char,32>& out){BCRYPT_ALG_HANDLE algorithm{};if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return false;
 auto result=BCryptHash(algorithm,nullptr,0,const_cast<PUCHAR>(bytes.data()),ULONG(bytes.size()),out.data(),ULONG(out.size()));BCryptCloseAlgorithmProvider(algorithm,0);return result>=0;}
bool ReadFileBytes(uint64_t count,std::vector<unsigned char>& out){if(count>128*1024*1024)return false;LARGE_INTEGER zero{};if(!SetFilePointerEx(file,zero,nullptr,FILE_BEGIN))return false;out.resize(size_t(count));size_t offset=0;
 while(offset<out.size()){DWORD got{};if(!ReadFile(file,out.data()+offset,DWORD(std::min(size_t(1024*1024),out.size()-offset)),&got,nullptr)||!got)return false;offset+=got;}return true;}
bool ReadMemory(uint32_t rva,void* data,size_t length){SIZE_T got{};return ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(base+rva),data,length,&got)&&got==length;}
std::string StringAt(uint32_t rva){if(rva>=layout.mapped.size())return {};auto start=reinterpret_cast<const char*>(layout.mapped.data()+rva);size_t max=std::min(size_t(512),layout.mapped.size()-rva),n=0;for(;n<max&&start[n];++n){};return n<max?std::string(start,n):std::string{};}
bool PinImportsDirectory(IMAGE_DATA_DIRECTORY directory){
 if(!directory.Size)return false;bool terminated=false;size_t slots=0;
 for(size_t offset=0;offset+sizeof(IMAGE_IMPORT_DESCRIPTOR)<=directory.Size;offset+=sizeof(IMAGE_IMPORT_DESCRIPTOR)){
  IMAGE_IMPORT_DESCRIPTOR d{};if(!Read(Bytes(layout.mapped),directory.VirtualAddress+offset,d))return false;
  if(!d.Name&&!d.FirstThunk&&!d.OriginalFirstThunk){terminated=true;break;}auto moduleName=StringAt(d.Name);
  if(moduleName.empty()||moduleName.find_first_of("\\/:")!=moduleName.npos||!d.OriginalFirstThunk)return false;
  HMODULE module=GetModuleHandleA(moduleName.c_str());bool owned=false;
  if(!module){module=LoadLibraryExA(moduleName.c_str(),nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);owned=module!=nullptr;}
  if(!module)return false;bool valid=true,ended=false;
  for(size_t i=0;i<8192;++i){uint64_t thunk{};if(!Read(Bytes(layout.mapped),uint64_t(d.OriginalFirstThunk)+i*8,thunk)){valid=false;break;}if(!thunk){ended=true;break;}
   FARPROC target{};if(thunk&IMAGE_ORDINAL_FLAG64)target=GetProcAddress(module,MAKEINTRESOURCEA(WORD(thunk)));
   else{if(thunk>UINT32_MAX-2){valid=false;break;}auto name=StringAt(uint32_t(thunk)+2);if(name.empty()){valid=false;break;}target=GetProcAddress(module,name.c_str());}
   const uint64_t slot=uint64_t(d.FirstThunk)+i*8;uint64_t actual{};
   if(!target||!Contains(layout.imageSize,slot,8)||!ReadMemory(uint32_t(slot),&actual,8)||actual!=reinterpret_cast<uint64_t>(target)||++slots>8192){valid=false;break;}
   pointers.push_back({uint32_t(slot),actual});
  }
  // Imported modules are retained by the process's own loader references.
  if(owned)FreeLibrary(module);if(!valid||!ended)return false;
 }
 if(!terminated)return false;
 return true;
}
bool PinImports(){
 if(!PinImportsDirectory(layout.imports))return false;
 for(const auto& slot:layout.mutableSlots)if(slot.size==8&&!(slot.rva>=layout.iat.VirtualAddress&&uint64_t(slot.rva)+8<=uint64_t(layout.iat.VirtualAddress)+layout.iat.Size)){
  uint64_t value{};if(!ReadMemory(slot.rva,&value,8))return false;pointers.push_back({slot.rva,value});
 }
 return true;
}
// Keep bulk byte comparison native; do not inline it into the virtualized gate.
__declspec(noinline) bool VerifyLocked(){
 if(state.load()==2)return false;LARGE_INTEGER size{};std::vector<unsigned char> disk;std::array<unsigned char,32> hash{};
 if(!GetFileSizeEx(file,&size)||uint64_t(size.QuadPart)!=prefixSize+SealSize||!ReadFileBytes(prefixSize,disk)||!Hash(disk,hash)||hash!=expectedFileHash){Fail(2);return false;}
 std::array<unsigned char,SealSize> seal{};DWORD got{};if(!ReadFile(file,seal.data(),DWORD(seal.size()),&got,nullptr)||got!=seal.size()||seal!=expectedSeal){Fail(2);return false;}
#ifdef ROOT_VMP_COMPAT
 if(!VMProtectIsProtected()||!VMProtectIsValidImageCRC()){Fail(3);return false;}
#endif
 for(const auto& region:layout.regions){std::vector<unsigned char> actual(region.size);
 bool vendor=false;
#ifdef ROOT_VMP_COMPAT
 for(const auto& r:vendorRegions)if(r.rva==region.rva&&r.size==region.size)vendor=true;
#endif
 if(!vendor&&(!ReadMemory(region.rva,actual.data(),actual.size())||!MatchRange(layout,region,actual))){
#ifdef ROOT_VMP_DIAGNOSTIC
  char message[256];for(size_t i=0;i<actual.size();++i){auto rva=region.rva+i;bool skip=false;for(const auto& slot:layout.mutableSlots)if(rva>=slot.rva&&rva<uint64_t(slot.rva)+slot.size)skip=true;
   if(!skip&&actual[i]!=layout.mapped[rva]){int length=sprintf_s(message,"Private Root mismatch: region=%x rva=%zx expected=%02x actual=%02x\n",region.rva,rva,unsigned(layout.mapped[rva]),unsigned(actual[i]));DWORD wrote;WriteFile(GetStdHandle(STD_ERROR_HANDLE),message,length,&wrote,nullptr);break;}}
#endif
  Fail(3);return false;}
  if(region.executable){uintptr_t at=base+region.rva,end=at+region.size;while(at<end){MEMORY_BASIC_INFORMATION info{};
    if(!VirtualQuery(reinterpret_cast<void*>(at),&info,sizeof(info))||info.State!=MEM_COMMIT||info.Type!=MEM_IMAGE||uintptr_t(info.AllocationBase)!=base||(info.Protect&(PAGE_GUARD|PAGE_NOACCESS))||((info.Protect&255)!=PAGE_EXECUTE_READ&&(info.Protect&255)!=PAGE_EXECUTE&&
     !(vendor&&((info.Protect&255)==PAGE_READONLY||(info.Protect&255)==PAGE_READWRITE||(info.Protect&255)==PAGE_WRITECOPY)))){
#ifdef ROOT_VMP_DIAGNOSTIC
    char text[160];int length=sprintf_s(text,"Private Root permission mismatch: region=%x offset=%llx protect=%lx vendor=%d\n",region.rva,static_cast<unsigned long long>(at-base),info.Protect,int(vendor));DWORD wrote;WriteFile(GetStdHandle(STD_ERROR_HANDLE),text,length,&wrote,nullptr);
#endif
    Fail(4);return false;}
    auto next=uintptr_t(info.BaseAddress)+info.RegionSize;if(next<=at){Fail(4);return false;}at=next;
  }}
 }
 for(const auto& pointer:pointers){uint64_t current{};if(!ReadMemory(pointer.rva,&current,8)||current!=pointer.expected){Fail(5);return false;}}
 return true;
}
__declspec(noinline) bool InitializeLocked(){
 if(DebuggerAttached()){Fail(DebuggerFailure);return false;}
 wchar_t path[32768];auto n=GetModuleFileNameW(nullptr,path,32768);if(!n||n>=32768)return false;
 file=CreateFileW(path,GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN,nullptr);if(file==INVALID_HANDLE_VALUE)return false;
 LARGE_INTEGER size{};if(!GetFileSizeEx(file,&size)||size.QuadPart<SealSize||size.QuadPart>128*1024*1024)return false;
 std::vector<unsigned char> all;if(!ReadFileBytes(uint64_t(size.QuadPart),all))return false;
 auto seal=Bytes(all).last(SealSize);uint32_t version{};uint64_t prefix{};
 if(std::memcmp(seal.data(),Magic,16)||!Read(seal,16,version)||version!=1||!Read(seal,20,prefix)||prefix!=all.size()-SealSize||!VerifyBuildSignature(seal.first(PayloadSize),seal.last(64))){Fail(7);return false;}
 std::memcpy(expectedSeal.data(),seal.data(),SealSize);prefixSize=prefix;std::memcpy(expectedFileHash.data(),seal.data()+28,32);std::array<unsigned char,32> digest{};if(!Hash(Bytes(all).first(size_t(prefix)),digest)||digest!=expectedFileHash)return false;
 base=reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));layout=BuildLayout(Bytes(all).first(size_t(prefix)),base);if(!layout.valid){Fail(8);return false;}if(!PinImports()){Fail(9);return false;}
#ifdef ROOT_VMP_COMPAT
 // Signed metadata preserves the original API identities: VMProtect rewrites
 // its original import descriptors while retaining and binding the old IAT.
 constexpr unsigned char CompatMagic[16]={'R','O','O','T','_','V','M','P','_','I','A','T','1',0,0,0};
 if(prefixSize<32||std::memcmp(all.data()+prefixSize-32,CompatMagic,16)){Fail(10);return false;}
 uint32_t bytes{},count{};IMAGE_DATA_DIRECTORY originalIat{};
 if(!Read(Bytes(all),prefixSize-16,bytes)||!Read(Bytes(all),prefixSize-12,count)||!Read(Bytes(all),prefixSize-8,originalIat)||
    !count||count>8192||bytes>1024*1024||bytes>prefixSize-32||!originalIat.Size||!Contains(layout.imageSize,originalIat.VirtualAddress,originalIat.Size)){Fail(10);return false;}
 const auto records=Bytes(all).subspan(size_t(prefixSize-32-bytes),bytes);size_t position=0;
 std::vector<uint32_t> seen;
 for(size_t i=0;i<count;++i){
  uint32_t slot{};uint16_t dllSize{},apiSize{},ordinal{};
  if(!Read(records,position,slot)||!Read(records,position+4,dllSize)||!Read(records,position+6,apiSize)||!Read(records,position+8,ordinal)||
     !dllSize||dllSize>255||apiSize>512||(!apiSize&&!ordinal)||(apiSize&&ordinal)||
     !Contains(records.size(),position+10,size_t(dllSize)+apiSize)||slot<originalIat.VirtualAddress||
     uint64_t(slot)+8>uint64_t(originalIat.VirtualAddress)+originalIat.Size||std::find(seen.begin(),seen.end(),slot)!=seen.end()){Fail(10);return false;}
  std::string dll(reinterpret_cast<const char*>(records.data()+position+10),dllSize);
  std::string api(reinterpret_cast<const char*>(records.data()+position+10+dllSize),apiSize);position+=10+dllSize+apiSize;
  if(dll.find_first_of("\\/:")!=dll.npos||dll.find('\0')!=dll.npos||api.find('\0')!=api.npos){Fail(10);return false;}
  HMODULE module=GetModuleHandleA(dll.c_str());if(!module){Fail(10);return false;}
  auto target=GetProcAddress(module,ordinal?MAKEINTRESOURCEA(ordinal):api.c_str());uint64_t actual{};
  if(!target||!ReadMemory(slot,&actual,8)||actual!=reinterpret_cast<uint64_t>(target)){Fail(10);return false;}
  seen.push_back(slot);pointers.push_back({slot,actual});layout.mutableSlots.push_back({slot,8});
 }
 uint32_t vendorCount{};if(!Read(records,position,vendorCount)||!vendorCount||vendorCount>96){Fail(10);return false;}position+=4;
 for(size_t i=0;i<vendorCount;++i){Range r{};if(!Read(records,position,r)||!r.rva||!r.size){Fail(10);return false;}position+=sizeof(r);
  bool found=false;for(const auto& region:layout.regions)if(region.rva==r.rva&&region.size==r.size)found=true;
  if(!found){Fail(10);return false;}vendorRegions.push_back(r);
 }
 if(position!=records.size()){Fail(10);return false;}
#endif
 return VerifyLocked();
}
} // namespace integrity_state
using namespace integrity_state;
__declspec(noinline) bool VerifyBuildSignature(Bytes payload,Bytes signature){BCRYPT_ALG_HANDLE algorithm{};BCRYPT_KEY_HANDLE key{};std::array<unsigned char,32> hash{};if(!Hash(payload,hash)||BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_ECDSA_P256_ALGORITHM,nullptr,0)<0)return false;
 bool valid=false;if(BCryptImportKeyPair(algorithm,nullptr,BCRYPT_ECCPUBLIC_BLOB,&key,const_cast<PUCHAR>(BuildPublicKey.data()),ULONG(BuildPublicKey.size()),0)>=0){valid=BCryptVerifySignature(key,nullptr,hash.data(),ULONG(hash.size()),const_cast<PUCHAR>(signature.data()),ULONG(signature.size()),0)>=0;BCryptDestroyKey(key);}BCryptCloseAlgorithmProvider(algorithm,0);return valid;}
bool Initialize(){
 std::lock_guard life(lifecycle);if(state.load())return state.load()==1;
 try{std::unique_lock lock(mutex);if(!InitializeLocked()){if(state.load()!=2)Fail(1);return false;}wake=CreateEventW(nullptr,TRUE,FALSE,nullptr);if(!wake){Fail(6);return false;}
  stopping=false;state=1;worker=std::thread([]{while(WaitForSingleObject(wake,2000)==WAIT_TIMEOUT&&!stopping.load()){if(!VerifyNow())break;}});return true;
 }catch(...){Fail(6);return false;}
}
bool VerifyNow(){
 if(DebuggerAttached()){Fail(DebuggerFailure);return false;}
 if(state.load()!=1)return false;try{std::unique_lock lock(mutex,std::defer_lock);if(!lock.try_lock_for(std::chrono::seconds(2))){Fail(6);return false;}return VerifyLocked();}catch(...){Fail(6);return false;}
}
unsigned FailureCode(){return failure.load();}
bool Healthy(){return state.load()==1;}
std::wstring FailureMessage(){
 if(FailureCode()==DebuggerFailure)return L"Root cannot run while a debugger is attached. Close the debugger and restart Root. This is not a cheating verdict.";
 return L"Root could not verify its executable integrity. The scan has been stopped and its results must not be trusted. Close Root and download a fresh copy from the official releases page. This is not a cheating verdict.";
}
void Shutdown(){std::lock_guard life(lifecycle);stopping=true;if(wake)SetEvent(wake);if(worker.joinable())worker.join();if(wake){CloseHandle(wake);wake=nullptr;}if(file!=INVALID_HANDLE_VALUE){CloseHandle(file);file=INVALID_HANDLE_VALUE;}}
bool HardenProcess(){
 PROCESS_MITIGATION_IMAGE_LOAD_POLICY images{};images.NoRemoteImages=1;images.PreferSystem32Images=1;
 const bool image=SetProcessMitigationPolicy(ProcessImageLoadPolicy,&images,sizeof(images))!=FALSE;
 PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extension{};extension.DisableExtensionPoints=1;
 const bool points=SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy,&extension,sizeof(extension))!=FALSE;
 return image&&points;
}
}
