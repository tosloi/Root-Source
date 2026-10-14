#include "scanner/RemoteExports.hpp"
#include <iostream>
#include <stdexcept>
#include <cstring>
using namespace scanner;
int main(){
 unsigned count=0;auto expect=[&](bool ok,const char* message){++count;if(!ok)throw std::runtime_error(message);};
 auto p=static_cast<unsigned char*>(VirtualAlloc(nullptr,16384,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE));
 expect(p!=nullptr,"fixture allocation");auto base=reinterpret_cast<uintptr_t>(p);
 IMAGE_DOS_HEADER dos{};dos.e_magic=IMAGE_DOS_SIGNATURE;dos.e_lfanew=128;memcpy(p,&dos,sizeof(dos));
 IMAGE_NT_HEADERS64 nt{};nt.Signature=IMAGE_NT_SIGNATURE;nt.FileHeader.Machine=IMAGE_FILE_MACHINE_AMD64;
 nt.FileHeader.SizeOfOptionalHeader=sizeof(IMAGE_OPTIONAL_HEADER64);nt.OptionalHeader.Magic=IMAGE_NT_OPTIONAL_HDR64_MAGIC;nt.OptionalHeader.SizeOfImage=16384;nt.OptionalHeader.NumberOfRvaAndSizes=16;
 nt.OptionalHeader.DataDirectory[0]={4096,1024};memcpy(p+128,&nt,sizeof(nt));
 IMAGE_EXPORT_DIRECTORY ex{};ex.NumberOfFunctions=ex.NumberOfNames=1;ex.AddressOfFunctions=4200;ex.AddressOfNames=4210;ex.AddressOfNameOrdinals=4220;memcpy(p+4096,&ex,sizeof(ex));
 DWORD function=8192,name=4300;WORD ordinal=0;memcpy(p+4200,&function,4);memcpy(p+4210,&name,4);memcpy(p+4220,&ordinal,2);memcpy(p+4300,"Sample",7);
 DWORD old{};VirtualProtect(p+8192,4096,PAGE_EXECUTE_READ,&old);
 expect(RemoteNamedExport(GetCurrentProcess(),base,16384,"Sample")==base+8192,"resolve target RVA rather than local address");
 expect(RemoteNamedExport(GetCurrentProcess(),base,16384,"Other")==0,"missing export");
 auto q=static_cast<unsigned char*>(VirtualAlloc(nullptr,16384,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE));
 expect(q!=nullptr,"second target module fixture");memcpy(q,p,16384);VirtualProtect(q+8192,4096,PAGE_EXECUTE_READ,&old);
 const auto otherBase=reinterpret_cast<uintptr_t>(q);
 struct Entry {std::string name;uintptr_t base,end;};
 std::vector<Entry> inventory{{"first.dll",base,base+16384},{"other.dll",otherBase,otherBase+16384}};
 function=4400;memcpy(p+4200,&function,4);memcpy(p+4400,"other.Forward",14);
 expect(RemoteNamedExport(GetCurrentProcess(),base,16384,"Sample")==0,"forwarder not treated as executable");
 memcpy(p+4400,"OTHER.Sample",13);
 expect(RemoteExportChain(GetCurrentProcess(),inventory,"first.dll","Sample")==otherBase+8192,"named forwarder resolves in target module");
 memcpy(p+4400,"other.#0",9);
 expect(RemoteExportChain(GetCurrentProcess(),inventory,"first","Sample")==otherBase+8192,"ordinal forwarder uses export base");
 memcpy(p+4400,"other.#9",9);
 expect(RemoteExportChain(GetCurrentProcess(),inventory,"first","Sample")==0,"invalid ordinal forwarder rejected");
 memcpy(p+4400,"missing.Sample",15);
 expect(RemoteExportChain(GetCurrentProcess(),inventory,"first","Sample")==0,"missing host unavailable");
 memcpy(p+4400,"first.Sample",13);
 expect(RemoteExportChain(GetCurrentProcess(),inventory,"first","Sample")==0,"forwarder cycle bounded");
 memcpy(p+4400,"other.Sample",13);
 DWORD forwardRva=4400;memcpy(q+4200,&forwardRva,4);memcpy(q+4400,"first.Sample",13);
 expect(RemoteExportChain(GetCurrentProcess(),inventory,"first","Sample")==0,"two-module cycle bounded");
 VirtualFree(q,0,MEM_RELEASE);
 function=8192;memcpy(p+4200,&function,4);ordinal=2;memcpy(p+4220,&ordinal,2);
 expect(RemoteNamedExport(GetCurrentProcess(),base,16384,"Sample")==0,"invalid ordinal rejected");ordinal=0;memcpy(p+4220,&ordinal,2);
 VirtualProtect(p+8192,4096,PAGE_READWRITE,&old);
 expect(RemoteNamedExport(GetCurrentProcess(),base,16384,"Sample")==0,"nonexecuting target rejected");
 expect(RemoteNamedExport(GetCurrentProcess(),base,200,"Sample")==0,"truncated module rejected");
 ex.NumberOfNames=0xffffffff;memcpy(p+4096,&ex,sizeof(ex));
 expect(RemoteNamedExport(GetCurrentProcess(),base,16384,"Sample")==0,"excessive export count rejected");
 VirtualFree(p,0,MEM_RELEASE);
 auto module=GetModuleHandleW(L"ntdll.dll");
 auto liveDos=reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
 auto liveNt=reinterpret_cast<const IMAGE_NT_HEADERS64*>(reinterpret_cast<const unsigned char*>(module)+liveDos->e_lfanew);
 expect(RemoteNamedExport(GetCurrentProcess(),reinterpret_cast<uintptr_t>(module),liveNt->OptionalHeader.SizeOfImage,"NtClose")==reinterpret_cast<uintptr_t>(GetProcAddress(module,"NtClose")),"real ntdll export matches Windows resolver");
 std::cout<<"PASS "<<count<<" target export tests; no fixture code executed\n";
}
