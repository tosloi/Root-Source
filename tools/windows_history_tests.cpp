#include "scanner/HistoryEvidence.hpp"
#include "scanner/WindowsHistoryChecks.hpp"
#include "scanner/JournalRecordEvidence.hpp"
#include <iostream>
#include <stdexcept>
#include <random>
using namespace scanner;
using namespace scanner::history;
using Buffer=std::vector<unsigned char>;
void Put(Buffer& b,size_t p,uint32_t n){std::memcpy(b.data()+p,&n,4);}
void Word(Buffer& b,size_t p,uint16_t n){std::memcpy(b.data()+p,&n,2);}
void Checksum(Buffer& b){uint32_t n=0;for(size_t p=0;p<0x1fc;p+=4)n^=U32(b,p);if(n==0xffffffff)n=0xfffffffe;else if(!n)n=1;Put(b,0x1fc,n);}
struct Hive {
 Buffer b=Buffer(8192);size_t next=4128;
 Hive(){std::memcpy(b.data(),"regf",4);Put(b,4,1);Put(b,8,1);Put(b,0x28,4096);std::memcpy(b.data()+4096,"hbin",4);Put(b,4104,4096);}
 uint32_t Cell(size_t size,bool free=false){size=(size+4+7)&~size_t(7);auto p=next;next+=size;Put(b,p,free?uint32_t(size):uint32_t(-int32_t(size)));return uint32_t(p-4096);}
 size_t Data(uint32_t n){return 4100+n;}
 uint32_t Nk(std::string name,uint32_t parent,bool free=false){auto cell=Cell(0x4c+name.size(),free),p=uint32_t(Data(cell));b[p]='n';b[p+1]='k';Word(b,p+2,0x20);Put(b,p+0x10,parent);Word(b,p+0x48,uint16_t(name.size()));std::memcpy(b.data()+p+0x4c,name.data(),name.size());return cell;}
 void Value(uint32_t nk,const std::string& name,uint32_t type,const Buffer& value){auto data=Cell(value.size());std::memcpy(b.data()+Data(data),value.data(),value.size());auto vk=Cell(20+name.size());auto p=Data(vk);b[p]='v';b[p+1]='k';Word(b,p+2,uint16_t(name.size()));Put(b,p+4,uint32_t(value.size()));Put(b,p+8,data);Put(b,p+12,type);Word(b,p+16,1);std::memcpy(b.data()+p+20,name.data(),name.size());auto list=Cell(4);Put(b,Data(list),vk);Put(b,Data(nk)+0x24,1);Put(b,Data(nk)+0x28,list);}
 Buffer Done(){Put(b,next,uint32_t(b.size()-next));Checksum(b);return b;}
};
Buffer Wide(const std::wstring& s){Buffer b((s.size()+1)*2);std::memcpy(b.data(),s.data(),s.size()*2);return b;}
int main(int argc,char** argv){
 size_t checks=0;auto expect=[&](bool ok){++checks;if(!ok)throw std::runtime_error("Windows history check "+std::to_string(checks));};
 if(argc>1&&std::string(argv[1])=="--live"){
  std::atomic<bool> cancel=false;ScanSummary s;RunWindowsHistoryChecks(GetCurrentProcess(),GetCurrentProcessId(),s,cancel);
  for(const auto& note:s.notes)std::cout<<note<<'\n';for(const auto& d:s.detections)std::cout<<"REVIEW "<<d.message<<": "<<d.evidence<<'\n';std::cout<<"PASS read-only live collector completed\n";return 0;
 }
 std::set<std::string> names,ids;std::map<std::string,std::string> discordNames;MinecraftNames("Adding session: Test_User \"mcUsername\":\"Sample123\" [LC Accounts] Loaded content for [LeafTree]",names);expect(names.size()==3);
 MinecraftNames("Adding session: xx Adding session: toolongabcdefghijklmn \"mcUsername\":\"a/b/c\"",names);expect(names.size()==3);
 DiscordReferences("AudioContextSettingsMigrated:123456789012345678 \"_state.users\":{\"id\":\"223456789012345678\",\"username\":\"sample\"}",ids,&discordNames);expect(ids.size()==2);expect(discordNames.at("223456789012345678")=="sample");
 DiscordReferences("AudioContextSettingsMigrated:1234 AudioContextSettingsMigrated:1234567890123456789999999 token-value-unrelated",ids);expect(ids.size()==2);
 expect(!ClearedLog(104,"OtherProvider")&&!ClearedLog(1102,"Microsoft-Windows-Security-Auditing")&&ClearedLog(104,"Microsoft-Windows-Eventlog")&&ClearedLog(1102,"Microsoft-Windows-Eventlog"));
 expect(RegistryValueDeleted(4657,"Microsoft-Windows-Security-Auditing","%%1906","\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sample.exe","Debugger"));
 expect(!RegistryValueDeleted(4657,"OtherProvider","%%1906","\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sample.exe","Debugger"));
 expect(!RegistryValueDeleted(4657,"Microsoft-Windows-Security-Auditing","%%1905","\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sample.exe","Debugger"));
 expect(StorageEvent(507,"Microsoft-Windows-Storage-ClassPnP")&&!StorageEvent(507,"OtherProvider"));
 ServiceSequence services;services.Add("test","running");expect(services.restarted.empty());services.Add("test","stopped");services.Add("test","running");expect(services.restarted.size()==1);services.Add("other","unrecognized state");services.Add("other","running");expect(services.restarted.size()==1);
 Buffer pf(0x90);Put(pf,0,30);std::memcpy(pf.data()+4,"SCCA",4);auto exe=Wide(L"CMD.EXE");std::memcpy(pf.data()+16,exe.data(),exe.size());auto paths=Wide(L"\\DEVICE\\HARDDISKVOLUME1\\TEMP\\TEST.CMD");pf.insert(pf.end(),paths.begin(),paths.end());Put(pf,12,uint32_t(pf.size()));Put(pf,0x64,0x90);Put(pf,0x68,uint32_t(paths.size()));auto parsed=ParsePrefetch(pf);expect(parsed.valid&&parsed.executable=="CMD.EXE"&&parsed.files.size()==1&&ScriptReference(parsed.files[0]));
 expect(ParsePrefetch(DecodePrefetchForReview(pf)).valid);
 auto dll=GetModuleHandleW(L"ntdll.dll");auto workspace=reinterpret_cast<LONG(NTAPI*)(USHORT,PULONG,PULONG)>(GetProcAddress(dll,"RtlGetCompressionWorkSpaceSize"));
 auto compress=reinterpret_cast<LONG(NTAPI*)(USHORT,PUCHAR,ULONG,PUCHAR,ULONG,ULONG,PULONG,PVOID)>(GetProcAddress(dll,"RtlCompressBuffer"));
 ULONG work{},fragment{},compressedSize{};expect(workspace&&compress&&workspace(4,&work,&fragment)>=0);Buffer scratch(work),compressed(65536);
 expect(compress(4,pf.data(),ULONG(pf.size()),compressed.data(),ULONG(compressed.size()),4096,&compressedSize,scratch.data())>=0);
 Buffer mam(8);std::memcpy(mam.data(),"MAM\4",4);Put(mam,4,uint32_t(pf.size()));mam.insert(mam.end(),compressed.begin(),compressed.begin()+compressedSize);expect(DecodePrefetchForReview(mam)==pf);
 auto badMam=mam;Put(badMam,4,0x7fffffff);expect(DecodePrefetchForReview(badMam).empty());badMam=mam;badMam[3]=0x84;expect(DecodePrefetchForReview(badMam).empty());badMam=mam;badMam.resize(9);expect(DecodePrefetchForReview(badMam).empty());
 auto original=pf;for(auto offset:{0u,0xffffffffu,0x91u}){pf=original;Put(pf,0x64,offset);expect(!ParsePrefetch(pf).valid);}pf=original;Put(pf,0x68,0xffffffff);expect(!ParsePrefetch(pf).valid);pf=original;pf.pop_back();expect(!ParsePrefetch(pf).valid);pf=original;pf[4]='X';expect(!ParsePrefetch(pf).valid);
 Hive h;auto root=h.Nk("ROOT",0xffffffff),windows=h.Nk("Windows NT",root),version=h.Nk("CurrentVersion",windows),ifeo=h.Nk("Image File Execution Options",version),deleted=h.Nk("sample.exe",ifeo,true);h.Value(deleted,"Debugger",1,Wide(L"C:\\Tools\\debug.exe"));
 auto bam=h.Nk("bam",root),state=h.Nk("State",bam),users=h.Nk("UserSettings",state),sid=h.Nk("S-1-5-21-123",users,true);Buffer stamp(24);uint64_t ticks=134050000000000000ull;std::memcpy(stamp.data(),&ticks,8);h.Value(sid,"\\Device\\HarddiskVolume1\\test.exe",3,stamp);
 auto hive=h.Done();expect(!ParseHive(hive,[]{return true;}).valid);auto history=ParseHive(hive);expect(history.valid&&history.freeIfeo==1&&history.freeBam==1);
 auto copy=hive;Put(copy,h.Data(deleted)+0x10,deleted);expect(ParseHive(copy).freeIfeo==0);copy=hive;Put(copy,h.Data(deleted)+0x28,0xffffff00);expect(ParseHive(copy).freeIfeo==0);
 copy=hive;Put(copy,4,2);expect(!ParseHive(copy).valid);copy=hive;Put(copy,0x1fc,0);expect(!ParseHive(copy).valid);copy=hive;Put(copy,4104,0xfffff000);expect(!ParseHive(copy).valid);copy=hive;Put(copy,4128,0x7fffffff);expect(!ParseHive(copy).valid);
 for(size_t cut=0;cut<hive.size();cut+=31)expect(!ParseHive(Bytes(hive).first(cut)).valid);
 // Noise at a non-cell boundary must never become recovered registry history.
 Hive noise;noise.Nk("ROOT",0xffffffff);auto noisy=noise.Done();std::memcpy(noisy.data()+7000,"nk",2);expect(ParseHive(noisy).valid&&ParseHive(noisy).freeIfeo==0&&ParseHive(noisy).freeBam==0);
 std::mt19937 random(42);for(int i=0;i<2000;++i){Buffer bytes(random()%1024);for(auto& byte:bytes)byte=static_cast<unsigned char>(random());expect(!ParseHive(bytes).valid);expect(!ParsePrefetch(bytes).valid);}
 ScanSummary s;std::atomic<bool> cancel=true;RunWindowsHistoryChecks(GetCurrentProcess(),GetCurrentProcessId(),s,cancel);expect(s.notes.empty()&&s.detections.empty());
 UsnJournalRecord rec;rec.extension=".pf";rec.fileName="TEST.EXE-AABBCCDD.pf";rec.isDeleted=true;RecordJournalContext(s,123,rec);expect(s.notes.empty());
 wchar_t win[MAX_PATH];GetWindowsDirectoryW(win,MAX_PATH);std::wstring path=std::wstring(win)+L"\\Prefetch";rec.parentPath=std::string(path.begin(),path.end())+"Other";RecordJournalContext(s,123,rec);expect(s.notes.empty());rec.parentPath="\\\\?\\"+std::string(path.begin(),path.end());RecordJournalContext(s,123,rec);expect(s.notes.size()==1&&s.detections.empty());
 std::cout<<"PASS "<<checks<<" bounded account/history parsing, malformed input, provider identity, service state pairs, resolved deletion scope and cancellation checks\n";
}
