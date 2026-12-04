#include "scanner/ModScanner.hpp"
#include "jvm_injection_fixtures.hpp"
#include "mod_fixtures.hpp"
#include <iostream>
#include <stdexcept>
#include <cstring>
std::string DirectoryMarked(std::string bytes,bool suffix){
 auto u2=[&](size_t at){uint16_t v{};if(at>bytes.size()||bytes.size()-at<2)throw std::runtime_error("fixture u2 bound");std::memcpy(&v,bytes.data()+at,2);return v;};
 auto u4=[&](size_t at){uint32_t v{};if(at>bytes.size()||bytes.size()-at<4)throw std::runtime_error("fixture u4 bound");std::memcpy(&v,bytes.data()+at,4);return v;};
 const auto end=bytes.rfind(std::string("PK\x05\x06",4));if(end==bytes.npos)throw std::runtime_error("fixture end record missing");
 const auto count=u2(end+10);size_t at=u4(end+16);
 for(unsigned i=0;i<count;++i){if(u4(at)!=0x02014b50)throw std::runtime_error("fixture directory record");const auto n=u2(at+28),extra=u2(at+30),comment=u2(at+32);size_t local=u4(at+42);
  if(!n||at>bytes.size()||bytes.size()-at<46u+n||u4(local)!=0x04034b50||u2(local+26)!=n||local>bytes.size()||bytes.size()-local<30u+n)throw std::runtime_error("fixture member bounds");
  bytes[at+38]|=0x10;if(suffix){bytes[at+46+n-1]='/';bytes[local+30+n-1]='/';}at+=46u+n+extra+comment;
 }return bytes;
}
int main(int argc,char** argv){try{
 const bool baseline=argc==2&&std::string(argv[1])=="--baseline";unsigned checks=0;std::atomic<bool> cancel=false;
 auto expect=[&](bool value,const char* why){++checks;if(!value)throw std::runtime_error(why);};
 const auto boot=injection_fixture::AgentClass("owned/cohort","boot"),loader=injection_fixture::AgentClass("owned/cohort","loader");
 const auto payload=mod_fixture::Zip({{"a.class",boot},{"b.class",loader}});
 auto inspectArchive=[&](const std::string& archive,bool incomplete=false){mod_fixture::Owned files;files.Create();files.Write("route.jar",archive);
  std::vector<std::filesystem::path> paths{files.root/L"mods"/L"route.jar"};scanner::ScanSummary summary;scanner::ScanMods("javaw.exe",summary,cancel,nullptr,nullptr,&paths);
  if(incomplete){bool noted=false;for(const auto& note:summary.notes)noted|=note.starts_with("Archive directory data review: 2 data-bearing entries");expect(noted,"data-bearing directory limitation disclosed without a verdict");expect(summary.detections.empty(),"directory shape alone cannot accuse cheating");}
  size_t hits=0;for(const auto& d:summary.detections)if(d.message=="Java executor agent components (review)"){++hits;expect(d.severity==scanner::Severity::Suspicious,"static components are review evidence");}return hits;
 };
 auto inspect=[&](const std::map<std::string,std::string>& members){return inspectArchive(mod_fixture::Zip(members));};
 expect(inspect({{"assets/data",payload}})==1,"ordinary content-route positive control");
 for(const auto* name:{"assets/Module.class","fabric.mod.json","fixture.mixins.json","META-INF/MANIFEST.MF"}){
  const auto hits=inspect({{name,payload}});expect(hits==(baseline?0:1),"ZIP content reviewed despite reserved filename route");std::cout<<"CASE archive in "<<name<<" reviews "<<hits<<'\n';
 }
 for(const auto* extension:{".jar",".dll",".mixins.json"}){
  const auto hits=inspect({{std::string("a")+extension,boot},{std::string("b")+extension,loader}});expect(hits==(baseline?0:1),"class content reviewed despite reserved filename route");std::cout<<"CASE classes in "<<extension<<" reviews "<<hits<<'\n';
 }
 expect(inspect({{"fabric.mod.json","{\"schemaVersion\":1,\"id\":\"ordinary\"}"},{"META-INF/MANIFEST.MF","Manifest-Version: 1.0\r\nPremain-Class: example.LegitimateAgent\r\n"}})==0,"ordinary metadata and agent declaration alone negative");
 expect(inspect({{"assets/Module.class",mod_fixture::Zip({{"ordinary.txt","Documentation only."}})}})==0,"ordinary archive under class name negative");
 expect(inspect({{"a.jar",mod_fixture::Class("fixture/Ordinary")},{"b.dll",mod_fixture::Class("fixture/Other")}})==0,"ordinary classes under misleading names negative");
 expect(inspect({{"fabric.mod.json",std::string("PK\x03\x04",4)+"not a valid archive"},{"bad.jar",std::string("\xca\xfe\xba\xbe",4)+"not a valid class"}})==0,"magic hints alone cannot create a finding");
 auto corrupt=payload;const auto central=corrupt.find(std::string("PK\x01\x02",4));if(central==corrupt.npos)throw std::runtime_error("fixture directory missing");corrupt[central+16]^=1;
 expect(inspect({{"fabric.mod.json",corrupt}})==0,"bad member CRC cannot establish complete cohort");
 if(!baseline){expect(inspectArchive(DirectoryMarked(payload,false),true)==0,"DOS directory attributes remain explicit unsupported coverage");expect(inspectArchive(DirectoryMarked(payload,true),true)==0,"trailing-slash data remains explicit unsupported coverage");}
 std::cout<<(baseline?"BASELINE MISS ":"PASS ")<<checks<<" reserved filename routing, complete parsed components and ordinary/corrupt controls; no resource executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
