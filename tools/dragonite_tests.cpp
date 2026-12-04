#include "scanner/DragoniteEvidence.hpp"
#include "scanner/ExecutorCohorts.hpp"
#include "report/PublicFinding.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
int main(int argc,char** argv){try{
 if(argc!=2)return 2;std::vector<scanner::class_analysis::ClassInfo> components;size_t count{};
 for(const auto& file:std::filesystem::recursive_directory_iterator(argv[1]))if(file.path().extension()==".class"){
  std::ifstream in(file.path(),std::ios::binary);std::string bytes((std::istreambuf_iterator<char>(in)),{});size_t code=1024*1024,literal=1024*1024,builder=1024*1024;
  auto info=scanner::class_analysis::ParseClass(bytes,code,literal,builder);if(info.extent!=bytes.size())return 3;
  if(scanner::IdentifyDragoniteComponent(info).role){if(!scanner::RouteExecutorClassBytes(bytes))return 4;components.push_back(std::move(info));}++count;
 }
 size_t checks{};auto check=[&](bool ok){++checks;if(!ok)throw std::runtime_error("Dragonite control "+std::to_string(checks));};
 check(components.size()==5);auto complete=[](const auto& values){scanner::DragoniteCohorts c;for(const auto& i:values)c.Observe(i);return c.Complete();};check(complete(components));
 scanner::DragoniteCohorts core;for(const auto& c:components)if(scanner::IdentifyDragoniteComponent(c).role<=4)core.Observe(c);check(core.CompleteRuntimeCore()&&!core.Complete());
 for(size_t i=0;i<components.size();++i){auto reduced=components;reduced.erase(reduced.begin()+i);check(!complete(reduced));}
 auto wrong=components;for(auto& c:wrong)if(c.internalName.ends_with("/compat/DeviceIdentity"))std::erase(c.literals,"dragonite-device-key-check");check(!complete(wrong));
 wrong=components;for(auto& c:wrong)if(c.internalName.ends_with("/compat/NetBuf"))c.methodFlags.clear();check(!complete(wrong));
 wrong=components;wrong[0].internalName="unrelated/"+wrong[0].internalName;check(!complete(wrong));
 wrong=components;wrong[0].superName="unrelated/Parent";check(!complete(wrong));
 scanner::DragoniteCohorts duplicated;for(int i=0;i<8;++i)duplicated.Observe(components[0]);check(!duplicated.Complete());
 scanner::class_analysis::ClassInfo fabric;fabric.internalName="net/fabricmc/loader/impl/accesswidener/AccessWidener";fabric.superName="java/lang/Object";fabric.literals={"net.fabricmc.loader.impl.lib.classtweaker.api.ClassTweakerReader","net.fabricmc.loader.impl.lib.classtweaker.api.ClassTweaker","net.fabricmc.loader.impl.accesswidener.AccessWidenerReader","net.fabricmc.loader.impl.accesswidener.AccessWidener"};for(const auto* s:scanner::DragoniteMarkers)fabric.literals.push_back(s);check(!scanner::IdentifyDragoniteComponent(fabric).role);
 scanner::Detection d;d.message="Dragonite loader archive identified (review)";d.evidence="PRIVATE_PATTERN_ADDRESS";auto publicText=report::DescribeFinding(d,d.message);check(publicText.name=="Dragonite loader components (review)"&&publicText.explanation.find("PRIVATE_")==std::string::npos);
 check(scanner::IsSuppliedDragoniteArchive("e282a98836e5bc12f40b553a6561c1e1d813b81c2b3b85b7ed8f9349cf84bb7e"));check(!scanner::IsSuppliedDragoniteArchive(std::string(64,'0')));
 std::cout<<"PASS "<<checks<<" Dragonite controls over "<<count<<" supplied classes; Fabric-only, partial, duplicate and wrong-namespace controls rejected; no Java code executed\n";
 }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
