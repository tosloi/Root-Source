#include "scanner/EmbeddedExecutor.hpp"
#include "scanner/ModScanner.hpp"
#include "jvm_injection_fixtures.hpp"
#include "mod_fixtures.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
std::string Read(const std::filesystem::path& path){std::ifstream in(path,std::ios::binary);return {std::istreambuf_iterator<char>(in),{}};}
int main(int argc,char** argv){try{
 unsigned checks=0;auto expect=[&](bool ok,const char* reason){++checks;if(!ok)throw std::runtime_error(reason);};
 auto parse=[&](const std::string& b){size_t c=512*1024,l=0,a=0;auto info=scanner::class_analysis::ParseClass(b,c,l,a);expect(info.extent==b.size(),"complete parsed fixture");return info;};
 const auto boot=injection_fixture::AgentClass("random/package","boot"),loader=injection_fixture::AgentClass("random/package","loader"),dispatch=injection_fixture::AgentClass("random/package","dispatch");
 scanner::ExecutorCohorts cohorts;cohorts.Observe(parse(boot));expect(cohorts.Findings().empty(),"bootstrap alone insufficient");cohorts.Observe(parse(loader));cohorts.Observe(parse(dispatch));expect(cohorts.Findings().size()==1&&cohorts.Findings()[0].size()==3,"three coherent relocated components");
 for(const auto& variant:{"wrong-properties","missing-entry","instance-entry"}){scanner::ExecutorCohorts c;c.Observe(parse(injection_fixture::AgentClass("random/package","boot",variant)));c.Observe(parse(loader));expect(c.Findings().empty(),"bootstrap negatives");}
 for(const auto& variant:{"wrong-super","unused","unreachable"}){scanner::ExecutorCohorts c;c.Observe(parse(boot));c.Observe(parse(injection_fixture::AgentClass("random/package","loader",variant)));expect(c.Findings().empty(),"loader negatives");}
 {scanner::ExecutorCohorts c;c.Observe(parse(boot));c.Observe(parse(injection_fixture::AgentClass("different/root","loader")));expect(c.Findings().empty(),"unrelated package components cannot combine");}
 for(const auto& variant:{"unused","unreachable"}){scanner::ExecutorCohorts c;c.Observe(parse(boot));c.Observe(parse(injection_fixture::AgentClass("random/package","dispatch",variant)));expect(c.Findings().empty(),"dispatch call negatives");}
 std::atomic<bool> stop=false;const auto native=Read(argv[0]);
 std::map<std::string,std::string> members;for(int i=0;i<400;++i)members["a/"+std::to_string(i)+".class"]=mod_fixture::Class("ordinary/Library"+std::to_string(i));
 members["z/one.data"]=boot;members["z/two.data"]=loader;members["z/three.data"]=dispatch;
 const auto zip=mod_fixture::Zip(members);const auto inspection=scanner::InspectEmbeddedExecutors(native+zip,stop);
 expect(inspection.findings.size()==1&&inspection.findings[0].relocated&&inspection.findings[0].components.size()==3,"content-prioritized renamed resources after ordinary class budget");
 const auto duplicate=scanner::InspectEmbeddedExecutors(native+zip+zip,stop);expect(duplicate.findings.size()==1&&duplicate.archives==1,"identical embedded archive deduplication");
 const auto textOnly=mod_fixture::Zip({{"a",mod_fixture::Class("random/package/agent/Boot",{"random.package.agent.jar","random.package.agent.build","random.package.agent.d","agentmain","premain"})},{"b",mod_fixture::Class("random/package/agent/script/ScriptClassLoader",{"defineClass","java/util/Map"})}});
 expect(scanner::InspectEmbeddedExecutors(native+textOnly,stop).findings.empty(),"names and unused strings cannot form cohort");
 mod_fixture::Owned files;files.Create();files.Write("cohort.jar",mod_fixture::Zip({{"a.class",boot},{"b.class",loader},{"c.class",dispatch}}));
 std::vector<std::filesystem::path> paths{files.root/L"mods"/"cohort.jar"};scanner::ScanSummary summary;scanner::ScanMods("javaw.exe --gameDir \""+files.root.string()+"\"",summary,stop,nullptr,nullptr,&paths);
 size_t found=0;for(const auto& d:summary.detections)if(d.message=="Java executor agent components (review)"){++found;expect(d.severity==scanner::Severity::Suspicious,"cohort remains review");}expect(found==1,"production mod archive cohort");
 // Join related content only inside one physical root container. Per-archive
 // groups remain active so a full shared allowance cannot starve a later child.
 auto inspect=[&](const std::string& file,const std::string& bytes){
  mod_fixture::Owned isolated;isolated.Create();isolated.Write(file.c_str(),bytes);
  std::vector<std::filesystem::path> inputs{isolated.root/L"mods"/file};scanner::ScanSummary result;
  scanner::ScanMods("javaw.exe --gameDir \""+isolated.root.string()+"\"",result,stop,nullptr,nullptr,&inputs);size_t hits=0;
  for(const auto& d:result.detections)if(d.message=="Java executor agent components (review)")++hits;return hits;
 };
 const auto split=mod_fixture::Zip({{"a.jar",mod_fixture::Zip({{"a.class",boot}})},{"b.jar",mod_fixture::Zip({{"b.class",loader}})},{"c.jar",mod_fixture::Zip({{"c.class",dispatch}})}});
 expect(inspect("split.jar",split)==1,"related cohort split across nested archives detected once");
 expect(inspect("complete-child.jar",mod_fixture::Zip({{"a.jar",mod_fixture::Zip({{"a.class",boot},{"b.class",loader},{"c.class",dispatch}})}}))==1,"child and aggregate observations deduplicated");
 expect(inspect("unrelated.jar",mod_fixture::Zip({{"a.jar",mod_fixture::Zip({{"a.class",boot}})},{"b.jar",mod_fixture::Zip({{"b.class",injection_fixture::AgentClass("unrelated/root","loader")}})}}))==0,"cross-package children cannot combine");
 std::map<std::string,std::string> noise;for(unsigned i=0;i<32;++i)noise["noise"+std::to_string(i)+".class"]=injection_fixture::AgentClass("noise/root"+std::to_string(i),"boot");
 expect(inspect("bounded.jar",mod_fixture::Zip({{"a.jar",mod_fixture::Zip(noise)},{"z.jar",mod_fixture::Zip({{"a.class",boot},{"b.class",loader}})}}))==1,"local complete cohort survives shared namespace allowance exhaustion");
 {mod_fixture::Owned unrelatedFiles;unrelatedFiles.Create();unrelatedFiles.Write("boot-only.jar",mod_fixture::Zip({{"a.class",boot}}));unrelatedFiles.Write("loader-only.jar",mod_fixture::Zip({{"b.class",loader}}));
  scanner::ScanSummary result;scanner::ScanMods("javaw.exe --gameDir \""+unrelatedFiles.root.string()+"\"",result,stop);size_t hits=0;for(const auto& d:result.detections)hits+=d.message=="Java executor agent components (review)";expect(hits==0,"different root input archives cannot combine");}
 if(argc==2){const auto actual=scanner::InspectEmbeddedExecutors(Read(argv[1]),stop);expect(!actual.findings.empty()&&actual.findings.front().relocated,"supplied updated executable detected without execution");}
 std::cout<<"PASS "<<checks<<" relocated executor cohorts, resource/class ordering, repeated archives, production mod routing and ordinary/name-only/cross-package/unused/unreachable negatives; supplied code never executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
