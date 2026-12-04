#include "scanner/EmbeddedExecutor.hpp"
#include "jvm_injection_fixtures.hpp"
#include "embedded_payload_fixtures.hpp"
#include "mod_fixtures.hpp"
#include <iostream>
int main(){try{
 bool bounded=false;try{size_t c=131072,l=0,a=0;scanner::class_analysis::ParseClass(injection_fixture::DeclarationHeavyClass(),c,l,a);}catch(const std::runtime_error& e){bounded=std::string(e.what())=="Class member declaration memory bound";}
 if(!bounded)throw std::runtime_error("expanded member metadata not bounded");
 std::vector<std::string> seeds;for(auto mode:{"unsafe","anonymous","compiler","classpath","transformer"})seeds.push_back(injection_fixture::Class(injection_fixture::Calls(mode)));
 for(auto role:{"boot","loader","dispatch"})seeds.push_back(injection_fixture::AgentClass("random/package",role));
 uint32_t state=0x5f641aac;auto next=[&](){state^=state<<13;state^=state>>17;state^=state<<5;return state;};std::atomic<bool> cancel=false;
 unsigned parsed=0,containers=0;
 for(unsigned i=0;i<6000;++i){auto bytes=seeds[i%seeds.size()];
  if(i%3==0)bytes.resize(next()%(bytes.size()+1));else for(unsigned j=0;j<1+i%6;++j)bytes[next()%bytes.size()]=char(next());
  try{size_t code=128*1024,literal=0,builder=0;auto info=scanner::class_analysis::ParseClass(bytes,code,literal,builder);++parsed;
   scanner::ExecutorCohorts cohorts;cohorts.Observe(info);if(cohorts.Findings().size()>32)throw std::logic_error("cohort bound");
   for(const auto& method:info.code)if(scanner::JvmAdditionalInjectionReviews(method.calls).size()>5)throw std::logic_error("review bound");
  }catch(const std::runtime_error&){}
  if(i<600){auto zip=mod_fixture::Zip({{"a",bytes},{"b",seeds[5]},{"c",seeds[6]}});auto host=payload_fixture::Native()+zip;
   if(i%4==0)host.resize(next()%(host.size()+1));else if(i%4==1)host[1024+next()%zip.size()]=char(next());
   const auto r=scanner::InspectEmbeddedExecutors(host,cancel);++containers;
   if(r.archives>8||r.classes>256||r.resources>512||r.findings.size()>256)throw std::runtime_error("container bound");
   for(const auto& f:r.findings)if(f.components.size()<2||f.components.size()>256||f.offset>host.size()||f.size>host.size()-f.offset)throw std::runtime_error("finding bound");
  }
 }
 std::cout<<"PASS 6600 deterministic class/embedded-ZIP mutations, "<<parsed<<" parsed class variants and "<<containers<<" container cases; no code executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
