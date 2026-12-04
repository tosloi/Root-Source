#include "scanner/ClassAnalysis.hpp"
#include "scanner/ModScanner.hpp"
#include "report/PublicFinding.hpp"
#include "jvm_injection_fixtures.hpp"
#include "mod_fixtures.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{
 unsigned checks=0;auto expect=[&](bool ok,const char* text){++checks;if(!ok)throw std::runtime_error(text);};
 bool bounded=false;try{size_t c=512*1024,l=0,a=0;scanner::class_analysis::ParseClass(injection_fixture::DeclarationHeavyClass(),c,l,a);}catch(const std::runtime_error& e){bounded=std::string(e.what())=="Class member declaration memory bound";}
 expect(bounded,"reused long member metadata is bounded by expanded declarations");
 mod_fixture::Owned files;files.Create();std::atomic<bool> cancel=false;
 for(const auto* mode:{"unsafe","anonymous","compiler","classpath","transformer"}){
  auto calls=injection_fixture::Calls(mode);
  for(const auto* variant:{"normal","unused","unreachable","lookalike","wrong-descriptor","wrong-kind","truncated-code"}){
   const auto bytes=injection_fixture::Class(calls,variant);size_t c=512*1024,l=0,a=0;auto info=scanner::class_analysis::ParseClass(bytes,c,l,a);
   expect(info.extent==bytes.size(),"complete class structure");size_t found=0;
   for(const auto& method:info.code)found+=scanner::JvmMethodCapabilityReviews(method.calls).size();
   const bool positive=std::string(variant)=="normal";expect(found==(positive?1:0),"typed reachable positive or negative");
   auto filename=std::string(mode)+"-"+variant+".jar";files.Write(filename.c_str(),mod_fixture::Zip({{"fixture/InjectionReview.class",bytes}}));
   std::vector<std::filesystem::path> paths{files.root/L"mods"/filename};scanner::ScanSummary result;
   scanner::ScanMods("javaw.exe --gameDir \""+files.root.string()+"\"",result,cancel,nullptr,nullptr,&paths);
   size_t actual=0;for(const auto& d:result.detections)if(d.sourceFile==(files.root/L"mods"/filename).string()&&d.message.find(" in one method (review)")!=d.message.npos){
    ++actual;expect(d.severity==scanner::Severity::Suspicious,"capability remains review");
    auto privateFinding=d;privateFinding.evidence="PRIVATE_RULE_ADDRESS_AND_THRESHOLD_SENTINEL";
    auto publicFinding=report::DescribeFinding(privateFinding,d.message);
    expect(publicFinding.name.find("one method")==std::string::npos&&publicFinding.name.find("Class bytes")==std::string::npos,"curated public capability label");
    expect((publicFinding.name+publicFinding.explanation+publicFinding.nextStep).find("PRIVATE_RULE")==std::string::npos,"raw evidence never interpolated");
    expect(d.evidence.find("execution was established")==std::string::npos||d.evidence.find("No receiver/data-flow")!=std::string::npos,"static scope explicit");
   }
   expect(actual==(positive?1:0),"production archive route");
  }
  // A lone API is an ordinary capability, not a connected injection review.
  for(const auto& call:calls){auto bytes=injection_fixture::Class({call});size_t c=512*1024,l=0,a=0;auto info=scanner::class_analysis::ParseClass(bytes,c,l,a);
   size_t count=0;for(const auto& method:info.code)count+=scanner::JvmMethodCapabilityReviews(method.calls).size();expect(count==0,"isolated API negative");}
 }
 std::cout<<"PASS "<<checks<<" five JVM injection-capability gaps, class parser, production mod archive route, isolated/unused/unreachable/lookalike/descriptor/invocation-kind/truncation negatives; fixture code never executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
