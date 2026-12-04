#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/ModScanner.hpp"
#include "jvm_injection_fixtures.hpp"
#include "mod_fixtures.hpp"
#include <iostream>
#include <stdexcept>
std::string Encode(const std::string& b){static constexpr char digits[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";std::string out;
 for(size_t i=0;i<b.size();i+=3){uint32_t value=static_cast<unsigned char>(b[i])<<16;if(i+1<b.size())value|=static_cast<unsigned char>(b[i+1])<<8;if(i+2<b.size())value|=static_cast<unsigned char>(b[i+2]);out+=digits[value>>18];out+=digits[(value>>12)&63];out+=i+1<b.size()?digits[(value>>6)&63]:'=';out+=i+2<b.size()?digits[value&63]:'=';}return out;}
std::string LiteralClass(const std::string& literal){if(literal.size()>65535)throw std::runtime_error("fixture literal bound");auto out=mod_fixture::Class("fixture/UnusedArchive");std::string entry(1,1);injection_fixture::U2(entry,unsigned(literal.size()));entry+=literal;entry+=char(8);injection_fixture::U2(entry,5);out[8]=0;out[9]=7;out.insert(out.size()-14,entry);return out;}
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct StopProtection{~StopProtection(){protection::Shutdown();}} stopProtection;
 if(scanner::UserSignatures.size()!=1005)return 11;
#endif
unsigned checks=0;auto expect=[&](bool b,const char* why){++checks;if(!b)throw std::runtime_error(why);};std::atomic<bool> cancel=false;
 const auto boot=injection_fixture::AgentClass("random/package","boot"),loader=injection_fixture::AgentClass("random/package","loader");const auto payload=mod_fixture::Zip({{"a.class",boot},{"b.class",loader}});const auto encoded=Encode(payload);
 auto inspect=[&](const std::map<std::string,std::string>& members){mod_fixture::Owned files;files.Create();files.Write("encoded.jar",mod_fixture::Zip(members));std::vector<std::filesystem::path> paths{files.root/L"mods"/"encoded.jar"};scanner::ScanSummary summary;scanner::ScanMods("javaw.exe",summary,cancel,nullptr,nullptr,&paths);size_t hits=0;for(const auto& d:summary.detections)if(d.message=="Java executor agent components (review)"){++hits;expect(d.severity==scanner::Severity::Suspicious,"encoded components remain review");}return hits;};
 expect(inspect({{"assets/ordinary.data",encoded}})==1,"Base64 resource routed by content, not filename");
 const auto klass=LiteralClass(encoded);
 expect(inspect({{"fixture/UnusedArchive.class",klass}})==1,"possibly unused class literal archive reviewed");
 expect(inspect({{"fixture/UnusedArchive.class",mod_fixture::Class("fixture/UnusedArchive",{encoded})}})==0,"untyped unused UTF8 entry alone is not a String literal");
 std::string wrapped=" \r\n";for(size_t i=0;i<encoded.size();++i){wrapped+=encoded[i];if(i%60==59)wrapped+='\n';}
 expect(inspect({{"fixture/UnusedArchive.class",LiteralClass(wrapped)}})==1,"literal whitespace handled by strict decoder");
 expect(inspect({{"assets/ordinary.data",encoded},{"fixture/UnusedArchive.class",klass}})==1,"same cohort in resource/literal deduplicated");
 expect(inspect({{"assets/ordinary.data",Encode(mod_fixture::Zip({{"ordinary.txt","Documentation only."}}))}})==0,"ordinary encoded archive negative");
 expect(inspect({{"fixture/UnusedArchive.class",LiteralClass(Encode("defineClass agentmain executor documentation"))}})==0,"encoded names alone negative");
 expect(inspect({{"assets/ordinary.data",encoded+"!"}})==0,"invalid encoded suffix rejected");
 expect(inspect({{"assets/ordinary.data",encoded.substr(0,encoded.size()-1)}})==0,"truncated encoding rejected");
 expect(inspect({{"assets/ordinary.data","UEsD===="}})==0,"prefix-only hint never a finding");
 auto corrupt=payload;const auto central=corrupt.find(std::string("PK\x01\x02",4));if(central==corrupt.npos)throw std::runtime_error("fixture central directory missing");corrupt[central+16]^=1;expect(inspect({{"assets/ordinary.data",Encode(corrupt)}})==0,"corrupt reconstructed member cannot identify a complete cohort");
 
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS "<<checks<<" Base64 resource/class-literal archive routing, deduplication, unused/ordinary/text/truncation/corruption controls; no code executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
