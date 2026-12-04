#include "scanner/CompressedArchiveResource.hpp"
#include "scanner/ModScanner.hpp"
#include "jvm_injection_fixtures.hpp"
#include "mod_fixtures.hpp"
#include <iostream>
#include <stdexcept>
namespace {
std::string Zlib(const std::string& b){mz_ulong size=mz_compressBound(static_cast<mz_ulong>(b.size()));std::string out(size,'\0');if(mz_compress2(reinterpret_cast<unsigned char*>(out.data()),&size,reinterpret_cast<const unsigned char*>(b.data()),static_cast<mz_ulong>(b.size()),6)!=MZ_OK)throw std::runtime_error("fixture compression");out.resize(size);return out;}
void Le(std::string& b,uint32_t n,unsigned count){while(count--){b+=char(n);n>>=8;}}
std::string Gzip(const std::string& b,bool decorated=false){auto z=Zlib(b);std::string out("\x1f\x8b\x08\0\0\0\0\0\0\xff",10);
 if(decorated){out[3]=30;Le(out,4,2);out+="abcd";out.append("owned.jar\0note\0",15);Le(out,mz_crc32(MZ_CRC32_INIT,reinterpret_cast<const unsigned char*>(out.data()),out.size()),2);}
 out+=z.substr(2,z.size()-6);Le(out,mz_crc32(MZ_CRC32_INIT,reinterpret_cast<const unsigned char*>(b.data()),b.size()),4);Le(out,static_cast<uint32_t>(b.size()),4);return out;}
}
int main(){try{unsigned checks=0;auto expect=[&](bool b,const char* message){++checks;if(!b)throw std::runtime_error(message);};std::atomic<bool> cancel=false;
 const std::string plain="root owned fixture";
 // Independent Python gzip/zlib reference streams, not the fixture compressor.
 const std::string gz("\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\x0a\x2b\xca\xcf\x2f\x51\xc8\x2f\xcf\x4b\x4d\x51\x48\xcb\xac\x28\x29\x2d\x4a\x05\x00\x83\x41\x62\xc4\x12\x00\x00\x00",38),zl("\x78\x9c\x2b\xca\xcf\x2f\x51\xc8\x2f\xcf\x4b\x4d\x51\x48\xcb\xac\x28\x29\x2d\x4a\x05\x00\x43\x68\x07\x29",26);
 auto decode=[&](const std::string& b,size_t max=1024*1024){return scanner::DecodeCompressedArchiveResource(b,cancel,max);};
 expect(decode(gz).valid&&decode(gz).bytes==plain&&decode(zl).valid&&decode(zl).bytes==plain,"independent Python standard-library reference streams");
 expect(decode(Zlib(plain)).bytes==plain&&decode(Zlib(plain)).valid,"zlib complete checksum");
 expect(decode(Gzip(plain)).bytes==plain&&decode(Gzip(plain)).valid,"gzip complete checksum/size");
 expect(decode(Gzip(plain,true)).bytes==plain&&decode(Gzip(plain,true)).valid,"gzip optional extra/name/comment/header CRC");
 expect(decode(Gzip(plain)+Gzip("more")).bytes==plain+"more","concatenated gzip members");
 expect(decode(Gzip(plain),plain.size()).valid,"exact output allowance valid");
 expect(!decode(Gzip(plain),plain.size()-1).valid&&decode(Gzip(plain),plain.size()-1).limited,"output allowance enforced");
 auto bad=Gzip(plain);bad[bad.size()-8]^=1;expect(!decode(bad).valid&&decode(bad).bytes.empty(),"gzip CRC mismatch rejected with no partial output");
 bad=Gzip(plain);bad[bad.size()-4]^=1;expect(!decode(bad).valid,"gzip size mismatch rejected");
 bad=Gzip(plain,true);bad[10]^=1;expect(!decode(bad).valid,"optional header corruption rejected");
 bad=Gzip(plain);bad[3]=char(0x80);expect(!decode(bad).valid,"reserved flags rejected");
 bad=Zlib(plain);bad.back()^=1;expect(!decode(bad).valid,"zlib adler mismatch rejected");
 expect(!decode(Zlib(plain)+"extra").valid&&!decode(Gzip(plain)+"extra").valid,"trailing bytes rejected");
 for(const auto& b:{Zlib(plain),Gzip(plain),Gzip(plain,true)})for(size_t i=0;i<b.size();++i)expect(!decode(b.substr(0,i)).valid,"every truncation rejected");
 std::string many;for(unsigned i=0;i<9;++i)many+=Gzip("x");expect(!decode(many).valid&&decode(many).limited,"gzip member allowance");
 expect(!decode(Gzip(std::string(100000,'x')),64).valid,"high expansion bounded");
 cancel=true;expect(!decode(Gzip(plain)).valid&&decode(Gzip(plain)).limited,"cancellation respected");cancel=false;
 const auto boot=injection_fixture::AgentClass("random/package","boot"),loader=injection_fixture::AgentClass("random/package","loader");
 const auto payload=mod_fixture::Zip({{"a.class",boot},{"b.class",loader}});
 auto inspect=[&](const std::string& b){mod_fixture::Owned files;files.Create();files.Write("compressed.jar",mod_fixture::Zip({{"assets/ordinary.data",b}}));std::vector<std::filesystem::path> paths{files.root/L"mods"/"compressed.jar"};scanner::ScanSummary summary;scanner::ScanMods("javaw.exe",summary,cancel,nullptr,nullptr,&paths);size_t hits=0;for(const auto& d:summary.detections)if(d.message=="Java executor agent components (review)"){++hits;expect(d.severity==scanner::Severity::Suspicious,"decoded cohort remains review");}return hits;};
 for(const auto& b:{Zlib(payload),Gzip(payload),Gzip(payload,true),Gzip(payload.substr(0,20))+Gzip(payload.substr(20))})expect(inspect(b)==1,"production finds complete compressed cohort");
 expect(inspect(Zlib(mod_fixture::Zip({{"ordinary.txt","Documentation only."}})))==0,"ordinary compressed archive negative");
 expect(inspect(Gzip("Java executor agent components defineClass agentmain"))==0,"compressed names/text alone negative");
 bad=Gzip(payload);bad[bad.size()-8]^=1;expect(inspect(bad)==0,"corrupt wrapper cannot create finding");
 uint32_t state=0xabc10927;auto next=[&]{state^=state<<13;state^=state>>17;state^=state<<5;return state;};
 for(unsigned i=0;i<2000;++i){auto b=i%2?Gzip(plain,true):Zlib(payload);if(i%3==0)b.resize(next()%(b.size()+1));else b[next()%b.size()]=char(next());auto r=decode(b,65536);expect(r.bytes.size()<=65536&&(!r.valid?r.bytes.empty():true),"mutation output bound");}
 std::cout<<"PASS "<<checks<<" bounded gzip/zlib checksums, optional fields, concatenated members, corruption/truncation/mutation controls and production cohort routing; no code executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
