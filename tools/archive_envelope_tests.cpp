#include "scanner/ArchiveResourceEnvelope.hpp"
#include "mod_fixtures.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{
 unsigned checks=0;auto check=[&](bool ok,const char* reason){++checks;if(!ok)throw std::runtime_error(reason);};std::atomic<bool> cancel=false;
 const auto zip=mod_fixture::Zip({{"ordinary.txt","owned ordinary data"}});
 auto hex=[](const std::string& s){std::string out;for(auto b:s){out+="0123456789abcdef"[uint8_t(b)>>4];out+="0123456789abcdef"[uint8_t(b)&15];}return out;};
 auto xorBytes=[](std::string s){for(auto& b:s)b=char(uint8_t(b)^0xa7);return s;};
 auto decode=[&](const std::string& s,size_t cap=1024*1024){return scanner::DecodeArchiveEnvelope(s,cancel,cap,std::chrono::steady_clock::now()+std::chrono::seconds(2));};
 for(const auto& s:{hex(zip),xorBytes(zip),std::string("owned prefix\n")+zip}){auto r=decode(s);check(r.valid&&r.bytes==zip,"exact reconstructed archive bytes");check(!decode(s,1).valid,"shared allowance respected");}
 auto invalid=hex(zip);invalid[10]='x';check(!decode(invalid).valid,"invalid hex digit");invalid.pop_back();check(!decode(invalid).valid,"odd hex length");
 check(!decode("H4sIbad!").valid,"bad Base64/compressed wrapper");check(!decode("ordinary resource").valid,"ordinary data not a candidate");
 cancel=true;auto stopped=decode(hex(zip));check(stopped.limited&&!stopped.valid&&stopped.bytes.empty(),"cancelled without output");cancel=false;
 size_t cap=1024*1024;auto timed=scanner::DecodeArchiveEnvelope(hex(zip),cancel,cap,std::chrono::steady_clock::now());check(timed.limited&&!timed.valid,"expired deadline");
 const auto source=hex(zip);uint32_t state=0x456abc91;for(unsigned i=0;i<2000;++i){state^=state<<13;state^=state>>17;state^=state<<5;auto bytes=i%2?source:xorBytes(zip);if(i%3==0)bytes.resize(state%(bytes.size()+1));else bytes[state%bytes.size()]^=char(1+(state%255));auto result=decode(bytes,65536);check(result.bytes.size()<=65536&&(!result.valid?result.bytes.empty():true),"mutation output bounded; incomplete content never returned");}
 std::cout<<"PASS "<<checks<<" envelope reconstruction, malformed/cancellation/deadline/allowance and mutation controls; no decoded content executed\n";return 0;
}catch(const std::exception&e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}}
