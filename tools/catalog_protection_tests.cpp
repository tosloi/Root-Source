#include "scanner/UserSignatures.hpp"
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
#include <Windows.h>
#include <bcrypt.h>
#include <iostream>
#include <iomanip>
#include <sstream>
#pragma comment(lib,"bcrypt.lib")
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct Stop{~Stop(){protection::Shutdown();}} stop;
#endif
 std::string data;auto put=[&](uint32_t v){for(int i=0;i<4;++i)data+=char(v>>(i*8));};put(static_cast<uint32_t>(scanner::UserSignatures.size()));for(const auto& v:scanner::UserSignatures){put(static_cast<uint32_t>(v.size()));data+=v;}
 BCRYPT_ALG_HANDLE alg{};unsigned char hash[32]{};if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return 11;auto code=BCryptHash(alg,nullptr,0,reinterpret_cast<PUCHAR>(data.data()),ULONG(data.size()),hash,32);BCryptCloseAlgorithmProvider(alg,0);if(code<0)return 12;
 std::ostringstream text;for(auto b:hash)text<<std::hex<<std::setfill('0')<<std::setw(2)<<int(b);
 if(scanner::UserSignatures.size()!=1005||text.str()!="94be1e3dbc4b298209027a65b61a5a0e8116f5850952d7c1e8d240b48cfca8b6")return 13;
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS 1005 catalog entries match original compiled order, lengths and SHA-256; no rules printed\n";return 0;
}catch(...){return 15;}}
