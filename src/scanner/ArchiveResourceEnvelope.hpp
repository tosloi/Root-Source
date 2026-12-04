#pragma once
#include "scanner/ArchivePayloadEvidence.hpp"
#include "scanner/PayloadBase64.hpp"
#include "scanner/CompressedArchiveResource.hpp"
#include <chrono>
namespace scanner {
struct ArchiveEnvelope {bool valid{},limited{};std::string bytes,route;};
inline bool EnvelopeXorPrefix(std::string_view b){if(b.size()<4)return false;const auto key=uint8_t(b[0])^uint8_t('P');return key&&(uint8_t(b[1])^key)=='K'&&(uint8_t(b[2])^key)==3&&(uint8_t(b[3])^key)==4;}
inline bool EnvelopeBase64Prefix(std::string_view b){return HasBase64ArchivePrefix(b)||b.starts_with("H4sI")||b.starts_with("eJ")||b.starts_with("eN");}
inline bool EnvelopeHexPrefix(std::string_view b){return b.starts_with("504b")||b.starts_with("504B");}
// Candidate transforms only. The normal ZIP parser and per-entry CRC reads must
// independently validate the resulting content; wrapping alone emits no flag.
inline ArchiveEnvelope DecodeArchiveEnvelope(std::string_view input,const std::atomic<bool>& cancel,size_t& allowance,std::chrono::steady_clock::time_point deadline){
 ArchiveEnvelope out;if(input.empty()||input.size()>8*1024*1024)return out;
 std::string current;std::string_view bytes=input;
 auto bounded=[&](size_t cost){if(cancel||std::chrono::steady_clock::now()>=deadline||cost>allowance){out.limited=true;return false;}allowance-=cost;return true;};
 for(unsigned layer=0;layer<4;++layer){
  if(!bounded(bytes.size()))return out;
  if(ClassifyArchivePrefix(bytes)==ArchivePrefixKind::Zip){if(layer){out.bytes.assign(bytes);out.valid=true;}return out;}
  std::string next,route;
  if(EnvelopeXorPrefix(bytes)){const auto key=uint8_t(bytes[0])^uint8_t('P');next.resize(bytes.size());for(size_t i=0;i<bytes.size();++i){if((i&4095)==0&&(cancel||std::chrono::steady_clock::now()>=deadline)){out.limited=true;return out;}next[i]=char(uint8_t(bytes[i])^key);}route="single-byte transform";}
  else if(EnvelopeHexPrefix(bytes)){
   if(bytes.size()%2)return out;auto digit=[](unsigned char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;};next.resize(bytes.size()/2);
   for(size_t i=0;i<next.size();++i){if((i&4095)==0&&(cancel||std::chrono::steady_clock::now()>=deadline)){out.limited=true;return out;}int a=digit(bytes[2*i]),b=digit(bytes[2*i+1]);if(a<0||b<0)return out;next[i]=char((a<<4)|b);}route="hex resource";
  }else if(EnvelopeBase64Prefix(bytes)){auto decoded=DecodePayloadBase64(bytes,cancel,std::min<size_t>(8*1024*1024,allowance),deadline);if(!decoded.valid){out.limited=decoded.limited;return out;}next=std::move(decoded.bytes);route="Base64";}
  else if(HasCompressedResourceHeader(bytes)){auto decoded=DecodeCompressedArchiveResource(bytes,cancel,std::min<size_t>(8*1024*1024,allowance));if(!decoded.valid){out.limited=decoded.limited;return out;}next=std::move(decoded.bytes);route=decoded.format;}
  else {const auto at=bytes.substr(0,std::min<size_t>(4096,bytes.size())).find(std::string_view("PK\x03\x04",4),1);if(at==bytes.npos)return out;next.assign(bytes.substr(at));route="bounded prefixed archive";}
  if(next.empty()||!bounded(next.size()))return out;
  if(!out.route.empty())out.route+=" / ";out.route+=route;current=std::move(next);bytes=current;
 }
 if(ClassifyArchivePrefix(bytes)==ArchivePrefixKind::Zip){out.bytes.assign(bytes);out.valid=true;return out;}
 out.limited=true;return out;
}
}
