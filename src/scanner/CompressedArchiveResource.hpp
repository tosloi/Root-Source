#pragma once
#include "scanner/CompressedResourcePrefix.hpp"
#include <miniz.h>
#include <miniz_tinfl.h>
#include <atomic>
#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
namespace scanner {
struct CompressedArchiveResource {bool valid{},limited{};std::string bytes,reason,format;};
// One complete zlib stream or up to eight concatenated gzip members. No raw
// DEFLATE guessing, dictionaries, arbitrary byte search, files or execution.
inline CompressedArchiveResource DecodeCompressedArchiveResource(std::string_view b,const std::atomic<bool>& cancel,size_t limit){
 CompressedArchiveResource result;if(!HasCompressedResourceHeader(b))return result;
 result.format=static_cast<unsigned char>(b[0])==0x1f?"gzip":"zlib";
 auto fail=[&](const char* why,bool limited=false){result.valid=false;result.bytes.clear();result.reason=why;result.limited=limited;return result;};
 if(cancel)return fail("cancelled",true);
 if(!limit||limit>8*1024*1024||b.size()>8*1024*1024)return fail("input/output allowance",true);
 auto le16=[&](size_t at){return unsigned(static_cast<unsigned char>(b[at]))|(unsigned(static_cast<unsigned char>(b[at+1]))<<8);};
 auto le32=[&](size_t at){uint32_t value=0;for(unsigned i=0;i<4;++i)value|=uint32_t(static_cast<unsigned char>(b[at+i]))<<(i*8);return value;};
 size_t inputAt=0,outputAt=0;unsigned members=0;
 result.bytes.resize(limit+1); // One extra byte distinguishes exact fit from overflow.
 do{
  if(cancel)return fail("cancelled",true);
  if(++members>8)return fail("member allowance",true);
  size_t streamAt=inputAt;bool zlib=result.format=="zlib";
  if(!zlib){
   if(b.size()-inputAt<18||static_cast<unsigned char>(b[inputAt])!=0x1f||static_cast<unsigned char>(b[inputAt+1])!=0x8b||b[inputAt+2]!=8)return fail("gzip framing");
   const auto flags=static_cast<unsigned char>(b[inputAt+3]);if(flags&0xe0)return fail("gzip reserved flags");streamAt=inputAt+10;
   if(flags&4){if(b.size()-streamAt<2)return fail("gzip extra field");auto n=le16(streamAt);streamAt+=2;if(n>b.size()-streamAt)return fail("gzip extra extent");streamAt+=n;}
   for(unsigned flag:{8u,16u})if(flags&flag){auto end=b.find('\0',streamAt);if(end==b.npos)return fail("gzip text extent");streamAt=end+1;}
   if(streamAt-inputAt>65536)return fail("gzip header allowance",true);
   if(flags&2){if(b.size()-streamAt<2)return fail("gzip header checksum extent");if((mz_crc32(MZ_CRC32_INIT,reinterpret_cast<const unsigned char*>(b.data()+inputAt),streamAt-inputAt)&0xffff)!=le16(streamAt))return fail("gzip header checksum");streamAt+=2;}
  }else if(static_cast<unsigned char>(b[1])&0x20)return fail("zlib dictionary unsupported",true);
  tinfl_decompressor state{};tinfl_init(&state);
  size_t consumed=b.size()-streamAt,produced=result.bytes.size()-outputAt;
  const auto status=tinfl_decompress(&state,reinterpret_cast<const mz_uint8*>(b.data()+streamAt),&consumed,
    reinterpret_cast<mz_uint8*>(result.bytes.data()+outputAt),reinterpret_cast<mz_uint8*>(result.bytes.data()+outputAt),&produced,
    TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF|(zlib?TINFL_FLAG_PARSE_ZLIB_HEADER:0));
  if(produced>limit-outputAt)return fail("decoded byte allowance",true);
  if(status!=TINFL_STATUS_DONE)return fail(status==TINFL_STATUS_HAS_MORE_OUTPUT?"decoded byte allowance":"compressed stream/checksum",status==TINFL_STATUS_HAS_MORE_OUTPUT);
  inputAt=streamAt+consumed;
  if(!zlib){
   if(b.size()-inputAt<8)return fail("gzip trailer extent");
   if(le32(inputAt)!=mz_crc32(MZ_CRC32_INIT,reinterpret_cast<const unsigned char*>(result.bytes.data()+outputAt),produced)||le32(inputAt+4)!=produced)return fail("gzip checksum/size");
   inputAt+=8;
  }else if(inputAt!=b.size())return fail("zlib trailing content");
  outputAt+=produced;
 }while(inputAt<b.size());
 if(cancel)return fail("cancelled",true);
 result.bytes.resize(outputAt);result.valid=true;return result;
}
}
