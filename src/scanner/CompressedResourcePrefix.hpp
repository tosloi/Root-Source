#pragma once
#include <string_view>
namespace scanner {
// Recognizes framing only. Compression is not an indicator of intent.
inline bool HasCompressedResourceHeader(std::string_view b){
 if(b.size()<2)return false;const auto a=static_cast<unsigned char>(b[0]),c=static_cast<unsigned char>(b[1]);
 return (a==0x1f&&c==0x8b)||((a&15)==8&&(a>>4)<=7&&((unsigned(a)<<8)|c)%31==0);
}
}
