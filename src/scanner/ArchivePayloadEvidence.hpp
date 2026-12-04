#pragma once
#include <string_view>
#include "scanner/CompressedResourcePrefix.hpp"
#include <cstdint>
#include <cstring>
namespace scanner {
enum class ArchivePrefixKind {None,NativeCandidate,JavaClass,Zip,Png,Compressed,Base64Zip};
inline bool HasBase64ArchivePrefix(std::string_view b){return b.starts_with("UEsD")||b.starts_with("UEsF");}
inline ArchivePrefixKind ClassifyArchivePrefix(std::string_view bytes){
    if(HasBase64ArchivePrefix(bytes))return ArchivePrefixKind::Base64Zip;
    if(HasCompressedResourceHeader(bytes))return ArchivePrefixKind::Compressed;
    if(bytes.size()>=2&&bytes[0]=='M'&&bytes[1]=='Z')return ArchivePrefixKind::NativeCandidate;
    if(bytes.size()<4)return ArchivePrefixKind::None;
    const auto* p=reinterpret_cast<const unsigned char*>(bytes.data());
    if(p[0]==0xca&&p[1]==0xfe&&p[2]==0xba&&p[3]==0xbe)return ArchivePrefixKind::JavaClass;
    if(p[0]=='P'&&p[1]=='K'&&((p[2]==3&&p[3]==4)||(p[2]==5&&p[3]==6)))return ArchivePrefixKind::Zip;
    return ArchivePrefixKind::None;
}
inline bool HasBoundedPeSignature(std::string_view bytes){
    if(bytes.size()<64||ClassifyArchivePrefix(bytes)!=ArchivePrefixKind::NativeCandidate)return false;
    uint32_t offset{};memcpy(&offset,bytes.data()+0x3c,sizeof(offset));
    // Widen before subtracting/comparing: 0xfffffffc must never wrap to zero.
    const size_t at=offset;
    return at>=64&&at<=bytes.size()-4&&bytes[at]=='P'&&bytes[at+1]=='E'&&!bytes[at+2]&&!bytes[at+3];
}
}
