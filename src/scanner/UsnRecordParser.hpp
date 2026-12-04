#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winioctl.h>
#include <array>
#include <cstddef>
#include <cstring>
#include <span>
#include <string>

namespace scanner {
enum class UsnParseStatus { Valid, Unsupported, Invalid };
struct ParsedUsnRecord {
    UsnParseStatus status{UsnParseStatus::Invalid};
    size_t length{};
    uint32_t reason{};
    uint64_t timestamp{};
    std::array<unsigned char,16> parentId{};
    bool parentId128{};
    std::wstring name;
};
// Copy headers and UTF-16 names: a returned buffer need not be C++-aligned.
inline ParsedUsnRecord ParseUsnRecord(std::span<const unsigned char> bytes) {
    ParsedUsnRecord out;
    if(bytes.size()<sizeof(USN_RECORD_COMMON_HEADER))return out;
    USN_RECORD_COMMON_HEADER common{};std::memcpy(&common,bytes.data(),sizeof(common));
    if(common.RecordLength<sizeof(common)||common.RecordLength>bytes.size()||common.RecordLength%8)return out;
    out.length=common.RecordLength;
    size_t fixed{},nameOffset{},nameLength{};
    if(common.MajorVersion==2){
        fixed=offsetof(USN_RECORD_V2,FileName);if(out.length<fixed)return out;
        USN_RECORD_V2 record{};std::memcpy(&record,bytes.data(),fixed);
        nameOffset=record.FileNameOffset;nameLength=record.FileNameLength;
        std::memcpy(out.parentId.data(),&record.ParentFileReferenceNumber,sizeof(record.ParentFileReferenceNumber));
        out.reason=record.Reason;out.timestamp=static_cast<uint64_t>(record.TimeStamp.QuadPart);
    }else if(common.MajorVersion==3){
        fixed=offsetof(USN_RECORD_V3,FileName);if(out.length<fixed)return out;
        USN_RECORD_V3 record{};std::memcpy(&record,bytes.data(),fixed);out.parentId128=true;
        nameOffset=record.FileNameOffset;nameLength=record.FileNameLength;
        std::memcpy(out.parentId.data(),&record.ParentFileReferenceNumber,sizeof(record.ParentFileReferenceNumber));
        out.reason=record.Reason;out.timestamp=static_cast<uint64_t>(record.TimeStamp.QuadPart);
    }else{out.status=UsnParseStatus::Unsupported;return out;}
    if(!nameLength||nameOffset<fixed||nameOffset%2||nameLength%2||nameOffset>out.length||nameLength>out.length-nameOffset)return out;
    static_assert(sizeof(wchar_t)==2);
    out.name.resize(nameLength/2);std::memcpy(out.name.data(),bytes.data()+nameOffset,nameLength);
    // These are basenames, not paths. Reject embedded separators and NULs.
    if(out.name.find_first_of(std::wstring(L"\\/\0",3))!=std::wstring::npos){out.name.clear();return out;}
    out.status=UsnParseStatus::Valid;return out;
}
}
