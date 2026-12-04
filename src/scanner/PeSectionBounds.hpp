#pragma once
#include <Windows.h>
#include <cstddef>
namespace scanner {
// The optional-header size is untrusted. IMAGE_FIRST_SECTION alone does not
// prove the returned section table lies inside the mapped file.
inline bool PeSectionTableFits(size_t fileSize,size_t ntOffset,WORD optionalSize,WORD sectionCount) {
    constexpr size_t prefix=sizeof(DWORD)+sizeof(IMAGE_FILE_HEADER);
    if(sectionCount<1||sectionCount>96||ntOffset>fileSize||prefix>fileSize-ntOffset)return false;
    const size_t optionalOffset=ntOffset+prefix;
    if(optionalSize<sizeof(WORD)||optionalSize>fileSize-optionalOffset)return false;
    const size_t sectionOffset=optionalOffset+optionalSize;
    return sectionCount<=(fileSize-sectionOffset)/sizeof(IMAGE_SECTION_HEADER);
}
}
