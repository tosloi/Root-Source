#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <vector>
#include <string>
namespace scanner::detail {
struct ImportThunkRow {uintptr_t identifier{},destination{},slot{};size_t index{};MEMORY_BASIC_INFORMATION page{};bool pageAvailable{};};
struct ImportThunkMetadata {
 std::vector<ImportThunkRow> outsideOwner;
 size_t validIdentifiers{},invalidIdentifiers{};
 bool terminated{},readFailed{};
};
struct AsciiMetadata {std::string value;bool terminated{};};
AsciiMetadata CollectImageAscii(HANDLE process,uintptr_t base,size_t extent,uint32_t rva,size_t capacity,
 unsigned char minimum,unsigned char maximum,std::chrono::steady_clock::time_point deadline,const std::atomic<bool>& cancel);
// Bounded PE64 metadata facts only. No rule labels, verdicts or process writes.
// Zero and owner-range destinations are ordinary address-range facts; actual
// Page information is captured without interpretation; execution permission,
// memory-type and stability decisions stay with the protected caller.
ImportThunkMetadata CollectImportThunkMetadata(HANDLE process,uintptr_t base,size_t extent,
 uint32_t identifierRva,uint32_t destinationRva,size_t capacity,
 std::chrono::steady_clock::time_point deadline,const std::atomic<bool>& cancel);
}
