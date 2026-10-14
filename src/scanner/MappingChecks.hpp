#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
struct MappedImageEvidence {
    uintptr_t base{}, allocation{};
    uint32_t imageSize{};
    bool sectionOnly{};
};
struct MappingSnapshot {
    uint32_t pid{}; uint64_t created{};
    std::vector<MappedImageEvidence> images;
    std::vector<std::string> notes;
};
MappingSnapshot CaptureMappedImages(HANDLE process,const std::atomic<bool>& cancel);
void ReviewMappedImages(HANDLE process,const MappingSnapshot& before,ScanSummary& summary,const std::atomic<bool>& cancel);
enum class ThreadObservationKind { Start, Instruction, StackWord };
void RecordThreadMemoryObservation(HANDLE process,uint32_t tid,uintptr_t address,ThreadObservationKind kind,
    const MappingSnapshot& mappings,ScanSummary& summary);
bool InspectMappedImage(HANDLE process,uintptr_t base,MappedImageEvidence& evidence);
}
