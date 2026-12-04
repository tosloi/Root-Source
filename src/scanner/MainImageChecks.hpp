#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
void ReviewMainImageIdentity(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel,bool compareCode=false);
void ReviewImageCodeAt(HANDLE process,uintptr_t base,const std::wstring& path,ScanSummary& summary,const std::atomic<bool>& cancel,bool dll);
void ReviewMainImageCodeAt(HANDLE process,uintptr_t base,const std::wstring& path,ScanSummary& summary,const std::atomic<bool>& cancel);
// A textual mismatch is only a candidate; callers must verify distinct file identities.
enum class MainImageFileRelation { Unavailable, Same, Different };
MainImageFileRelation CompareMainImageFiles(const std::wstring& expected,const std::wstring& mapped);
bool MainImagePathMismatch(std::wstring expected,std::wstring mapped,bool stable,bool imageBacked);
}
