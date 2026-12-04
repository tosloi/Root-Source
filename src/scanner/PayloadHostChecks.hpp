#pragma once
#include "scanner/MemoryScanner.hpp"
#include <Windows.h>
namespace scanner {
struct PayloadHostReview {
    bool available{},stable{},managed{};size_t bytes{},resources{},images{},arrays{};std::string reason;
};
__declspec(noinline) PayloadHostReview ReviewPayloadHostFile(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel,size_t byteLimit=32*1024*1024);
void ReviewRunningPayloadHosts(ScanSummary& summary,const std::atomic<bool>& cancel);
}
