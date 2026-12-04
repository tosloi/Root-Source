#pragma once
#include <Windows.h>
#include <atomic>
#include "scanner/MemoryScanner.hpp"
namespace scanner {void ReviewCapturedHookComponent(HANDLE,ScanSummary&,const std::atomic<bool>&);}
