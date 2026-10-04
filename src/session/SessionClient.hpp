#pragma once
#include <string>
#include "scanner/MemoryScanner.hpp"
namespace session {
struct Config {
    bool linked{};
    std::string pin, id, origin, token;
};
struct UploadResult { bool success{}; std::string message; };
Config LoadEmbeddedConfig();
std::string SerializeResult(const scanner::ScanSummary& summary, long long seconds);
UploadResult Upload(const Config& config, const std::string& payload);
}
