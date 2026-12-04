#pragma once
#include <atomic>
#include <chrono>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>
namespace scanner::detail {
// Generic metadata selection. All policy values are supplied by the caller;
// this module contains no finding names, rule operands or verdict emission.
struct FileWalkPolicy {
 std::vector<std::string_view> excludedNames,excludedPrefixes,excludedPathParts,extensions;
 std::vector<std::string_view> ageOverrideAll,ageOverrideAny;
 std::string_view alternateAgeExtension;
 std::filesystem::file_time_type now{};
 std::filesystem::file_time_type::duration age{},alternateAge{};
 void (*progress)(size_t){};
};
struct FileWalkCandidate {
 std::filesystem::path path;
 std::string lowerName,lowerPath,extension;
 std::filesystem::file_time_type modified{};
 bool timeError{};
};
class NativeFileWalk {
 std::error_code error_;
 std::filesystem::recursive_directory_iterator current_,end_;
 bool advancePending_{};
public:
 explicit NativeFileWalk(const std::filesystem::path& root);
 bool Next(const FileWalkPolicy&,const std::atomic<bool>& cancel,size_t& visited,
           size_t maxVisited,size_t reported,size_t maxReported,FileWalkCandidate&);
};
}
