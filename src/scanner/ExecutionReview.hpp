#pragma once
#include <cstdint>
#include <string>
namespace scanner {
inline bool RecentExecution(uint64_t executed,uint64_t now,uint64_t hours=2) {
    return executed&&now&&executed<=now&&hours>0&&hours<=24&&now-executed<=hours*3600ULL*10000000;
}
enum class FileSignatureState { Signed, Unsigned, Invalid, Unavailable };
FileSignatureState ReviewExecutableSignature(const std::wstring& path);
}
