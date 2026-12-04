#pragma once
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <string_view>
namespace scanner::detail {
inline constexpr size_t NoBufferCandidate = static_cast<size_t>(-1);
// Caller-supplied byte prefixes only. Negative entries match any byte.
// No rule names, verdicts, process access or hardcoded scanner patterns.
size_t FindBufferCandidate(std::span<const unsigned char> bytes,size_t begin,size_t candidateEnd,
    std::initializer_list<std::initializer_list<int>> prefixes);
size_t FindNonzeroByte(std::span<const unsigned char> bytes,size_t begin,size_t end);
// Caller-supplied unsigned threshold; no PE or detection policy in this helper.
size_t FindU32AtLeast(std::span<const uint32_t> values,size_t begin,size_t end,uint32_t minimum);
// Caller-supplied run of zero uint64 words followed by a nonzero word.
// Byte buffer only; no JVM, executable-page or detection policy.
size_t FindZeroU64Prefix(std::span<const unsigned char> bytes,size_t begin,size_t candidateEnd,size_t zeroWords);
size_t FindBufferText(std::string_view bytes,std::string_view needle,size_t begin=0);
}
