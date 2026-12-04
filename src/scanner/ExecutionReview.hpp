#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <Windows.h>
namespace scanner {
inline bool RecentExecution(uint64_t executed,uint64_t now,uint64_t hours=2) {
    return executed&&now&&executed<=now&&hours>0&&hours<=24&&now-executed<=hours*3600ULL*10000000;
}
enum class FileSignatureState { Signed, Unsigned, Invalid, Unavailable };
struct FileSignatureEvidence {
    FileSignatureState state{FileSignatureState::Unavailable};
    LONG status{ERROR_FILE_NOT_FOUND};
    LONG embeddedStatus{ERROR_FILE_NOT_FOUND};
    LONG catalogStatus{TRUST_E_NOSIGNATURE};
    std::string method{"none"};
    std::string publisher;
    std::string issuer;
    std::vector<std::string> chain;
};
// Generic Authenticode trust only, never a kernel-policy approval or fresh
// revocation assertion. The optional stable handle is owned by the caller.
FileSignatureEvidence InspectFileSignature(const std::wstring& path, HANDLE stableHandle = nullptr);
std::string DescribeFileSignature(const FileSignatureEvidence& evidence);
FileSignatureState ReviewExecutableSignature(const std::wstring& path);
}
