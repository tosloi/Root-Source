#pragma once
#include <string>
#if defined(ROOT_USE_AEGIS) && !defined(ROOT_TECHNICAL_REPORT)
#include "protection/AegisString.hpp"
#define ROOT_STRING(value) ROOT_AEGIS_STRING(value)
#elif defined(ROOT_USE_VMP)
#include <VMProtectSDK.h>
#include <stdexcept>
namespace protection {
// Copy into owned storage before releasing the SDK buffer. Do not return a
// pointer/string_view into VMProtect-owned memory.
inline std::string CopyProtectedString(const char* value) {
    if (!value) throw std::runtime_error("Protected string unavailable");
    struct Release { const char* value; ~Release(){VMProtectFreeString(value);} } release{value};
    return std::string(value);
}
}
#define ROOT_STRING(value) ::protection::CopyProtectedString(VMProtectDecryptStringA(value))
#else
#define ROOT_STRING(value) std::string(value)
#endif

// Stable storage is required by static rule tables containing string_view/const char*.
// Each call site owns one immutable decoded string for the process lifetime.
#define ROOT_CSTR(value) ([]()->const char* {static const std::string owned=ROOT_STRING(value);return owned.c_str();}())
