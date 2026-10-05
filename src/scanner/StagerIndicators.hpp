#pragma once
#include <string>
#include <string_view>
#include <cctype>

namespace scanner {
// Co-located staging indicators, not proof of execution or target attribution.
inline bool HasLocalhostStagerIndicators(std::string_view bytes) {
    auto matches = [](std::string text) {
        for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        auto has = [&](const char* token) { return text.find(token) != std::string::npos; };
        const bool endpoint = has("http://localhost:") || has("https://localhost:") ||
            has("http://127.0.0.1:") || has("https://127.0.0.1:") || has("http://[::1]:") || has("https://[::1]:");
        const bool transfer = has("downloaddata") || has("getbytearrayasync") || has("downloadstring");
        const bool remoteMemory = has("writeprocessmemory") || has("ntwritevirtualmemory");
        const bool target = has("javaw") || has("minecraft");
        return endpoint && transfer && remoteMemory && target;
    };
    if (matches(std::string(bytes))) return true;
    // .NET strings are UTF-16LE. Test both alignments without joining across
    // non-ASCII characters, which would manufacture marker text.
    for (size_t alignment = 0; alignment < 2; ++alignment) {
        std::string decoded;
        decoded.reserve(bytes.size() / 2);
        for (size_t i = alignment; i + 1 < bytes.size(); i += 2)
            decoded.push_back(bytes[i + 1] == 0 && static_cast<unsigned char>(bytes[i]) < 128 ? bytes[i] : '\0');
        if (matches(std::move(decoded))) return true;
    }
    return false;
}
}
