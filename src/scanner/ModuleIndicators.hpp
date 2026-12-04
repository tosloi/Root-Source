#pragma once
#include <string_view>

namespace scanner {
inline std::string_view ModuleFilename(std::string_view path) {
    const auto at=path.find_last_of("/\\");
    return at==std::string_view::npos?path:path.substr(at+1);
}
// Generic words and authentication-library names are not client identities.
// Match complete identifiers so exports such as reauthenticate cannot match eauth.
__declspec(noinline) inline std::string_view SpecificModuleIndicator(std::string_view lowerBytes) {
    constexpr std::string_view markers[] = {
        "vapeclient", "dripclient", "dreamclient", "kuraclient", "ravenbplus",
        "ravenclient", "bloomclient", "bloommodulebridge", "unloadbloom",
        "dragoniteclient", "dragoniteclient.fun", "desirable.cc"
    };
    const auto identifier = [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    };
    for (auto marker : markers) {
        size_t pos = 0;
        while ((pos = lowerBytes.find(marker, pos)) != std::string_view::npos) {
            const auto end = pos + marker.size();
            if ((pos == 0 || !identifier(lowerBytes[pos - 1])) &&
                (end == lowerBytes.size() || !identifier(lowerBytes[end]))) return marker;
            ++pos;
        }
    }
    return {};
}
}
