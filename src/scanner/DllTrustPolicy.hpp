#pragma once
#include <Windows.h>
#include <string>
#include "scanner/ModuleIndicators.hpp"

namespace scanner::dll_review {
__declspec(noinline) inline bool HasCheatNamingPattern(const std::string& lowerName) {
    const auto filename=ModuleFilename(lowerName);
    static const char* const kCheatPatterns[] = {
        "vape", "driplite", "drip_", "slinky", "dreamclient", "entropy", "kuraclient", "ravenbplus", "ravenclient", "doomsday",
        "autoclicker", "cheat", "hack", "injected", "hook_x64", "payload", "aimassist",
        "autocrystal", "crystalaura", "grimvelocity", "velocityspoof", "reachadjust", "customreach", "reachmodule",
        "bape_", "xenos", "injector", "bloom", "bloomclient", "dragonite", "dragoniteclient", "mapper.dll", "javainjector"
    };
    for (const auto* pat : kCheatPatterns) {
        if (filename.find(pat) != std::string::npos) return true;
    }
    return false;
}

__declspec(noinline) inline bool IsKnownSystemOrDriverDll(const std::string& lowerName, const std::string& lowerPath = "") {
    if (HasCheatNamingPattern(lowerName)) return false;

    // Evasion fix #7: Never trust unverified user-writable paths merely by filename
    if (!lowerPath.empty()) {
        if (lowerPath.find("\\temp\\") != std::string::npos ||
            lowerPath.find("\\users\\public\\") != std::string::npos ||
            lowerPath.find("\\downloads\\") != std::string::npos ||
            lowerPath.find("\\desktop\\") != std::string::npos ||
            lowerPath.find("\\appdata\\") != std::string::npos) {
            return false;
        }
    }

    char sysDir[MAX_PATH] = {0};
    if (GetSystemDirectoryA(sysDir, sizeof(sysDir))) {
        std::string sysFile = std::string(sysDir) + "\\" + lowerName;
        if (GetFileAttributesA(sysFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
        std::string wbemFile = std::string(sysDir) + "\\wbem\\" + lowerName;
        if (GetFileAttributesA(wbemFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    }
    char winDir[MAX_PATH] = {0};
    if (GetWindowsDirectoryA(winDir, sizeof(winDir))) {
        std::string winFile = std::string(winDir) + "\\" + lowerName;
        if (GetFileAttributesA(winFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
        std::string wowFile = std::string(winDir) + "\\SysWOW64\\" + lowerName;
        if (GetFileAttributesA(wowFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
        std::string wowWbemFile = std::string(winDir) + "\\SysWOW64\\wbem\\" + lowerName;
        if (GetFileAttributesA(wowWbemFile.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    }

    if (!lowerPath.empty() && lowerPath.find("driverstore") != std::string::npos) {
        return true;
    }

    return false;
}
}
