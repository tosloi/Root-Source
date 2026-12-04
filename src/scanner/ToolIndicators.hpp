#pragma once
#include "protection/ProtectedString.hpp"
#include "scanner/MemoryScanner.hpp"
#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
namespace scanner {
// Programs that matter during a Minecraft PvP screenshare when they run (or
// ran recently) beside the game. Matching is on the executable's file name
// only, so this is review evidence: a renamed tool is not matched, and a
// legitimate program with the same name is. Names come from tools seen in
// public screenshare reports; no tool is matched by a generic word alone.
enum class ToolKind { Autoclicker, Triggerbot, Injector, ClientLoader, Macro, Debugger };

struct ToolRule {
    std::string_view name;   // lower-case file name, or a prefix when `prefix` is set
    bool prefix;
    ToolKind kind;
    Severity severity;
};

inline const ToolRule* MatchToolExecutable(std::string_view fileName) {
    static const ToolRule rules[] = {
        {ROOT_CSTR("opautoclicker.exe"),false,ToolKind::Autoclicker,Severity::Suspicious},
        {ROOT_CSTR("speedautoclicker.exe"),false,ToolKind::Autoclicker,Severity::Suspicious},
        {ROOT_CSTR("gsautoclicker.exe"),false,ToolKind::Autoclicker,Severity::Suspicious},
        {ROOT_CSTR("autoclicker.exe"),false,ToolKind::Autoclicker,Severity::Suspicious},
        {ROOT_CSTR("colortrigger.exe"),false,ToolKind::Triggerbot,Severity::Suspicious},
        {ROOT_CSTR("xenos.exe"),false,ToolKind::Injector,Severity::Suspicious},
        {ROOT_CSTR("xenos64.exe"),false,ToolKind::Injector,Severity::Suspicious},
        {ROOT_CSTR("extremeinjector.exe"),false,ToolKind::Injector,Severity::Suspicious},
        {ROOT_CSTR("kdmapper.exe"),false,ToolKind::Injector,Severity::Suspicious},
        {ROOT_CSTR("exloader"),true,ToolKind::ClientLoader,Severity::Suspicious},
        {ROOT_CSTR("liquidlauncher"),true,ToolKind::ClientLoader,Severity::Suspicious},
        {ROOT_CSTR("nursultan"),true,ToolKind::ClientLoader,Severity::Suspicious},
        {ROOT_CSTR("cheatengine"),true,ToolKind::Debugger,Severity::Suspicious},
        {ROOT_CSTR("autohotkey"),true,ToolKind::Macro,Severity::Warning},
    };
    std::string lower(fileName);
    for(auto& c:lower)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if(lower.empty()||lower.find_first_of(ROOT_CSTR("\\/"))!=std::string::npos)return nullptr;
    for(const auto& rule:rules) {
        if(rule.prefix?lower.starts_with(rule.name)&&lower.ends_with(ROOT_CSTR(".exe")):lower==rule.name)return &rule;
    }
    return nullptr;
}
inline const char* ToolKindLabel(ToolKind kind) {
    switch(kind) {
    case ToolKind::Autoclicker:return ROOT_CSTR("autoclicker");
    case ToolKind::Triggerbot:return ROOT_CSTR("colour triggerbot");
    case ToolKind::Injector:return ROOT_CSTR("injector or driver mapper");
    case ToolKind::ClientLoader:return ROOT_CSTR("client loader or launcher");
    case ToolKind::Macro:return ROOT_CSTR("macro scripting tool");
    case ToolKind::Debugger:return ROOT_CSTR("memory editor");
    }
    return ROOT_CSTR("tool");
}
inline const char* ToolKindExplanation(ToolKind kind) {
    switch(kind) {
    case ToolKind::Autoclicker:return ROOT_CSTR("Autoclickers send mouse clicks automatically. They have accessibility and idle-farm uses, but PvP servers ban them.");
    case ToolKind::Triggerbot:return ROOT_CSTR("Colour triggerbots click automatically when a pixel colour appears on screen, which is how some cheats hit players without touching the game.");
    case ToolKind::Injector:return ROOT_CSTR("Injectors and driver mappers load code into another process or the kernel, which is how external cheats reach the game.");
    case ToolKind::ClientLoader:return ROOT_CSTR("This is a loader or launcher for a hacked client, so the client itself may be installed elsewhere.");
    case ToolKind::Macro:return ROOT_CSTR("AutoHotkey runs scripts that can remap keys and click. It is common and mostly harmless; check what the running script does.");
    case ToolKind::Debugger:return ROOT_CSTR("Cheat Engine edits process memory. It is used for legitimate debugging, and for cheating.");
    }
    return ROOT_CSTR("");
}
}
