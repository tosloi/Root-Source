#pragma once
#include <Windows.h>
namespace gui {
enum class RuntimeSetupResult { Available, Declined, Installed, Failed };
// Installation is consent gated. Success always requires a fresh runtime probe.
template<class Check,class Prompt,class Install,class Failure>
RuntimeSetupResult EnsureRuntime(Check check,Prompt prompt,Install install,Failure failure){
    if(check())return RuntimeSetupResult::Available;
    if(!prompt())return RuntimeSetupResult::Declined;
    if(!install()||!check()){failure();return RuntimeSetupResult::Failed;}
    return RuntimeSetupResult::Installed;
}
bool EnsureWebViewRuntime(HWND owner=nullptr);
}
