#pragma once
#include <string>
namespace scanner {
inline bool JavaOptionTakesValue(const std::wstring& arg){
    return arg==L"-cp"||arg==L"-classpath"||arg==L"--class-path"||arg==L"-p"||arg==L"--module-path"||arg==L"--upgrade-module-path"||arg==L"--add-modules"||arg==L"--limit-modules"||arg==L"--add-exports"||arg==L"--add-opens"||arg==L"--add-reads"||arg==L"--patch-module"||arg==L"--enable-native-access"||arg==L"--source";
}
}
