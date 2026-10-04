#include "report/LocationHandler.hpp"
#include <Windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <filesystem>
#include <fstream>
#include <algorithm>
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"advapi32.lib")
#pragma comment(lib,"ole32.lib")
namespace report {
namespace {
constexpr wchar_t prefix[]=L"rootscanner://location/";
bool LocalPath(const std::wstring& p) {
    if(p.size()<3 || !((p[0]>=L'A'&&p[0]<=L'Z')||(p[0]>=L'a'&&p[0]<=L'z')) || p[1]!=L':' || (p[2]!=L'\\'&&p[2]!=L'/'))return false;
    for(size_t i=2;i<p.size();++i)if(p[i]<32 || std::wstring(L"\"<>|?*:").find(p[i])!=std::wstring::npos)return false;
    for(const auto& part:std::filesystem::path(p))if(part==L".."||part==L".")return false;
    return true;
}
std::filesystem::path Store(){return std::filesystem::temp_directory_path()/L"RootScanner"/L"locations";}
bool SetValue(const wchar_t* key,const wchar_t* name,const std::wstring& value){
    HKEY h{};if(RegCreateKeyExW(HKEY_CURRENT_USER,key,0,nullptr,0,KEY_SET_VALUE,nullptr,&h,nullptr)!=ERROR_SUCCESS)return false;
    const auto result=RegSetValueExW(h,name,0,REG_SZ,reinterpret_cast<const BYTE*>(value.c_str()),static_cast<DWORD>((value.size()+1)*sizeof(wchar_t)));RegCloseKey(h);return result==ERROR_SUCCESS;
}
}
bool RegisterLocationHandler(){
    wchar_t executable[32768]{};const auto n=GetModuleFileNameW(nullptr,executable,32768);if(!n||n>=32768)return false;
    return SetValue(L"Software\\Classes\\rootscanner",nullptr,L"URL:Root Scanner file locations") &&
        SetValue(L"Software\\Classes\\rootscanner",L"URL Protocol",L"") &&
        SetValue(L"Software\\Classes\\rootscanner\\shell\\open\\command",nullptr,L"\""+std::wstring(executable)+L"\" \"%1\"");
}
std::string CreateLocationLink(const std::string& source){
    try {
        const auto count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,source.data(),static_cast<int>(source.size()),nullptr,0);if(count<=0)return {};
        std::wstring path(count,0);MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,source.data(),static_cast<int>(source.size()),path.data(),count);
        auto lower=path;std::transform(lower.begin(),lower.end(),lower.begin(),[](wchar_t c){return static_cast<wchar_t>(towlower(c));});
        auto nested=lower.find(L".jar!");if(nested!=std::wstring::npos)path.resize(nested+4);
        if(!LocalPath(path))return {};
        unsigned char random[16];if(BCryptGenRandom(nullptr,random,sizeof(random),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0)return {};
        std::string token;for(auto c:random){token+="0123456789abcdef"[c>>4];token+="0123456789abcdef"[c&15];}
        std::filesystem::create_directories(Store());
        std::ofstream out(Store()/(token+".path"),std::ios::binary);out.write(reinterpret_cast<const char*>(path.data()),static_cast<std::streamsize>(path.size()*sizeof(wchar_t)));out.close();if(!out)return {};
        return "rootscanner://location/"+token;
    }catch(...){return {};}
}
bool HandleLocationCommandLine(){
    int argc=0;auto argv=CommandLineToArgvW(GetCommandLineW(),&argc);if(!argv)return false;
    std::wstring uri=argc>1?argv[1]:L"";LocalFree(argv);
    if(!uri.starts_with(L"rootscanner:"))return false;
    bool opened=false;
    try {
        if(argc!=2 || !uri.starts_with(prefix))throw 0;
        auto token=uri.substr(std::size(prefix)-1);
        if(token.size()!=32 || !std::all_of(token.begin(),token.end(),[](wchar_t c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f');}))throw 0;
        std::ifstream input(Store()/(token+L".path"),std::ios::binary|std::ios::ate);const auto size=input.tellg();
        if(size<=0||size>65534||static_cast<size_t>(size)%sizeof(wchar_t))throw 0;
        std::wstring path(static_cast<size_t>(size)/sizeof(wchar_t),0);input.seekg(0);if(!input.read(reinterpret_cast<char*>(path.data()),size)||!LocalPath(path))throw 0;
        auto target=std::filesystem::path(path);
        const HRESULT initialized=CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED);
        if(std::filesystem::exists(target) && !std::filesystem::is_directory(target)) {
            PIDLIST_ABSOLUTE item{};
            if(SUCCEEDED(SHParseDisplayName(target.c_str(),nullptr,&item,0,nullptr))){opened=SUCCEEDED(SHOpenFolderAndSelectItems(item,0,nullptr,0));CoTaskMemFree(item);}
        }else{
            if(!std::filesystem::is_directory(target))target=target.parent_path();
            if(std::filesystem::is_directory(target))opened=reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr,L"explore",target.c_str(),nullptr,nullptr,SW_SHOWNORMAL))>32;
        }
        if(SUCCEEDED(initialized))CoUninitialize();
    }catch(...){}
    if(!opened)MessageBoxW(nullptr,L"This location is unavailable. The report link may have expired, or the file/folder may have moved. Use Copy file path in the report.",L"Root Scanner",MB_OK|MB_ICONINFORMATION);
    return true;
}
}
