#include "gui/RuntimeSetup.hpp"
#include <objbase.h>
#include <unknwn.h>
#include <WebView2.h>
#include <winhttp.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <objbase.h>
#include <filesystem>
#include <string>
#include <vector>
#include <chrono>
#pragma comment(lib,"winhttp.lib")
#pragma comment(lib,"wintrust.lib")
#pragma comment(lib,"crypt32.lib")
namespace gui {namespace {
struct Internet{HINTERNET h{};~Internet(){if(h)WinHttpCloseHandle(h);}};
struct Handle{HANDLE h{INVALID_HANDLE_VALUE};~Handle(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);}};
bool Available(){LPWSTR version{};const auto hr=GetAvailableCoreWebView2BrowserVersionString(nullptr,&version);const bool valid=SUCCEEDED(hr)&&version&&*version;CoTaskMemFree(version);return valid;}
bool MicrosoftInstaller(const std::wstring& path){
    WINTRUST_FILE_INFO file{sizeof(file)};file.pcwszFilePath=path.c_str();
    WINTRUST_DATA trust{sizeof(trust)};trust.dwUIChoice=WTD_UI_NONE;trust.fdwRevocationChecks=WTD_REVOKE_WHOLECHAIN;
    trust.dwUnionChoice=WTD_CHOICE_FILE;trust.pFile=&file;trust.dwStateAction=WTD_STATEACTION_VERIFY;
    GUID policy=WINTRUST_ACTION_GENERIC_VERIFY_V2;const auto result=WinVerifyTrust(nullptr,&policy,&trust);
    bool publisher=false;
    if(result==ERROR_SUCCESS){
        const auto data=WTHelperProvDataFromStateData(trust.hWVTStateData);
        const auto signer=data?WTHelperGetProvSignerFromChain(data,0,FALSE,0):nullptr;
        if(signer&&signer->csCertChain&&signer->pasCertChain[0].pCert){
            wchar_t name[256]{};CertGetNameStringW(signer->pasCertChain[0].pCert,CERT_NAME_ATTR_TYPE,0,const_cast<char*>(szOID_COMMON_NAME),name,256);
            publisher=wcscmp(name,L"Microsoft Corporation")==0;
        }
    }
    trust.dwStateAction=WTD_STATEACTION_CLOSE;WinVerifyTrust(nullptr,&policy,&trust);return result==ERROR_SUCCESS&&publisher;
}
bool Download(const std::wstring& path){
    Internet session{WinHttpOpen(L"Root dependency setup",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0)};
    if(!session.h||!WinHttpSetTimeouts(session.h,15000,15000,15000,15000))return false;
    Internet connection{WinHttpConnect(session.h,L"go.microsoft.com",INTERNET_DEFAULT_HTTPS_PORT,0)};if(!connection.h)return false;
    Internet request{WinHttpOpenRequest(connection.h,L"GET",L"/fwlink/p/?LinkId=2124703",nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE)};
    if(!request.h)return false;DWORD redirect=WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    if(!WinHttpSetOption(request.h,WINHTTP_OPTION_REDIRECT_POLICY,&redirect,sizeof(redirect))||
       !WinHttpSendRequest(request.h,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)||!WinHttpReceiveResponse(request.h,nullptr))return false;
    DWORD status{},size=sizeof(status);if(!WinHttpQueryHeaders(request.h,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&size,WINHTTP_NO_HEADER_INDEX)||status!=200)return false;
    DWORD urlSize{};WinHttpQueryOption(request.h,WINHTTP_OPTION_URL,nullptr,&urlSize);
    if(!urlSize||urlSize>32768*sizeof(wchar_t))return false;std::wstring url(urlSize/sizeof(wchar_t),0);
    if(!WinHttpQueryOption(request.h,WINHTTP_OPTION_URL,url.data(),&urlSize)||!url.starts_with(L"https://"))return false;
    Handle file{CreateFileW(path.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr)};if(file.h==INVALID_HANDLE_VALUE)return false;
    size_t total=0;const auto deadline=std::chrono::steady_clock::now()+std::chrono::minutes(2);char buffer[16384];DWORD read{},written{};
    do{
        if(std::chrono::steady_clock::now()>deadline||!WinHttpReadData(request.h,buffer,sizeof(buffer),&read))return false;
        if(read){if(read>5*1024*1024-total||!WriteFile(file.h,buffer,read,&written,nullptr)||written!=read)return false;total+=read;}
    }while(read);
    return total>=1024;
}
bool Install(){
    wchar_t temporary[32768]{};const auto length=GetTempPathW(32768,temporary);if(!length||length>=32768)return false;
    GUID guid{};if(FAILED(CoCreateGuid(&guid)))return false;wchar_t id[40]{};StringFromGUID2(guid,id,40);
    const auto directory=std::filesystem::path(temporary)/(std::wstring(L"RootWebViewSetup-")+id),path=directory/L"MicrosoftEdgeWebview2Setup.exe";
    if(!CreateDirectoryW(directory.c_str(),nullptr))return false;
    struct Cleanup{std::filesystem::path file,dir;~Cleanup(){DeleteFileW(file.c_str());RemoveDirectoryW(dir.c_str());}}cleanup{path,directory};
    if(!Download(path.wstring()))return false;
    // Keep the downloaded file locked against replacement through trust check/launch.
    Handle locked{CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr)};
    if(locked.h==INVALID_HANDLE_VALUE||!MicrosoftInstaller(path.wstring()))return false;
    STARTUPINFOW startup{sizeof(startup)};PROCESS_INFORMATION process{};std::wstring command=L"\""+path.wstring()+L"\" /silent /install";
    if(!CreateProcessW(path.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,directory.c_str(),&startup,&process))return false;
    Handle child{process.hProcess},thread{process.hThread};
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::minutes(5);
    while(WaitForSingleObject(child.h,100)==WAIT_TIMEOUT){
        if(std::chrono::steady_clock::now()>deadline)return false;
        MSG msg{};while(PeekMessageW(&msg,nullptr,0,0,PM_REMOVE)){if(msg.message==WM_QUIT){PostQuitMessage(static_cast<int>(msg.wParam));return false;}TranslateMessage(&msg);DispatchMessageW(&msg);}
    }
    DWORD exit{};return GetExitCodeProcess(child.h,&exit)&&exit==0;
}
}
bool EnsureWebViewRuntime(HWND owner){
    const auto result=EnsureRuntime(Available,[&]{return MessageBoxW(owner,
        L"Root needs Microsoft Edge WebView2 Runtime to open its menu. Install it now?\n\nYes downloads the installer from Microsoft. No dismisses this message without installing anything.",
        L"Root dependencies",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)==IDYES;},Install,[&]{if(owner&&!IsWindow(owner))return;MessageBoxW(owner,
        L"WebView2 setup could not be completed or the runtime is still unavailable. Check your internet connection and Windows installation settings, then reopen Root. If setup is still running, allow it to finish first.",
        L"Root dependencies",MB_OK|MB_ICONERROR);});
    return result==RuntimeSetupResult::Available||result==RuntimeSetupResult::Installed;
}
}
