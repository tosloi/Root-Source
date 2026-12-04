#include "protection/UiText.hpp"
#include "protection/Integrity.hpp"
#include "gui/WebApp.hpp"
#include "gui/RuntimeSetup.hpp"
#include "report/ReportGenerator.hpp"
#include "scanner/AdvancedDetections.hpp"
#include <algorithm>
#include <cmath>
#include <dwmapi.h>
#include <filesystem>
#include <shellapi.h>

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;

namespace gui {
namespace {
constexpr int WindowWidth=440;
constexpr int WindowHeight=360;
constexpr wchar_t WindowClass[]=L"RootExactUiWindow";

std::wstring Utf8ToWide(const std::string& value) {
    if(value.empty())return {};
    const int count=MultiByteToWideChar(CP_UTF8,0,value.data(),static_cast<int>(value.size()),nullptr,0);
    std::wstring wide(count,L'\0');MultiByteToWideChar(CP_UTF8,0,value.data(),static_cast<int>(value.size()),wide.data(),count);
    return wide;
}
std::string JavaScriptString(const std::string& value) {
    std::string result="\"";result.reserve(value.size()+8);
    for(unsigned char c:value){
        if(c=='\\'||c=='\"'){result.push_back('\\');result.push_back(static_cast<char>(c));}
        else if(c=='\n')result+="\\n";
        else if(c=='\r')result+="\\r";
        else if(c=='\t')result+="\\t";
        else if(c>=32)result.push_back(static_cast<char>(c));
    }
    result.push_back('\"');return result;
}
}

bool WebApp::Initialize(HINSTANCE instance) {
    protection::HardenProcess();
    if(!protection::Initialize()){m_startupError=protection::FailureMessage();return false;}
    m_instance=instance;
    if(GetEnvironmentVariableW(L"ROOT_DESIGN_PREVIEW",nullptr,0)==0) {
        try { m_session=session::LoadEmbeddedConfig(); }
        catch(...) {
            MessageBoxW(nullptr,L"This session download is invalid or expired. Please download a new copy from the Root website.",L"Root session",MB_OK|MB_ICONERROR);
            return false;
        }
    }
    if(!PrepareWebUi()){MessageBoxW(nullptr,L"Root could not load its menu. Please download a new copy.",L"Root",MB_OK|MB_ICONERROR);return false;}
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    if(FAILED(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED)))return false;
    m_comInitialized=true;
    WNDCLASSEXW wc{sizeof(wc)};
    wc.lpfnWndProc=WindowProc;wc.hInstance=instance;wc.lpszClassName=WindowClass;
    wc.hCursor=LoadCursorW(nullptr,MAKEINTRESOURCEW(32512));wc.hIcon=LoadIconW(instance,MAKEINTRESOURCEW(101));wc.hIconSm=wc.hIcon;
    wc.hbrBackground=CreateSolidBrush(RGB(0,0,0));
    if(!RegisterClassExW(&wc)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS)return false;
    RECT work{};SystemParametersInfoW(SPI_GETWORKAREA,0,&work,0);
    const UINT dpi=GetDpiForSystem();const int width=MulDiv(WindowWidth,dpi,96),height=MulDiv(WindowHeight,dpi,96);
    const int x=work.left+(work.right-work.left-width)/2;
    const int y=work.top+(work.bottom-work.top-height)/2;
    m_window=CreateWindowExW(WS_EX_APPWINDOW,WindowClass,L"Root",WS_POPUP,x,y,width,height,nullptr,nullptr,instance,this);
    if(!m_window)return false;
    SetWindowRgn(m_window,CreateRoundRectRgn(0,0,width+1,height+1,MulDiv(36,dpi,96),MulDiv(36,dpi,96)),TRUE);
    const DWORD corner=DWMWCP_ROUND;DwmSetWindowAttribute(m_window,DWMWA_WINDOW_CORNER_PREFERENCE,&corner,sizeof(corner));
    ShowWindow(m_window,SW_SHOW);UpdateWindow(m_window);
    const bool runtime=m_runtimeSetup?m_runtimeSetup(m_window):EnsureWebViewRuntime(m_window);
    if(m_closing||!IsWindow(m_window))return false;
    if(runtime)StartMenu();else ShowRuntimeFallback();
    SetTimer(m_window,1,16,nullptr);
    return true;
}

void WebApp::StartMenu() {
    for(const auto control:{m_runtimeText,m_runtimeInstall,m_runtimeClose})if(control)DestroyWindow(control);
    m_runtimeText=m_runtimeInstall=m_runtimeClose=nullptr;
    if(m_runtimeFont){DeleteObject(m_runtimeFont);m_runtimeFont=nullptr;}
    if(!m_startedWatcher){scanner::StartAttachWatcher();m_startedWatcher=true;}
    CreateWebView();
}
void WebApp::ShowRuntimeFallback() {
    if(m_runtimeText||m_closing)return;
    const auto dpi=GetDpiForWindow(m_window);
    m_runtimeFont=CreateFontW(-MulDiv(16,dpi,96),0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,DEFAULT_QUALITY,DEFAULT_PITCH,L"Segoe UI");
    m_runtimeText=CreateWindowExW(0,L"STATIC",L"Root needs Microsoft Edge WebView2 to open its menu.\n\nYou can install it when you are ready.",WS_CHILD|WS_VISIBLE|SS_CENTER,0,0,0,0,m_window,nullptr,m_instance,nullptr);
    m_runtimeInstall=CreateWindowExW(0,L"BUTTON",L"Install WebView2",WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_PUSHBUTTON,0,0,0,0,m_window,reinterpret_cast<HMENU>(RuntimeInstallId),m_instance,nullptr);
    m_runtimeClose=CreateWindowExW(0,L"BUTTON",L"Close",WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_PUSHBUTTON,0,0,0,0,m_window,reinterpret_cast<HMENU>(RuntimeCloseId),m_instance,nullptr);
    for(const auto control:{m_runtimeText,m_runtimeInstall,m_runtimeClose})if(control)SendMessageW(control,WM_SETFONT,reinterpret_cast<WPARAM>(m_runtimeFont),TRUE);
    LayoutRuntimeFallback();
}
void WebApp::LayoutRuntimeFallback() {
    if(!m_runtimeText)return;const auto dpi=GetDpiForWindow(m_window);auto scale=[&](int value){return MulDiv(value,dpi,96);};
    MoveWindow(m_runtimeText,scale(40),scale(100),scale(360),scale(100),TRUE);
    MoveWindow(m_runtimeInstall,scale(72),scale(225),scale(170),scale(36),TRUE);
    MoveWindow(m_runtimeClose,scale(258),scale(225),scale(110),scale(36),TRUE);
}
void WebApp::RetryRuntimeSetup() {
    if(m_runtimeInstalling||!m_runtimeText)return;m_runtimeInstalling=true;EnableWindow(m_runtimeInstall,FALSE);
    const bool ready=m_runtimeSetup?m_runtimeSetup(m_window):EnsureWebViewRuntime(m_window);
    m_runtimeInstalling=false;if(m_closing||!IsWindow(m_window))return;
    if(ready)StartMenu();else EnableWindow(m_runtimeInstall,TRUE);
}

void WebApp::CreateWebView() {
    auto profile=std::filesystem::temp_directory_path()/"RootScanner"/"WebView2";
    if(GetEnvironmentVariableW(L"ROOT_DESIGN_PREVIEW",nullptr,0)>0)profile=profile/(L"preview-"+std::to_wstring(GetCurrentProcessId()));
    const auto data=profile.wstring();
    std::filesystem::create_directories(data);
    const auto creation=CreateCoreWebView2EnvironmentWithOptions(nullptr,data.c_str(),nullptr,
        Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
            [this](HRESULT result,ICoreWebView2Environment* environment)->HRESULT {
                if(m_closing)return S_OK;
                if(FAILED(result)||!environment){FailWebView(result,L"runtime environment");return S_OK;}
                return environment->CreateCoreWebView2Controller(m_window,
                    Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
                        [this](HRESULT controllerResult,ICoreWebView2Controller* controller)->HRESULT {
                            if(m_closing)return S_OK;
                            if(FAILED(controllerResult)||!controller){FailWebView(controllerResult,L"window controller");return S_OK;}
                            m_controller=controller;m_controller->get_CoreWebView2(&m_webView);
                            RECT bounds{};GetClientRect(m_window,&bounds);m_controller->put_Bounds(bounds);
                            m_controller->put_IsVisible(TRUE);
                            ComPtr<ICoreWebView2Settings> settings;m_webView->get_Settings(&settings);
                            settings->put_AreDefaultContextMenusEnabled(FALSE);
                            settings->put_AreDevToolsEnabled(FALSE);
                            settings->put_IsStatusBarEnabled(FALSE);
                            settings->put_IsZoomControlEnabled(FALSE);
                            settings->put_AreHostObjectsAllowed(FALSE);
                            settings->put_AreDefaultScriptDialogsEnabled(FALSE);
                            EventRegistrationToken guard{};
                            m_webView->add_NavigationStarting(Callback<ICoreWebView2NavigationStartingEventHandler>(
                                [this](ICoreWebView2*,ICoreWebView2NavigationStartingEventArgs* args)->HRESULT {
                                    LPWSTR uri=nullptr;args->get_Uri(&uri);m_lastNavigation=uri?std::wstring(uri).substr(0,100):L"[null]";
                                    args->put_Cancel(!uri||(wcscmp(uri,L"about:blank")!=0&&m_documentUri!=uri));CoTaskMemFree(uri);return S_OK;
                                }).Get(),&guard);
                            m_webView->add_NewWindowRequested(Callback<ICoreWebView2NewWindowRequestedEventHandler>(
                                [](ICoreWebView2*,ICoreWebView2NewWindowRequestedEventArgs* args)->HRESULT {args->put_Handled(TRUE);return S_OK;}).Get(),&guard);
                            m_webView->add_PermissionRequested(Callback<ICoreWebView2PermissionRequestedEventHandler>(
                                [](ICoreWebView2*,ICoreWebView2PermissionRequestedEventArgs* args)->HRESULT {args->put_State(COREWEBVIEW2_PERMISSION_STATE_DENY);return S_OK;}).Get(),&guard);
                            EventRegistrationToken token{};
                            m_webView->add_WebMessageReceived(
                                Callback<ICoreWebView2WebMessageReceivedEventHandler>(
                                    [this](ICoreWebView2*,ICoreWebView2WebMessageReceivedEventArgs* args)->HRESULT {
                                        LPWSTR source=nullptr;args->get_Source(&source);
                                        const bool trusted=source&&(wcscmp(source,L"about:blank")==0||m_documentUri==source);CoTaskMemFree(source);
                                        if(!trusted||m_closing)return S_OK;
                                        LPWSTR value=nullptr;
                                        if(SUCCEEDED(args->TryGetWebMessageAsString(&value))&&value){HandleWebMessage(value);CoTaskMemFree(value);}
                                        return S_OK;
                                    }).Get(),&token);
                            EventRegistrationToken navigationToken{};
                            m_webView->add_NavigationCompleted(
                                Callback<ICoreWebView2NavigationCompletedEventHandler>(
                                    [this](ICoreWebView2*,ICoreWebView2NavigationCompletedEventArgs* args)->HRESULT {
                                        BOOL success=FALSE;args->get_IsSuccess(&success);
                                        if(!success){COREWEBVIEW2_WEB_ERROR_STATUS status{};args->get_WebErrorStatus(&status);FailWebView(E_FAIL,(L"page loading, status "+std::to_wstring(int(status))).c_str());}
                                        else {
                                            SetWindowTextW(m_window,L"Root");
                                            if(GetEnvironmentVariableW(L"ROOT_PREVIEW_AUTOSTART",nullptr,0)>0)
                                                m_webView->ExecuteScript(L"setTimeout(()=>document.querySelector('#start').click(),200)",nullptr);
                                            if(GetEnvironmentVariableW(L"ROOT_PREVIEW_SOCIALS",nullptr,0)>0)
                                                m_webView->ExecuteScript(L"setTimeout(()=>document.querySelector('#socials-toggle').click(),200)",nullptr);
                                            if(GetEnvironmentVariableW(L"ROOT_PREVIEW_LANGUAGES",nullptr,0)>0)
                                                m_webView->ExecuteScript(L"setTimeout(()=>document.querySelector('#languages .socials-toggle').click(),200)",nullptr);
                                        }
                                        return S_OK;
                                    }).Get(),&navigationToken);
                            const auto navigation=m_webView->NavigateToString(m_webDocument.c_str());
                            if(FAILED(navigation))FailWebView(navigation,L"document navigation");
                            return S_OK;
                        }).Get());
            }).Get());
    if(FAILED(creation))FailWebView(creation,L"environment creation");
}

void WebApp::FailWebView(HRESULT result,const wchar_t* stage) {
    if(m_closing)return;
    m_startupError=L"Root could not open its menu during "+std::wstring(stage)+L" (error "+std::to_wstring(static_cast<unsigned long>(result))+L"). Check Microsoft Edge WebView2 Runtime, then try again.";
    if(GetEnvironmentVariableW(L"ROOT_DESIGN_PREVIEW",nullptr,0)>0)m_startupError+=L" Navigation: "+m_lastNavigation;
    if(GetEnvironmentVariableW(L"ROOT_DESIGN_PREVIEW",nullptr,0)==0)MessageBoxW(m_window,m_startupError.c_str(),L"Root",MB_OK|MB_ICONERROR);
    DestroyWindow(m_window);
}

bool WebApp::PrepareWebUi() {
    auto load=[this](int id)->std::string {
        if(auto text=protection::UiText(id);!text.empty())return text;
        HRSRC resource=FindResourceW(m_instance,MAKEINTRESOURCEW(id),MAKEINTRESOURCEW(10));
        if(!resource)return {};
        HGLOBAL loaded=LoadResource(m_instance,resource);const auto* data=static_cast<const char*>(LockResource(loaded));
        const DWORD size=SizeofResource(m_instance,resource);if(!data||!size)return {};
        return {data,data+size};
    };
    std::string html=load(401),styles=load(402),native=load(403),script=load(404);
    if(html.empty()||styles.empty()||native.empty()||script.empty())return false;
    auto replace=[&html](const std::string& from,const std::string& to) {
        const auto position=html.find(from);if(position==std::string::npos)return false;
        html.replace(position,from.size(),to);return true;
    };
    if(!replace(R"(<link rel="stylesheet" href="./styles.css" />)","<style>\n"+styles+"\n</style>")||
       !replace(R"(<link rel="stylesheet" href="./native.css" />)","<style>\n"+native+"\n</style>")||
       !replace(R"(<script src="./app.js"></script>)","<script>\n"+script+"\n</script>"))return false;
    // Current WebView2 raises NavigationStarting with a data URI for
    // NavigateToString, although the resulting document source is about:blank.
    // Permit only the exact encoded embedded document, never arbitrary data URLs.
    static constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string encoded;encoded.reserve((html.size()+2)/3*4);
    for(size_t i=0;i<html.size();i+=3){const unsigned a=static_cast<unsigned char>(html[i]);
        const unsigned b=i+1<html.size()?static_cast<unsigned char>(html[i+1]):0,c=i+2<html.size()?static_cast<unsigned char>(html[i+2]):0;
        encoded+=alphabet[a>>2];encoded+=alphabet[((a&3)<<4)|(b>>4)];encoded+=i+1<html.size()?alphabet[((b&15)<<2)|(c>>6)]:'=';encoded+=i+2<html.size()?alphabet[c&63]:'=';
    }
    m_documentUri=L"data:text/html;charset=utf-8;base64,"+std::wstring(encoded.begin(),encoded.end());
    m_webDocument=Utf8ToWide(html);
    return !m_webDocument.empty();
}

void WebApp::HandleWebMessage(const std::wstring& message) {
    if(message==L"start")BeginScan();
    else if(message==L"results"&&m_state==NativeState::Ready&&!m_reportPath.empty()&&CheckIntegrity())report::OpenInDefaultBrowser(m_reportPath);
    else if(message==L"website")ShellExecuteW(m_window,L"open",L"https://github.com/tosloi/Root",nullptr,nullptr,SW_SHOWNORMAL);
    else if(message==L"discord")ShellExecuteW(m_window,L"open",L"https://discord.gg/rootscanner",nullptr,nullptr,SW_SHOWNORMAL);
    else if(message==L"drag"){ReleaseCapture();SendMessageW(m_window,WM_NCLBUTTONDOWN,HTCAPTION,0);}
    else if(message==L"close")DestroyWindow(m_window);
}

void WebApp::BeginScan() {
    if(!CheckIntegrity())return;
    if(m_state==NativeState::FindingProcess||m_state==NativeState::Scanning||m_state==NativeState::Uploading)return;
    m_reportPath.clear();m_error.clear();m_pid=0;m_lastProgress=-1;m_lastStatus.clear();
    m_processes=std::async(std::launch::async,[]{return scanner::EnumerateMinecraftProcesses();});
    m_nextProcessSearch={};
    m_state=NativeState::FindingProcess;
    NotifyStatus("Searching for javaw.exe");
}

void WebApp::NotifyPid(unsigned long pid) {
    if(m_webView)m_webView->ExecuteScript((L"window.rootSetPid("+std::to_wstring(pid)+L");").c_str(),nullptr);
}

void WebApp::NotifyProgress(int progress) {
    progress=std::clamp(progress,0,100);if(progress==m_lastProgress)return;m_lastProgress=progress;
    if(m_webView)m_webView->ExecuteScript((L"window.rootSetProgress("+std::to_wstring(progress)+L");").c_str(),nullptr);
}

void WebApp::NotifyStatus(const std::string& status) {
    if(status==m_lastStatus)return;m_lastStatus=status;
    if(m_webView){const auto script=Utf8ToWide("window.rootSetStatus("+JavaScriptString(status)+");");m_webView->ExecuteScript(script.c_str(),nullptr);}
}

void WebApp::NotifyComplete(bool succeeded) {
    if(succeeded)NotifyStatus("Scan complete");
    if(m_webView)m_webView->ExecuteScript((L"window.rootScanComplete("+std::to_wstring(m_pid)+L","+(succeeded?L"true":L"false")+L");").c_str(),nullptr);
}

void WebApp::CompleteScan() {
    if(!CheckIntegrity())return;
    NotifyProgress(100);NotifyStatus("Preparing your report...");
    const auto seconds=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now()-m_scanStarted).count();
    m_error=m_scanner.LastError();
    if(m_error.empty())try {
        auto directory=std::filesystem::temp_directory_path()/"RootScanner";
        std::filesystem::create_directories(directory);
        m_reportPath=report::GenerateHtmlReport(m_scanner.Summary(),(directory/("scan-"+std::to_string(GetTickCount64())+".html")).string());
    } catch(...) { m_error="Could not save the report."; }
    if(!CheckIntegrity())return;
    if(m_error.empty()&&m_session.linked) {
        NotifyStatus("Sending results to session creator...");
        auto payload=session::SerializeResult(m_scanner.Summary(),seconds);
        m_upload=std::async(std::launch::async,[config=m_session,payload=std::move(payload)]{
#ifdef ROOT_TECHNICAL_REPORT
            return session::UploadResult{false,"Technical test build: upload disabled. Local report saved."};
#else
            try{if(!protection::VerifyNow())return session::UploadResult{false,"Executable integrity could not be verified. Results were not sent."};return session::Upload(config,payload);}catch(...){return session::UploadResult{false,"Upload failed. Local results saved."};}
#endif
        });
        m_state=NativeState::Uploading;
    } else {
        if(!m_error.empty())NotifyStatus(m_error);
        m_state=NativeState::Ready;NotifyComplete(m_error.empty()&&!m_reportPath.empty());
    }
}

bool WebApp::CheckIntegrity(bool full) {
    if(m_integrityStopped)return false;
    if(full?protection::VerifyNow():protection::Healthy())return true;
    m_integrityStopped=true;m_scanner.Cancel();m_reportPath.clear();m_error="Root integrity could not be verified. Close Root and download a fresh copy.";
    m_state=NativeState::Ready;NotifyStatus(m_error);NotifyComplete(false);
    MessageBoxW(m_window,protection::FailureMessage().c_str(),L"Root integrity check",MB_OK|MB_ICONERROR);return false;
}

void WebApp::PollNativeWork() {
    if(!CheckIntegrity(false))return;
    using namespace std::chrono_literals;
    if(m_state==NativeState::FindingProcess&&!m_processes.valid()&&std::chrono::steady_clock::now()>=m_nextProcessSearch)
        m_processes=std::async(std::launch::async,[]{return scanner::EnumerateMinecraftProcesses();});
    if(m_state==NativeState::FindingProcess&&m_processes.valid()&&m_processes.wait_for(0ms)==std::future_status::ready) {
        auto processes=m_processes.get();
        if(processes.empty()) {
            // Keep the exact searching state while Minecraft is starting.
            m_nextProcessSearch=std::chrono::steady_clock::now()+750ms;
            return;
        }
        const auto& process=processes.front();m_pid=process.pid;NotifyPid(m_pid);
        m_foundAt=std::chrono::steady_clock::now();NotifyStatus("Minecraft found (PID "+std::to_string(m_pid)+")");
        if(!CheckIntegrity())return;
        m_scanStarted=std::chrono::steady_clock::now();m_scanner.Start(process.pid,{},process.startTime);
        m_state=NativeState::Scanning;NotifyProgress(0);
    }
    if(m_state==NativeState::Scanning){
        NotifyProgress(static_cast<int>(std::floor(std::clamp(m_scanner.Progress(),0.0f,1.0f)*100.0f)));
        if(std::chrono::steady_clock::now()-m_foundAt>=750ms)NotifyStatus(m_scanner.Status());
        if(!m_scanner.IsRunning())CompleteScan();
    }
    if(m_state==NativeState::Uploading&&m_upload.valid()&&m_upload.wait_for(0ms)==std::future_status::ready) {
        const auto uploaded=m_upload.get();m_state=NativeState::Ready;NotifyComplete(m_error.empty()&&!m_reportPath.empty());
        if(!uploaded.success)MessageBoxW(m_window,L"Results could not be sent to the session creator. Your local report is saved. Select Show results to open it.",L"Root",MB_OK|MB_ICONWARNING);
    }
}

LRESULT CALLBACK WebApp::WindowProc(HWND window,UINT message,WPARAM wparam,LPARAM lparam) {
    WebApp* self=reinterpret_cast<WebApp*>(GetWindowLongPtrW(window,GWLP_USERDATA));
    if(message==WM_NCCREATE){
        self=static_cast<WebApp*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
        self->m_window=window;
        SetWindowLongPtrW(window,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(self));
    }
    return self?self->HandleMessage(message,wparam,lparam):DefWindowProcW(window,message,wparam,lparam);
}

LRESULT WebApp::HandleMessage(UINT message,WPARAM wparam,LPARAM lparam) {
    switch(message) {
    case WM_DPICHANGED: {
        const auto area=reinterpret_cast<RECT*>(lparam);const auto dpi=HIWORD(wparam);
        SetWindowPos(m_window,nullptr,area->left,area->top,MulDiv(WindowWidth,dpi,96),MulDiv(WindowHeight,dpi,96),SWP_NOZORDER|SWP_NOACTIVATE);return 0;
    }
    case WM_SIZE: {
        RECT bounds{};GetClientRect(m_window,&bounds);const auto corner=MulDiv(36,GetDpiForWindow(m_window),96);
        SetWindowRgn(m_window,CreateRoundRectRgn(0,0,bounds.right+1,bounds.bottom+1,corner,corner),TRUE);
        if(m_controller)m_controller->put_Bounds(bounds);LayoutRuntimeFallback();return 0;
    }
    case WM_COMMAND:
        if(LOWORD(wparam)==RuntimeInstallId){RetryRuntimeSetup();return 0;}
        if(LOWORD(wparam)==RuntimeCloseId){DestroyWindow(m_window);return 0;}
        return DefWindowProcW(m_window,message,wparam,lparam);
    case WM_CTLCOLORSTATIC:
        if(reinterpret_cast<HWND>(lparam)==m_runtimeText){auto dc=reinterpret_cast<HDC>(wparam);SetTextColor(dc,RGB(255,255,255));SetBkColor(dc,RGB(0,0,0));return reinterpret_cast<LRESULT>(GetStockObject(BLACK_BRUSH));}
        return DefWindowProcW(m_window,message,wparam,lparam);
    case WM_TIMER:PollNativeWork();return 0;
    case WM_DESTROY:m_closing=true;KillTimer(m_window,1);m_scanner.Cancel();PostQuitMessage(0);return 0;
    default:return DefWindowProcW(m_window,message,wparam,lparam);
    }
}

int WebApp::Run() {
    MSG message{};
    while(GetMessageW(&message,nullptr,0,0)>0){TranslateMessage(&message);DispatchMessageW(&message);}
    return static_cast<int>(message.wParam);
}

void WebApp::Shutdown() {
    m_closing=true;KillTimer(m_window,1);m_scanner.Cancel();if(m_runtimeFont){DeleteObject(m_runtimeFont);m_runtimeFont=nullptr;}if(m_startedWatcher){scanner::StopAttachWatcher();m_startedWatcher=false;}
    if(m_controller)m_controller->Close();m_webView.Reset();m_controller.Reset();
    if(m_comInitialized){CoUninitialize();m_comInitialized=false;}
    protection::Shutdown();
}
}
