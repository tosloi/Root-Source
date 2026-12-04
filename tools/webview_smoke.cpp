#include "gui/WebApp.hpp"
#include "gui/RuntimeSetup.hpp"
#include <shlwapi.h>
#include "json.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
namespace gui {
class WebAppSmoke {
    WebApp app;
    std::filesystem::path output=std::filesystem::absolute("output/webview-smoke");
    std::chrono::steady_clock::time_point deadline=std::chrono::steady_clock::now()+std::chrono::minutes(3),finished{};
    bool pending{},started{},captured{},failed{},menuOnly{},reducedMotion{};
    size_t pendingStateChecks{};
    static inline WebAppSmoke* active{};
    void Fail(const char* message){std::ofstream(output/"failure.txt")<<message;failed=true;DestroyWindow(app.m_window);}
    void Capture(const wchar_t* name,bool last){
        Microsoft::WRL::ComPtr<IStream> stream;
        if(FAILED(SHCreateStreamOnFileEx((output/name).c_str(),STGM_CREATE|STGM_WRITE|STGM_SHARE_EXCLUSIVE,FILE_ATTRIBUTE_NORMAL,TRUE,nullptr,&stream))){Fail("Capture stream unavailable");return;}
        pending=true;
        app.m_webView->CapturePreview(COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,stream.Get(),
            Microsoft::WRL::Callback<ICoreWebView2CapturePreviewCompletedHandler>([this,stream,last](HRESULT hr)->HRESULT {
                pending=false;if(FAILED(hr)){Fail("WebView capture failed");return S_OK;}
                if(last){captured=true;DestroyWindow(app.m_window);}
                else {started=true;
                    if(reducedMotion)app.m_webView->ExecuteScript(L"window.originalMatchMedia=window.matchMedia.bind(window);window.matchMedia=(query)=>query.includes('prefers-reduced-motion')?{matches:true}:window.originalMatchMedia(query);",nullptr);
                    app.m_webView->ExecuteScript(L"window.rootStatusHistory=[];const original=window.rootSetStatus;window.rootSetStatus=(status)=>{window.rootStatusHistory.push(String(status));original(status);};document.querySelector('#start').click()",nullptr);}
                return S_OK;
            }).Get());
    }
    void Tick(){
        if(std::chrono::steady_clock::now()>deadline){Fail("UI/scan deadline exceeded");return;}
        if(!app.m_webView||pending||captured)return;
        if(!started){
            pending=true;
            app.m_webView->ExecuteScript(L"JSON.stringify({ready:!!document.querySelector('#start')&&typeof rootSetPid==='function',width:innerWidth,height:innerHeight,mark:document.querySelector('.mark').getBoundingClientRect().toJSON(),path:document.querySelector('#r-morph').getAttribute('d')?.slice(0,100),markOpacity:getComputedStyle(document.querySelector('.mark')).opacity,socialVisibility:getComputedStyle(document.querySelector('#socials')).visibility})",
                Microsoft::WRL::Callback<ICoreWebView2ExecuteScriptCompletedHandler>([this](HRESULT hr,LPCWSTR value)->HRESULT {
                    pending=false;
                    if(FAILED(hr)||!value)return S_OK;
                    try{const auto encoded=nlohmann::json::parse(std::wstring(value));
                        if(!encoded.is_string())return S_OK;
                        const auto info=nlohmann::json::parse(encoded.get<std::string>());
                        if(!info.value("ready",false))return S_OK;
                        std::ofstream(output/"viewport.json")<<info.dump(2);
                        if(info.value("width",0)!=440||info.value("height",0)!=360){Fail("DPI viewport clipped");return S_OK;}
                        if(menuOnly){started=true;finished=std::chrono::steady_clock::now();app.m_webView->ExecuteScript(L"document.querySelector('#socials-toggle').click()",nullptr);}
                        else Capture(L"idle.png",false);
                    }catch(...){Fail("Unable to inspect embedded document");}
                    return S_OK;
                }).Get());
        }else if(menuOnly){
            if(std::chrono::steady_clock::now()-finished<std::chrono::milliseconds(1200))return;
            pending=true;
            app.m_webView->ExecuteScript(L"JSON.stringify({height:parseFloat(document.querySelector('#socials .socials-surface').style.height),links:document.querySelectorAll('#socials-links a').length})",
                Microsoft::WRL::Callback<ICoreWebView2ExecuteScriptCompletedHandler>([this](HRESULT hr,LPCWSTR value)->HRESULT {
                    pending=false;
                    try{const auto info=nlohmann::json::parse(nlohmann::json::parse(std::wstring(value)).get<std::string>());
                        std::ofstream(output/"socials.json")<<info.dump(2);
                        if(FAILED(hr)||info.value("height",0.0)!=136.0||info.value("links",0)!=2){Fail("Social menu retained an empty row");return S_OK;}
                        Capture(L"socials.png",true);
                    }catch(...){Fail("Social menu inspection failed");}
                    return S_OK;
                }).Get());
        }else if(app.m_state==WebApp::NativeState::FindingProcess||app.m_state==WebApp::NativeState::Scanning||app.m_state==WebApp::NativeState::Uploading){
            pending=true;
            app.m_webView->ExecuteScript(L"JSON.stringify({enabled:!document.querySelector('#show-results').disabled,visible:document.querySelector('#stage').classList.contains('has-results')})",
                Microsoft::WRL::Callback<ICoreWebView2ExecuteScriptCompletedHandler>([this](HRESULT hr,LPCWSTR value)->HRESULT {
                    pending=false;
                    try{if(FAILED(hr)||!value)throw std::runtime_error("Pending state unavailable");
                        const auto info=nlohmann::json::parse(nlohmann::json::parse(std::wstring(value)).get<std::string>());++pendingStateChecks;
                        if(app.m_state!=WebApp::NativeState::Ready&&(info.value("enabled",true)||info.value("visible",true)))Fail("Results exposed while native scan/report is pending");
                    }catch(...){Fail("Pending-state script inspection failed");}return S_OK;
                }).Get());
        }else if(app.m_state==WebApp::NativeState::Ready){
            if(!app.m_error.empty()||app.m_reportPath.empty()||!std::filesystem::is_regular_file(app.m_reportPath)){Fail("Native scan/report path failed");return;}
            if(finished==std::chrono::steady_clock::time_point{}){finished=std::chrono::steady_clock::now();return;}
            if(std::chrono::steady_clock::now()-finished<std::chrono::seconds(6))return;
            pending=true;
            app.m_webView->ExecuteScript(L"JSON.stringify({statuses:window.rootStatusHistory,completedLabel:document.querySelector('#island-found').textContent,observedPid:demoPid,resultsEnabled:!document.querySelector('#show-results').disabled,resultsVisible:document.querySelector('#stage').classList.contains('has-results'),width:innerWidth,height:innerHeight,mark:document.querySelector('.mark').getBoundingClientRect().toJSON(),path:document.querySelector('#r-morph').getAttribute('d')?.slice(0,100),markOpacity:getComputedStyle(document.querySelector('.mark')).opacity,socialVisibility:getComputedStyle(document.querySelector('#socials')).visibility})",
                Microsoft::WRL::Callback<ICoreWebView2ExecuteScriptCompletedHandler>([this](HRESULT hr,LPCWSTR value)->HRESULT {
                    pending=false;
                    try{if(FAILED(hr))throw std::runtime_error("Script failed");
                        const auto info=nlohmann::json::parse(nlohmann::json::parse(std::wstring(value)).get<std::string>());
                        nlohmann::json result=info;result["pid"]=app.m_pid;result["report"]=app.m_reportPath;result["findings"]=app.m_scanner.Summary().detections.size();result["reduced_motion"]=reducedMotion;result["pending_state_checks"]=pendingStateChecks;
                        std::ofstream(output/"result.json")<<result.dump(2);
                        if(info.value("completedLabel",std::string{})!="Scan complete"||info.value("observedPid",0ul)!=app.m_pid||app.m_lastStatus!="Scan complete"){Fail("Completion status or real PID regressed");return S_OK;}
                        const auto statuses=info.at("statuses").get<std::vector<std::string>>();size_t found=statuses.size();for(size_t i=0;i<statuses.size();++i)if(statuses[i].starts_with("Minecraft found (PID ")){found=i;break;}
                        if(found>=statuses.size()-1||statuses.back()!="Scan complete"){Fail("Minecraft discovery must precede completion");return S_OK;}
                        if(!info.value("resultsEnabled",false)||!info.value("resultsVisible",false)){Fail("Results UI not enabled after native completion");return S_OK;}
                        Capture(L"complete.png",true);
                    }catch(...){Fail("Completion script inspection failed");}
                    return S_OK;
                }).Get());
        }
    }
public:
    int Run(bool social=false,bool reduced=false,bool declinedRuntime=false){
        menuOnly=social||declinedRuntime;reducedMotion=reduced;
        unsigned unwantedInstalls=0;
        if(declinedRuntime){output=std::filesystem::absolute("output/webview-dependency-no-smoke");app.m_runtimeSetup=[&](HWND){
            return EnsureRuntime([]{return false;},[]{return false;},[&]{++unwantedInstalls;return true;},[]{})!=RuntimeSetupResult::Declined;};}
        if(reducedMotion)output=std::filesystem::absolute("output/webview-reduced-smoke");
        std::filesystem::create_directories(output);std::filesystem::remove(output/"failure.txt");
        SetEnvironmentVariableW(L"ROOT_DESIGN_PREVIEW",L"1");active=this;
        if(!app.Initialize(GetModuleHandleW(nullptr))){app.Shutdown();return 1;}
        if(declinedRuntime){
            if(unwantedInstalls||!IsWindowVisible(app.m_window)||!IsWindowVisible(app.m_runtimeText)||!IsWindowVisible(app.m_runtimeInstall)||app.m_startedWatcher||app.m_webView||app.m_scanner.IsRunning()){
                app.Shutdown();std::cerr<<"Declining setup must leave Root alive without install or scanning\n";return 1;
            }
            std::ofstream(output/"declined.json")<<"{\"root_alive\":true,\"fallback_visible\":true,\"installs\":0,\"scan_started\":false}";
            app.m_runtimeSetup={};SendMessageW(app.m_window,WM_COMMAND,WebApp::RuntimeInstallId,0);
            if(app.m_runtimeText){app.Shutdown();std::cerr<<"Retry with available runtime did not leave fallback\n";return 1;}
        }
        SetTimer(app.m_window,2,100,[](HWND,UINT,UINT_PTR,DWORD){active->Tick();});
        app.Run();app.Shutdown();
        if(!app.m_startupError.empty())std::wcerr<<app.m_startupError<<L"\n";
        if(failed||!captured)return 1;
        if(declinedRuntime){std::cout<<"PASS simulated No leaves native Root window open with no install/scan; retry with installed runtime reaches embedded menu\n";return 0;}
        if(menuOnly){std::cout<<"PASS native two-link social menu: 136px, no empty row, capture saved\n";return 0;}
        std::cout<<"PASS embedded WebView document, exact viewport, native start message, Minecraft scan, saved report, completion/results UI and native captures\n";
        return 0;
    }
};
}
int main(int argc,char** argv){gui::WebAppSmoke test;return test.Run(argc==2&&std::string(argv[1])=="--socials",argc==2&&std::string(argv[1])=="--reduced-motion",argc==2&&std::string(argv[1])=="--dependency-no");}
