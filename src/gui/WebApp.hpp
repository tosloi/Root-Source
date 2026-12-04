#pragma once

#include "scanner/MemoryScanner.hpp"
#include "scanner/ProcessEnumerator.hpp"
#include "session/SessionClient.hpp"
#include <Windows.h>
#include <objbase.h>
#include <unknwn.h>
#include <WebView2EnvironmentOptions.h>
#include <WebView2.h>
#include <wrl.h>
#include <chrono>
#include <future>
#include <string>
#include <vector>
#include <functional>

namespace gui {

class WebApp {
    friend class WebAppSmoke;
public:
    bool Initialize(HINSTANCE instance);
    int Run();
    void Shutdown();

private:
    enum class NativeState { Idle, FindingProcess, Scanning, Uploading, Ready };
    static LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam);
    LRESULT HandleMessage(UINT message, WPARAM wparam, LPARAM lparam);
    void CreateWebView();
    void StartMenu();
    void ShowRuntimeFallback();
    void LayoutRuntimeFallback();
    void RetryRuntimeSetup();
    static constexpr WORD RuntimeInstallId=2001,RuntimeCloseId=2002;
    HWND m_runtimeText{},m_runtimeInstall{},m_runtimeClose{};
    HFONT m_runtimeFont{};
    bool m_runtimeInstalling{};
    std::function<bool(HWND)> m_runtimeSetup;

    void HandleWebMessage(const std::wstring& message);
    void BeginScan();
    void PollNativeWork();
    void CompleteScan();
    bool CheckIntegrity(bool full=true);
    bool m_integrityStopped{};
    void NotifyPid(unsigned long pid);
    void NotifyProgress(int progress);
    void NotifyStatus(const std::string& status);
    void NotifyComplete(bool succeeded);
    bool PrepareWebUi();
    void FailWebView(HRESULT result,const wchar_t* stage=L"startup");
    std::wstring m_startupError,m_lastNavigation,m_documentUri;
    bool m_comInitialized{},m_closing{},m_startedWatcher{};

    HWND m_window{};
    HINSTANCE m_instance{};
    Microsoft::WRL::ComPtr<ICoreWebView2Controller> m_controller;
    Microsoft::WRL::ComPtr<ICoreWebView2> m_webView;
    scanner::MemoryScanner m_scanner;
    std::future<std::vector<scanner::ProcessInfo>> m_processes;
    std::future<session::UploadResult> m_upload;
    session::Config m_session;
    NativeState m_state{NativeState::Idle};
    unsigned long m_pid{};
    int m_lastProgress{-1};
    std::string m_lastStatus;
    std::chrono::steady_clock::time_point m_scanStarted;
    std::chrono::steady_clock::time_point m_foundAt;
    std::chrono::steady_clock::time_point m_nextProcessSearch;
    std::string m_reportPath;
    std::string m_error;
    std::wstring m_webDocument;
};

}
