#pragma once
#include "scanner/MemoryScanner.hpp"
#include "scanner/ProcessEnumerator.hpp"
#include <string>
#include <vector>
#include <chrono>
#include <future>
#include "session/SessionClient.hpp"
struct GLFWwindow;
struct ImFont;
namespace gui {
class JavaApp {
public:
    bool Initialize();
    void Run();
    void Shutdown();
private:
    enum class ViewState { Main, Scanning, Uploading, Finished };
    void DrawTitleBar();
    void DrawMainWindow(float dt);
    void DrawScanningWindow(float dt);
    void DrawFinishedWindow(float dt);
    void RefreshProcesses();
    void StartScan();
    void HandleScanCompletion();
    void DrawProgress(float progress);
    void BeginUpload();
    void DrawUploadingWindow();
    unsigned int m_background{};
    GLFWwindow* m_window{};
    ImFont* m_heading{};
    ImFont* m_label{};
    scanner::MemoryScanner m_scanner;
    std::vector<scanner::ProcessInfo> m_processes;
    int m_selectedProcess{-1};
    ViewState m_view{ViewState::Main};
    float m_displayProgress{};
    float m_refreshTimer{};
    std::string m_lastError;
    std::string m_reportPath;
    std::chrono::steady_clock::time_point m_scanStarted;
    long long m_scanSeconds{};
    std::string m_sessionPin;
    session::Config m_session;
    std::future<session::UploadResult> m_upload;
    session::UploadResult m_uploadResult;
    std::string m_uploadPayload;
};
}
