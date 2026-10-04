#include "gui/App.hpp"
#include "gui/Theme.hpp"
#include "report/ReportGenerator.hpp"
#include "scanner/AdvancedDetections.hpp"
#include <Windows.h>
#include <dwmapi.h>
#define GLFW_EXPOSE_NATIVE_WIN32
#include <GLFW/glfw3.h>
#include <GLFW/glfw3native.h>
#include <imgui.h>
#include <imgui_impl_glfw.h>
#include <imgui_impl_opengl3.h>
#include <algorithm>
#include <cmath>
#include <filesystem>
#include <random>
#include <fstream>
#include <cstring>

namespace gui {
namespace {
constexpr int Width = 520, Height = 320;
constexpr float WindowScale=1.2f;
bool DesignPreview(){return GetEnvironmentVariableW(L"ROOT_DESIGN_PREVIEW",nullptr,0)>0;}
ImFont* EmbeddedFont(int resourceId, float size) {
    auto module = GetModuleHandleW(nullptr);
    auto resource = FindResourceW(module, MAKEINTRESOURCEW(resourceId), MAKEINTRESOURCEW(10));
    if (!resource) return nullptr;
    auto data = LockResource(LoadResource(module, resource));
    ImFontConfig config;
    config.FontDataOwnedByAtlas = false;
    config.OversampleH = 3;
    config.OversampleV = 2;
    return ImGui::GetIO().Fonts->AddFontFromMemoryTTF(data,
        static_cast<int>(SizeofResource(module, resource)), size*WindowScale, &config);
}
void TextAt(float x, float y, const char* text, float alpha = 1.0f) {
    ImGui::SetCursorPos(ImVec2(x, y));
    ImGui::TextColored(ImVec4(1, 1, 1, alpha), "%s", text);
}
bool TextButton(const char* text, ImVec2 size) {
    const auto position=ImGui::GetCursorScreenPos();
    ImGui::PushID(text);
    const bool clicked=ImGui::Button("##action",size);
    const int brightness=ImGui::IsItemActive()?150:
        (ImGui::IsItemHovered() || ImGui::IsItemFocused())?235:185;
    const auto textSize=ImGui::CalcTextSize(text);
    ImGui::GetWindowDrawList()->AddText(
        ImVec2(position.x+(size.x-textSize.x)*.5f,position.y+(size.y-textSize.y)*.5f),
        IM_COL32(brightness,brightness,brightness,255),text);
    ImGui::PopID();
    return clicked;
}
}

bool JavaApp::Initialize() {
    scanner::StartAttachWatcher();
    try { if(!DesignPreview())m_session=session::LoadEmbeddedConfig(); }
    catch (...) {
        MessageBoxW(nullptr,L"This session download is invalid or expired. Please download a new copy from the Root website.",L"Root session",MB_OK|MB_ICONERROR);
        return false;
    }
    if (!glfwInit()) return false;
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 3);
    glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);
    glfwWindowHint(GLFW_DECORATED, GLFW_FALSE);
    glfwWindowHint(GLFW_RESIZABLE, GLFW_FALSE);
    glfwWindowHint(GLFW_TRANSPARENT_FRAMEBUFFER, GLFW_TRUE);
    m_window = glfwCreateWindow(static_cast<int>(Width*WindowScale), static_cast<int>(Height*WindowScale), "Root - Root Scanner", nullptr, nullptr);
    if (!m_window) { glfwTerminate(); return false; }
    if (auto monitor = glfwGetPrimaryMonitor()) {
        int x, y, w, h;
        glfwGetMonitorWorkarea(monitor, &x, &y, &w, &h);
        glfwSetWindowPos(m_window, x + (w - static_cast<int>(Width*WindowScale))/2, y + (h - static_cast<int>(Height*WindowScale))/2);
    }
    glfwMakeContextCurrent(m_window);
    glfwSwapInterval(1);
    HWND hwnd = glfwGetWin32Window(m_window);
    const DWORD rounded = 2;
    DwmSetWindowAttribute(hwnd, 33, &rounded, sizeof(rounded));
    HICON appIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(101));
    SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(appIcon));
    SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(appIcon));
    // Keep per-pixel alpha at the edges; a GDI region has only binary coverage.
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    auto& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.IniFilename = nullptr;
    io.FontGlobalScale=1.0f/WindowScale;
    if (!EmbeddedFont(201,18)) io.Fonts->AddFontDefault();
    m_heading = EmbeddedFont(202,30);
    m_label = EmbeddedFont(203,18);
    if (!m_heading) m_heading = io.Fonts->Fonts[0];
    if (!m_label) m_label = io.Fonts->Fonts[0];
    ImGui_ImplGlfw_InitForOpenGL(m_window, true);
    ImGui_ImplOpenGL3_Init("#version 330");
    auto resource=FindResourceW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(302),MAKEINTRESOURCEW(10));
    if(resource) {
        const auto size=SizeofResource(GetModuleHandleW(nullptr),resource);
        auto bytes=static_cast<const unsigned char*>(LockResource(LoadResource(GetModuleHandleW(nullptr),resource)));
        uint32_t width=0,height=0;
        if(bytes && size>=8){std::memcpy(&width,bytes,4);std::memcpy(&height,bytes+4,4);}
        if(width>0 && height>0 && width<=8192 && height<=8192 && size==8+static_cast<uint64_t>(width)*height*4) {
            glGenTextures(1,&m_background);glBindTexture(GL_TEXTURE_2D,m_background);
            glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MIN_FILTER,GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MAG_FILTER,GL_LINEAR);
            glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_WRAP_S,0x812F);
            glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_WRAP_T,0x812F);
            // Desaturate only the background texture; the source photograph stays intact.
            std::vector<unsigned char> muted(bytes+8,bytes+size);
            for(size_t i=0;i<muted.size();i+=4){
                const float gray=.2126f*muted[i]+.7152f*muted[i+1]+.0722f*muted[i+2];
                for(int channel=0;channel<3;++channel)muted[i+channel]=static_cast<unsigned char>(.2f*muted[i+channel]+.8f*gray);
            }
            glTexImage2D(GL_TEXTURE_2D,0,GL_RGBA,width,height,0,GL_RGBA,GL_UNSIGNED_BYTE,muted.data());
        }
    }
    ApplyTheme();
    if(!DesignPreview())RefreshProcesses();
    return true;
}
void JavaApp::Shutdown() {
    scanner::StopAttachWatcher();
    m_scanner.Cancel();
    if(m_background)glDeleteTextures(1,&m_background);
    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(m_window);
    glfwTerminate();
}
void JavaApp::RefreshProcesses() {
    const auto oldPid = m_selectedProcess >= 0 ? m_processes[m_selectedProcess].pid : 0;
    m_processes = scanner::EnumerateMinecraftProcesses();
    m_selectedProcess = -1;
    for (int i = 0; i < static_cast<int>(m_processes.size()); ++i)
        if (m_processes[i].pid == oldPid) m_selectedProcess = i;
    if (m_selectedProcess < 0 && m_processes.size() == 1) m_selectedProcess = 0;
}
void JavaApp::StartScan() {
    RefreshProcesses();
    if (m_selectedProcess < 0 || m_selectedProcess >= static_cast<int>(m_processes.size())) return;
    m_lastError.clear();
    m_reportPath.clear();
    m_displayProgress = 0;
    m_scanStarted = std::chrono::steady_clock::now();
    m_scanSeconds = 0;
    m_sessionPin=m_session.linked?m_session.pin:"LOCAL";
    auto& process = m_processes[m_selectedProcess];
    m_scanner.Start(process.pid, {}, process.startTime);
    m_view = ViewState::Scanning;
}
void JavaApp::HandleScanCompletion() {
    m_scanSeconds = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - m_scanStarted).count();
    m_sessionPin=m_session.linked?m_session.pin:"LOCAL";
    m_lastError = m_scanner.LastError();
    if (m_lastError.empty()) {
        try {
            auto directory = std::filesystem::temp_directory_path() / "RootScanner";
            std::filesystem::create_directories(directory);
            const auto filename = "scan-" + std::to_string(GetTickCount64()) + ".html";
            m_reportPath = report::GenerateHtmlReport(m_scanner.Summary(), (directory / filename).string());
        } catch (const std::exception&) {
            m_lastError = "Could not save the report. Please try again.";
        }
    }
    m_view = ViewState::Finished;
    if(m_lastError.empty() && m_session.linked) {
        m_uploadPayload=session::SerializeResult(m_scanner.Summary(),m_scanSeconds);
        BeginUpload();
    }
}
void JavaApp::BeginUpload() {
    m_uploadResult={};
    m_upload=std::async(std::launch::async,[config=m_session,payload=m_uploadPayload] {
        try { return session::Upload(config,payload); }
        catch (...) { return session::UploadResult{false,"Upload failed. Local results saved."}; }
    });
    m_view=ViewState::Uploading;
}
void JavaApp::DrawTitleBar() {
    auto draw = ImGui::GetWindowDrawList();
    ImGui::SetCursorPos(ImVec2(475, 5));
    if (ImGui::Button("##close", ImVec2(30,26))) glfwSetWindowShouldClose(m_window, GLFW_TRUE);
    const int closeBrightness=ImGui::IsItemActive()?120:
        (ImGui::IsItemHovered() || ImGui::IsItemFocused())?200:130;
    const ImU32 closeColor=IM_COL32(closeBrightness,closeBrightness,closeBrightness,255);
    draw->AddLine(ImVec2(487,15),ImVec2(494,22),closeColor,1.4f);
    draw->AddLine(ImVec2(494,15),ImVec2(487,22),closeColor,1.4f);
    ImGui::SetCursorPos(ImVec2(0, 0));
    ImGui::InvisibleButton("Drag window", ImVec2(468, 34));
    static POINT anchor{};
    if (ImGui::IsItemActivated()) GetCursorPos(&anchor);
    if (ImGui::IsItemActive() && ImGui::IsMouseDragging(0)) {
        POINT current{}; GetCursorPos(&current);
        int x, y; glfwGetWindowPos(m_window, &x, &y);
        glfwSetWindowPos(m_window, x + current.x - anchor.x, y + current.y - anchor.y);
        anchor = current;
    }
}
namespace {
void Centered(const char* text, float y, float alpha = 1) {
    TextAt((Width - ImGui::CalcTextSize(text).x)*.5f,y,text,alpha);
}
void Brand(ImFont* heading) {
    Centered("Root Scanner",139,.95f);
}
void LoadingStatus(const char* text, float y) {
    ImGui::SetWindowFontScale(.78f);
    const float textWidth=ImGui::CalcTextSize(text).x;
    const float left=(Width-textWidth-28)*.5f;
    const float centerY=y+ImGui::GetFontSize()*.5f;
    auto draw=ImGui::GetWindowDrawList();
    const float phase=static_cast<float>(ImGui::GetTime())*10;
    for(int i=0;i<12;++i) {
        const float angle=i*6.2831853f/12-1.5707963f;
        const float trail=std::fmod(phase-i+12000,12.0f)/12;
        const int alpha=static_cast<int>(55+150*(1-trail));
        const float cx=left+8;
        draw->AddLine(ImVec2(cx+std::cos(angle)*3,centerY+std::sin(angle)*3),
            ImVec2(cx+std::cos(angle)*6,centerY+std::sin(angle)*6),
            IM_COL32(175,175,175,alpha),1.5f);
    }
    TextAt(left+28,y,text,.55f);
    ImGui::SetWindowFontScale(1);
}
void SmallStatus(const char* text,float y) {
    ImGui::SetWindowFontScale(.78f); Centered(text,y,.5f); ImGui::SetWindowFontScale(1);
}
}
void JavaApp::DrawProgress(float progress) {
    auto draw=ImGui::GetWindowDrawList();
    progress=std::clamp(progress,0.0f,1.0f);
    draw->AddRectFilled(ImVec2(125,207),ImVec2(395,210),IM_COL32(48,48,48,255),1.5f);
    const float fillEnd=125+270*progress;
    if(progress>0) draw->AddRectFilled(ImVec2(125,207),ImVec2(fillEnd,210),IM_COL32(195,195,195,255),1.5f);
    // The light moves independently; the filled length still represents actual progress.
    const float end=progress>0?fillEnd:395;
    const float width=end-125;
    if(width>2) {
        const float band=38;
        const float phase=static_cast<float>(std::fmod(ImGui::GetTime()/1.8,1.0));
        const float center=125-band+phase*(width+2*band);
        const ImU32 clear=IM_COL32(255,255,255,0);
        const ImU32 light=IM_COL32(255,255,255,progress>0?220:65);
        draw->PushClipRect(ImVec2(126,207.4f),ImVec2(end-1,209.6f),true);
        draw->AddRectFilledMultiColor(ImVec2(center-band,207.4f),ImVec2(center,209.6f),clear,light,light,clear);
        draw->AddRectFilledMultiColor(ImVec2(center,207.4f),ImVec2(center+band,209.6f),light,clear,clear,light);
        draw->PopClipRect();
    }
}
void JavaApp::DrawMainWindow(float dt) {
    if(DesignPreview()){Brand(m_heading);DrawProgress(.62f);LoadingStatus("Checking memory signatures...",224);return;}
    m_refreshTimer-=dt;
    if(m_refreshTimer<=0) {RefreshProcesses();m_refreshTimer=1.5f;}
    const bool found=m_selectedProcess>=0;
    Brand(m_heading);
    DrawProgress(0);
    if(m_processes.size()>1) {
        ImGui::SetCursorPos(ImVec2(125,255)); ImGui::SetNextItemWidth(270);
        const std::string label=found ? "Minecraft / PID "+std::to_string(m_processes[m_selectedProcess].pid) : "Choose Minecraft instance";
        ImGui::SetWindowFontScale(.8f);
        if(ImGui::BeginCombo("##game",label.c_str())) {
            for(int i=0;i<static_cast<int>(m_processes.size());++i) {
                auto item="PID "+std::to_string(m_processes[i].pid);
                if(ImGui::Selectable(item.c_str(),m_selectedProcess==i)) m_selectedProcess=i;
            }
            ImGui::EndCombo();
        }
        ImGui::SetWindowFontScale(1);
    }
    LoadingStatus(m_processes.size()>1 ? "Choose a Minecraft instance below..." :
        found ? "Connecting to Minecraft..." : "Waiting for Minecraft...",224);
    if(m_selectedProcess>=0) StartScan();
}
void JavaApp::DrawScanningWindow(float dt) {
    const bool running=m_scanner.IsRunning();
    const float target=std::clamp(m_scanner.Progress(),0.0f,running?.99f:1.0f);
    m_displayProgress+=(std::max(target,m_displayProgress)-m_displayProgress)*(1-std::exp(-10*dt));
    Brand(m_heading); DrawProgress(m_displayProgress);
    LoadingStatus(m_scanner.Status(),224);
    if(m_session.linked) SmallStatus(("Session "+m_session.pin+" / results return to creator").c_str(),274);
    if(!running) HandleScanCompletion();
}
void JavaApp::DrawUploadingWindow() {
    Brand(m_heading); DrawProgress(1);
    LoadingStatus("Sending results to the session creator...",224);
    if(m_upload.valid() && m_upload.wait_for(std::chrono::milliseconds(0))==std::future_status::ready) {
        m_uploadResult=m_upload.get();
        m_view=ViewState::Finished;
    }
}
void JavaApp::DrawFinishedWindow(float) {
    const bool success=m_lastError.empty();
    auto draw=ImGui::GetWindowDrawList();
    const ImVec2 center(260,64);
    draw->AddCircle(center,26,IM_COL32(255,255,255,45),64,1);
    draw->AddCircleFilled(center,21,IM_COL32(240,240,240,255),64);
    if(success) {
        draw->AddLine(ImVec2(250,64),ImVec2(257,71),IM_COL32(16,16,16,255),2.4f);
        draw->AddLine(ImVec2(257,71),ImVec2(271,56),IM_COL32(16,16,16,255),2.4f);
    } else {
        draw->AddLine(ImVec2(260,54),ImVec2(260,65),IM_COL32(16,16,16,255),2.5f);
        draw->AddCircleFilled(ImVec2(260,72),1.5f,IM_COL32(16,16,16,255));
    }
    ImGui::PushFont(m_heading);
    Centered(success?"Scan Finished":"Scan Interrupted",99);
    ImGui::PopFont();
    SmallStatus(success?(m_session.linked?m_uploadResult.message.c_str():"Your local results are ready to review."):"The scan did not complete. Please try again.",140);
    if(success) {
        draw->AddRectFilled(ImVec2(112,174),ImVec2(255,239),IM_COL32(27,27,27,255),9);
        draw->AddRectFilled(ImVec2(265,174),ImVec2(408,239),IM_COL32(27,27,27,255),9);
        // Clock and ticket symbols share the same line weight as the box mark.
        draw->AddCircle(ImVec2(128,190),4,IM_COL32(170,170,170,255),20,1.2f);
        draw->AddLine(ImVec2(128,187),ImVec2(128,190),IM_COL32(170,170,170,255),1.2f);
        draw->AddLine(ImVec2(128,190),ImVec2(131,191),IM_COL32(170,170,170,255),1.2f);
        draw->AddRect(ImVec2(277,186),ImVec2(286,194),IM_COL32(170,170,170,255),2,0,1.2f);
        draw->AddLine(ImVec2(280,188),ImVec2(280,192),IM_COL32(170,170,170,255),1);
        ImGui::SetWindowFontScale(.68f);
        TextAt(139,182,"SCAN TIME",.6f);
        TextAt(293,182,"SESSION PIN",.6f);
        ImGui::SetWindowFontScale(1);
        char duration[40]; sprintf_s(duration,"%02lldm %02llds",m_scanSeconds/60,m_scanSeconds%60);
        ImGui::PushFont(m_label);
        TextAt(124,207,duration);
        TextAt(277,207,m_sessionPin.c_str());
        ImGui::PopFont();
        ImGui::SetWindowFontScale(.65f);
        Centered(m_session.linked?"Linked website session":"Local scan / no website session",246,.4f);
        ImGui::SetWindowFontScale(.8f);
        ImGui::SetCursorPos(ImVec2(158,270));
        if(m_session.linked) {
            if(!m_uploadResult.success && TextButton("Retry upload",ImVec2(100,25))) BeginUpload();
        } else if(TextButton("New scan",ImVec2(90,25))) {RefreshProcesses();m_view=ViewState::Main;}
        ImGui::SetCursorPos(ImVec2(262,270));
        if(TextButton("View results",ImVec2(100,25))) report::OpenInDefaultBrowser(m_reportPath);
        ImGui::SetWindowFontScale(1);
    } else {
        ImGui::SetCursorPos(ImVec2(70,175));
        ImGui::PushTextWrapPos(450); ImGui::TextUnformatted(m_lastError.c_str()); ImGui::PopTextWrapPos();
        ImGui::SetCursorPos(ImVec2(205,260));
        if(TextButton("Try again",ImVec2(110,30))) {RefreshProcesses();m_view=ViewState::Main;}
    }
    ImGui::SetWindowFontScale(.65f);
    const char* credit="created by tosloi";
    TextAt(502-ImGui::CalcTextSize(credit).x,301,credit,.55f);
    ImGui::SetWindowFontScale(1);
}
void JavaApp::Run() {
    float previous = static_cast<float>(glfwGetTime());
    if(DesignPreview() && GetEnvironmentVariableW(L"ROOT_PREVIEW_FINISHED",nullptr,0)>0){m_view=ViewState::Finished;m_scanSeconds=93;m_sessionPin="LOCAL";}
    ViewState animatedView=m_view;
    float viewAge=0;
    while (!glfwWindowShouldClose(m_window)) {
        glfwPollEvents();
        float now = static_cast<float>(glfwGetTime());
        float dt = std::clamp(now - previous, 0.0f, .1f); previous = now;
        ImGui_ImplOpenGL3_NewFrame(); ImGui_ImplGlfw_NewFrame();
        auto& io=ImGui::GetIO();
        int pixelWidth,pixelHeight;glfwGetFramebufferSize(m_window,&pixelWidth,&pixelHeight);
        io.DisplaySize=ImVec2(Width,Height);
        io.DisplayFramebufferScale=ImVec2(static_cast<float>(pixelWidth)/Width,static_cast<float>(pixelHeight)/Height);
        double mouseX,mouseY;glfwGetCursorPos(m_window,&mouseX,&mouseY);
        if(glfwGetWindowAttrib(m_window,GLFW_HOVERED))
            io.AddMousePosEvent(static_cast<float>(mouseX)/WindowScale,static_cast<float>(mouseY)/WindowScale);
        else io.AddMousePosEvent(-FLT_MAX,-FLT_MAX);
        ImGui::NewFrame();
        ImGui::SetNextWindowPos(ImVec2(0,0));
        ImGui::SetNextWindowSize(ImGui::GetIO().DisplaySize);
        ImGui::Begin("Scanner", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoBackground);
        const auto size = ImGui::GetIO().DisplaySize;
        ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(1,1), ImVec2(size.x - 1, size.y - 1), IM_COL32(16,16,16,255), 9.0f);
        auto backdrop=ImGui::GetWindowDrawList();
        if(m_background){
            const float drift=.002f*std::sin(now*.13f);
            backdrop->AddImageRounded(static_cast<ImTextureID>(m_background),ImVec2(1,1),ImVec2(Width-1,Height-1),ImVec2(.008f+drift,.008f),ImVec2(.992f+drift,.992f),IM_COL32_WHITE,9);
            backdrop->AddRectFilled(ImVec2(1,1),ImVec2(Width-1,Height-1),IM_COL32(16,16,16,150),9);
        }
        if(animatedView!=m_view) { animatedView=m_view; viewAge=0; }
        viewAge+=dt;
        const float fade=std::clamp(viewAge/.3f,0.0f,1.0f);
        const int firstContentVertex=ImGui::GetWindowDrawList()->VtxBuffer.Size;
        DrawTitleBar();
        if (m_view == ViewState::Main) DrawMainWindow(dt);
        else if (m_view == ViewState::Scanning) DrawScanningWindow(dt);
        else if (m_view == ViewState::Uploading) DrawUploadingWindow();
        else DrawFinishedWindow(dt);
        auto content=ImGui::GetWindowDrawList();
        const float opacity=fade*fade*(3-2*fade);
        for(int i=firstContentVertex;i<content->VtxBuffer.Size;++i) {
            auto& color=content->VtxBuffer[i].col;
            const auto alpha=static_cast<ImU32>(((color>>IM_COL32_A_SHIFT)&255)*opacity);
            color=(color&~IM_COL32_A_MASK)|(alpha<<IM_COL32_A_SHIFT);
        }
        ImGui::End(); ImGui::Render();
        int w,h; glfwGetFramebufferSize(m_window,&w,&h);
        glViewport(0,0,w,h); glClearColor(0,0,0,0); glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        if(DesignPreview() && viewAge>.6f) {
            wchar_t path[32768]{};GetEnvironmentVariableW(L"ROOT_DESIGN_PREVIEW",path,32768);
            std::vector<unsigned char> pixels(static_cast<size_t>(w)*h*4);glReadPixels(0,0,w,h,GL_RGBA,GL_UNSIGNED_BYTE,pixels.data());
            std::ofstream out(std::filesystem::path(path),std::ios::binary);out<<"P6\n"<<w<<" "<<h<<"\n255\n";
            for(int y=h-1;y>=0;--y)for(int x=0;x<w;++x)out.write(reinterpret_cast<const char*>(pixels.data()+(static_cast<size_t>(y)*w+x)*4),3);
            glfwSetWindowShouldClose(m_window,GLFW_TRUE);
        }
        glfwSwapBuffers(m_window);
    }
}
}
