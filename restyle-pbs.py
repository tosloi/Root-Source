from pathlib import Path
from PIL import Image, ImageDraw
Path('assets').mkdir(exist_ok=True)
im=Image.new('RGBA',(256,256),(0,0,0,0));d=ImageDraw.Draw(im)
d.rounded_rectangle((4,4,252,252),radius=52,fill=(16,16,16,255))
for line in [((128,54),(65,90),(128,126),(191,90),(128,54)),((65,90),(65,166),(128,202),(191,166),(191,90)),((128,126),(128,202))]: d.line(line,fill='white',width=10,joint='curve')
im.save('assets/pbs.ico',sizes=[(16,16),(32,32),(48,48),(64,64),(128,128),(256,256)])
Path('src/pbs.rc').write_text('101 ICON "../assets/pbs.ico"\n')
p=Path('src/gui/App.cpp');s=p.read_text().replace('Height = 340','Height = 320')
a=s.index('    auto draw = ImGui::GetWindowDrawList();',s.index('void JavaApp::DrawTitleBar'))
b=s.index('    ImGui::SetCursorPos(ImVec2(0, 0));',a)
s=s[:a]+'''    auto draw = ImGui::GetWindowDrawList();
    for (int i=0;i<3;++i) draw->AddCircleFilled(ImVec2(20.0f+i*15,18),3.5f,
        i==1 ? IM_COL32(230,230,230,255) : IM_COL32(94,94,94,255),16);
    ImGui::SetCursorPos(ImVec2(475, 5));
    if (ImGui::Button("##close", ImVec2(30,26))) glfwSetWindowShouldClose(m_window, GLFW_TRUE);
    draw->AddLine(ImVec2(487,15),ImVec2(494,22),IM_COL32(130,130,130,255),1.4f);
    draw->AddLine(ImVec2(494,15),ImVec2(487,22),IM_COL32(130,130,130,255),1.4f);
''' + s[b:]
s=s.replace('ImVec2(415, 54)','ImVec2(468, 34)')
a=s.index('void JavaApp::DrawProgress(');b=s.index('void JavaApp::Run()',a)
s=s[:a]+'''namespace {
void Centered(const char* text, float y, float alpha = 1) {
    TextAt((Width - ImGui::CalcTextSize(text).x)*.5f,y,text,alpha);
}
void Brand(ImFont* heading) {
    auto draw = ImGui::GetWindowDrawList();
    const float x=209,y=82;
    const ImU32 white=IM_COL32(240,240,240,255);
    const ImVec2 a(x,y+11),b(x+19,y),c(x+38,y+11),mid(x+19,y+22);
    draw->AddLine(a,b,white,2.5f); draw->AddLine(b,c,white,2.5f);
    draw->AddLine(a,mid,white,2.5f); draw->AddLine(c,mid,white,2.5f);
    draw->AddLine(a,ImVec2(x,y+34),white,2.5f);
    draw->AddLine(c,ImVec2(x+38,y+34),white,2.5f);
    draw->AddLine(mid,ImVec2(x+19,y+45),white,2.5f);
    draw->AddLine(ImVec2(x,y+34),ImVec2(x+19,y+45),white,2.5f);
    draw->AddLine(ImVec2(x+38,y+34),ImVec2(x+19,y+45),white,2.5f);
    ImGui::PushFont(heading); TextAt(259,85,"PBS"); ImGui::PopFont();
    Centered("PolishBoxScanner",139,.95f);
}
void SmallStatus(const char* text,float y) {
    ImGui::SetWindowFontScale(.78f); Centered(text,y,.5f); ImGui::SetWindowFontScale(1);
}
}
void JavaApp::DrawProgress(float progress) {
    char value[16]; sprintf_s(value,"%d%%",static_cast<int>(progress*100));
    ImGui::SetWindowFontScale(.72f); TextAt(125,185,value,.6f); ImGui::SetWindowFontScale(1);
    auto draw=ImGui::GetWindowDrawList();
    draw->AddRectFilled(ImVec2(125,207),ImVec2(395,210),IM_COL32(48,48,48,255),1.5f);
    if(progress>0) draw->AddRectFilled(ImVec2(125,207),ImVec2(125+270*progress,210),IM_COL32_WHITE,1.5f);
}
void JavaApp::DrawMainWindow(float dt) {
    m_refreshTimer-=dt;
    if(m_refreshTimer<=0) {RefreshProcesses();m_refreshTimer=1.5f;}
    const bool found=m_selectedProcess>=0;
    Brand(m_heading);
    DrawProgress(0);
    if(m_processes.size()>1) {
        ImGui::SetCursorPos(ImVec2(125,219)); ImGui::SetNextItemWidth(270);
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
    } else SmallStatus(found ? "Minecraft detected. Ready to scan." : "Waiting for Minecraft...",224);
    if(found) {
        ImGui::SetWindowFontScale(.85f);
        if(WhiteButton("Start scan",195,263,130)) StartScan();
        ImGui::SetWindowFontScale(1);
    } else SmallStatus("Automatic Minecraft detection",278);
}
void JavaApp::DrawScanningWindow(float dt) {
    const bool running=m_scanner.IsRunning();
    const float target=std::clamp(m_scanner.Progress(),0.0f,running?.99f:1.0f);
    m_displayProgress+=(std::max(target,m_displayProgress)-m_displayProgress)*(1-std::exp(-10*dt));
    Brand(m_heading); DrawProgress(m_displayProgress);
    SmallStatus("Checking Minecraft memory...",224);
    if(!running) HandleScanCompletion();
}
void JavaApp::DrawFinishedWindow(float) {
    const bool success=m_lastError.empty();
    Brand(m_heading); DrawProgress(success?1:m_displayProgress);
    SmallStatus(success?"Scan complete. Report ready.":"Scan could not finish.",224);
    if(!success) {
        ImGui::SetWindowFontScale(.7f);
        Centered(m_lastError.c_str(),246,.7f);
        ImGui::SetWindowFontScale(1);
    }
    ImGui::SetWindowFontScale(.85f);
    ImGui::SetCursorPos(ImVec2(success?130:210,269));
    if(ImGui::Button("Back",ImVec2(100,34))) { RefreshProcesses(); m_view=ViewState::Main; }
    if(success && WhiteButton("Open report",260,263,130)) report::OpenInDefaultBrowser(m_reportPath);
    ImGui::SetWindowFontScale(1);
}
''' + s[b:]
s=s.replace('IM_COL32(0,0,0,255), 20.0f','IM_COL32(16,16,16,255), 9.0f')
p.write_text(s)
p=Path('src/gui/Theme.cpp');s=p.read_text().replace('ImGuiCol_Button] = ImVec4(0,0,0,1)','ImGuiCol_Button] = ImVec4(16.f/255,16.f/255,16.f/255,1)');p.write_text(s)
