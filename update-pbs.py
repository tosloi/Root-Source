from pathlib import Path
p=Path('src/gui/App.cpp')
s=p.read_text()
s=s.replace('"Minecraft Scanner"','"PBS - PolishBoxScanner"').replace('"MinecraftScanner"','"PolishBoxScanner"')
s=s.replace('"segoeui.ttf"','"seguisb.ttf"').replace('"seguisb.ttf";\n    ImFontConfig','"segoeuib.ttf";\n    ImFontConfig')
s=s.replace('    m_processes = scanner::EnumerateJavawProcesses();\n    m_selectedProcess = m_processes.size() == 1 ? 0 : -1;', '''    const auto oldPid = m_selectedProcess >= 0 ? m_processes[m_selectedProcess].pid : 0;
    m_processes = scanner::EnumerateMinecraftProcesses();
    m_selectedProcess = -1;
    for (int i = 0; i < static_cast<int>(m_processes.size()); ++i)
        if (m_processes[i].pid == oldPid) m_selectedProcess = i;
    if (m_selectedProcess < 0 && m_processes.size() == 1) m_selectedProcess = 0;''')
s=s.replace('void JavaApp::StartScan() {','void JavaApp::StartScan() {\n    RefreshProcesses();')
a=s.index('    TextAt(28, 22, "MINECRAFT SCANNER"')
b=s.index('    ImGui::SetCursorPos(ImVec2(0, 0));',a)
s=s[:a]+'''    auto draw = ImGui::GetWindowDrawList();
    // Bespoke isometric box mark, kept as vector paths for crisp edges.
    const ImVec2 top(42,17), left(29,24), right(55,24), middle(42,31);
    draw->AddLine(top,left,IM_COL32_WHITE,2);
    draw->AddLine(top,right,IM_COL32_WHITE,2);
    draw->AddLine(left,middle,IM_COL32_WHITE,2);
    draw->AddLine(right,middle,IM_COL32_WHITE,2);
    draw->AddLine(left,ImVec2(29,39),IM_COL32_WHITE,2);
    draw->AddLine(right,ImVec2(55,39),IM_COL32_WHITE,2);
    draw->AddLine(middle,ImVec2(42,46),IM_COL32_WHITE,2);
    draw->AddLine(ImVec2(29,39),ImVec2(42,46),IM_COL32_WHITE,2);
    draw->AddLine(ImVec2(55,39),ImVec2(42,46),IM_COL32_WHITE,2);
    TextAt(68, 12, "PBS");
    TextAt(68, 34, "PolishBoxScanner", .6f);
    ImGui::SetCursorPos(ImVec2(424, 15));
    if (ImGui::Button("##minimize", ImVec2(30,30))) glfwIconifyWindow(m_window);
    draw->AddLine(ImVec2(433,31),ImVec2(445,31),IM_COL32_WHITE,1.8f);
    ImGui::SetCursorPos(ImVec2(460, 15));
    if (ImGui::Button("##close", ImVec2(30,30))) glfwSetWindowShouldClose(m_window, GLFW_TRUE);
    draw->AddLine(ImVec2(470,25),ImVec2(481,36),IM_COL32_WHITE,1.8f);
    draw->AddLine(ImVec2(481,25),ImVec2(470,36),IM_COL32_WHITE,1.8f);
''' +s[b:]
a=s.index('void JavaApp::DrawMainWindow(')
b=s.index('void JavaApp::DrawScanningWindow(',a)
s=s[:a]+'''void JavaApp::DrawMainWindow(float dt) {
    m_refreshTimer -= dt;
    if (m_refreshTimer <= 0) { RefreshProcesses(); m_refreshTimer = 1.5f; }
    const bool found = m_selectedProcess >= 0;
    ImGui::PushFont(m_heading);
    TextAt(28, 78, found ? "Minecraft detected." : "Looking for Minecraft.");
    ImGui::PopFont();
    TextAt(28, 124, found ? "Connected and ready for your screenshare." :
        m_processes.empty() ? "Open Minecraft. PBS will find it automatically." : "Multiple games found. Choose one below.", .7f);
    auto draw = ImGui::GetWindowDrawList();
    if (m_processes.size() > 1) {
        ImGui::SetCursorPos(ImVec2(28, 160)); ImGui::SetNextItemWidth(464);
        const std::string label = found ? "Minecraft / PID " + std::to_string(m_processes[m_selectedProcess].pid) : "Choose Minecraft instance";
        if (ImGui::BeginCombo("##game", label.c_str())) {
            for (int i = 0; i < static_cast<int>(m_processes.size()); ++i) {
                auto item = "PID " + std::to_string(m_processes[i].pid) + " / " + m_processes[i].windowTitle;
                if (ImGui::Selectable(item.c_str(), m_selectedProcess == i)) m_selectedProcess = i;
            }
            ImGui::EndCombo();
        }
    } else if (found) {
        draw->AddCircle(ImVec2(39,176),10,IM_COL32_WHITE,24,1.8f);
        draw->AddLine(ImVec2(34,176),ImVec2(38,180),IM_COL32_WHITE,1.8f);
        draw->AddLine(ImVec2(38,180),ImVec2(45,172),IM_COL32_WHITE,1.8f);
        const auto label = "Minecraft Java / PID " + std::to_string(m_processes[m_selectedProcess].pid);
        TextAt(60,164,label.c_str(),.85f);
    } else {
        draw->AddCircle(ImVec2(37,174),8,IM_COL32_WHITE,24,1.8f);
        draw->AddLine(ImVec2(43,180),ImVec2(49,186),IM_COL32_WHITE,1.8f);
        TextAt(60,164,"Waiting for a game window...",.7f);
    }
    DrawProgress(0);
    // Small lock icon for the local read-only scan.
    draw->AddRect(ImVec2(29,293),ImVec2(41,303),IM_COL32_WHITE,2,0,1.5f);
    draw->PathArcTo(ImVec2(35,292),4,3.141593f,6.283186f,12);
    draw->PathStroke(IM_COL32_WHITE,0,1.5f);
    TextAt(51, 288, "Local / read-only", .65f);
    ImGui::BeginDisabled(!found);
    if (WhiteButton("Start scan", 340, 279, 152)) StartScan();
    ImGui::EndDisabled();
}
''' +s[b:]
s=s.replace('    // Keep per-pixel alpha', '''    HICON appIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(101));
    SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(appIcon));
    SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(appIcon));
    // Keep per-pixel alpha''')
p.write_text(s)
p=Path('src/report/ReportGenerator.cpp'); p.write_text(p.read_text().replace('P1AE javaw','PBS - PolishBoxScanner'))
p=Path('src/main.cpp'); p.write_text(p.read_text().replace('Minecraft Scanner','PBS - PolishBoxScanner'))
