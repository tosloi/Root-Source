from pathlib import Path
p=Path('src/gui/App.cpp');s=p.read_text();a=s.index('void JavaApp::DrawFinishedWindow(');b=s.index('void JavaApp::Run()',a)
s=s[:a]+'''void JavaApp::DrawFinishedWindow(float) {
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
    SmallStatus(success?"Your local results are ready to review.":"The scan did not complete. Please try again.",140);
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
        Centered("Temporary PIN / not linked to a session",246,.4f);
        ImGui::SetWindowFontScale(.8f);
        ImGui::SetCursorPos(ImVec2(158,270));
        if(ImGui::Button("New scan",ImVec2(90,25))) {RefreshProcesses();m_view=ViewState::Main;}
        ImGui::SetCursorPos(ImVec2(262,270));
        if(ImGui::Button("View results",ImVec2(100,25))) report::OpenInDefaultBrowser(m_reportPath);
        ImGui::SetWindowFontScale(1);
    } else {
        ImGui::SetCursorPos(ImVec2(70,175));
        ImGui::PushTextWrapPos(450); ImGui::TextUnformatted(m_lastError.c_str()); ImGui::PopTextWrapPos();
        ImGui::SetCursorPos(ImVec2(205,260));
        if(ImGui::Button("Try again",ImVec2(110,30))) {RefreshProcesses();m_view=ViewState::Main;}
    }
    ImGui::SetWindowFontScale(.65f);
    const char* credit="created by tosloi";
    TextAt(502-ImGui::CalcTextSize(credit).x,301,credit,.55f);
    ImGui::SetWindowFontScale(1);
}
''' +s[b:]
p.write_text(s)
