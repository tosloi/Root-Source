from pathlib import Path
p=Path('src/gui/App.cpp');s=p.read_text()
s=s.replace('    for (int i=0;i<3;++i) draw->AddCircleFilled(ImVec2(20.0f+i*15,18),3.5f,\n        i==1 ? IM_COL32(230,230,230,255) : IM_COL32(94,94,94,255),16);\n','')
s=s.replace('    char value[16]; sprintf_s(value,"%d%%",static_cast<int>(progress*100));\n    ImGui::SetWindowFontScale(.72f); TextAt(125,185,value,.6f); ImGui::SetWindowFontScale(1);\n','')
a=s.index('void SmallStatus(')
s=s[:a]+'''void LoadingStatus(const char* text, float y) {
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
        draw->AddLine(ImVec2(cx+std::cos(angle)*4,centerY+std::sin(angle)*4),
            ImVec2(cx+std::cos(angle)*8,centerY+std::sin(angle)*8),
            IM_COL32(175,175,175,alpha),2.0f);
    }
    TextAt(left+28,y,text,.55f);
    ImGui::SetWindowFontScale(1);
}
''' +s[a:]
s=s.replace('ImVec2(125,219)','ImVec2(125,255)')
a=s.index('    } else SmallStatus(found ?');b=s.index('\n}\nvoid JavaApp::DrawScanningWindow',a)
s=s[:a]+'''    }
    LoadingStatus(m_processes.size()>1 ? "Choose a Minecraft instance below..." :
        found ? "Connecting to Minecraft..." : "Waiting for Minecraft...",224);
    if(m_selectedProcess>=0) StartScan();''' +s[b:]
s=s.replace('    SmallStatus("Checking Minecraft memory...",224);','    LoadingStatus(m_scanner.Status(),224);')
s=s.replace('    float previous = static_cast<float>(glfwGetTime());','    float previous = static_cast<float>(glfwGetTime());\n    ViewState animatedView=m_view;\n    float viewAge=0;')
s=s.replace('        DrawTitleBar();','''        if(animatedView!=m_view) { animatedView=m_view; viewAge=0; }
        viewAge+=dt;
        const float fade=std::clamp(viewAge/.3f,0.0f,1.0f);
        const int firstContentVertex=ImGui::GetWindowDrawList()->VtxBuffer.Size;
        DrawTitleBar();''')
s=s.replace('        ImGui::End(); ImGui::Render();','''        auto content=ImGui::GetWindowDrawList();
        const float opacity=fade*fade*(3-2*fade);
        for(int i=firstContentVertex;i<content->VtxBuffer.Size;++i) {
            auto& color=content->VtxBuffer[i].col;
            const auto alpha=static_cast<ImU32>(((color>>IM_COL32_A_SHIFT)&255)*opacity);
            color=(color&~IM_COL32_A_MASK)|(alpha<<IM_COL32_A_SHIFT);
        }
        ImGui::End(); ImGui::Render();''')
p.write_text(s)
