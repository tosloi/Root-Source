from pathlib import Path
p=Path('src/gui/App.cpp');s=p.read_text();a=s.index('bool WhiteButton(');b=s.index('\n}\n}',a)+2
s=s[:a]+'''bool TextButton(const char* text, ImVec2 size) {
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
}''' +s[b:]
s=s.replace('    draw->AddLine(ImVec2(487,15)', '''    const int closeBrightness=ImGui::IsItemActive()?120:
        (ImGui::IsItemHovered() || ImGui::IsItemFocused())?200:130;
    const ImU32 closeColor=IM_COL32(closeBrightness,closeBrightness,closeBrightness,255);
    draw->AddLine(ImVec2(487,15)''')
s=s.replace('IM_COL32(130,130,130,255),1.4f','closeColor,1.4f')
for label in ['New scan','View results','Try again']:
    s=s.replace('ImGui::Button("'+label+'"','TextButton("'+label+'"')
p.write_text(s)
p=Path('src/gui/Theme.cpp');s=p.read_text().replace('s.Colors[ImGuiCol_Button] = ImVec4(16.f/255,16.f/255,16.f/255,1);','''s.Colors[ImGuiCol_Button] = ImVec4(0,0,0,0);
    s.Colors[ImGuiCol_ButtonHovered] = ImVec4(0,0,0,0);
    s.Colors[ImGuiCol_ButtonActive] = ImVec4(0,0,0,0);
    s.Colors[ImGuiCol_NavCursor] = ImVec4(0,0,0,0);''');p.write_text(s)
