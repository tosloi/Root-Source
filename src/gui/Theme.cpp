#include "gui/Theme.hpp"
#include <imgui.h>
namespace gui {
void ApplyTheme() {
    ImGui::StyleColorsDark();
    auto& s = ImGui::GetStyle();
    s.WindowRounding = 18; s.WindowBorderSize = 0; s.FrameBorderSize = 0;
    s.FrameRounding = 7; s.PopupRounding = 8; s.ScrollbarRounding = 8;
    s.FramePadding = ImVec2(10,6); s.WindowPadding = ImVec2(0,0);
    s.AntiAliasedLines = true; s.AntiAliasedFill = true;
    for (auto& color : s.Colors) {
        float gray = (color.x + color.y + color.z)/3;
        color.x = color.y = color.z = gray;
    }
    s.Colors[ImGuiCol_WindowBg] = ImVec4(0,0,0,1);
    s.Colors[ImGuiCol_Text] = ImVec4(1,1,1,1);
    s.Colors[ImGuiCol_Button] = ImVec4(0,0,0,0);
    s.Colors[ImGuiCol_ButtonHovered] = ImVec4(0,0,0,0);
    s.Colors[ImGuiCol_ButtonActive] = ImVec4(0,0,0,0);
    s.Colors[ImGuiCol_NavCursor] = ImVec4(0,0,0,0);
    s.Colors[ImGuiCol_FrameBg] = ImVec4(.06f,.06f,.06f,1);
    s.Colors[ImGuiCol_Border] = ImVec4(0,0,0,0);
}
}
