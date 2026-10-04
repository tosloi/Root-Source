from pathlib import Path
p=Path('src/report/ReportGenerator.cpp');old=p.read_text();helpers=old[old.index('bool IsSystemIntegrityDetection'):old.index('static std::string EscapeHtml')]
s='''#include "report/ReportGenerator.hpp"
#include "json.hpp"
#include <Windows.h>
#include <shellapi.h>
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>
namespace report {
namespace {
'''+helpers+'''
std::string Resource(int id) {
    auto module=GetModuleHandleW(nullptr);
    auto resource=FindResourceW(module,MAKEINTRESOURCEW(id),MAKEINTRESOURCEW(10));
    if(!resource) throw std::runtime_error("Report resource missing");
    auto bytes=LockResource(LoadResource(module,resource));
    return {static_cast<const char*>(bytes),SizeofResource(module,resource)};
}
std::string Base64(const std::string& input) {
    constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;unsigned value=0;int bits=-6;
    for(unsigned char c:input) {value=(value<<8)|c;bits+=8;while(bits>=0){out+=alphabet[(value>>bits)&63];bits-=6;}}
    if(bits>-6) out+=alphabet[((value<<8)>>(bits+8))&63];
    while(out.size()%4)out+='=';
    return out;
}
void Replace(std::string& text,const std::string& token,const std::string& value) {
    auto position=text.find(token);
    if(position==std::string::npos) throw std::runtime_error("Report template token missing");
    text.replace(position,token.size(),value);
}
std::string Hex(uintptr_t value) {std::ostringstream out;out<<"0x"<<std::hex<<value;return out.str();}
}
std::string GenerateHtmlReport(const scanner::ScanSummary& summary,const std::string& outPath) {
    using Json=nlohmann::json;
    std::map<std::pair<scanner::Severity,std::string>,scanner::Detection> grouped;
    for(const auto& detection:summary.detections) {
        auto key=std::make_pair(detection.severity,detection.message);
        auto [entry,inserted]=grouped.try_emplace(key,detection);
        if(!inserted) {
            entry->second.hits+=detection.hits;
            for(auto address:detection.hitAddresses)
                if(std::find(entry->second.hitAddresses.begin(),entry->second.hitAddresses.end(),address)==entry->second.hitAddresses.end())
                    entry->second.hitAddresses.push_back(address);
        }
    }
    Json data={{"pid",summary.pid},{"scan_type",summary.scanType},{"process_started",summary.processStartTime},
        {"preview",summary.generatedBy=="PBS_DESIGN_PREVIEW"},{"findings",Json::array()}};
    for(const auto& [key,d]:grouped) {
        const std::string severity=d.severity==scanner::Severity::Detect?"Detection":d.severity==scanner::Severity::Warning?"Warning":"Suspicious";
        const std::string category=d.severity==scanner::Severity::Detect?"detect":IsBypassDetection(d.message)?"bypass":
            IsSystemIntegrityDetection(d.message)?"system":d.severity==scanner::Severity::Warning?"warning":"suspicious";
        Json addresses=Json::array();for(auto address:d.hitAddresses)addresses.push_back(Hex(address));
        data["findings"].push_back({{"message",d.message},{"severity",severity},{"category",category},
            {"timestamp",d.timestamp},{"hits",d.hits},{"address",Hex(d.address)},{"base",Hex(d.baseAddress)},{"addresses",addresses}});
    }
    auto payload=data.dump(-1,' ',true,Json::error_handler_t::replace);
    // A report string cannot terminate the inert JSON script element.
    for(size_t position=0;(position=payload.find('<',position))!=std::string::npos;position+=6)payload.replace(position,1,"\\\\u003c");
    auto html=Resource(301);
    Replace(html,"@@FONT@@",Base64(Resource(201)));
    Replace(html,"@@BOLD@@",Base64(Resource(203)));
    Replace(html,"@@DATA@@",payload);
    std::ofstream file(outPath,std::ios::binary|std::ios::trunc);file<<html;file.close();
    if(!file)throw std::runtime_error("Could not save report");
    return std::filesystem::absolute(outPath).string();
}
void OpenInDefaultBrowser(const std::string& path) {ShellExecuteA(nullptr,"open",path.c_str(),nullptr,nullptr,SW_SHOWNORMAL);}
}
'''
p.write_text(s)
p=Path('src/gui/App.cpp');s=p.read_text().replace('constexpr int Width = 520, Height = 320;','constexpr int Width = 520, Height = 320;\nconstexpr float WindowScale=1.2f;')
s=s.replace('static_cast<int>(SizeofResource(module, resource)), size, &config)','static_cast<int>(SizeofResource(module, resource)), size*WindowScale, &config)')
s=s.replace('glfwCreateWindow(Width, Height,','glfwCreateWindow(static_cast<int>(Width*WindowScale), static_cast<int>(Height*WindowScale),')
s=s.replace('(w - Width)/2, y + (h - Height)/2','(w - static_cast<int>(Width*WindowScale))/2, y + (h - static_cast<int>(Height*WindowScale))/2')
s=s.replace('    io.IniFilename = nullptr;','    io.IniFilename = nullptr;\n    io.FontGlobalScale=1.0f/WindowScale;')
s=s.replace('ImGui_ImplOpenGL3_NewFrame(); ImGui_ImplGlfw_NewFrame(); ImGui::NewFrame();','''ImGui_ImplOpenGL3_NewFrame(); ImGui_ImplGlfw_NewFrame();
        auto& io=ImGui::GetIO();
        int pixelWidth,pixelHeight;glfwGetFramebufferSize(m_window,&pixelWidth,&pixelHeight);
        io.DisplaySize=ImVec2(Width,Height);
        io.DisplayFramebufferScale=ImVec2(static_cast<float>(pixelWidth)/Width,static_cast<float>(pixelHeight)/Height);
        double mouseX,mouseY;glfwGetCursorPos(m_window,&mouseX,&mouseY);
        if(glfwGetWindowAttrib(m_window,GLFW_HOVERED))
            io.AddMousePosEvent(static_cast<float>(mouseX)/WindowScale,static_cast<float>(mouseY)/WindowScale);
        else io.AddMousePosEvent(-FLT_MAX,-FLT_MAX);
        ImGui::NewFrame();''')
p.write_text(s)
