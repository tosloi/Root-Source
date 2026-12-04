#include "protection/UiText.hpp"
#include "report/ReportGenerator.hpp"
#include "report/PublicFinding.hpp"
#include "scanner/HistoryEvidence.hpp"
#include "json.hpp"
#include <Windows.h>
#include <shellapi.h>
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <set>
#include <tuple>
#include <regex>
#include <stdexcept>
namespace report {
namespace {
bool IsSystemIntegrityDetection(const std::string& message) {
    std::string lower = message;
    for (auto& ch : lower) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    return lower.find("(system integrity)") != std::string::npos ||
           lower.find("(system tampering)") != std::string::npos;
}

bool IsBypassDetection(const std::string& message) {
    std::string lower = message;
    for (auto& ch : lower) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    static const std::vector<std::string> patterns = {
        "-dfabric.", "-dforge.", "-dfml.", "-dquilt.",
        "-djava.security.manager=", "-djava.security.policy=", "-xbootclasspath",
        "-xx:+enabledynamicagentloading", "-dclient.brand=", "-dlauncher.brand=",
        "-dfabric.launcher.brand=", "-dfabric.launcher.name="
    };
    for (const auto& pattern : patterns) {
        if (lower.find(pattern) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::string Resource(int id) {
    if(auto text=protection::UiText(id);!text.empty())return text;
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
std::string DetectionName(const std::string& message) {
    // A rule name can occasionally contain a formatted address. Do not export it.
    static const std::regex address(R"((?:\s+(?:@|at))?\s*0[xX][0-9a-fA-F]+\b)");
    auto name=std::regex_replace(message,address,"");
    // Parsed resource/class names after a review label are technical detail.
    if(const auto detail=name.find("(review): ");detail!=std::string::npos)name.resize(detail+8);
    const auto first=name.find_first_not_of(" \t\r\n");
    if(first==std::string::npos)return "Unnamed detection";
    return name.substr(first,name.find_last_not_of(" \t\r\n")-first+1);
}
}
std::string GenerateHtmlReport(const scanner::ScanSummary& summary,const std::string& outPath) {
    using Json=nlohmann::json;
    // Export an explicit allowlist. Technical scan data stays out of the HTML,
    // including its inert JSON, rather than being hidden behind CSS or controls.
    Json data={{"preview",summary.generatedBy=="PBS_DESIGN_PREVIEW"},{"findings",Json::array()},{"minecraft_accounts",Json::array()},{"discord_accounts",Json::array()},{"logs",Json::array()}};
    std::set<std::pair<std::string,std::string>> shown;
    for(const auto& d:summary.detections) {
        const std::string category=d.severity==scanner::Severity::Detect?"detect":IsBypassDetection(d.message)?"bypass":
            IsSystemIntegrityDetection(d.message)?"system":d.severity==scanner::Severity::Warning?"warning":"suspicious";
        const auto finding=DescribeFinding(d,DetectionName(d.message));
        if(shown.emplace(category,finding.name).second)
            data["findings"].push_back({{"message",finding.name},{"category",category},
                {"explanation",finding.explanation},{"next_step",finding.nextStep}});
    }
    std::set<std::tuple<std::string,std::string,std::string,std::string>> references;
    size_t minecraftCount=0,discordCount=0;
    for(const auto& a:summary.accountReferences){
        const bool minecraft=a.service=="minecraft"&&scanner::history::Name(a.name)&&a.id.empty()&&(a.source=="minecraft_memory"||a.source=="lunar_cache");
        const bool discord=a.service=="discord"&&scanner::history::Snowflake(a.id)&&a.source=="discord_cache"&&a.name.size()<=80&&
            std::all_of(a.name.begin(),a.name.end(),[](unsigned char c){return c>=32&&c!=127;});
        if((!minecraft&&!discord)||!references.emplace(a.service,a.name,a.id,a.source).second)continue;
        if(minecraft&&minecraftCount++<128)data["minecraft_accounts"].push_back({{"name",a.name},{"source",a.source}});
        if(discord&&discordCount++<128)data["discord_accounts"].push_back({{"name",a.name},{"id",a.id},{"source",a.source}});
    }
    struct LogDescription {const char* code;const char* title;const char* detail;const char* unit;};
    static const LogDescription descriptions[]={
        {"live_jvm_classes","Live JVM class inspection","Queries currently loaded class identities through a local JDK diagnostic tool. No startup observer is required. Names and relationships do not establish active features or how classes were loaded.","loaded classes reported"},
        {"archive_content_history","Archive content changes","Compares bounded archive content snapshots during the scan. A changed file with the same timestamp can result from an update or repair and does not prove self-destruct.","archives compared"},
        {"jvm_observer","Optional JVM class inspection","Loaded-class records from an optional startup observer. Local recordings are not independently authenticated. Capability queries apply only to the observer environment.","class identities recorded"},
        {"jvm_observer_history","Recorded JVM class reclamation","Previously recorded tagged class objects were reclaimed. Normal garbage collection and class unloading can cause this; it does not establish self-destruct or cheating.","class objects reclaimed"},
        {"mod_archive_identity","Open mod archive identity","Compares retained archive file identities during this scan. Closed files, earlier replacements and in-place changes may be unavailable; a mismatch is not a cheating verdict.","retained archives reviewed"},
        {"mod_archives","Mod archive review","Current supported archive files were inspected. File content does not prove loading or historical replacement; locked, missing, malformed and bounded-out inputs limit coverage.","archives reviewed"},
        {"native_memory","Native memory review","Passive observations require context. Unreadable or changing memory limits coverage.","modules reviewed"},
        {"native_library_provenance","Native library provenance","Unexpected library loading relationships need review. Signatures and Java entrypoints alone do not establish an expected plugin. Legitimate software can match; incomplete coverage is not a clean result.","root images reviewed"},
        {"recycle","Recycle bin activity","Directory activity can come from ordinary recycle-bin use.","changed directories"},
        {"windows_history","Windows activity history","Retained history depends on Windows configuration and access permissions.","history entries"},
        {"services","Windows services","Service state alone is not evidence of tampering.","services reviewed"},
        {"event_logs","Event log history","Only accessible retained records were reviewed. Missing records do not establish a bypass.","events reviewed"},
        {"prefetch","Program and script history","File references do not prove script execution or intentional cleanup.","artifacts reviewed"},
        {"storage","Storage activity","Storage presence and cached paths do not prove modification or execution.","FAT32 volumes"},
        {"minecraft_accounts","Minecraft name references","Names may come from the running game or launcher history; ownership is not verified.","distinct names"},
        {"discord_accounts","Discord user references","Cached references may include contacts and old entries; they are not verified signed-in accounts.","distinct user references"},
        {"registry_history","Registry history","Recovery depends on accessible history. Locked files and absent backups limit coverage.","historical candidates"}};
    std::set<std::string> logCodes;
    for(const auto& entry:summary.activity){
        if(entry.status!="observed"&&entry.status!="limited"&&entry.status!="unavailable"&&entry.status!="not_checked")continue;
        const auto description=std::find_if(std::begin(descriptions),std::end(descriptions),[&](const auto& value){return entry.code==value.code;});
        if(description==std::end(descriptions)||!logCodes.insert(entry.code).second)continue;
        data["logs"].push_back({{"title",description->title},{"description",description->detail},{"status",entry.status},
            {"count",(std::min)(entry.count,size_t(1000000))},{"unit",description->unit}});
    }
    auto payload=data.dump(-1,' ',true,Json::error_handler_t::replace);
    // A report string cannot terminate the inert JSON script element.
    for(size_t position=0;(position=payload.find('<',position))!=std::string::npos;position+=6)payload.replace(position,1,"\\u003c");
    auto html=Resource(301);
    Replace(html,"@@ICON@@",Base64(Resource(405)));
    Replace(html,"@@TREE_FRAMES@@",Base64(Resource(406)));
    Replace(html,"@@DATA@@",payload);
    std::ofstream file(outPath,std::ios::binary|std::ios::trunc);file<<html;file.close();
    if(!file)throw std::runtime_error("Could not save report");
    return std::filesystem::absolute(outPath).string();
}
void OpenInDefaultBrowser(const std::string& path) {ShellExecuteA(nullptr,"open",path.c_str(),nullptr,nullptr,SW_SHOWNORMAL);}
}
