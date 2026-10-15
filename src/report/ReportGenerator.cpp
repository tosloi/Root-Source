#include "report/ReportGenerator.hpp"
#include "report/LocationHandler.hpp"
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
#include <tuple>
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

bool IsStaticPayloadReview(const std::string& message) {
    return message.starts_with("Embedded native payload in PNG (review):")||
       message.starts_with("Embedded encoded native payload in class (review):")||
       message=="Running executable contains PNG native payload (review)"||
       message=="Running executable contains encoded native payload (review)"||message=="Embedded payload container (review)";
}
bool IsInjectionDetection(const std::string& message, const std::string& sourceFile) {
    if(IsStaticPayloadReview(message))return false;
    std::string lower = message;
    for (auto& ch : lower) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
    std::string lowerFile = sourceFile;
    for (auto& ch : lowerFile) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));

    static const std::vector<std::string> patterns = {
        "inject", "manualmap", "manual map", "dll", "hook", "detour",
        "shellcode", "unbacked", "thread context", "thread execution",
        "call stack execution", "thread start address", "rip hijacking",
        "game process injection", "generic cheat injection", "jni injection",
        "jvm/jvmti injection", "hardware breakpoint", "veh detour",
        "va injection", "network stager", "stager", "in-memory",
        "fileless", "polyglot", "png", "steganograph", "runmru", "userassist",
        "lolbin", "mavinject", "pcalua", "ads", "rundll32"
    };
    for (const auto& pattern : patterns) {
        if (lower.find(pattern) != std::string::npos) return true;
    }
    if (lowerFile.find(".dll") != std::string::npos || lowerFile.find(".png") != std::string::npos || lowerFile.find("in-memory") != std::string::npos) {
        return true;
    }
    return false;
}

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
    std::map<std::tuple<scanner::Severity,std::string,std::string,std::string>,scanner::Detection> grouped;
    for(const auto& detection:summary.detections) {
        // Distinct static constructions/resources in one carrier have distinct
        // evidence. Keep each explanation instead of retaining only the first.
        auto key=std::make_tuple(detection.severity,detection.message,detection.sourceFile,
            IsStaticPayloadReview(detection.message)?detection.evidence:std::string{});
        auto [entry,inserted]=grouped.try_emplace(key,detection);
        if(!inserted) {
            entry->second.hits+=detection.hits;
            for(auto address:detection.hitAddresses)
                if(std::find(entry->second.hitAddresses.begin(),entry->second.hitAddresses.end(),address)==entry->second.hitAddresses.end())
                    entry->second.hitAddresses.push_back(address);
        }
    }
    Json data={{"pid",summary.pid},{"scan_type",summary.scanType},{"process_started",summary.processStartTime},
        {"preview",summary.generatedBy=="PBS_DESIGN_PREVIEW"},{"findings",Json::array()},
        {"rules",summary.signatureCount},{"bytes_read",summary.bytesRead},{"bytes_skipped",summary.bytesSkipped},{"notes",summary.notes}};
    const bool preview=summary.generatedBy=="PBS_DESIGN_PREVIEW";
    const bool canOpenLocations=!preview && RegisterLocationHandler();
    for(const auto& [key,d]:grouped) {
        const std::string severity=d.severity==scanner::Severity::Detect?"Detection":d.severity==scanner::Severity::Warning?"Warning":"Suspicious";
        const std::string category=d.severity==scanner::Severity::Detect?"detect":IsBypassDetection(d.message)?"bypass":
            IsSystemIntegrityDetection(d.message)?"system":d.severity==scanner::Severity::Warning?"warning":"suspicious";

        bool isInject = IsInjectionDetection(d.message, d.sourceFile);
        std::string lowerFile = d.sourceFile;
        for (auto& ch : lowerFile) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));
        std::string lowerMsg = d.message;
        for (auto& ch : lowerMsg) ch = static_cast<char>(tolower(static_cast<unsigned char>(ch)));

        std::string fileLabel;
        if(IsStaticPayloadReview(d.message)){
            fileLabel="Container file (review)";
        } else if (lowerFile.ends_with(".png") || lowerMsg.find(".png") != std::string::npos || lowerMsg.find("fileless") != std::string::npos) {
            fileLabel = "Payload / Evidence source";
        } else if (isInject) {
            fileLabel = "Module / Evidence source";
        } else if (lowerFile.ends_with(".jar") || lowerMsg.find("mod:") != std::string::npos || lowerMsg.find("mod ") != std::string::npos || lowerMsg.find("class signature") != std::string::npos) {
            fileLabel = "Mod file";
        } else if (IsSystemIntegrityDetection(d.message)) {
            fileLabel = "Artifact / Evidence";
        } else {
            fileLabel = "Source";
        }

        std::string effectiveFile = d.sourceFile;
        if (effectiveFile.empty() && isInject) {
            uintptr_t locAddr = d.baseAddress ? d.baseAddress : d.address;
            if (locAddr != 0) {
                effectiveFile = (lowerFile.ends_with(".png") || lowerMsg.find(".png") != std::string::npos || lowerMsg.find("fileless") != std::string::npos) ?
                    "In-Memory PNG Payload @ " + Hex(locAddr) :
                    "In-Memory Module @ " + Hex(locAddr);
            }
        }

        Json addresses=Json::array();for(auto address:d.hitAddresses)addresses.push_back(Hex(address));
        data["findings"].push_back({
            {"message",d.message},
            {"severity",severity},
            {"category",category},
            {"timestamp",d.timestamp},
            {"hits",d.hits},
            {"address",Hex(d.address)},
            {"base",Hex(d.baseAddress)},
            {"addresses",addresses},
            {"file",effectiveFile},
            {"file_label",fileLabel},
            {"is_inject",isInject},
            {"open_location",canOpenLocations?CreateLocationLink(effectiveFile):std::string{}},
            {"evidence",d.evidence},
            {"sha256",d.fileHash}
        });
    }
    auto payload=data.dump(-1,' ',true,Json::error_handler_t::replace);
    // A report string cannot terminate the inert JSON script element.
    for(size_t position=0;(position=payload.find('<',position))!=std::string::npos;position+=6)payload.replace(position,1,"\\u003c");
    auto html=Resource(301);
    Replace(html,"@@ICON@@",Base64(Resource(405)));
    Replace(html,"@@DATA@@",payload);
    std::ofstream file(outPath,std::ios::binary|std::ios::trunc);file<<html;file.close();
    if(!file)throw std::runtime_error("Could not save report");
    return std::filesystem::absolute(outPath).string();
}
void OpenInDefaultBrowser(const std::string& path) {ShellExecuteA(nullptr,"open",path.c_str(),nullptr,nullptr,SW_SHOWNORMAL);}
}
