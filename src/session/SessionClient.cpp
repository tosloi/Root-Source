#include "session/SessionClient.hpp"
#include "json.hpp"
#include <Windows.h>
#include <winhttp.h>
#include <fstream>
#include <filesystem>
#include <ctime>
#include <algorithm>
#include <stdexcept>
namespace session {
namespace {
using Json = nlohmann::json;
std::wstring Wide(const std::string& value) { return {value.begin(),value.end()}; }
bool Safe(const std::string& value, size_t minimum, size_t maximum) {
    return value.size()>=minimum && value.size()<=maximum &&
        std::all_of(value.begin(),value.end(),[](unsigned char c) {
            return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'||c=='-';
        });
}
struct Handle {
    HINTERNET value{};
    ~Handle() { if(value) WinHttpCloseHandle(value); }
};
}
Config LoadEmbeddedConfig() {
    wchar_t exe[32768]{};
    GetModuleFileNameW(nullptr,exe,32768);
    std::ifstream file(std::filesystem::path(exe),std::ios::binary|std::ios::ate);
    auto end=file.tellg();
    if(end<16) return {};
    file.seekg(end-std::streamoff(16));
    char marker[12]{}; uint32_t size{};
    file.read(reinterpret_cast<char*>(&size),4); file.read(marker,12);
    if(std::string(marker,12)!="PBSSESSION01") return {};
    if(size==0 || size>16384 || end<std::streamoff(size+16)) throw std::runtime_error("Invalid Root session download.");
    file.seekg(end-std::streamoff(size+16));
    std::string data(size,'\0'); file.read(data.data(),size);
    auto json=Json::parse(data);
    Config config{true,json.at("pin"),json.at("session_id"),json.at("api_origin"),json.at("upload_token")};
    if(json.at("version")!=1 || !Safe(config.pin,6,12) || !Safe(config.id,16,128) || !Safe(config.token,32,256))
        throw std::runtime_error("Invalid Root session configuration.");
    auto url=Wide(config.origin);
    URL_COMPONENTS parts{}; parts.dwStructSize=sizeof(parts);
    parts.dwHostNameLength=parts.dwUrlPathLength=parts.dwExtraInfoLength=parts.dwUserNameLength=parts.dwPasswordLength=DWORD(-1);
    if(!WinHttpCrackUrl(url.c_str(),0,0,&parts) || parts.nScheme!=INTERNET_SCHEME_HTTPS ||
        !parts.dwHostNameLength || parts.dwUserNameLength || parts.dwPasswordLength || parts.dwExtraInfoLength ||
        (parts.dwUrlPathLength && std::wstring(parts.lpszUrlPath,parts.dwUrlPathLength)!=L"/"))
        throw std::runtime_error("Root session requires a valid HTTPS server origin.");
    if(json.at("expires_at").get<long long>()<=static_cast<long long>(std::time(nullptr)))
        throw std::runtime_error("This Root session expired. Download a new scanner from the session website.");
    while(config.origin.back()=='/') config.origin.pop_back();
    return config;
}
std::string SerializeResult(const scanner::ScanSummary& summary,long long seconds) {
    Json result={{"schema_version",1},{"scanner","Root"},{"duration_seconds",seconds},
        {"process",{{"pid",summary.pid},{"started_at",summary.processStartTime}}},
        {"counts",{{"detections",summary.detectCount},{"warnings",summary.warningCount},{"suspicious",summary.suspiciousCount}}},
        {"detections",Json::array()},
        {"coverage",{{"rules",summary.signatureCount},{"bytes_planned",summary.bytesPlanned},{"bytes_read",summary.bytesRead},{"bytes_skipped",summary.bytesSkipped}}},
        {"notes",summary.notes}};
    for(const auto& d:summary.detections) result["detections"].push_back({
        {"message",d.message},{"timestamp",d.timestamp},{"hits",d.hits},{"source_file",d.sourceFile},{"evidence",d.evidence},{"sha256",d.fileHash},
        {"severity",d.severity==scanner::Severity::Detect?"detection":d.severity==scanner::Severity::Warning?"warning":"suspicious"}});
    return result.dump();
}
UploadResult Upload(const Config& config,const std::string& payload) {
    if(!config.linked) return {false,"No session is linked."};
    auto url=Wide(config.origin);
    URL_COMPONENTS parts{};parts.dwStructSize=sizeof(parts);parts.dwHostNameLength=DWORD(-1);
    if(!WinHttpCrackUrl(url.c_str(),0,0,&parts)) return {false,"Invalid session server."};
    Handle http{WinHttpOpen(L"Root/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,nullptr,nullptr,0)};
    if(!http.value) return {false,"Could not connect. Retry upload."};
    WinHttpSetTimeouts(http.value,10000,10000,15000,15000);
    Handle connection{WinHttpConnect(http.value,std::wstring(parts.lpszHostName,parts.dwHostNameLength).c_str(),parts.nPort,0)};
    Handle request{connection.value ? WinHttpOpenRequest(connection.value,L"POST",
        Wide("/api/scanner/sessions/"+config.id+"/results").c_str(),nullptr,nullptr,nullptr,WINHTTP_FLAG_SECURE):nullptr};
    if(!request.value) return {false,"Could not connect. Retry upload."};
    DWORD redirects=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request.value,WINHTTP_OPTION_REDIRECT_POLICY,&redirects,sizeof(redirects));
    auto headers=Wide("Content-Type: application/json\r\nAuthorization: Bearer "+config.token+
        "\r\nIdempotency-Key: "+config.id+"\r\n");
    if(payload.size()>8*1024*1024) return {false,"Report is too large. Local copy saved."};
    if(!WinHttpSendRequest(request.value,headers.c_str(),DWORD(-1),const_cast<char*>(payload.data()),
        static_cast<DWORD>(payload.size()),static_cast<DWORD>(payload.size()),0)||!WinHttpReceiveResponse(request.value,nullptr))
        return {false,"Upload failed. Local results saved."};
    DWORD status{},size=sizeof(status);
    if(!WinHttpQueryHeaders(request.value,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&status,&size,nullptr))
        return {false,"No server confirmation. Retry upload."};
    if(status==200||status==201||status==204) return {true,"Results sent to the session creator."};
    if(status==401||status==403||status==410) return {false,"Session rejected or expired. Local copy saved."};
    return {false,"Server rejected upload. Retry or view locally."};
}
}
