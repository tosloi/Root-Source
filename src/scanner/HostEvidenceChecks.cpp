#include "scanner/HostEvidenceChecks.hpp"
#include "scanner/ClientFamilies.hpp"
#include "scanner/DriverChecks.hpp"
#include "scanner/ToolIndicators.hpp"
#include "scanner/ExecutionHistory.hpp"
#include <winevt.h>
#include <windns.h>
#include "scanner/LocalArchiveRead.hpp"
#include <TlHelp32.h>
#include <bcrypt.h>
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <map>
#include <set>
#include <string>
#include <vector>
#pragma comment(lib,"wevtapi.lib")
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"dnsapi.lib")

namespace scanner {
namespace {
struct Event { EVT_HANDLE h{}; ~Event(){if(h)EvtClose(h);} };
std::string Utf8(std::wstring_view s) {
    if(s.empty())return {};
    const int size=WideCharToMultiByte(CP_UTF8,0,s.data(),static_cast<int>(s.size()),nullptr,0,nullptr,nullptr);
    if(size<=0)return {};
    std::string out(size,'\0');WideCharToMultiByte(CP_UTF8,0,s.data(),static_cast<int>(s.size()),out.data(),size,nullptr,nullptr);return out;
}
std::string Lower(std::string s){for(auto& c:s)c=static_cast<char>(std::tolower(static_cast<unsigned char>(c)));return s;}
std::string BaseName(const std::string& path){const auto slash=path.find_last_of("\\/");return slash==path.npos?path:path.substr(slash+1);}
// 2026-10-20T12:34:56.1234567Z -> 2026-10-20 12:34:56 UTC
std::string FormatTime(const std::string& value){return value.size()<19?value:value.substr(0,10)+" "+value.substr(11,8)+" UTC";}
std::string Unescape(std::string value) {
    static const std::pair<std::string_view,std::string_view> entities[]={{"&lt;","<"},{"&gt;",">"},{"&quot;","\""},{"&apos;","'"},{"&amp;","&"}};
    for(const auto& [from,to]:entities)
        for(size_t at=value.find(from);at!=value.npos;at=value.find(from,at+to.size()))value.replace(at,from.size(),to);
    return value;
}

struct EventRecord { unsigned id{}; std::string time; std::map<std::string,std::string> data; };
EventRecord Parse(EVT_HANDLE event) {
    EventRecord record;DWORD used=0,properties=0;
    if(EvtRender(nullptr,event,EvtRenderEventXml,0,nullptr,&used,&properties)||GetLastError()!=ERROR_INSUFFICIENT_BUFFER||!used||used>262144)return record;
    std::wstring wide(used/sizeof(wchar_t)+1,L'\0');
    if(!EvtRender(nullptr,event,EvtRenderEventXml,static_cast<DWORD>(wide.size()*sizeof(wchar_t)),wide.data(),&used,&properties))return record;
    wide.resize(wcsnlen(wide.data(),wide.size()));
    const auto xml=Utf8(wide);
    if(const auto id=xml.find("<EventID");id!=xml.npos)
        if(const auto open=xml.find('>',id);open!=xml.npos)record.id=static_cast<unsigned>(std::strtoul(xml.c_str()+open+1,nullptr,10));
    if(const auto time=xml.find("SystemTime=");time!=xml.npos&&time+12<xml.size())
        if(const auto end=xml.find(xml[time+11],time+12);end!=xml.npos)record.time=xml.substr(time+12,end-time-12);
    for(size_t at=xml.find("<Data Name=");at!=xml.npos&&record.data.size()<64;at=xml.find("<Data Name=",at+1)) {
        const size_t quote=at+11;if(quote>=xml.size())break;
        const auto nameEnd=xml.find(xml[quote],quote+1);if(nameEnd==xml.npos)break;
        const auto open=xml.find('>',nameEnd);if(open==xml.npos)break;
        auto& value=record.data[xml.substr(quote+1,nameEnd-quote-1)];
        if(xml[open-1]=='/')continue;
        const auto end=xml.find("</Data>",open);if(end==xml.npos)break;
        value=Unescape(xml.substr(open+1,end-open-1));
    }
    return record;
}
// Code Integrity field names differ between event versions ("File Name",
// "FileNameBuffer"); select by name parts instead of a fixed schema.
std::string Field(const EventRecord& record,std::string_view first,std::string_view second) {
    for(const auto& [name,value]:record.data) {
        const auto low=Lower(name);
        if(!value.empty()&&low.find(first)!=low.npos&&low.find(second)!=low.npos&&low.find("length")==low.npos)return value;
    }
    return {};
}
std::string Exact(const EventRecord& record,const char* name){const auto found=record.data.find(name);return found==record.data.end()?std::string{}:found->second;}

struct ChannelRead { bool opened{}; DWORD error{}; bool complete{true}; size_t examined{}; };
template<class Visit> ChannelRead ReadChannel(const wchar_t* channel,const wchar_t* query,const std::atomic<bool>& cancel,size_t limit,Visit visit) {
    ChannelRead read;
    Event results{EvtQuery(nullptr,channel,query,EvtQueryChannelPath|EvtQueryReverseDirection)};
    if(!results.h){read.error=GetLastError();return read;}
    read.opened=true;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(6);
    while(!cancel.load()) {
        if(read.examined>=limit||std::chrono::steady_clock::now()>=deadline){read.complete=false;break;}
        EVT_HANDLE batch[32]{};DWORD count=0;
        if(!EvtNext(results.h,32,batch,500,0,&count)) {
            if(GetLastError()!=ERROR_NO_MORE_ITEMS)read.complete=false;
            break;
        }
        for(DWORD i=0;i<count;++i){Event event{batch[i]};if(read.examined<limit){++read.examined;visit(Parse(event.h));}}
    }
    if(cancel.load())read.complete=false;
    return read;
}
constexpr wchar_t kTwoWeeks[]=L"TimeCreated[timediff(@SystemTime) <= 1209600000]";

std::string Sha256File(const std::wstring& path,ULONGLONG limit,const std::atomic<bool>& cancel) {
    std::string bytes,reason;
    if(!ReadLocalArchive(std::filesystem::path(path),static_cast<size_t>(limit),bytes,reason,cancel))return {};
    BCRYPT_ALG_HANDLE algorithm{};unsigned char digest[32]{};
    if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0)return {};
    auto status=BCryptHash(algorithm,nullptr,0,reinterpret_cast<PUCHAR>(bytes.data()),static_cast<ULONG>(bytes.size()),digest,32);
    BCryptCloseAlgorithmProvider(algorithm,0);if(status<0)return {};
    std::string result;const char* digits="0123456789abcdef";for(auto c:digest){result+=digits[c>>4];result+=digits[c&15];}return result;
}
}

void CheckCodeIntegrityEvents(ScanSummary& summary,const std::atomic<bool>& cancel) {
    if(cancel.load())return;
    // Event meanings follow Microsoft's App Control / Code Integrity event reference.
    static const std::map<unsigned,const char*> meanings={
        {3001,"an unsigned kernel module was loaded"},
        {3004,"the driver has an invalid signature or does not meet the Windows signing level"},
        {3023,"the driver did not meet the active App Control policy"},
        {3032,"the file is signed with a revoked certificate and was not loaded"},
        {3036,"the file is signed with a revoked certificate"},
        {3064,"App Control audit: a user-mode DLL would have been blocked"},
        {3065,"App Control blocked a user-mode DLL under the enforced policy"},
        {3033,"the file did not meet the required signing level and was not loaded"},
        {3034,"the file would not meet the required signing level (audit only; it still loaded)"},
        {3076,"App Control audit: the active policy would have blocked the file"},
        {3077,"App Control blocked the file under the enforced policy"},
        {3082,"the driver does not meet the WHQL requirement of the active policy"},
        {3112,"the file is signed with a revoked certificate"}};
    const std::wstring query=std::wstring(L"*[System[(EventID=3001 or EventID=3004 or EventID=3023 or EventID=3032 or EventID=3033 or EventID=3034 or EventID=3036 or EventID=3064 or EventID=3065 or EventID=3076 or EventID=3077 or EventID=3082 or EventID=3112) and ")+kTwoWeeks+L"]]";
    std::set<std::string> reported;size_t drivers=0,java=0,other=0;
    const auto read=ReadChannel(L"Microsoft-Windows-CodeIntegrity/Operational",query.c_str(),cancel,4000,[&](const EventRecord& record) {
        const auto meaning=meanings.find(record.id);if(meaning==meanings.end())return;
        const auto file=Field(record,"file","name"),process=Field(record,"process","name");
        if(file.empty())return;
        const auto lowFile=Lower(file),lowProcess=Lower(process);
        const bool driver=lowFile.ends_with(".sys");
        const bool inJava=lowProcess.ends_with("\\javaw.exe")||lowProcess.ends_with("\\java.exe");
        if(!driver&&!inJava){++other;return;}
        if(reported.size()>=24||!reported.insert(std::to_string(record.id)+"|"+lowFile).second)return;
        if(driver)++drivers;else ++java;
        Detection d;d.severity=Severity::Warning;d.hits=1;d.sourceFile=file;d.timestamp=FormatTime(record.time);
        d.evidenceScope="Windows Code Integrity log";
        d.message=driver?"Windows driver signing-policy event (review): "+BaseName(file)
                        :"Java signing-policy event (review): "+BaseName(file);
        d.evidence="Code Integrity event "+std::to_string(record.id)+" at "+FormatTime(record.time)+": "+meaning->second+". File: "+file+
            (process.empty()?std::string{}:". Requested by: "+process)+". "+
            (driver?"Kernel cheats and driver mappers rely on unsigned, test-signed or known-vulnerable drivers; this record means Windows refused or flagged such a driver under its signing policy. "
                    "Old hardware and tuning-tool drivers can also appear. A blocked load did not run at that time."
                   :"A Java process asked Windows to load a file that failed the signing policy. Legitimate unsigned natives can appear; review what the file is.");
        summary.detections.push_back(std::move(d));
    });
    if(!read.opened) {
        summary.notes.push_back("Code Integrity log unavailable (Windows error "+std::to_string(read.error)+"). Administrator rights may be required; missing events are not a clean result.");
        return;
    }
    summary.notes.push_back("Code Integrity log, last 14 days: "+std::to_string(read.examined)+" block/audit events examined; "+std::to_string(drivers)+" driver and "+
        std::to_string(java)+" Java entries reported, "+std::to_string(other)+" other files counted only."+
        (read.complete?std::string{}:std::string(" Reading stopped at the 4000-event/6-second bound; older events were not reviewed.")));
}

void CheckSysmonDriverLoads(ScanSummary& summary,const std::atomic<bool>& cancel) {
    if(cancel.load())return;
    const auto rules=BundledDriverRules();
    const std::wstring query=std::wstring(L"*[System[EventID=6 and ")+kTwoWeeks+L"]]";
    std::set<std::string> reported;size_t flagged=0;
    const auto read=ReadChannel(L"Microsoft-Windows-Sysmon/Operational",query.c_str(),cancel,2000,[&](const EventRecord& record) {
        if(record.id!=6)return;
        const auto image=Exact(record,"ImageLoaded");if(image.empty())return;
        const auto hashes=Lower(Exact(record,"Hashes")),signedState=Lower(Exact(record,"Signed")),status=Exact(record,"SignatureStatus");
        std::string sha;
        if(const auto at=hashes.find("sha256=");at!=hashes.npos)sha=hashes.substr(at+7,64);
        const DriverHashRule* known=nullptr;
        if(sha.size()==64)for(const auto& rule:rules)if(sha==rule.sha256){known=&rule;break;}
        const bool unsignedLoad=signedState=="false"||(!status.empty()&&Lower(status)!="valid");
        if(!known&&!unsignedLoad)return;
        if(reported.size()>=24||!reported.insert(Lower(image)).second)return;
        ++flagged;
        Detection d;d.severity=Severity::Warning;d.hits=1;d.sourceFile=image;d.fileHash=sha;d.timestamp=FormatTime(record.time);
        d.evidenceScope="Sysmon driver-load log";d.signatureState=status.empty()?signedState:status;d.publisher=Exact(record,"Signature");
        if(known){d.ruleId=known->id;d.ruleSource="LOLDrivers (bundled selection)";}
        d.message=(known?"Known vulnerable driver load recorded by Sysmon (system integrity): ":"Unsigned driver load recorded by Sysmon (system integrity): ")+BaseName(image);
        d.evidence="Sysmon event 6 at "+FormatTime(record.time)+" records that Windows loaded "+image+
            " (Signed: "+(signedState.empty()?std::string("not recorded"):signedState)+", status: "+(status.empty()?std::string("not recorded"):status)+
            (sha.empty()?std::string{}:", SHA-256 "+sha)+"). "+
            (known?"The SHA-256 exactly matches bundled vulnerable-driver rule "+std::string(known->id)+". Vulnerable drivers are used to reach kernel memory; this is host risk evidence, not proof of Minecraft cheating."
                  :"Unsigned kernel drivers are unusual on normal systems and are used by kernel cheats and mappers; test-signing and development setups can also produce them.")+
            " The record shows a past load; the driver may no longer be present.";
        summary.detections.push_back(std::move(d));
    });
    if(!read.opened) {
        summary.notes.push_back("Sysmon driver-load history unavailable (Windows error "+std::to_string(read.error)+"). Sysmon is optional and usually not installed; this is not a clean result.");
        return;
    }
    summary.notes.push_back("Sysmon driver loads, last 14 days: "+std::to_string(read.examined)+" events examined, "+std::to_string(flagged)+" unsigned or known-vulnerable loads reported."+
        (read.complete?std::string{}:std::string(" Reading stopped at the 2000-event/6-second bound.")));
}

void CheckExecutionHistoryHealth(ScanSummary& summary,const std::atomic<bool>& cancel) {
    if(cancel.load())return;
    ExecutionHistoryState state;
    DWORD value=0,size=sizeof(value);
    if(RegGetValueW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
        L"EnablePrefetcher",RRF_RT_REG_DWORD,nullptr,&value,&size)==ERROR_SUCCESS){state.prefetchSettingKnown=true;state.prefetchSetting=value;}
    wchar_t windows[MAX_PATH]{};const auto length=GetWindowsDirectoryW(windows,MAX_PATH);
    if(length&&length<MAX_PATH) {
        const std::wstring folder=std::wstring(windows,length)+L"\\Prefetch";
        WIN32_FIND_DATAW data{};
        HANDLE find=FindFirstFileW((folder+L"\\*.pf").c_str(),&data);
        if(find!=INVALID_HANDLE_VALUE) {
            state.prefetchFolderKnown=true;
            do{++state.prefetchRecords;}while(state.prefetchRecords<8&&FindNextFileW(find,&data));
            FindClose(find);
        } else if(GetLastError()==ERROR_FILE_NOT_FOUND) {
            // The folder was listed and has no .pf files. Access denied (5) is not this case.
            const auto attributes=GetFileAttributesW(folder.c_str());
            state.prefetchFolderKnown=attributes!=INVALID_FILE_ATTRIBUTES&&(attributes&FILE_ATTRIBUTE_DIRECTORY);
        }
    }
    if(SC_HANDLE manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT)) {
        auto query=[&](const wchar_t* name,bool& known,bool& running) {
            SC_HANDLE service=OpenServiceW(manager,name,SERVICE_QUERY_STATUS);if(!service)return;
            SERVICE_STATUS status{};if(QueryServiceStatus(service,&status)){known=true;running=status.dwCurrentState==SERVICE_RUNNING;}
            CloseServiceHandle(service);
        };
        query(L"SysMain",state.sysMainKnown,state.sysMainRunning);
        query(L"PcaSvc",state.pcaKnown,state.pcaRunning);
        CloseServiceHandle(manager);
    }
    const auto signals=ExecutionHistorySignals(state);
    std::string joined;for(const auto& signal:signals){if(!joined.empty())joined+="; ";joined+=signal;}
    if(ExecutionHistoryLooksDisabled(state)) {
        Detection d;d.severity=Severity::Warning;d.hits=1;d.evidenceScope="Windows execution history";
        d.message="Execution history coverage reduced (review)";
        d.evidence="Reviewers rely on Prefetch and the Program Compatibility Assistant to see which programs ran before a screenshare. On this PC: "+joined+
            ". These sources provide less history to review; other artifacts may still exist. Configuration, cleaners, updates and normal service behavior can cause these observations. This does not prove deliberate clearing or cheating.";
        summary.detections.push_back(std::move(d));
    }
    summary.notes.push_back("Execution history: Prefetch setting "+(state.prefetchSettingKnown?std::to_string(state.prefetchSetting):std::string("not readable"))+
        ", "+(state.prefetchFolderKnown?std::to_string(state.prefetchRecords)+(state.prefetchRecords>=8?"+":"")+" Prefetch records":std::string("Prefetch folder not listable"))+
        ", SysMain "+(state.sysMainKnown?(state.sysMainRunning?"running":"not running"):"unknown")+", PcaSvc "+(state.pcaKnown?(state.pcaRunning?"running":"not running"):"unknown")+
        "; "+(signals.empty()?std::string("no history-disabling signals."):std::to_string(signals.size())+" signal"+(signals.size()==1?"":"s")+" noted: "+joined+".")+
        (signals.size()==1?" One signal alone is not reported.":std::string{}));
}

void CheckToolProcesses(uint32_t gamePid,ScanSummary& summary,const std::atomic<bool>& cancel) {
    if(cancel.load())return;
    std::set<std::string> reportedRunning;size_t scanned=0;
    HANDLE snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(snapshot==INVALID_HANDLE_VALUE)summary.notes.push_back("Running tool check unavailable: the process list could not be read.");
    else {
        PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
        if(Process32FirstW(snapshot,&entry))do {
            if(cancel.load())break;++scanned;
            const auto name=Utf8(entry.szExeFile);
            const auto* rule=MatchToolExecutable(name);
            if(!rule||entry.th32ProcessID==gamePid||!reportedRunning.insert(Lower(name)).second)continue;
            std::string path;
            if(HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID)) {
                wchar_t buffer[32768]{};DWORD length=32768;
                if(QueryFullProcessImageNameW(process,0,buffer,&length))path=Utf8(std::wstring_view(buffer,length));
                CloseHandle(process);
            }
            Detection d;d.severity=Severity::Warning;d.hits=1;d.sourceFile=path;d.evidenceScope="running process";
            d.message=std::string("Running ")+ToolKindLabel(rule->kind)+": "+name;
            d.evidence=name+" (PID "+std::to_string(entry.th32ProcessID)+") is running while the scan took place"+(path.empty()?std::string(". Its path could not be read.")
                :", started from "+path+".")+" "+ToolKindExplanation(rule->kind)+" Matching is by file name only, so a renamed tool is not found and an unrelated program with this name would match.";
            summary.detections.push_back(std::move(d));
        }while(Process32NextW(snapshot,&entry));
        CloseHandle(snapshot);
    }
    // Prefetch keeps one record per executable run. Names look like NAME.EXE-1A2B3C4D.pf.
    wchar_t windows[MAX_PATH]{};const auto length=GetWindowsDirectoryW(windows,MAX_PATH);
    size_t files=0,recent=0;DWORD prefetchError=0;
    if(length&&length<MAX_PATH) {
        WIN32_FIND_DATAW data{};
        HANDLE find=FindFirstFileW((std::wstring(windows,length)+L"\\Prefetch\\*.pf").c_str(),&data);
        if(find==INVALID_HANDLE_VALUE)prefetchError=GetLastError();
        else {
            FILETIME nowFt{};GetSystemTimeAsFileTime(&nowFt);
            const auto now=(static_cast<uint64_t>(nowFt.dwHighDateTime)<<32)|nowFt.dwLowDateTime;
            std::set<std::string> reportedHistory;
            do {
                if(cancel.load())break;++files;
                auto name=Lower(Utf8(data.cFileName));
                const auto dash=name.rfind('-');if(dash==name.npos)continue;
                name.resize(dash);
                const auto* rule=MatchToolExecutable(name);
                if(!rule||reportedRunning.contains(name)||!reportedHistory.insert(name).second)continue;
                const auto written=(static_cast<uint64_t>(data.ftLastWriteTime.dwHighDateTime)<<32)|data.ftLastWriteTime.dwLowDateTime;
                if(written>now||now-written>14ull*24*3600*10000000ull)continue;
                ++recent;
                SYSTEMTIME utc{};FileTimeToSystemTime(&data.ftLastWriteTime,&utc);
                char when[40]{};snprintf(when,sizeof(when),"%04u-%02u-%02u %02u:%02u UTC",utc.wYear,utc.wMonth,utc.wDay,utc.wHour,utc.wMinute);
                Detection d;d.severity=Severity::Warning;d.hits=1;d.evidenceScope="Prefetch execution history";d.timestamp=when;
                d.message=std::string("Recently run ")+ToolKindLabel(rule->kind)+": "+name;
                d.evidence="A Prefetch filename matches "+name+" and its file was last updated "+when+". A filename and update timestamp do not authenticate the executable, establish an exact execution time, or prove Minecraft access. "+ToolKindExplanation(rule->kind);
                summary.detections.push_back(std::move(d));
            }while(FindNextFileW(find,&data));
            FindClose(find);
        }
    }
    summary.notes.push_back("Running tools: "+std::to_string(scanned)+" processes compared with the cheat-tool name list, "+std::to_string(reportedRunning.size())+" matched."+
        (prefetchError==ERROR_FILE_NOT_FOUND?std::string(" The Prefetch folder holds no execution records (Windows error 2), so tools that ran earlier and closed cannot be reviewed. Prefetch may be switched off or cleared; see the execution-history note.")
         :prefetchError==ERROR_ACCESS_DENIED?std::string(" Prefetch history unavailable: administrator rights are needed (Windows error 5), so tools that ran earlier and closed were not reviewed.")
         :prefetchError?" Prefetch history unavailable (Windows error "+std::to_string(prefetchError)+"); tools that ran earlier and closed were not reviewed.":
         " Prefetch: "+std::to_string(files)+" records read, "+std::to_string(recent)+" matching tools run in the last 14 days."));
}

void CheckDnsCacheIndicators(ScanSummary& summary,const std::atomic<bool>& cancel) {
    // Documented cache-only DNS query. No server, multicast or NetBIOS lookup.
    // https://learn.microsoft.com/en-us/windows/win32/dns/dns-constants
    const DWORD flags=DNS_QUERY_NO_WIRE_QUERY|DNS_QUERY_NO_HOSTS_FILE|DNS_QUERY_NO_LOCAL_NAME|DNS_QUERY_NO_NETBT|DNS_QUERY_NO_MULTICAST|DNS_QUERY_TREAT_AS_FQDN;
    size_t probes=0,matched=0,unavailable=0;
    std::set<std::string> domains;for(auto d:CheatDomains())domains.insert(std::string(d));
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    for(const auto& domain:domains){
        if(cancel||probes>=256||std::chrono::steady_clock::now()>=deadline)break;
        bool found=false;
        for(const auto& host:{domain,"www."+domain})for(WORD type:{WORD(DNS_TYPE_A),WORD(DNS_TYPE_AAAA)}){
            if(cancel)break;
            const std::wstring wide(host.begin(),host.end());PDNS_RECORD records{};++probes;
            const auto status=DnsQuery_W(wide.c_str(),type,flags,nullptr,&records,nullptr);
            if(status==ERROR_SUCCESS&&records)found=true;
            else if(status!=DNS_ERROR_RCODE_NAME_ERROR&&status!=DNS_INFO_NO_RECORDS&&status!=DNS_ERROR_RECORD_DOES_NOT_EXIST)++unavailable;
            if(records)DnsRecordListFree(records,DnsFreeRecordList);
        }
        if(found){++matched;Detection d;d.severity=Severity::Warning;d.hits=1;d.message="Client-related DNS cache entry (review): "+domain;d.evidenceScope="local DNS cache";
            d.evidence="A cache-only A/AAAA lookup found a record for a catalogued domain or its www host. A browser, link preview, another program or user activity can populate the shared cache. This does not establish client installation, execution or Minecraft access.";summary.detections.push_back(std::move(d));}
    }
    summary.notes.push_back("DNS cache review: "+std::to_string(probes)+" bounded catalog-host A/AAAA cache-only probes, "+std::to_string(matched)+" matching domains and "+std::to_string(unavailable)+" unavailable responses. Arbitrary subdomains, other record types and expired records are not covered. No network DNS queries were requested.");
}

void CheckKnownNativeModules(uint32_t pid,ScanSummary& summary,const std::atomic<bool>& cancel) {
    if(cancel.load())return;
    HANDLE snapshot=INVALID_HANDLE_VALUE;
    for(int attempt=0;attempt<3&&snapshot==INVALID_HANDLE_VALUE;++attempt) {
        snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);
        if(snapshot==INVALID_HANDLE_VALUE&&GetLastError()!=ERROR_BAD_LENGTH)break;
    }
    if(snapshot==INVALID_HANDLE_VALUE){summary.notes.push_back("Known native component check unavailable: the game's module list could not be read.");return;}
    wchar_t windows[MAX_PATH]{};const auto windowsLength=GetWindowsDirectoryW(windows,MAX_PATH);
    std::wstring windowsPrefix(windows,windowsLength<MAX_PATH?windowsLength:0);
    for(auto& c:windowsPrefix)c=static_cast<wchar_t>(towlower(c));
    if(!windowsPrefix.empty()&&windowsPrefix.back()!=L'\\')windowsPrefix+=L'\\';
    MODULEENTRY32W module{};module.dwSize=sizeof(module);
    size_t hashed=0,unavailable=0;std::set<std::wstring> seen;
    if(Module32FirstW(snapshot,&module))do {
        if(cancel.load())break;
        std::wstring path=module.szExePath,low=path;
        for(auto& c:low)c=static_cast<wchar_t>(towlower(c));
        if(!seen.insert(low).second)continue;
        if(hashed>=96){++unavailable;continue;}
        const auto hash=Sha256File(path,16ull*1024*1024,cancel);
        if(hash.empty()){++unavailable;continue;}
        ++hashed;
        if(const auto* known=KnownNativeComponent(hash)) {
            Detection d;d.severity=Severity::Suspicious;d.hits=1;d.sourceFile=Utf8(path);d.fileHash=hash;
            d.baseAddress=reinterpret_cast<uintptr_t>(module.modBaseAddr);d.address=d.baseAddress;d.evidenceScope="target process module";
            d.message="Known loader helper file in Java module inventory (review): "+std::string(known);
            d.evidence="Module "+Utf8(path)+" is loaded in the selected Java process at the recorded base, and its file is byte-identical (SHA-256 "+hash+
                ") to a reviewed supplied native loader helper. "
                "The disk file was hashed; resident bytes, loading API, caller and successful injection were not attested.";
            summary.detections.push_back(std::move(d));
        }
    }while(Module32NextW(snapshot,&module));
    CloseHandle(snapshot);
    summary.notes.push_back("Known native component check: "+std::to_string(hashed)+" listed modules in the game hashed, "+std::to_string(unavailable)+
        " unavailable or over the 96-file/16 MiB bound. Exact identity only; an unknown hash is not a clean or a suspicious result.");
}
}
