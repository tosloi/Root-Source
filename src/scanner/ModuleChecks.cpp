#include "scanner/ModuleChecks.hpp"
#include <TlHelp32.h>
#include <shellapi.h>
#include <filesystem>
#include <algorithm>
#include <cwctype>
namespace scanner {
namespace {
std::wstring Key(std::wstring s) {
    std::replace(s.begin(),s.end(),L'/',L'\\');
    std::transform(s.begin(),s.end(),s.begin(),[](wchar_t c){return static_cast<wchar_t>(std::towlower(c));});return s;
}
std::string Utf8(const std::wstring& w) {
    int count=WideCharToMultiByte(CP_UTF8,0,w.data(),static_cast<int>(w.size()),nullptr,0,nullptr,nullptr);
    std::string s(count,0);WideCharToMultiByte(CP_UTF8,0,w.data(),static_cast<int>(w.size()),s.data(),count,nullptr,nullptr);return s;
}
void Add(ScanSummary& s,const std::string& title,const std::string& file,const std::string& evidence, Severity sev = Severity::Suspicious) {
    Detection d;d.message=title;d.sourceFile=file;d.evidence=evidence;d.hits=1;d.severity=sev;s.detections.push_back(std::move(d));
}
}
ModuleSnapshot SnapshotModules(uint32_t pid) {
    ModuleSnapshot result;HANDLE snapshot=INVALID_HANDLE_VALUE;
    for(int attempt=0;attempt<3;++attempt) {
        snapshot=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,pid);
        if(snapshot!=INVALID_HANDLE_VALUE||GetLastError()!=ERROR_BAD_LENGTH)break;
    }
    if(snapshot==INVALID_HANDLE_VALUE)return result;
    MODULEENTRY32W module{};module.dwSize=sizeof(module);
    if(Module32FirstW(snapshot,&module)) {
        result.available=true;
        do {auto path=Key(module.szExePath);if(path.ends_with(L".dll"))result.files[path]=Utf8(module.szExePath);}while(Module32NextW(snapshot,&module));
        if(GetLastError()!=ERROR_NO_MORE_FILES)result.available=false;
    }
    CloseHandle(snapshot);return result;
}
void CheckModuleChanges(uint32_t pid,const ModuleSnapshot& before,ScanSummary& summary,const std::function<std::string(HANDLE)>& commandLine) {
    const auto after=SnapshotModules(pid);
    if(before.available&&after.available) {
        for(const auto& [key,file]:after.files)if(!before.files.contains(key))Add(summary,"DLL loaded during scan",file,"New in the final Java module snapshot. Normal JNI/native libraries load this way too; not proof of injection.");
        for(const auto& [key,file]:before.files) {
            if(!after.files.contains(key)) {
                std::string lowerFile = file;
                std::transform(lowerFile.begin(), lowerFile.end(), lowerFile.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                bool isSystem = (lowerFile.find("\\windows\\") != std::string::npos ||
                                 lowerFile.find("\\system32\\") != std::string::npos ||
                                 lowerFile.find("\\syswow64\\") != std::string::npos);
                if (!isSystem) {
                    Add(summary, "Dynamic Module Unload Evasion", file,
                        "Module '" + file + "' was loaded in javaw.exe at scan start but was unloaded before the scan completed. Stealth injectors dynamically unload cheat DLLs to evade module snapshot enumeration.",
                        Severity::Detect);
                } else {
                    Add(summary, "DLL unloaded during scan", file,
                        "Present initially, absent in the final Java module snapshot. Legitimate system DLL unloading.",
                        Severity::Suspicious);
                }
            }
        }
        summary.notes.push_back("DLL snapshots: "+std::to_string(before.files.size())+" initially, "+std::to_string(after.files.size())+" finally. Unloaded module traces and manually mapped in-memory modules are independently analyzed via virtual memory page classification (DllForensics).");
    }else summary.notes.push_back("DLL module snapshots unavailable/incomplete; module change checks are inconclusive.");
    HANDLE processes=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(processes==INVALID_HANDLE_VALUE){summary.notes.push_back("Related process checks unavailable.");return;}
    PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);
    if(Process32FirstW(processes,&entry))do {
        auto name=Key(entry.szExeFile);
        if(name==L"processhacker.exe"||name==L"systeminformer.exe")summary.notes.push_back(Utf8(entry.szExeFile)+" running (PID "+std::to_string(entry.th32ProcessID)+"); presence alone does not establish Minecraft access or injection.");

        if(name==L"mavinject.exe"||name==L"mavinject32.exe") {
            HANDLE process=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,entry.th32ProcessID);
            if(!process){summary.notes.push_back(Utf8(entry.szExeFile)+" running (PID "+std::to_string(entry.th32ProcessID)+"); command line unavailable.");continue;}
            auto line=commandLine(process);CloseHandle(process);
            std::string lowerLine=line;
            std::transform(lowerLine.begin(),lowerLine.end(),lowerLine.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
            if(lowerLine.find("/injectrunning")!=std::string::npos||lowerLine.find(std::to_string(pid))!=std::string::npos||
               lowerLine.find(".dll")!=std::string::npos||lowerLine.find(".png")!=std::string::npos) {
                Add(summary,"LOLBin Remote Injection: mavinject",Utf8(entry.szExeFile),
                    "Active mavinject process (PID "+std::to_string(entry.th32ProcessID)+") running with injection parameters: '"+line+"'",Severity::Detect);
            }else{summary.notes.push_back(Utf8(entry.szExeFile)+" running (PID "+std::to_string(entry.th32ProcessID)+"); command: "+line);}
            continue;
        }

        if(name==L"jcmd.exe") {
            HANDLE process=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,entry.th32ProcessID);
            if(!process){summary.notes.push_back("jcmd.exe running (PID "+std::to_string(entry.th32ProcessID)+"); command line unavailable.");continue;}
            auto line=commandLine(process);CloseHandle(process);
            std::string lowerLine=line;
            std::transform(lowerLine.begin(),lowerLine.end(),lowerLine.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
            if(lowerLine.find("agent_load")!=std::string::npos||lowerLine.find("jvmti")!=std::string::npos||lowerLine.find(std::to_string(pid))!=std::string::npos) {
                Add(summary,"LOLBin JVMTI Injection: jcmd",Utf8(entry.szExeFile),
                    "Active jcmd process (PID "+std::to_string(entry.th32ProcessID)+") dynamically loading JVMTI agent: '"+line+"'",Severity::Detect);
            }else{summary.notes.push_back("jcmd.exe running (PID "+std::to_string(entry.th32ProcessID)+"); command: "+line);}
            continue;
        }

        if(name==L"pcalua.exe") {
            HANDLE process=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,entry.th32ProcessID);
            if(!process){summary.notes.push_back("pcalua.exe running (PID "+std::to_string(entry.th32ProcessID)+"); command line unavailable.");continue;}
            auto line=commandLine(process);CloseHandle(process);
            std::string lowerLine=line;
            std::transform(lowerLine.begin(),lowerLine.end(),lowerLine.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
            if(lowerLine.find("-a")!=std::string::npos) {
                Add(summary,"LOLBin Execution Proxy: pcalua",Utf8(entry.szExeFile),
                    "Active pcalua process (PID "+std::to_string(entry.th32ProcessID)+") proxying execution: '"+line+"'",Severity::Detect);
            }else{summary.notes.push_back("pcalua.exe running (PID "+std::to_string(entry.th32ProcessID)+"); command: "+line);}
            continue;
        }

        if(name==L"regsvr32.exe") {
            HANDLE process=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,entry.th32ProcessID);
            if(!process){summary.notes.push_back("regsvr32.exe running (PID "+std::to_string(entry.th32ProcessID)+"); command line unavailable.");continue;}
            auto line=commandLine(process);CloseHandle(process);
            std::string lowerLine=line;
            std::transform(lowerLine.begin(),lowerLine.end(),lowerLine.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
            if(lowerLine.find("scrobj.dll")!=std::string::npos||lowerLine.find("/i:")!=std::string::npos||lowerLine.find("-i:")!=std::string::npos||
               lowerLine.find("http")!=std::string::npos||lowerLine.find(".png")!=std::string::npos) {
                Add(summary,"LOLBin Scriptlet Execution: regsvr32",Utf8(entry.szExeFile),
                    "Active regsvr32 process (PID "+std::to_string(entry.th32ProcessID)+") executing scriptlet or disguised payload: '"+line+"'",Severity::Detect);
            }else{summary.notes.push_back("regsvr32.exe running (PID "+std::to_string(entry.th32ProcessID)+"); command: "+line);}
            continue;
        }

        if(name!=L"rundll32.exe")continue;
        HANDLE process=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,entry.th32ProcessID);
        if(!process){summary.notes.push_back("rundll32 present but command line unavailable.");continue;}
        auto line=commandLine(process);CloseHandle(process);
        int count=MultiByteToWideChar(CP_UTF8,0,line.data(),static_cast<int>(line.size()),nullptr,0);
        std::wstring wide(count,0);MultiByteToWideChar(CP_UTF8,0,line.data(),static_cast<int>(line.size()),wide.data(),count);
        int argc=0;auto argv=CommandLineToArgvW(wide.c_str(),&argc);bool correlated=false;
        std::string lowerLine=line;
        std::transform(lowerLine.begin(),lowerLine.end(),lowerLine.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});

        if(argv&&argc>=2) {
            std::wstring argument=argv[1];auto comma=argument.find(L',');if(comma!=std::wstring::npos)argument.resize(comma);
            if(std::filesystem::path(argument).is_absolute()) {
                auto key=Key(std::filesystem::path(argument).lexically_normal().wstring());
                if(before.files.contains(key)||after.files.contains(key)) {
                    correlated=true;Add(summary,"Rundll32 references a Java-loaded DLL",Utf8(argument),"Absolute DLL path in rundll32 PID "+std::to_string(entry.th32ProcessID)+" matches a Java module snapshot. Path correlation does not prove rundll32 injected it.");
                }
            }
        }

        if(!correlated) {
            bool hasAds=(lowerLine.find(".png:")!=std::string::npos||lowerLine.find(".jpg:")!=std::string::npos||
                         lowerLine.find(".txt:")!=std::string::npos||lowerLine.find(".dat:")!=std::string::npos||
                         lowerLine.find(".bin:")!=std::string::npos||lowerLine.find(".tmp:")!=std::string::npos);
            if(!hasAds&&argv&&argc>=2) {
                std::wstring argStr=argv[1];
                if(argStr.find(L':',2)!=std::wstring::npos&&argStr.find(L"http")==std::wstring::npos)hasAds=true;
            }
            bool hasDisguised=(lowerLine.find(".png,")!=std::string::npos||lowerLine.find(".jpg,")!=std::string::npos||
                               lowerLine.find(".dat,")!=std::string::npos||lowerLine.find(".bin,")!=std::string::npos||
                               lowerLine.find(".tmp,")!=std::string::npos);
            bool hasProtocol=(lowerLine.find("url.dll,fileprotocolhandler")!=std::string::npos||lowerLine.find("javascript:")!=std::string::npos);

            if(hasAds) {
                correlated=true;Add(summary,"Rundll32 Alternate Data Stream Execution",Utf8(entry.szExeFile),
                    "rundll32 PID "+std::to_string(entry.th32ProcessID)+" executing payload from Alternate Data Stream: '"+line+"'",Severity::Detect);
            }else if(hasDisguised) {
                correlated=true;Add(summary,"Rundll32 Disguised Payload Execution",Utf8(entry.szExeFile),
                    "rundll32 PID "+std::to_string(entry.th32ProcessID)+" executing disguised payload (.png/.dat): '"+line+"'",Severity::Detect);
            }else if(hasProtocol) {
                correlated=true;Add(summary,"Rundll32 Protocol Handler Execution",Utf8(entry.szExeFile),
                    "rundll32 PID "+std::to_string(entry.th32ProcessID)+" executing protocol handler or script: '"+line+"'",Severity::Detect);
            }
        }

        if(argv)LocalFree(argv);
        if(!correlated)summary.notes.push_back("rundll32 PID "+std::to_string(entry.th32ProcessID)+" observed; no exact Java module path correlation established.");
    }while(Process32NextW(processes,&entry));
    CloseHandle(processes);
}
}
