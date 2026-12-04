#include "scanner/RuntimeJars.hpp"
#include "scanner/ModScanner.hpp"
#include <iostream>
#include <stdexcept>
int main(int argc,char** argv){
    if(argc==4){
        HANDLE target=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,std::stoul(argv[1]));
        if(!target)throw std::runtime_error("Java fixture inaccessible");
        std::atomic<bool> stop{false};
        const auto inventory=scanner::DiscoverOpenJars(target,stop);
        bool found=false;for(const auto& p:inventory.paths)if(p.filename()==std::filesystem::path(argv[2]).filename())found=true;
        if(std::string(argv[3])=="absent"){
            CloseHandle(target);if(found)throw std::runtime_error("archive unexpectedly open");
            std::cout<<"PASS archive absent from live handles\n";return 0;
        }
        scanner::ScanSummary summary;
        const bool retained=std::string(argv[3])=="retained";
        if(retained){std::cout<<"CAPTURED"<<std::endl;std::string go;std::getline(std::cin,go);}
        scanner::ScanMods("javaw.exe --gameDir \""+std::filesystem::absolute("build/runtime-java/empty-instance").string()+"\"",summary,stop,target,retained?&inventory:nullptr);
        if(retained) {
            auto wrong=inventory;++wrong.created;
            scanner::ScanSummary rejected;
            scanner::ScanMods("javaw.exe --gameDir \""+std::filesystem::absolute("build/runtime-java/empty-instance").string()+"\"",rejected,stop,target,&wrong);
            for(const auto& note:rejected.notes)
                if(note.find("static naming/capability")!=note.npos&&note.find("Detected mod ghost client: Arctic")!=note.npos)throw std::runtime_error("wrong process identity accepted");
            bool noted=false;for(const auto& n:rejected.notes)if(n.find("inventory rejected")!=std::string::npos)noted=true;
            if(!noted)throw std::runtime_error("identity rejection not reported");
        }
        CloseHandle(target);
        bool analyzed=false;
        for(const auto& note:summary.notes)if(note.find(std::filesystem::path(argv[2]).filename().string())!=note.npos&&note.find("Detected mod ghost client: Arctic")!=note.npos&&note.find("SHA-256 ")!=note.npos)analyzed=true;
        if(!found||!analyzed)throw std::runtime_error("late JAR not discovered and analyzed end-to-end");
        std::cout<<"PASS live Java late JAR discovery, archive analysis, and evidence hash\n";return 0;
    }
    wchar_t temporary[MAX_PATH]{};GetTempPathW(MAX_PATH,temporary);
    const auto path=std::filesystem::path(temporary)/(L"root-runtime-"+std::to_wstring(GetCurrentProcessId())+L".jar");
    HANDLE file=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,CREATE_NEW,FILE_ATTRIBUTE_TEMPORARY|FILE_FLAG_DELETE_ON_CLOSE,nullptr);
    if(file==INVALID_HANDLE_VALUE)throw std::runtime_error("fixture creation failed");
    LARGE_INTEGER position{};position.QuadPart=17;SetFilePointerEx(file,position,nullptr,FILE_BEGIN);
    std::atomic<bool> cancel{false};
    const auto inventory=scanner::DiscoverOpenJars(GetCurrentProcess(),cancel);
    bool found=false;for(const auto& candidate:inventory.paths)if(candidate.filename()==path.filename())found=true;
    LARGE_INTEGER unchanged{};position.QuadPart=0;
    const bool stillOpen=SetFilePointerEx(file,position,&unchanged,FILE_CURRENT)!=FALSE;
    CloseHandle(file);
    for(const auto& note:inventory.notes)std::cout<<note<<'\n';
    if(!found||!stillOpen||unchanged.QuadPart!=17)throw std::runtime_error("open unmapped JAR missing or source handle position changed");
    cancel=true;if(!scanner::DiscoverOpenJars(GetCurrentProcess(),cancel).paths.empty())throw std::runtime_error("cancellation ignored");
    cancel=false;if(!scanner::DiscoverOpenJars(nullptr,cancel).paths.empty())throw std::runtime_error("invalid target accepted");
    std::cout<<"PASS runtime archive discovery outside mod folders; source handle retained and position unchanged; cancellation and invalid target\n";
}
