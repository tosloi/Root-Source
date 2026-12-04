#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
#include "scanner/PayloadHostChecks.hpp"
#include "owned_java_job.hpp"
#include "report/ReportGenerator.hpp"
#include <fstream>
#include <filesystem>
#include <iostream>
#include <stdexcept>
struct OwnedChild {
    PROCESS_INFORMATION process{};owned_java::KillOnCloseJob job;
    explicit OwnedChild(const std::filesystem::path& file){
        STARTUPINFOW startup{};startup.cb=sizeof(startup);std::wstring line=L"\""+file.wstring()+L"\"";
        if(!CreateProcessW(file.c_str(),line.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW,nullptr,nullptr,&startup,&process))throw std::runtime_error("owned carrier launch failed");
        if(!job.Attach(process.hProcess)){TerminateProcess(process.hProcess,1);CloseHandle(process.hThread);CloseHandle(process.hProcess);process={};throw std::runtime_error("owned child job unavailable");}
        if(ResumeThread(process.hThread)==DWORD(-1))throw std::runtime_error("owned child resume failed");
    }
    ~OwnedChild(){if(process.hProcess){TerminateProcess(process.hProcess,0);WaitForSingleObject(process.hProcess,5000);CloseHandle(process.hThread);CloseHandle(process.hProcess);}}
};
int wmain(int argc,wchar_t** argv){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())throw std::runtime_error("Owned executor fixture integrity unavailable");
 struct StopProtection {~StopProtection(){protection::Shutdown();}} stopProtection;
#endif

    if(argc!=1&&argc!=3)throw std::runtime_error("usage: PayloadHostTests [payload-carrier.exe benign-carrier.exe]");
    const auto build=std::filesystem::absolute(argv[0]).parent_path();
    const auto payload=argc==3?std::filesystem::path(argv[1]):build/L"PayloadCarrierFixture.exe";
    const auto benign=argc==3?std::filesystem::path(argv[2]):build/L"PayloadBenignCarrierFixture.exe";
    using namespace scanner;unsigned checks=0;auto expect=[&](bool ok,const char* label){++checks;if(!ok)throw std::runtime_error(label);};
    auto temp=std::filesystem::temp_directory_path().lexically_normal();if(temp.filename().empty())temp=temp.parent_path();
    const auto root=temp/(L"RootHostFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
    expect(root.is_absolute()&&root.parent_path().lexically_normal()==temp.lexically_normal()&&std::filesystem::create_directory(root),"fresh owned root");
    struct Clean{std::filesystem::path root;std::vector<std::filesystem::path> files,dirs;~Clean(){std::error_code e;for(const auto& file:files)std::filesystem::remove(file,e);for(auto i=dirs.rbegin();i!=dirs.rend();++i)std::filesystem::remove(*i,e);std::filesystem::remove(root,e);}}clean{root};
    const std::vector<std::filesystem::path> locations{root/L"Microsoft"/L"EdgeUpdate"/L"hosting.exe",root/L"Google"/L"Chrome"/L"Application"/L"msedge.exe",root/L"ordinary"/L"normal.exe",root/L"Microsoft"/L"EdgeUpdate"/L"managed-host.exe",root/L"ordinary"/L"managed-benign.exe",root/L"ordinary"/L"concat-host.exe",root/L"ordinary"/L"concat-benign.exe"};
    std::atomic<bool> cancel=false;
    for(size_t i=0;i<locations.size();++i){
        const auto file=locations[i];std::vector<std::filesystem::path> pending;for(auto parent=file.parent_path();parent!=root;parent=parent.parent_path())pending.push_back(parent);
        for(auto p=pending.rbegin();p!=pending.rend();++p){if(std::filesystem::create_directory(*p))clean.dirs.push_back(*p);}
        const auto source=i==5?build/L"ClrConcatCarrier.exe":i==6?build/L"ClrConcatBenignCarrier.exe":i==3?build/L"ClrPayloadCarrier.exe":i==4?build/L"ClrBenignCarrier.exe":i==2?benign:payload;
        expect(std::filesystem::copy_file(source,file),"carrier copied into owned folder");clean.files.push_back(file);
        OwnedChild child(file);ScanSummary summary;summary.pid=4242;
        const auto reviewed=ReviewPayloadHostFile(child.process.hProcess,summary,cancel);
        expect(reviewed.available&&reviewed.stable&&reviewed.reason.empty(),"running owned file and resource read stable");
        expect(summary.detections.size()==(i==2||i==4||i==6?0:i==3||i==5?2:1),"browser-named carrier visible, benign image clean");
        if(i<2||i==3||i==5){const auto& d=summary.detections.back();expect(d.severity==Severity::Suspicious,"carrier evidence review only");expect(d.sourceFile==file.string()&&d.fileHash.size()==64,"exact carrier path and current byte hash");expect(d.evidence.find("reassembled chunks")!=d.evidence.npos,"split PNG evidence recorded");
            const auto reportFile=root/(L"report-"+std::to_wstring(i)+L".html");clean.files.push_back(reportFile);report::GenerateHtmlReport(summary,reportFile.string());
            std::ifstream input(reportFile,std::ios::binary);std::string html((std::istreambuf_iterator<char>(input)),{});
            expect(html.find("\"message\":")!=html.npos&&html.find("(review)")!=html.npos&&html.find("\"evidence\":")==html.npos&&html.find("\"address\":")==html.npos,"report preserves review name without private evidence or addresses");
            if(i==5)expect(d.evidence.find("typed literal String.Concat")!=d.evidence.npos,"live collector retains typed concatenation provenance");
            if(i==3){
                std::string internal;for(const auto& observation:summary.detections)internal+=observation.evidence;
                expect(internal.find("field row 1")!=internal.npos&&internal.find("field row 2")!=internal.npos&&
                    html.find("field row 1")==html.npos&&html.find("field row 2")==html.npos,
                    "both recovered arrays remain internal and their explanations stay out of the report");
            }
        }
        ScanSummary cancelled;cancel=true;auto skipped=ReviewPayloadHostFile(child.process.hProcess,cancelled,cancel);cancel=false;expect(!skipped.available&&cancelled.detections.empty(),"cancelled host read cannot report payload");
        ScanSummary tiny;auto capped=ReviewPayloadHostFile(child.process.hProcess,tiny,cancel,8);expect(!capped.available&&tiny.detections.empty(),"file input cap honored");
    }
    for(const auto* message:{"Running executable contains Vora executor components (review)","Vora executor components inside executable (review)","Running executable contains Java executor agent components (review)","Java executor agent components inside executable (review)","Executor agent class cohort bytes observed (review)"}){
        ScanSummary summary;Detection d;d.message=message;d.sourceFile="C:\\ordinary\\renamed.exe";d.severity=Severity::Suspicious;d.evidence="Static executor components; no execution established.";d.hits=1;summary.detections.push_back(d);
        const auto path=root/(L"executor-report-"+std::to_wstring(checks)+L".html");clean.files.push_back(path);report::GenerateHtmlReport(summary,path.string());
        std::ifstream input(path,std::ios::binary);const std::string html((std::istreambuf_iterator<char>(input)),{});
        expect(html.find(std::string(message).find("Vora")!=std::string::npos?"Vora-related components (review)":"Java executor components (review)")!=html.npos&&html.find("\"file\":")==html.npos&&html.find("\"evidence\":")==html.npos,"executor report preserves review name without private file or evidence");
    }
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())throw std::runtime_error("Owned executor fixture final integrity failed");
#endif
    std::cout<<"PASS "<<checks<<" live owned carrier checks in EdgeUpdate/Chrome folders; no resource loaded or injected\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
