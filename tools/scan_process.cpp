#include "scanner/MemoryScanner.hpp"
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
#include "report/ReportGenerator.hpp"
#include <iostream>
#include <thread>
#include <chrono>
int main(int argc,char** argv) {
    try {
#ifdef ROOT_USE_VMP
    if(!protection::Initialize()||!protection::Healthy())return 4;
    struct StopProtection {~StopProtection(){protection::Shutdown();}} stopProtection;
    if(argc==1 || (argc==2 && std::string(argv[1])=="--verify-integrity"))return protection::VerifyNow()?0:4;
#endif
    if(argc!=3){std::cerr<<"Usage: ScanProcess PID REPORT_PATH\n";return 2;}
    scanner::MemoryScanner scan;
    scan.Start(static_cast<uint32_t>(std::stoul(argv[1])),{},"");
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::minutes(5);
    std::string previousStage;
    while(scan.IsRunning()) {
        std::string stage=scan.Status();if(stage.starts_with("Memory signatures:"))stage="Memory signatures";
        if(stage!=previousStage){std::cout<<"Stage: "<<stage<<std::endl;previousStage=std::move(stage);}
        if(std::chrono::steady_clock::now()>deadline)scan.Cancel();
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if(!scan.LastError().empty()){std::cerr<<scan.LastError()<<"\n";return 1;}
    std::cout<<"Scanned process PID: "<<scan.Summary().pid<<"\n";
    for(const auto& a:scan.Summary().activity)std::cout<<"Activity: "<<a.code<<" "<<a.status<<" "<<a.count<<"\n";
    for(const auto& d:scan.Summary().detections)std::cout<<d.message<<" | "<<d.evidence<<std::endl;
    report::GenerateHtmlReport(scan.Summary(),argv[2]);
    std::cout<<"Report: "<<argv[2]<<"\n";
#ifdef ROOT_USE_VMP
    if(!protection::VerifyNow()||!protection::Healthy())return 4;
#endif
    }catch(const std::exception& e){std::cerr<<e.what()<<std::endl;return 1;}
}
