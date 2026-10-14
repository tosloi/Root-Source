#include "scanner/MemoryScanner.hpp"
#include "report/ReportGenerator.hpp"
#include <iostream>
#include <thread>
#include <chrono>
int main(int argc,char** argv) {
    try {
    if(argc!=3){std::cerr<<"Usage: ScanProcess PID REPORT_PATH\n";return 2;}
    scanner::MemoryScanner scan;
    scan.Start(static_cast<uint32_t>(std::stoul(argv[1])),{},"");
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::minutes(5);
    while(scan.IsRunning()) {
        if(std::chrono::steady_clock::now()>deadline)scan.Cancel();
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    if(!scan.LastError().empty()){std::cerr<<scan.LastError()<<"\n";return 1;}
    for(const auto& d:scan.Summary().detections)std::cout<<d.message<<" | "<<d.evidence<<std::endl;
    report::GenerateHtmlReport(scan.Summary(),argv[2]);
    std::cout<<"Report: "<<argv[2]<<"\n";
    }catch(const std::exception& e){std::cerr<<e.what()<<std::endl;return 1;}
}
