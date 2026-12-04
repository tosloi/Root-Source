#include "scanner/HostEvidenceChecks.hpp"
#include <iostream>
int main(){scanner::ScanSummary summary;std::atomic<bool> cancel=false;
 scanner::CheckCodeIntegrityEvents(summary,cancel);scanner::CheckSysmonDriverLoads(summary,cancel);
 scanner::CheckExecutionHistoryHealth(summary,cancel);scanner::CheckToolProcesses(GetCurrentProcessId(),summary,cancel);
 scanner::CheckDnsCacheIndicators(summary,cancel);scanner::CheckKnownNativeModules(GetCurrentProcessId(),summary,cancel);
 if(summary.notes.empty())return 1;
 std::cout<<"PASS imported read-only host collectors returned coverage notes; findings="<<summary.detections.size()<<" notes="<<summary.notes.size()<<"\n";return 0;}
