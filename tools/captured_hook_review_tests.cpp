#include "scanner/CapturedHookReview.hpp"
#include "report/PublicFinding.hpp"
#include <iostream>
int main(){std::atomic<bool> cancel{true};scanner::ScanSummary s;scanner::ReviewCapturedHookComponent(GetCurrentProcess(),s,cancel);if(!s.activity.empty()||!s.detections.empty())return 1;
 cancel=false;scanner::ReviewCapturedHookComponent(GetCurrentProcess(),s,cancel);if(!s.detections.empty()||s.activity.empty()||s.activity[0].code!="native_hook_component")return 2;
 scanner::Detection d;d.message="Corroborated native hook component (review)";d.evidence="SECRET_RAW_PATTERN_ADDRESS";auto publicText=report::DescribeFinding(d,d.message);if(publicText.name!="Native hook component (review)"||publicText.explanation.find("SECRET_")!=std::string::npos||publicText.explanation.find("mc_hooks")!=std::string::npos)return 3;
 std::cout<<"PASS scanner integration clean-process, cancellation and curated report controls\n";}
