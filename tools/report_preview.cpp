#include "report/ReportGenerator.hpp"
#include <iostream>
int main(int argc,char** argv) {
    scanner::ScanSummary s;
    s.pid=6320;s.scanType="Full";s.processStartTime="03/10/2026 01:32";s.generatedBy="PBS_DESIGN_PREVIEW";
    s.signatureCount=1001;s.bytesRead=756*1048576;s.notes={"Synthetic design preview, not a real scan.","All supplied rules were tested against matching fixture strings."};
    for(int i=0;i<4;++i) {
        scanner::Detection d;d.message=i==0?"AimAssist":i==1?"AutoCrystal":i==2?"Java agent option present: -javaagent: (may be legitimate)":"Literal test: </script><img src=x onerror=alert(1)>";
        if(i==0){d.sourceFile="C:/Example/mods/sample-mod.jar";d.evidence="Synthetic preview: a rule name was recorded in a sample mod. This fixture does not establish behavior.";}
        d.severity=scanner::Severity::Warning;d.hits=i+1;d.timestamp="01:34:08";d.address=0x140001020+i*256;d.baseAddress=0x140000000;d.hitAddresses={d.address};s.detections.push_back(d);
    }
    std::cout<<report::GenerateHtmlReport(s,argc>1?argv[1]:"report-preview.html");
}
