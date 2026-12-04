#include "report/ReportGenerator.hpp"
#include <iostream>
int main(int argc,char** argv) {
    scanner::ScanSummary s;
    s.pid=6320;s.scanType="Full";s.processStartTime="03/10/2026 01:32";s.generatedBy="PBS_DESIGN_PREVIEW";
    s.signatureCount=1001;s.bytesRead=756*1048576;s.notes={"PRIVATE_NOTE_SENTINEL 0xDEADC0DE","Synthetic design preview, not a real scan.","All supplied rules were tested against matching fixture strings."};
    for(int i=0;i<4;++i) {
        scanner::Detection d;d.message=i==0?"AimAssist":i==1?"AutoCrystal":i==2?"Java agent option present: -javaagent: (may be legitimate)":"Literal test: </script><img src=x onerror=alert(1)>";
        if(i==0){d.sourceFile="C:/Example/mods/sample-mod.jar";d.evidence="Synthetic preview: a rule name was recorded in a sample mod. This fixture does not establish behavior.";}
        d.severity=scanner::Severity::Warning;d.hits=i+1;d.timestamp="01:34:08";d.address=0x140001020+i*256;d.baseAddress=0x140000000;d.hitAddresses={d.address};s.detections.push_back(d);
    }
    auto duplicate=s.detections.front();duplicate.sourceFile="C:/PRIVATE_PATH_SENTINEL/private.dll";
    duplicate.evidence="PRIVATE_EVIDENCE_SENTINEL";duplicate.fileHash=std::string(64,'a');
    s.detections.push_back(duplicate);
    scanner::Detection addressed;addressed.message="Private image (review): PRIVATE_RESOURCE_SENTINEL @ 0x7FFEDEADBEEF";
    addressed.severity=scanner::Severity::Suspicious;addressed.address=0x7FFEDEADBEEF;
    s.detections.push_back(addressed);
#ifdef ROOT_TECHNICAL_REPORT
    s.detections[4].address=0x123456789ABCDEF0ULL;
    s.detections[4].memoryMatches.push_back({s.detections[4].address,"aimassist","41 69 6D 41 73 73 69 73 74",9});
    scanner::Detection context;context.message="Technical context fixture";context.hits=300;context.address=0x140004000;context.hitAddresses={context.address};
    context.evidence="Synthetic filtered observation: </script><img src=x onerror=alert(1)>";
    context.memoryMatches.push_back({context.address,"example","45 78 61 6D 70 6C 65",7});s.technicalObservations.push_back(context);
#endif
    if(argc>2&&std::string(argv[2])=="--showcase"){
        s.detections.clear();
        for(const char* name:{"Signed-host DLL code differs substantially from disk (review)","Loaded DLL backing file differs from loader path (review)","Running executable contains PNG native payload (review)","Vora executor class bytes observed (review)","Main executable entry point redirects outside image (review)"}){
            scanner::Detection d;d.message=name;d.severity=scanner::Severity::Suspicious;d.hits=1;s.detections.push_back(std::move(d));
        }
    }
    s.accountReferences={{"minecraft","OakPlayer","","minecraft_memory"},{"minecraft","LeafBuilder","","lunar_cache"},
        {"discord","sample_user","123456789012345678","discord_cache"},{"discord","","223456789012345678","discord_cache"},
        {"discord","</script><img src=x onerror=alert(1)>","323456789012345678","discord_cache"},
        {"minecraft","PRIVATE_ACCOUNT_SENTINEL","SECRET_TOKEN_SENTINEL","bad_source"}};
    if(argc>2&&std::string(argv[2])=="--showcase")s.accountReferences[4].name="root_member";
    s.activity={{"minecraft_accounts","limited",2},{"discord_accounts","limited",3},{"services","observed",9},
        {"event_logs","limited",12},{"registry_history","unavailable",0},{"PRIVATE_LOG_SENTINEL","observed",100}};
    if(argc>2&&std::string(argv[2])=="--known-combat"){
        s.detections.clear();
        for(const auto* message:{"Known aiming module identified","Known trigger module identified"}){
            scanner::Detection d;d.message=message;d.severity=scanner::Severity::Detect;d.hits=1;
            d.address=d.baseAddress=0x1234abcdef;
            d.sourceFile="PRIVATE_CODE_IDENTITY_SOURCE_DO_NOT_EXPORT";
            d.evidence="PRIVATE_CODE_IDENTITY_EVIDENCE_DO_NOT_EXPORT";
            d.fileHash="PRIVATE_CODE_IDENTITY_HASH_DO_NOT_EXPORT";
            s.detections.push_back(std::move(d));
        }
    }
    std::cout<<report::GenerateHtmlReport(s,argc>1?argv[1]:"report-preview.html");
}
