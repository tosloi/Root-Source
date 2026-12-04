#include "scanner/DriverChecks.hpp"
#include "scanner/PeSectionBounds.hpp"
#include "report/ReportGenerator.hpp"
#include "json.hpp"
#include <wintrust.h>
#include <softpub.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <array>
#include <stdexcept>
using Json=nlohmann::json;
using namespace scanner;
namespace fs=std::filesystem;
int wmain(int argc,wchar_t** argv) {
    Json results=Json::array();unsigned failures=0;
    auto check=[&](bool passed,const std::string& name,Json actual=Json::object()) {
        results.push_back({{"test",name},{"expected",name},{"passed",passed},{"actual",actual}});
        std::cout<<(passed?"PASS ":"FAIL ")<<name<<"\n";if(!passed)++failures;
    };
    auto findings=[](const ScanSummary& summary) {
        Json values=Json::array();
        for(const auto& d:summary.detections)values.push_back({{"rule",d.ruleId},{"sha256",d.fileHash},{"file",d.sourceFile},
            {"severity",d.severity==Severity::Detect?"Detection":d.severity==Severity::Warning?"Warning":"Suspicious"},
            {"scope",d.evidenceScope},{"evidence",d.evidence},{"signature",d.signatureState}});
        return values;
    };
    try {
        if(argc!=2)throw std::runtime_error("Usage: DriverDetectionTests OUTPUT_DIRECTORY");
        const fs::path output=fs::absolute(argv[1]);fs::create_directories(output);
        const fs::path temp=fs::temp_directory_path()/(L"RootDriverOwnedFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
        if(!fs::create_directory(temp))throw std::runtime_error("fresh fixture directory required");
        struct Cleanup {fs::path directory;std::vector<fs::path> files;~Cleanup(){std::error_code error;for(auto& f:files)fs::remove(f,error);fs::remove(directory,error);}} cleanup{temp};
        std::atomic<bool> cancel=false;
        std::set<std::string> hashes,ids;
        for(const auto& rule:BundledDriverRules()){hashes.insert(rule.sha256);ids.insert(rule.id);}
        check(hashes.size()==56&&ids.size()==56,"bundled rules have 56 unique full-file hashes and IDs");
        check(!DriverEnumerationProblem({false,0,512,0}).empty(),"enumeration failure is incomplete");
        check(DriverEnumerationProblem({true,8*sizeof(void*),512,0}).find("all NULL")!=std::string::npos,"24H2 all-NULL success is unavailable");
        check(!DriverEnumerationProblem({true,8193*sizeof(void*),8192,8192}).empty(),"enumeration overflow is incomplete");
        check(!DriverEnumerationProblem({true,3,512,1}).empty(),"misaligned enumeration byte count rejected");
        check(!DriverEnumerationProblem({true,2*sizeof(void*),512,1}).empty(),"partial NULL inventory is incomplete");
        check(DriverEnumerationProblem({true,2*sizeof(void*),512,2}).empty(),"usable enumeration recognized");
        check(!DriverEnumerationProblem({true,0,512,0}).empty(),"zero-driver inventory does not imply clean");
        check(PeSectionTableFits(4096,128,sizeof(IMAGE_OPTIONAL_HEADER64),3),"valid PE section table accepted");
        check(!PeSectionTableFits(4096,128,65535,3),"malformed optional-header extent rejected");
        check(!PeSectionTableFits(4096,128,3800,96),"truncated section table rejected");
        check(!PeSectionTableFits(4096,SIZE_MAX,240,3),"overflowing PE offset rejected");
        wchar_t windows[32768]{},system[32768]{},self[32768]{};
        if(!GetWindowsDirectoryW(windows,32768)||!GetSystemDirectoryW(system,32768)||!GetModuleFileNameW(nullptr,self,32768))throw std::runtime_error("system paths");
        check(NormalizeDriverPath(L"\\SystemRoot\\System32\\drivers\\acpi.sys")==std::wstring(windows)+L"\\System32\\drivers\\acpi.sys","SystemRoot path normalization");
        check(NormalizeDriverPath(L"%SystemRoot%\\System32\\drivers\\acpi.sys")==std::wstring(windows)+L"\\System32\\drivers\\acpi.sys","environment SystemRoot path normalization");
        check(NormalizeDriverPath(L"\\??\\C:\\Windows\\driver.sys")==L"C:\\Windows\\driver.sys","NT DOS path normalization");
        check(NormalizeDriverPath(L"\\\\server\\share\\driver.sys").empty(),"UNC input rejected before opening");
        check(NormalizeDriverPath(L"C:\\a\\..\\driver.sys").empty(),"ambiguous traversal rejected");
        check(NormalizeDriverPath(L"C:\\driver.sys:stream").empty(),"alternate data stream rejected");
        check(NormalizeDriverPath(L"\"C:\\driver.sys\" argument").empty(),"service command arguments rejected");
        check(NormalizeDriverPath(L"\\\\?\\GLOBALROOT\\Device\\driver.sys").empty(),"arbitrary device namespace rejected");
        auto ownSignature=InspectFileSignature(self);
        check(ownSignature.state==FileSignatureState::Unsigned,"actual owned executable unsigned",{{"signature",DescribeFileSignature(ownSignature)}});
        auto signedSignature=InspectFileSignature(std::wstring(system)+L"\\kernel32.dll");
        check(signedSignature.state==FileSignatureState::Signed&&!signedSignature.publisher.empty(),"actual Windows file signature and signer",{{"signature",DescribeFileSignature(signedSignature)},{"publisher",signedSignature.publisher},{"issuer",signedSignature.issuer}});
        bool catalogTested=false;
        for(auto name:{L"drivers\\acpi.sys",L"drivers\\disk.sys",L"drivers\\hidparse.sys",L"drivers\\mouclass.sys",
                      L"drivers\\Wdf01000.sys",L"en-US\\cmd.exe.mui",L"en-US\\kernel32.dll.mui",L"en-US\\notepad.exe.mui"}) {
            auto candidate=fs::path(system)/name;
            auto trust=InspectFileSignature(candidate.wstring());
            if(trust.state==FileSignatureState::Signed&&trust.method=="catalog") {
                check(!trust.publisher.empty()&&trust.embeddedStatus!=ERROR_SUCCESS,"actual catalog-signed Windows file verified",{{"file",candidate.string()},{"signature",DescribeFileSignature(trust)},{"publisher",trust.publisher}});
                catalogTested=true;break;
            }
        }
        check(catalogTested,"catalog signature fixture was actually executed");
        check(InspectFileSignature((temp/L"missing.sys").wstring()).state==FileSignatureState::Unavailable,"missing file is unavailable, not invalid");
        // Find a real embedded-signed Windows binary, copy it into the owned
        // fixture directory and alter one raw code byte. Never execute the copy.
        bool tamperedTested=false;
        for(auto name:{L"WindowsPowerShell\\v1.0\\powershell.exe",L"ntdll.dll",L"cmd.exe"}) {
            const fs::path original=fs::path(system)/name;
            auto originalTrust=InspectFileSignature(original.wstring());
            if(originalTrust.state!=FileSignatureState::Signed||originalTrust.method!="embedded")continue;
            const fs::path copy=temp/L"owned-tampered.exe";cleanup.files.push_back(copy);
            fs::copy_file(original,copy);
            std::fstream stream(copy,std::ios::binary|std::ios::in|std::ios::out);
            IMAGE_DOS_HEADER dos{};stream.read(reinterpret_cast<char*>(&dos),sizeof(dos));
            IMAGE_NT_HEADERS64 nt{};stream.seekg(dos.e_lfanew);stream.read(reinterpret_cast<char*>(&nt),sizeof(nt));
            stream.seekg(dos.e_lfanew+sizeof(DWORD)+sizeof(IMAGE_FILE_HEADER)+nt.FileHeader.SizeOfOptionalHeader);
            IMAGE_SECTION_HEADER section{};stream.read(reinterpret_cast<char*>(&section),sizeof(section));
            stream.seekg(section.PointerToRawData);char byte{};stream.read(&byte,1);byte^=0x5a;
            stream.seekp(section.PointerToRawData);stream.write(&byte,1);stream.close();
            auto tampered=InspectFileSignature(copy.wstring());
            check(tampered.state==FileSignatureState::Invalid&&tampered.embeddedStatus==TRUST_E_BAD_DIGEST,"actual altered embedded signature produces digest mismatch",{{"signature",DescribeFileSignature(tampered)}});
            tamperedTested=true;break;
        }
        check(tamperedTested,"embedded signature negative fixture was actually executed");
        const fs::path marker=temp/L"renamed-owned-fixture.sys";cleanup.files.push_back(marker);
        DriverRecord installed{marker.wstring(),L"RootOwnedTestOnly",0,DriverScope::Installed};
        ScanSummary before;
        check(!ReviewDriverFile(installed,before,cancel,BundledDriverRules(),"production")&&before.detections.empty(),"baseline missing fixture has no detection",findings(before));
        // Inert bytes. The test-only hash is independently calculated and is
        // never included in the production rule table or release executable.
        std::ofstream(marker,std::ios::binary)<<"Root offline inert driver fixture\n";
        const DriverHashRule fixtureRule{"4f69017c873d1e62aca32edd913ca4cdefcb5335e1f8db9ea36c2dfee6db7f9d","TEST-OWNED-HASH","inert fixture","vulnerable","owned fixture, not threat intelligence"};
        const std::array<DriverHashRule,1> testRules{fixtureRule};
        ScanSummary production;
        check(ReviewDriverFile(installed,production,cancel,BundledDriverRules(),"production")&&production.detections.empty(),"inert fixture never matches production reputation",findings(production));
        ScanSummary positive;ReviewDriverFile(installed,positive,cancel,testRules,"test-only");
        check(positive.detections.size()==1&&positive.detections[0].ruleId==fixtureRule.id&&positive.detections[0].severity==Severity::Warning,"installed exact hash creates warning with provenance",findings(positive));
        ScanSummary loaded;
        DriverRecord simulated{marker.wstring(),L"RootOwnedTestOnly",1,DriverScope::Loaded};
        ReviewDriverFile(simulated,loaded,cancel,testRules,"test-only",[]{return true;});
        check(loaded.detections.size()==1&&loaded.detections[0].severity==Severity::Detect,"SIMULATED loaded metadata exact hash creates host-risk detection",findings(loaded));
        ScanSummary disappeared;ReviewDriverFile(simulated,disappeared,cancel,testRules,"test-only",[]{return false;});
        check(disappeared.detections.empty()&&!disappeared.notes.empty(),"driver unload race rejects stale detection",findings(disappeared));
        ScanSummary noRecheck;ReviewDriverFile(simulated,noRecheck,cancel,testRules,"test-only");
        check(noRecheck.detections.empty(),"loaded scope without recheck rejected",findings(noRecheck));
        const fs::path renamed=temp/L"other-name.sys";fs::rename(marker,renamed);cleanup.files.push_back(renamed);
        installed.path=renamed.wstring();ScanSummary renamedResult;ReviewDriverFile(installed,renamedResult,cancel,testRules,"test-only");
        check(renamedResult.detections.size()==1,"renaming cannot evade exact fixture hash",findings(renamedResult));
        std::ofstream(renamed,std::ios::binary|std::ios::app)<<"changed";
        ScanSummary changed;ReviewDriverFile(installed,changed,cancel,testRules,"test-only");
        check(changed.detections.empty(),"changed file does not retain exact-hash finding",findings(changed));
        fs::remove(renamed);ScanSummary removed;
        check(!ReviewDriverFile(installed,removed,cancel,testRules,"test-only")&&removed.detections.empty(),"fixture removal clears finding",findings(removed));
        const fs::path decoy=temp/L"rtcore64.sys";cleanup.files.push_back(decoy);std::ofstream(decoy,std::ios::binary)<<"ordinary inert text";
        ScanSummary nameOnly;ReviewDriverFile({decoy.wstring(),{},0,DriverScope::Installed},nameOnly,cancel,BundledDriverRules(),"production");
        check(nameOnly.detections.size()==1&&nameOnly.detections[0].ruleId=="ROOT-DRIVER-NAME-CONTEXT"&&nameOnly.detections[0].severity==Severity::Warning,"suspicious filename alone never becomes exact reputation detection",findings(nameOnly));
        const fs::path benign=temp/L"veracrypt.sys";cleanup.files.push_back(benign);std::ofstream(benign)<<"inert normal application name";
        ScanSummary encryption;ReviewDriverFile({benign.wstring(),{},0,DriverScope::Installed},encryption,cancel,BundledDriverRules(),"production");
        check(encryption.detections.empty(),"VeraCrypt name alone is not a bypass accusation",findings(encryption));
        const fs::path large=temp/L"owned-oversize.sys";cleanup.files.push_back(large);std::ofstream(large)<<"inert";
        fs::resize_file(large,64ULL*1024*1024+1);ScanSummary oversize;
        check(!ReviewDriverFile({large.wstring(),{},0,DriverScope::Installed},oversize,cancel,testRules,"test-only")&&oversize.detections.empty()&&!oversize.notes.empty(),"oversize file rejected before hashing");
        cancel=true;ScanSummary stopped;ReviewSystemDrivers(stopped,cancel);
        check(stopped.detections.empty()&&stopped.notes.empty(),"cancelled provider performs no inventory");
        cancel=false;
        report::GenerateHtmlReport(positive,(output/L"fixture-installed.html").string());
        report::GenerateHtmlReport(loaded,(output/L"fixture-simulated-loaded.html").string());
        report::GenerateHtmlReport(production,(output/L"fixture-production-negative.html").string());
        ScanSummary live;ReviewSystemDrivers(live,cancel);
        report::GenerateHtmlReport(live,(output/L"driver-live-inventory.html").string());
        check(!live.notes.empty(),"actual read-only Windows inventory reports coverage",{{"notes",live.notes},{"findings",findings(live)}});
        Json result={{"suite","RootScanner-Detection-TestSuite: driver phase"},{"checks",results.size()},{"failed",failures},
            {"scope","Actual safe file reads, SHA-256 and WinTrust; simulated loaded-driver positive metadata. No driver is installed, loaded or exploited."},
            {"production_hashes",BundledDriverRules().size()},{"results",results},
            {"not_tested",{"real vulnerable driver execution","protected build","Minecraft cheats","Sysmon/CI history","packet capture"}}};
        std::ofstream(output/L"results.json")<<result.dump(2);
        std::cout<<results.size()<<" checks, "<<failures<<" failures\n";return failures?1:0;
    }catch(const std::exception& error){std::cerr<<"FAIL "<<error.what()<<"\n";return 1;}
}
