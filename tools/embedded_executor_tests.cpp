#include "scanner/EmbeddedExecutor.hpp"
#include "scanner/ModScanner.hpp"
#include "scanner/PayloadHostChecks.hpp"
#include "mod_fixtures.hpp"
#include "owned_java_job.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
std::string Read(const std::filesystem::path& path){std::ifstream file(path,std::ios::binary);if(!file)throw std::runtime_error("fixture unavailable");return {std::istreambuf_iterator<char>(file),{}};}
int main(int argc,char** argv){try{
 if(argc!=5)throw std::runtime_error("usage: EmbeddedExecutorTests sample.exe Boot.class ScriptClassLoader.class d.class (all read only)");
 unsigned checks=0;auto expect=[&](bool ok,const char* name){++checks;if(!ok)throw std::runtime_error(name);};
 std::atomic<bool> cancel=false;auto sample=Read(argv[1]);const auto boot=Read(argv[2]),loader=Read(argv[3]),dispatch=Read(argv[4]);
 const auto own=Read(argv[0]);
 auto source=std::filesystem::absolute(argv[1]);
 struct SampleCleanup{std::filesystem::path path;~SampleCleanup(){if(!path.empty()){std::error_code ec;std::filesystem::remove(path,ec);}}}sampleCleanup;
 if(sample.substr(0,2)!="MZ"){
    // An extracted archive can be tested inside an owned PE section without
    // executing or reconstructing the supplied injector's native code.
    auto wrapped=own;const size_t start=wrapped.size();wrapped+=sample;
    const auto nt=scanner::PayloadLe(wrapped,0x3c,4),sections=scanner::PayloadLe(wrapped,nt+6,2),optional=scanner::PayloadLe(wrapped,nt+20,2);
    const size_t last=nt+24+optional+(sections-1)*40,raw=scanner::PayloadLe(wrapped,last+20,4),rva=scanner::PayloadLe(wrapped,last+12,4);
    auto put=[&](size_t at,uint32_t value){for(size_t i=0;i<4;++i)wrapped[at+i]=char(value>>(8*i));};
    const size_t rawSize=(wrapped.size()-raw+511)&~size_t(511);wrapped.resize(raw+rawSize,0);
    put(last+16,uint32_t(rawSize));put(last+8,uint32_t(rawSize));put(nt+24+56,uint32_t((rva+rawSize+4095)&~size_t(4095)));
    sample=std::move(wrapped);source=std::filesystem::temp_directory_path()/("RootSectionArchive-"+std::to_string(GetCurrentProcessId())+"-"+std::to_string(GetTickCount64())+".exe");sampleCleanup.path=source;
    std::ofstream out(source,std::ios::binary);out.write(sample.data(),sample.size());expect(bool(out),"owned PE section fixture written");
    expect(sample.substr(start,4)==std::string("PK\x03\x04",4),"saved archive retained unchanged");
 }

 const auto actual=scanner::InspectEmbeddedExecutors(sample,cancel);
 expect(actual.native&&actual.findings.size()==1,"PE section archive detected");
 expect(actual.findings[0].components.size()==3,"three structural Vora components recognized");
 const auto& f=actual.findings[0];expect(f.offset>0&&f.size<sample.size()&&f.offset+f.size<sample.size(),"inside PE data, not just overlay");
 const auto bundle=mod_fixture::Zip({{"a.bin",boot},{"b.data",loader},{"c",dispatch}});
 expect(scanner::InspectEmbeddedExecutors(own+bundle,cancel).findings.size()==1,"renamed class resources in PE overlay detected");
 expect(scanner::InspectEmbeddedExecutors(own,cancel).findings.empty(),"ordinary native executable benign");
 expect(scanner::InspectEmbeddedExecutors(own+mod_fixture::Zip({{"a.class",boot}}),cancel).findings.empty(),"one family component insufficient");
 expect(scanner::InspectEmbeddedExecutors(own+mod_fixture::Zip({{"a.class",boot},{"b.class",boot}}),cancel).findings.empty(),"duplicate classes not independent components");
 const auto ordinary=mod_fixture::Class("example/Loader",{"com/vora/agent/Boot","vora.agent.jar","vora.agent.build"});
 const auto ordinaryZip=mod_fixture::Zip({{"com/vora/agent/Boot.class",ordinary},{"com/vora/agent/script/ScriptClassLoader.class",ordinary}});
 expect(scanner::InspectEmbeddedExecutors(own+ordinaryZip,cancel).findings.empty(),"family names and property text insufficient");
 expect(scanner::InspectEmbeddedExecutors(std::string("MZ")+bundle,cancel).findings.empty(),"invalid PE container rejected");
 expect(scanner::InspectEmbeddedExecutors(own+bundle.substr(0,bundle.size()-10),cancel).findings.empty(),"truncated archive rejected");
 auto broken=own+bundle;broken[own.size()+bundle.size()-6]=char(0xff); // invalid central-directory offset
 expect(scanner::InspectEmbeddedExecutors(broken,cancel).findings.empty(),"invalid ZIP offsets rejected");
 auto incomplete=scanner::class_analysis::ClassInfo{};size_t cb=128*1024,lb=0,bb=0;
 incomplete=scanner::class_analysis::ParseClass(dispatch,cb,lb,bb);expect(!scanner::VoraClassEvidence(incomplete).empty(),"updated dispatch recognized");
 incomplete.code.clear();expect(scanner::VoraClassEvidence(incomplete).empty(),"dispatch without reachable calls rejected");
 cancel=true;expect(scanner::InspectEmbeddedExecutors(sample,cancel).findings.empty(),"cancellation respected");cancel=false;
 std::vector<std::filesystem::path> paths{source};scanner::ScanSummary disk;
 scanner::ScanMods("javaw.exe",disk,cancel,nullptr,nullptr,&paths);
 size_t diskFound=0;for(const auto& d:disk.detections)if(d.message=="Vora executor components inside executable (review)"&&d.fileHash.size()==64)++diskFound;
 expect(diskFound==1,"PE wrapper reaches production archive scanner");
 // Execute only our small benign waiting fixture. Supplied classes are inert appended data.
 const auto carrier=std::filesystem::absolute(argv[0]).parent_path()/"PayloadBenignCarrierFixture.exe";
 const auto fixture=std::filesystem::temp_directory_path()/("RootEmbeddedExecutor-"+std::to_string(GetCurrentProcessId())+"-"+std::to_string(GetTickCount64())+".exe");
 struct Cleanup{std::filesystem::path path;~Cleanup(){std::error_code ec;std::filesystem::remove(path,ec);}}cleanup{fixture};
 {std::ofstream out(fixture,std::ios::binary);const auto bytes=Read(carrier)+bundle;out.write(bytes.data(),bytes.size());expect(bool(out),"owned benign carrier written");}
 PROCESS_INFORMATION pi{};STARTUPINFOW si{};si.cb=sizeof(si);auto command=L"\""+fixture.wstring()+L"\"";
 expect(CreateProcessW(fixture.c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_SUSPENDED|CREATE_NO_WINDOW,nullptr,nullptr,&si,&pi)!=FALSE,"owned benign carrier created");
 struct Child{PROCESS_INFORMATION pi;~Child(){TerminateProcess(pi.hProcess,0);WaitForSingleObject(pi.hProcess,5000);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);}}child{pi};
 owned_java::KillOnCloseJob job;expect(job.Attach(pi.hProcess),"owned carrier job");expect(ResumeThread(pi.hThread)!=DWORD(-1),"owned carrier resumed");
 scanner::ScanSummary live;live.pid=4242;const auto review=scanner::ReviewPayloadHostFile(pi.hProcess,live,cancel);
 size_t liveFound=0;for(const auto& d:live.detections)if(d.message=="Running executable contains Vora executor components (review)"&&d.fileHash.size()==64&&d.evidence.find("does not prove")!=std::string::npos)++liveFound;
 expect(review.available&&review.stable&&liveFound==1,"production live-file collector detects renamed benign carrier content with accurate scope");
 std::cout<<"PASS "<<checks<<" embedded executor sample, PE section/overlay, independent components, renamed resources, ordinary/text-only/duplicate/truncation negatives and owned live collector checks; supplied code never executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
