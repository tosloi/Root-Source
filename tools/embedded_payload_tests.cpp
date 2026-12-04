#include "scanner/EmbeddedPayload.hpp"
#include "scanner/ArchivePayloadEvidence.hpp"
#include "scanner/ModScanner.hpp"
#include "embedded_payload_fixtures.hpp"
#include <Windows.h>
#include <filesystem>
#include <iostream>
#include <stdexcept>
int main(){try{
    using namespace scanner;using namespace payload_fixture;size_t checks=0;
    auto expect=[&](bool ok,const char* label){++checks;if(!ok)throw std::runtime_error(label);};
    std::atomic<bool> cancel=false;auto pe=Native();
    expect(bool(ValidateEmbeddedPe(pe)),"synthetic PE sections validated");
    for(size_t size:{size_t(0),size_t(63),size_t(80),size_t(512),size_t(1023)})expect(!ValidateEmbeddedPe(pe.substr(0,size)),"truncated native structure rejected");
    for(uint32_t at:{0u,63u,0xfffffffcu,0xffffffffu}){auto b=pe;Le(b,0x3c,at);expect(!ValidateEmbeddedPe(b),"DOS offsets checked");}
    {auto b=pe;Le(b,328+20,0xffffffff);expect(!ValidateEmbeddedPe(b),"raw section integer bounds");}
    {auto b=pe;Le(b,328+36,0x40000040);expect(!ValidateEmbeddedPe(b),"non-executable section is not payload proof");}
    expect(InspectEmbeddedPayload(Png(),cancel).findings.empty(),"normal image not flagged");
    {auto encoded=Base64(pe);auto image=Png(Chunk("ruSt",encoded.substr(0,113))+Chunk("otHR",encoded.substr(113)));
        expect(InspectEmbeddedPayload(image,cancel).findings.size()==1,"mixed ancillary chunk stream reconstructs one structurally valid native file");}
    expect(InspectEmbeddedPayload(Png(Chunk("ruSt",Base64(std::string(1024,'x')))),cancel).findings.empty(),"ordinary encoded ancillary data is not a native payload");
    expect(InspectEmbeddedPayload(Png(Chunk("ruSt",std::string(200,'a'))+Chunk("otHR",std::string(200,'b'))),cancel).findings.empty(),"ordinary mixed-type chunk data stays clean");
    expect(InspectEmbeddedPayload(Png(Chunk("ruSt",pe)+Chunk("otHR","ordinary metadata")),cancel).findings.size()==1,"complete same-type payload not duplicated by mixed reconstruction");

    expect(InspectEmbeddedPayload(Png(Chunk("tEXt",std::string("Comment\0MZ PE is documented here",32))),cancel).findings.empty(),"documentation is not a native payload");
    const auto cases=Cases();
    for(const auto& [name,b]:cases){
        auto r=InspectEmbeddedPayload(b,cancel);expect(r.png&&r.complete&&!r.limited,"well-formed fixture inspected completely");
        expect(r.findings.size()==1,"exactly one structural payload found per fixture");expect(r.findings[0].extent==pe.size()&&r.findings[0].dll,"native DLL extent recovered");
        std::cout<<"STRUCTURE "<<name<<" | "<<r.findings[0].route<<'\n';
    }
    {auto b=cases[1].second;b[45]^=1;auto r=InspectEmbeddedPayload(b,cancel);expect(!r.complete&&r.findings.empty(),"CRC failure not used for candidate reassembly");}
    {auto b=Png();b.resize(b.size()-2);auto r=InspectEmbeddedPayload(b,cancel);expect(!r.complete&&r.findings.empty(),"missing IEND incomplete");}
    {auto r=InspectEmbeddedPayload(cases[4].second,cancel,64);expect(r.limited&&!r.complete,"decode limits visible");}
    {cancel=true;auto r=InspectEmbeddedPayload(cases[0].second,cancel);expect(r.limited&&r.findings.empty(),"cancellation honored");cancel=false;}
    // Authoritative old-path behavior: the actual PNG containers are
    // rejected by the prefix classifier used before the new integration.
    for(const auto& [name,b]:cases)expect(ClassifyArchivePrefix(std::string_view(b).substr(0,4))==ArchivePrefixKind::None,"pre-change prefix routing cannot see real PNG payloads");
    const auto root=std::filesystem::temp_directory_path()/(L"RootEmbeddedFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
    expect(std::filesystem::create_directory(root),"fresh fixture directory");const auto jar=root/L"wrapped.jar";
    struct Clean{std::filesystem::path file,root,padding;~Clean(){std::error_code e;std::filesystem::remove(file,e);if(!padding.empty())std::filesystem::remove(padding,e);std::filesystem::remove(root,e);}}clean{jar,root,{}};
    mz_zip_archive zip{};expect(mz_zip_writer_init_file(&zip,jar.string().c_str(),0)!=0,"test archive created");
    for(const auto& [name,b]:cases)expect(mz_zip_writer_add_mem(&zip,("assets/"+name+".png").c_str(),b.data(),b.size(),MZ_BEST_COMPRESSION)!=0,"fixture entry saved");
    auto benign=Png();expect(mz_zip_writer_add_mem(&zip,"assets/benign.png",benign.data(),benign.size(),MZ_BEST_COMPRESSION)!=0,"negative fixture saved");
    expect(mz_zip_writer_finalize_archive(&zip)!=0,"archive finalized");mz_zip_writer_end(&zip);
    std::vector<std::filesystem::path> paths{jar};ScanSummary summary;ScanMods("javaw.exe",summary,cancel,nullptr,nullptr,&paths);
    for(const auto& [name,b]:cases){bool seen=false;for(const auto& d:summary.detections)if(d.message.find("assets/"+name+".png")!=d.message.npos){seen=true;expect(d.severity==Severity::Suspicious,"container evidence stays review-only");}expect(seen,("scanner integration missing "+name).c_str());}
    for(const auto& d:summary.detections)expect(d.message.find("benign.png")==d.message.npos,"benign PNG integration is clean");
    clean.padding=root/L"ordinary.jar";mz_zip_archive padding{};
    expect(mz_zip_writer_init_file(&padding,clean.padding.string().c_str(),0)!=0,"ordinary archive created");
    for(unsigned i=0;i<128;++i)expect(mz_zip_writer_add_mem(&padding,("assets/normal"+std::to_string(i)+".png").c_str(),benign.data(),benign.size(),MZ_BEST_COMPRESSION)!=0,"ordinary PNG saved");
    expect(mz_zip_writer_finalize_archive(&padding)!=0,"ordinary archive finalized");mz_zip_writer_end(&padding);
    paths={clean.padding,jar};ScanSummary afterOrdinary;ScanMods("javaw.exe",afterOrdinary,cancel,nullptr,nullptr,&paths);
    for(const auto& [name,b]:cases){bool seen=false;for(const auto& d:afterOrdinary.detections)seen|=d.message.find("assets/"+name+".png")!=d.message.npos;expect(seen,"ordinary archive cannot consume all following archive PNG review slots");}
    std::cout<<"PASS "<<checks<<" bounded embedded payload checks; no payload executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
