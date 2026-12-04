#include "scanner/ArchivePayloadEvidence.hpp"
#include "scanner/ArchiveResourceReferences.hpp"
#include "scanner/ModScanner.hpp"
#include "embedded_payload_fixtures.hpp"
#include "miniz.h"
#include <Windows.h>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <cstring>
int main(){try{
    using namespace scanner;unsigned count=0;auto expect=[&](bool ok,const char* name){++count;if(!ok)throw std::runtime_error(name);};
    std::string native(128,0);native[0]='M';native[1]='Z';uint32_t offset=64;memcpy(native.data()+0x3c,&offset,4);memcpy(native.data()+64,"PE\0\0",4);
    expect(HasBoundedPeSignature(native),"bounded PE signature");
    for(uint32_t invalid:{0u,63u,127u,0x7fffffffu,0xfffffffcu,0xffffffffu}){auto bytes=native;memcpy(bytes.data()+0x3c,&invalid,4);expect(!HasBoundedPeSignature(bytes),"malformed/overflowing offset rejected");}
    expect(!HasBoundedPeSignature("MZ"),"short native prefix is not PE proof");
    expect(ClassifyArchivePrefix(std::string("\xca\xfe\xba\xbe",4))==ArchivePrefixKind::JavaClass,"class magic");
    expect(ClassifyArchivePrefix(std::string("PK\x03\x04",4))==ArchivePrefixKind::Zip,"zip magic");
    expect(ClassifyArchivePrefix(std::string("\x89PNG",4))==ArchivePrefixKind::None,"ordinary image prefix");
    expect(ArchiveResourceReferenceCandidates("/assets/icon.png","fixture/Loader")==std::vector<std::string>{"assets/icon.png"},"absolute resource reference");
    expect(ArchiveResourceReferenceCandidates("icon.png","fixture/Loader")==std::vector<std::string>({"icon.png","fixture/icon.png"}),"root and package-relative candidates");
    expect(ArchiveResourceReferenceCandidates(std::string("bad\0name",8),"fixture/Loader").empty(),"embedded NUL reference excluded");
    expect(ArchiveResourceReferenceCandidates(std::string(4097,'a'),"fixture/Loader").empty(),"resource reference size bound");
    const auto root=std::filesystem::temp_directory_path()/(L"RootResourceFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
    expect(std::filesystem::create_directory(root),"fresh owned fixture directory");const auto jar=root/L"resources.jar";
    struct Clean{std::filesystem::path file,root,late;~Clean(){std::error_code e;std::filesystem::remove(file,e);if(!late.empty())std::filesystem::remove(late,e);std::filesystem::remove(root,e);}}cleanup{jar,root};
    auto payload=payload_fixture::Native()+"driplite_fixture_marker";auto capability=payload_fixture::Native()+"JNI_GetCreatedJavaVMs Agent_OnAttach keyauth";
    mz_zip_archive nested{};expect(mz_zip_writer_init_heap(&nested,0,1024)!=0,"owned nested zip");
    expect(mz_zip_writer_add_mem(&nested,"assets/normal.png",payload.data(),payload.size(),MZ_BEST_COMPRESSION)!=0,"nested hidden native candidate");
    void* nestedBytes{};size_t nestedSize{};expect(mz_zip_writer_finalize_heap_archive(&nested,&nestedBytes,&nestedSize)!=0,"nested zip finalized");mz_zip_writer_end(&nested);
    struct Free{void* p;~Free(){mz_free(p);}}freeNested{nestedBytes};
    mz_zip_archive zip{};expect(mz_zip_writer_init_file(&zip,jar.string().c_str(),0)!=0,"owned outer zip");
    auto add=[&](const char* name,const std::string& bytes){expect(mz_zip_writer_add_mem(&zip,name,bytes.data(),bytes.size(),MZ_BEST_COMPRESSION)!=0,"zip resource added");};
    add("assets/holiday.png",payload);add("natives/LWJGL.DLL",payload);add("natives/ordinary.dll",capability);
    auto malformed=native;offset=0xfffffffc;memcpy(malformed.data()+0x3c,&offset,4);add("assets/bad.png",malformed);
    add("assets/picture.png",std::string("\x89PNG",4)+"driplite docs are not a PE");
    add("assets/library.jpg",std::string(static_cast<char*>(nestedBytes),nestedSize));
    // Minimal valid class structure, never loaded or executed. Its archive
    // entry name is deliberately unrelated and shorter than '.class'.
    std::string klass;auto u2=[&](unsigned n){klass+=char(n>>8);klass+=char(n);};
    klass.append("\xca\xfe\xba\xbe",4);u2(0);u2(52);u2(5);
    auto utf=[&](const std::string& text){klass+=char(1);u2(unsigned(text.size()));klass+=text;};
    utf("com/arctic/yourmod/Fixture");klass+=char(7);u2(1);utf("java/lang/Object");klass+=char(7);u2(3);
    u2(0x21);u2(2);u2(4);u2(0);u2(0);u2(0);u2(0);add("q",klass);
    expect(mz_zip_writer_finalize_archive(&zip)!=0,"outer finalized");mz_zip_writer_end(&zip);
    ScanSummary result;std::atomic<bool> cancel=false;std::vector<std::filesystem::path> paths{jar};ScanMods("javaw.exe",result,cancel,nullptr,nullptr,&paths);
    bool hidden=false,renamed=false,inner=false,capabilityFalse=false,classRecovered=false;
    for(const auto& d:result.detections){hidden|=d.message.find("assets/holiday.png")!=d.message.npos;renamed|=d.message.find("natives/LWJGL.DLL")!=d.message.npos;inner|=d.message.find("assets/normal.png")!=d.message.npos;
        capabilityFalse|=d.message.find("natives/ordinary.dll")!=d.message.npos;
        classRecovered|=d.message=="Detected mod ghost client: Arctic";
        if(d.message.starts_with("Embedded native client indicator"))expect(d.severity==Severity::Suspicious,"static native marker is review evidence");}
    for(const auto& note:result.notes){
        renamed|=note.find("natives/LWJGL.DLL")!=note.npos&&note.find("static naming/capability")!=note.npos;
        classRecovered|=note.find("Detected mod ghost client: Arctic")!=note.npos&&note.find("com/arctic/yourmod/Fixture")!=note.npos;
    }
    for(const auto& d:result.detections)expect(!d.message.starts_with("Embedded native client indicator")&&!d.message.starts_with("Detected mod ghost"),"native marker/name alone not a cheat finding");
    expect(hidden,"validated native bytes under PNG extension routed to review");expect(renamed,"ordinary native resource inspected without a marker verdict");expect(inner,"zip under image extension inspected recursively");expect(!capabilityFalse,"JNI/agent-only library stays contextual");
    expect(classRecovered,"class internal name recovered despite unrelated one-character resource name");
    // The referenced resources and their referencing class are deliberately
    // after more ordinary entries than the unreferenced sampling allowance.
    cleanup.late=root/L"late.jar";
    mz_zip_archive late{};expect(mz_zip_writer_init_file(&late,cleanup.late.string().c_str(),0)!=0,"late-resource archive created");
    auto lateAdd=[&](const std::string& name,const std::string& data){if(!mz_zip_writer_add_mem(&late,name.c_str(),data.data(),data.size(),MZ_BEST_COMPRESSION))throw std::runtime_error("late fixture write failed");};
    for(unsigned i=0;i<180;++i)lateAdd("assets/padding"+std::to_string(i)+".png",std::string("\x89PNG",4)+"ordinary image fixture");
    const auto longName="assets/"+std::string(550,'x')+".png";
    const auto truncatedLookalike="assets/"+std::string(500,'x')+".dlltail.txt";
    lateAdd("assets/late.png",payload);lateAdd("fixture/icon.jpg",payload);lateAdd(longName,payload);
    lateAdd("assets/lookup.png",payload);lateAdd(truncatedLookalike,"driplite documentation, not native bytes");
    const std::vector<std::string> literals{"/assets/late.png","icon.jpg","/"+longName,"/assets/LOOKUP.png","/"+truncatedLookalike};
    klass.clear();klass.append("\xca\xfe\xba\xbe",4);u2(0);u2(52);u2(unsigned(5+2*literals.size()));
    utf("fixture/ResourceLoader");klass+=char(7);u2(1);utf("java/lang/Object");klass+=char(7);u2(3);
    unsigned literalIndex=5;
    for(const auto& literal:literals){utf(literal);klass+=char(8);u2(literalIndex);literalIndex+=2;}
    u2(0x21);u2(2);u2(4);u2(0);u2(0);u2(0);u2(0);lateAdd("fixture/ResourceLoader.class",klass);
    expect(mz_zip_writer_finalize_archive(&late)!=0,"late-resource archive finalized");mz_zip_writer_end(&late);
    paths={cleanup.late};ScanSummary prioritized;ScanMods("javaw.exe",prioritized,cancel,nullptr,nullptr,&paths);
    bool lateRoot=false,lateRelative=false,lateLong=false,wrongCase=false,truncatedFalse=false,prioritizedCoverage=false;
    for(const auto& finding:prioritized.detections){
        lateRoot|=finding.message.find("assets/late.png")!=finding.message.npos;
        lateRelative|=finding.message.find("fixture/icon.jpg")!=finding.message.npos;
        lateLong|=finding.message.find(longName)!=finding.message.npos;
        wrongCase|=finding.message.find("assets/lookup.png")!=finding.message.npos;
        truncatedFalse|=finding.message.find(truncatedLookalike)!=finding.message.npos;
    }
    for(const auto& note:prioritized.notes)if(note.starts_with("Archive resource-prefix review:"))
        prioritizedCoverage=note.find("prioritized by class string references")!=note.npos&&note.find("coverage incomplete")!=note.npos;
    expect(lateRoot,"late root-relative candidate inspected beyond ordinary sample window");
    expect(lateRelative,"late package-relative candidate inspected");
    expect(lateLong,"complete long resource name preserved");
    expect(!wrongCase,"case-sensitive resource reference cannot select a different entry");
    expect(!truncatedFalse,"truncated native-extension lookalike cannot misclassify documentation");
    expect(prioritizedCoverage,"priority work and ordinary sample exhaustion remain visible");
    std::cout<<"PASS "<<count<<" malformed PE offsets, renamed native resources, hidden nested archive and benign capability checks; no resources executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
