#include "scanner/ClrPayloadChunks.hpp"
#include "scanner/PePngResources.hpp"
#include "embedded_payload_fixtures.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
int main(int argc,char** argv){try{
    using namespace scanner;unsigned checks=0;auto expect=[&](bool ok,const char* label){++checks;if(!ok)throw std::runtime_error(label);};
    const auto build=std::filesystem::absolute(argv[0]).parent_path();
    auto read=[&](const char* name){std::ifstream file(build/name,std::ios::binary);if(!file)throw std::runtime_error("compiled C# fixture unavailable");return std::string((std::istreambuf_iterator<char>(file)),{});};
    auto payload=read("ClrPayloadCarrier.exe"),benign=read("ClrBenignCarrier.exe"),dynamic=read("ClrDynamicCarrier.exe");
    std::atomic<bool> cancel=false;auto result=InspectClrPayloadChunks(payload,cancel);
    std::cout<<"compiled C# candidate: managed="<<result.managed<<" complete="<<result.complete<<" arrays="<<result.arrays<<" findings="<<result.findings.size()<<" reason="<<result.reason<<'\n';
    expect(result.managed&&result.complete,"real compiler metadata and whole initializer recognized");
    expect(InspectPePngResources(payload,cancel).findings.empty(),"previous native-resource path misses these real compiled arrays");
    auto narrow=InspectClrPayloadChunks(read("ClrPayload32Carrier.exe"),cancel);expect(narrow.managed&&narrow.complete&&narrow.findings.size()==2,"real x86 compiler file also reconstructed");
    auto large=InspectClrPayloadChunks(read("ClrLargeCarrier.exe"),cancel);expect(large.managed&&large.complete&&large.findings.size()==1,"encoded text above 2 MiB still reconstructs a bounded native file");
    expect(large.findings[0].payload.extent==1700352&&large.findings[0].parts>32,"realistic native extent and declared pieces retained");
    expect(result.arrays==2&&result.findings.size()==2,"both declared split native and split PNG arrays recovered");
    expect(result.findings[0].parts>1&&result.findings[0].payload.route.find("Base64 native file")!=std::string::npos,"native pieces retain declared array relationship");
    expect(result.findings[1].parts>1&&result.findings[1].payload.route.find("reassembled chunks")!=std::string::npos,"nested PNG chunks validated");
    expect(result.findings[0].method==result.findings[1].method&&result.findings[0].field!=result.findings[1].field,"method and distinct field identities retained");
    const auto concatenated=InspectClrPayloadChunks(read("ClrConcatCarrier.exe"),cancel);
    expect(concatenated.managed&&concatenated.complete&&concatenated.arrays==2&&concatenated.findings.size()==2,"compiled typed string concatenations reconstructed");
    for(const auto& finding:concatenated.findings)expect(finding.payload.route.find("typed literal String.Concat")!=std::string::npos,"literal concat route retained");
    {auto wrong=read("ClrConcatCarrier.exe");const auto at=wrong.find(std::string("\0Concat\0",8));expect(at!=std::string::npos,"compiled concat method reference found");wrong.replace(at+1,6,"Ignore");
     const auto rejected=InspectClrPayloadChunks(wrong,cancel);expect(rejected.managed&&!rejected.complete&&rejected.findings.empty(),"unrecognized same-signature call is not folded");}
    const auto concatBenign=InspectClrPayloadChunks(read("ClrConcatBenignCarrier.exe"),cancel);
    expect(concatBenign.managed&&concatBenign.complete&&concatBenign.findings.empty(),"ordinary compiled concatenations and image remain clean");
    const auto clean=InspectClrPayloadChunks(benign,cancel);expect(clean.managed&&clean.complete&&clean.findings.empty(),"ordinary strings and benign encoded PNG clean");
    const auto unsupported=InspectClrPayloadChunks(dynamic,cancel);expect(unsupported.managed&&!unsupported.complete&&unsupported.findings.empty(),"dynamic expressions visibly unsupported");
    cancel=true;const auto stopped=InspectClrPayloadChunks(payload,cancel);cancel=false;expect(stopped.managed&&!stopped.complete&&stopped.findings.empty(),"cancelled CLR review incomplete");
    expect(!InspectClrPayloadChunks(payload_fixture::Native(),cancel).managed,"native non-CLR file excluded");
    for(size_t length:{size_t(0),size_t(63),size_t(512),payload.size()/2})expect(InspectClrPayloadChunks(std::string_view(payload).substr(0,length),cancel).findings.empty(),"truncated file never produces payload evidence");
    auto corrupted=payload;auto signature=corrupted.find("BSJB");expect(signature!=std::string::npos,"real metadata root found");corrupted[signature]='X';auto bad=InspectClrPayloadChunks(corrupted,cancel);expect(bad.managed&&!bad.complete&&bad.findings.empty(),"invalid metadata root rejected");
    // Corrupt an ldstr token without touching the string heap. No arbitrary byte
    // concatenation may replace a broken metadata relationship.
    clr_payload::Pe pe(payload);const auto cli=pe.Offset(pe.Directory(14).first,72);const auto metadata=pe.Offset(pe.file.U(cli+8,4),pe.file.U(cli+12,4));
    bool changed=false;for(size_t at=512;at+5<metadata;++at)if(static_cast<unsigned char>(payload[at])==0x72&&static_cast<unsigned char>(payload[at+4])==0x70){corrupted=payload;corrupted[at+4]=0x71;changed=true;break;}
    expect(changed,"owned initializer ldstr instruction located");bad=InspectClrPayloadChunks(corrupted,cancel);expect(!bad.complete&&bad.findings.empty(),"broken token invalidates whole initializer including pending arrays");
    // These patterns are actual decoded initializer sequences in the owned
    // compiler output, not byte signatures used by the detector.
    auto mutate=[&](const std::string& pattern,size_t delta,char value,const char* label){
        auto at=payload.find(pattern,512);expect(at!=std::string::npos,"owned IL mutation site located");auto altered=payload;altered[at+delta]=value;
        auto r=InspectClrPayloadChunks(altered,cancel);expect(!r.complete&&r.findings.empty(),label);
    };
    mutate(std::string("\x06\x17\x72",3),1,0x16,"duplicate array slot rejects reconstruction");
    mutate(std::string("\x06\x16\x72",3),0,0x07,"wrong local array identity rejected");
    mutate(std::string("\x1f\x0d\x8d",3),1,0x7f,"missing declared array slots reject reconstruction");
    mutate(std::string("\x07\x80\x02\0\0\x04\x2a",7),6,0x00,"missing final return drops already decoded arrays");
    // Two valid UTF-16 user strings do not establish an array by themselves.
    auto rootOnly=payload;for(size_t at=512;at+5<metadata;++at)if(static_cast<unsigned char>(rootOnly[at])==0x8d)rootOnly[at]=0x00;
    expect(InspectClrPayloadChunks(rootOnly,cancel).findings.empty(),"unrelated heap fragments never concatenated");
    std::cout<<"PASS "<<checks<<" compiled C# chunk relationship checks; no assembly or payload loaded\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
