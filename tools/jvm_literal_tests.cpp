#include "scanner/JvmLiteralStrings.hpp"
#include "scanner/EmbeddedPayload.hpp"
#include "embedded_payload_fixtures.hpp"
#include "jvm_literal_fixture.hpp"
#include "scanner/ModScanner.hpp"
#include <Windows.h>
#include <fstream>
#include <iostream>
#include <stdexcept>
int main(int argc,char** argv){try{
    if(argc==3&&std::string_view(argv[1])=="--export-fixture"){
        const auto encoded=payload_fixture::Base64(payload_fixture::Native());
        const auto folder=std::filesystem::path(argv[2])/"fixture";std::filesystem::create_directories(folder);
        const auto bytes=literal_fixture::Builder(encoded.substr(0,511),encoded.substr(511));
        std::ofstream out(folder/"HiddenBuilderPayload.class",std::ios::binary);out.write(bytes.data(),bytes.size());if(!out)throw std::runtime_error("owned verifier fixture write failed");
        std::cout<<"PASS exported owned class fixture; native data not executed\n";return 0;
    }
    if(argc!=1)throw std::runtime_error("unsupported test arguments");
    using namespace scanner;unsigned checks=0;auto expect=[&](bool ok,const char* label){++checks;if(!ok)throw std::runtime_error(label);};
    std::map<uint32_t,std::string_view> classes{{1,"java/lang/StringBuilder"}},strings{{3,"ABC"},{5,"DEF"}};
    std::map<uint32_t,JvmMethodReference> methods{
        {2,{"java/lang/StringBuilder","<init>","()V"}},
        {4,{"java/lang/StringBuilder","append","(Ljava/lang/String;)Ljava/lang/StringBuilder;"}},
        {6,{"java/lang/StringBuilder","toString","()Ljava/lang/String;"}}};
    std::vector<unsigned char> body{0xbb,0,1,0x59,0xb7,0,2,0x12,3,0xb6,0,4,0x12,5,0xb6,0,4,0xb6,0,6,0xb0};
    auto extract=[&](const std::vector<unsigned char>& code,size_t budget=4096){return AssembleJvmLiteralStrings(code,DecodeJvmCode(code),classes,strings,methods,budget);};
    auto result=extract(body);expect(result.strings.size()==1&&result.strings[0].text=="ABCDEF"&&result.strings[0].parts==2,"exact literal chain reconstructed");
    expect(result.workBytes==6,"construction byte cost recorded");
    {auto code=body;code.insert(code.begin(),0xb1);expect(extract(code).strings.empty(),"unreachable builder not reconstructed");}
    {std::vector<unsigned char> code{0x11,0xbb,0x59,0x57,0xb1};expect(extract(code).strings.empty(),"new opcode inside operands ignored");}
    {auto code=body;code.insert(code.begin(),{0x03,0x99,0,10});expect(extract(code).strings.empty(),"branch entering mid-chain rejected");}
    {auto changed=methods[4];methods[4].descriptor="(Ljava/lang/CharSequence;)Ljava/lang/StringBuilder;";expect(extract(body).strings.empty(),"unsupported append overload not guessed");methods[4]=changed;}
    {auto changed=methods[4];methods[4].owner="fixture/FakeBuilder";expect(extract(body).strings.empty(),"unrelated append method excluded");methods[4]=changed;}
    {auto changed=classes[1];classes[1]="fixture/FakeBuilder";expect(extract(body).strings.empty(),"unrelated class excluded");classes[1]=changed;}
    {auto r=extract(body,5);expect(r.strings.empty()&&r.limited!=0&&r.workBytes<=5,"aggregate construction work bounded");}
    {auto code=body;code.resize(16);expect(extract(code).strings.empty(),"truncated chain never completed");}
    std::atomic<bool> cancel=false;
    expect(DecodePayloadBase64("TQ==",cancel,1).valid&&DecodePayloadBase64("TQ==",cancel,1).bytes=="M","exact one-byte padded decode budget");
    expect(!DecodePayloadBase64("TR==",cancel).valid,"noncanonical padding bits rejected");
    expect(!DecodePayloadBase64("TQ==AAAA",cancel).valid,"embedded padding rejected");
    expect(DecodePayloadBase64(" T W\r\nE=\t",cancel).bytes=="Ma","ASCII whitespace accepted");
    cancel=true;expect(DecodePayloadBase64("TQ==",cancel).limited,"decode cancellation visible");cancel=false;
    const auto native=payload_fixture::Native(),encoded=payload_fixture::Base64(native);auto left=encoded.substr(0,511),right=encoded.substr(511);strings[3]=left;strings[5]=right;
    expect(!DecodePayloadBase64(left,cancel).valid&&!DecodePayloadBase64(right,cancel).valid,"separate pieces cannot be treated as a payload");
    result=extract(body);expect(result.strings.size()==1,"encoded pieces have typed construction relation");
    const auto decoded=DecodePayloadBase64(result.strings[0].text,cancel);expect(decoded.valid&&ValidateEmbeddedPe(decoded.bytes).extent==native.size(),"marker-free native layout recovered after verified construction");
    const auto root=std::filesystem::temp_directory_path()/(L"RootLiteralFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
    expect(std::filesystem::create_directory(root),"owned class fixture directory");const auto jar=root/L"literals.jar";
    struct Clean{std::filesystem::path file,root;~Clean(){std::error_code e;std::filesystem::remove(file,e);std::filesystem::remove(root,e);}}clean{jar,root};
    auto klass=literal_fixture::Builder(left,right),normal=literal_fixture::Builder("normal ","text","fixture/NormalBuilder");
    auto unrelated=literal_fixture::Literals({left,right},"fixture/UnrelatedPieces"),repeated=literal_fixture::Literals({encoded},"fixture/RepeatedLiteral",30000);
    mz_zip_archive zip{};expect(mz_zip_writer_init_file(&zip,jar.string().c_str(),0)!=0,"owned class archive initialized");
    expect(mz_zip_writer_add_mem(&zip,"fixture/HiddenBuilderPayload.class",klass.data(),klass.size(),MZ_BEST_COMPRESSION)!=0,"split class saved");
    expect(mz_zip_writer_add_mem(&zip,"fixture/NormalBuilder.class",normal.data(),normal.size(),MZ_BEST_COMPRESSION)!=0,"normal class saved");
    expect(mz_zip_writer_add_mem(&zip,"fixture/UnrelatedPieces.class",unrelated.data(),unrelated.size(),MZ_BEST_COMPRESSION)!=0,"unrelated pieces class saved");
    expect(mz_zip_writer_add_mem(&zip,"fixture/RepeatedLiteral.class",repeated.data(),repeated.size(),MZ_BEST_COMPRESSION)!=0,"repeated constant reference class saved");
    expect(mz_zip_writer_finalize_archive(&zip)!=0,"class archive finalized");mz_zip_writer_end(&zip);
    ScanSummary summary;std::vector<std::filesystem::path> paths{jar};ScanMods("javaw.exe",summary,cancel,nullptr,nullptr,&paths);
    bool reconstructed=false,normalFlagged=false,unrelatedFlagged=false;unsigned repeatedHits=0;
    for(const auto& finding:summary.detections){reconstructed|=finding.message.find("HiddenBuilderPayload.class")!=finding.message.npos;normalFlagged|=finding.message.find("NormalBuilder.class")!=finding.message.npos;
        unrelatedFlagged|=finding.message.find("UnrelatedPieces.class")!=finding.message.npos;repeatedHits+=finding.message.find("RepeatedLiteral.class")!=finding.message.npos;}
    expect(reconstructed,"scanner must recover native content constructed in a helper class without a loading API");expect(!normalFlagged,"normal builder class stays clean");
    expect(!unrelatedFlagged,"unrelated pool pieces must never be concatenated");expect(repeatedHits==1,"30001 references to one literal reviewed once without string amplification");
    std::cout<<"PASS "<<checks<<" literal construction and Base64 checks; no class/native code executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
