#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/JvmCodeCapabilities.hpp"
#include "scanner/ModScanner.hpp"
#include "mod_fixtures.hpp"
#include <iostream>
#include <stdexcept>
#include <functional>
namespace {
void U2(std::string& out,unsigned value){out+=char(value>>8);out+=char(value);}
void U4(std::string& out,unsigned value){out+=char(value>>24);out+=char(value>>16);out+=char(value>>8);out+=char(value);}
std::string Fixture(const std::string& mode){
    std::vector<std::string> pool;
    auto add=[&](std::string item){pool.push_back(std::move(item));return unsigned(pool.size());};
    auto utf=[&](const std::string& text){std::string item(1,char(1));U2(item,unsigned(text.size()));item+=text;return add(item);};
    auto cls=[&](const std::string& name){auto text=utf(name);std::string item(1,char(7));U2(item,text);return add(item);};
    auto method=[&](const scanner::JvmMethodReference& call,bool interface=false){auto owner=cls(call.owner);auto name=utf(call.name),signature=utf(call.descriptor);
        std::string nt(1,char(12));U2(nt,name);U2(nt,signature);const auto pair=add(nt);std::string ref(1,char(interface?11:10));U2(ref,owner);U2(ref,pair);return add(ref);};
    const auto own=cls(mode=="attach-framework"?"org/objectweb/asm/FixtureAttach":"fixture/BytecodeReview"),super=cls("java/lang/Object"),name=utf("inspect"),descriptor=utf("()V"),codeName=utf("Code");
    const auto acquire=method({"java/net/URL","openStream","()Ljava/io/InputStream;"});
    const auto define=method({"java/lang/invoke/MethodHandles$Lookup","defineHiddenClass","([BZ[Ljava/lang/invoke/MethodHandles$Lookup$ClassOption;)Ljava/lang/invoke/MethodHandles$Lookup;"});
    const auto decode=method({"java/util/Base64$Decoder","decode","([B)[B"});
    const auto native=method({"java/lang/System","load","(Ljava/lang/String;)V"});
    const auto transform=method({"java/lang/instrument/Instrumentation","redefineClasses","([Ljava/lang/instrument/ClassDefinition;)V"},true);
    const auto attach=method({"com/sun/tools/attach/VirtualMachine","attach","(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;"});
    const auto agent=method({"com/sun/tools/attach/VirtualMachine","loadAgent","(Ljava/lang/String;)V"});
    const auto agentPath=method({"com/sun/tools/attach/VirtualMachine","loadAgentPath","(Ljava/lang/String;)V"});
    const auto codeSource=method({"java/security/ProtectionDomain","getCodeSource","()Ljava/security/CodeSource;"});
    const auto deletion=method({"java/io/File","delete","()Z"});
    utf("latest.log"); // Unused text alone cannot establish deletion or cleanup.
    std::string code;
    auto invoke=[&](unsigned op,unsigned cp){code+=char(op);U2(code,cp);if(op==0xb9){code+=char(2);code+=char(0);}};
    auto hidden=[&]{code.append("\x01\x01\x03\x01",4);invoke(0xb6,define);code+=char(0x57);};
    if(mode=="unused")code+=char(0xb1);
    else if(mode=="operand"){code+=char(0x11);code+=char(0xb6);code+=char(define);code+=char(0x57);code+=char(0xb1);}
    else if(mode=="malformed")code.append("\xb6\x00",2);
    else if(mode=="legacy")code.append("\xa9\x00",2);
    else if(mode=="native"){code+=char(1);invoke(0xb8,native);hidden();code+=char(0xb1);}
    else if(mode=="transform"){code.append("\x01\x01",2);invoke(0xb6,decode);code+=char(0x57);code.append("\x01\x01",2);invoke(0xb9,transform);code+=char(0xb1);}
    else if(mode.starts_with("attach")){
        if(mode=="attach-unreachable")code+=char(0xb1);
        code+=char(1);invoke(mode=="attach-bad-kind"?0xb6:0xb8,attach);
        if(mode=="attach-only")code+=char(0x57);
        else{code+=char(1);invoke(0xb6,mode=="attach-path"?agentPath:agent);}
        code+=char(0xb1);
    }
    else if(mode=="agent-only"){code.append("\x01\x01",2);invoke(0xb6,agent);code+=char(0xb1);}
    else if(mode=="source-delete"){code+=char(1);invoke(0xb6,codeSource);code+=char(0x57);code+=char(1);invoke(0xb6,deletion);code+=char(0x57);code+=char(0xb1);}
    else if(mode=="delete-only"){code+=char(1);invoke(0xb6,deletion);code+=char(0x57);code+=char(0xb1);}
    else {
        if(mode=="unreachable"||mode=="handler"||mode=="dead-handler")code+=char(0xb1);
        if(mode=="dead-handler")code+=char(0);
        code+=char(1);invoke(0xb6,acquire);code+=char(0x57);hidden();code+=char(0xb1);
        if(mode=="dead-tail")code+=char(0);
        if(mode=="dead-legacy")code.append("\xa9\x00",2);
    }
    std::string attribute;U2(attribute,4);U2(attribute,0);U4(attribute,unsigned(code.size()));attribute+=code;
    U2(attribute,(mode=="handler"||mode=="dead-handler")?1:0);
    if(mode=="handler"){U2(attribute,0);U2(attribute,1);U2(attribute,1);U2(attribute,0);}
    if(mode=="dead-handler"){U2(attribute,1);U2(attribute,2);U2(attribute,2);U2(attribute,0);}U2(attribute,0);
    std::string bytes("\xca\xfe\xba\xbe",4);U2(bytes,0);U2(bytes,52);U2(bytes,unsigned(pool.size()+1));for(const auto& item:pool)bytes+=item;
    U2(bytes,0x21);U2(bytes,own);U2(bytes,super);U2(bytes,0);U2(bytes,0);U2(bytes,1);
    U2(bytes,0x09);U2(bytes,name);U2(bytes,descriptor);U2(bytes,1);U2(bytes,codeName);U4(bytes,unsigned(attribute.size()));bytes+=attribute;U2(bytes,0);return bytes;
}
}
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct StopProtection{~StopProtection(){protection::Shutdown();}} stopProtection;
 if(scanner::UserSignatures.size()!=1005)return 11;
#endif

    using namespace scanner;unsigned count=0;auto expect=[&](bool ok,const char* label){++count;if(!ok)throw std::runtime_error(label);};
    expect(JvmInvocationRoles({"example/Lookup","defineHiddenClass","([B)Ljava/lang/Class;"})==JvmNoRole,"name-only lookalike is not a typed API");
    expect(JvmInvocationRoles({"java/lang/System","load","()V"})==JvmNoRole,"descriptor must match the API");
    const JvmMethodReference attachCall{"com/sun/tools/attach/VirtualMachine","attach","(Ljava/lang/String;)Lcom/sun/tools/attach/VirtualMachine;"};
    expect(JvmKnownApiInvocationKind(attachCall,0xb8,10),"attach is a static class invocation");
    expect(!JvmKnownApiInvocationKind(attachCall,0xb6,10)&&!JvmKnownApiInvocationKind(attachCall,0xb8,11),"wrong invocation kind cannot attest the API");
    expect(JvmInvocationRoles({"example/VirtualMachine","attach",attachCall.descriptor})==JvmNoRole,"owner lookalike excluded");
    for(const auto* method:{"loadAgent","loadAgentLibrary","loadAgentPath"})for(const auto* signature:{"(Ljava/lang/String;)V","(Ljava/lang/String;Ljava/lang/String;)V"})
        expect(JvmInvocationRoles({"com/sun/tools/attach/VirtualMachine",method,signature})==JvmAgentLoad,"documented agent-load overload");
    mod_fixture::Owned fixture;fixture.Create();
    for(const auto& mode:{"unused","operand","unreachable","malformed","legacy","acquire","native","transform","handler","dead-tail","dead-legacy",
            "attach","attach-path","attach-framework","attach-only","attach-unreachable","attach-bad-kind","agent-only","source-delete","delete-only","dead-handler"}){
        const auto klass=Fixture(mode);const auto jar=mod_fixture::Zip({{"fixture/BytecodeReview.class",klass}});const auto filename=std::string(mode)+"-code.jar";fixture.Write(filename.c_str(),jar);
        const auto path=fixture.root/L"mods"/filename;std::vector<std::filesystem::path> archives{path};ScanSummary result;std::atomic<bool> cancel=false;
        ScanMods("javaw.exe",result,cancel,nullptr,nullptr,&archives);
        std::vector<Detection> codeFindings;for(const auto& d:result.detections)if(d.message.find(" in one method (review)")!=std::string::npos)codeFindings.push_back(d);
        std::vector<std::string> loaderContext;
        for(const auto& note:result.notes)if(note.find("Bytecode acquisition/decoding and class definition in one method (review)")!=std::string::npos)loaderContext.push_back(note);
        for(const auto& d:result.detections)expect(d.message!="Bytecode acquisition/decoding and class definition in one method (review)","generic loader capability retained only as context");
        const bool positive=std::string(mode)=="acquire"||std::string(mode)=="native"||std::string(mode)=="transform"||std::string(mode)=="handler"||std::string(mode)=="dead-tail"||std::string(mode)=="dead-legacy"||
            std::string(mode)=="attach"||std::string(mode)=="attach-path"||std::string(mode)=="attach-framework"||std::string(mode)=="source-delete";
        bool falseLegacy=false;for(const auto& finding:result.detections)falseLegacy|=finding.message=="Detected Java Bytecode Mapper / Class Injection Routine"||
            finding.message=="Detected Dynamic JVM Attach Routine in Mod"||finding.message=="Detected Anti-Forensics Log Tampering in Mod";
        expect(!falseLegacy,"constant-pool text cannot attest mapping, successful attach or log deletion");
        if(!loaderContext.empty()){
            expect(positive&&loaderContext.size()==1&&codeFindings.empty(),"generic loader recovered without a finding");
            expect(loaderContext[0].find("method inspect")!=std::string::npos,"loader method provenance retained");
        }else if(positive){expect(codeFindings.size()==1,"typed reachable invocation combination recovered");expect(codeFindings[0].severity==Severity::Suspicious,"static method evidence remains review");
            expect(codeFindings[0].evidence.find("method inspect")!=std::string::npos,"method provenance retained");}
        else expect(codeFindings.empty(),"unused/operand/unreachable/malformed references do not become call findings");
        bool coverage=false;for(const auto& note:result.notes)coverage|=note.starts_with("Instruction-based archive review:");expect(coverage,"code inspection coverage recorded");
    }
    
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS "<<count<<" typed JVM API, real Code-attribute, archive routing, unused-reference and reachability checks; fixtures not executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
