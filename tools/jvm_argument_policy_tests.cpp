#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/JvmLaunchInputs.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct StopProtection{~StopProtection(){protection::Shutdown();}} stopProtection;
 if(scanner::UserSignatures.size()!=1005)return 11;
#endif

    using namespace scanner;unsigned count=0;auto expect=[&](bool ok,const char* name){++count;if(!ok)throw std::runtime_error(name);};
    auto review=[](std::vector<std::wstring> args){return ReviewJavaArgumentPolicy(args,"owned fixture");};
    expect(review({L"-Xmx2G",L"-XX:+UseG1GC"}).findings.empty(),"ordinary runtime options clean");
    expect(review({L"-Xdebug"}).findings.empty(),"Xdebug alone is not active debugging");
    expect(!review({L"-Xdebug"}).notes.empty(),"legacy debug context retained");
    for(auto flag:{L"-agentlib:jdwp",L"-agentlib:jdwp=transport=dt_socket,address=PrivateCanary",L"-Xrunjdwp:transport=dt_shmem",L"-agentpath:C:\\JDK\\JDWP.dll=PrivateCanary"}){
        auto r=review({flag});expect(r.findings.size()==1,"JDWP reference recovered");
        expect(r.findings[0].severity==Severity::Warning,"debugging is review, not a cheat verdict");
        expect(r.findings[0].evidence.find("PrivateCanary")==std::string::npos,"raw agent options redacted");
    }
    for(auto flag:{L"-agentlib:jdwpx=PrivateCanary",L"-Xrunjdwpx:transport=dt_socket",L"-Dexample=-agentlib:jdwp",L"--other=-noverify",L"-agentpath:C:\\jdwp.dll.old"})
        expect(review({flag}).findings.empty(),"exact flag/library boundary");
    expect(review({L"-noverify"}).findings.size()==1,"legacy verification selector");
    expect(review({L"-Xverify:none"}).findings.size()==1,"verification none selector");
    expect(review({L"-Xverify:none",L"-Xverify:all"}).findings.empty(),"verification last selector restored");
    expect(review({L"-Xverify:all",L"-noverify"}).findings.size()==1,"verification last selector disabled");
    expect(review({L"-XX:-BytecodeVerificationRemote"}).findings.size()==1,"diagnostic application-class verification selector");
    expect(review({L"-XX:-BytecodeVerificationLocal"}).findings.empty(),"normal local verification setting alone is benign");
    expect(review({L"-noverify",L"-XX:+BytecodeVerificationRemote"}).findings.empty(),"diagnostic application verification restoration");
    expect(review({L"-XX:-BytecodeVerificationRemote",L"-Xverify:remote"}).findings.empty(),"remote verification selector restoration");
    expect(review({L"-Xverify:all",L"-XX:-BytecodeVerificationRemote"}).findings.empty(),"HotSpot can restore remote verification when local remains enabled");
    expect(review({L"-Xverify:all",L"-XX:-BytecodeVerificationRemote",L"-XX:-BytecodeVerificationLocal"}).findings.size()==1,"both diagnostic selectors disabled");
    for(const auto* restored:{L"-Xverify",L"-verify",L"-verifyremote",L"-Xfuture"})
        expect(review({L"-noverify",restored}).findings.empty(),"recognized full/remote launcher restoration");
    expect(ReviewJavaArgumentPolicy({L"-noverify",L"-verify"},"VM option environment",false).findings.size()==1,"launcher-only aliases not applied to VM option sources");
    expect(review({L"-Dfixture=-XX:-BytecodeVerificationRemote"}).findings.empty(),"embedded property text is not a verification selector");
    expect(review({L"-cp",L"-noverify"}).findings.empty(),"classpath operand not a JVM flag");
    expect(review({L"--patch-module",L"-agentlib:jdwp"}).findings.empty(),"patch operand not an agent");
    expect(review({L"-jar",L"-noverify"}).findings.empty(),"application JAR operand excluded");
    auto normal=review({L"-XX:-DisableAttachMechanism",L"-XX:+EnableDynamicAgentLoading",L"-Djdk.attach.allowAttachSelf=true"});
    expect(normal.findings.empty()&&normal.notes.size()==1,"attach capability alone stays contextual");
    auto restored=review({L"-XX:-DisableAttachMechanism",L"-XX:+DisableAttachMechanism",L"-Djdk.attach.allowAttachSelf=true",L"-Djdk.attach.allowAttachSelf=false"});
    expect(restored.notes[0].find("attach=disabled")!=std::string::npos&&restored.notes[0].find("self-attach=disabled")!=std::string::npos,"within-source policy order");
    auto words=OrderJavaLauncherInputs({}, {L"javaw.exe",L"Main",L"-noverify",L"-agentlib:jdwp"},[](const auto&,auto&){return false;});
    expect(review(words.args).findings.empty(),"application tail excluded by launcher ordering");
    auto legacy=StartupAgents({L"-Xrunjdwp:transport=dt_socket,PrivateCanary",L"-Xrunhprof:cpu=samples",L"-Xrun"});
    expect(legacy.size()==2&&!legacy[0].file&&legacy[0].path==L"jdwp"&&legacy[1].path==L"hprof","legacy native-agent references without options");
    expect(StartupAgents({L"javaw.exe",L"-cp",L"-javaagent:classpath-name.jar"}).empty(),"agent-looking classpath operand not a startup agent");
    expect(StartupAgents({L"-jar",L"-javaagent:main-jar-name.jar"}).empty(),"main archive operand not a startup agent");
    
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS "<<count<<" Java argument policy, redaction, precedence and benign-option checks\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
