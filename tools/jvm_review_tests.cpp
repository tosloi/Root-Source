#include "scanner/JvmReviewEvidence.hpp"
#include <iostream>
#include <cstdlib>
int main(){
    using namespace scanner;unsigned tests=0;
    auto check=[&](bool ok,const char* what){++tests;if(!ok){std::cerr<<"FAIL "<<what<<"\n";std::exit(1);}};
    auto agents=StartupAgents({L"javaw.exe",L"-javaagent:C:\\Program Files\\agent.jar=secret",L"-agentlib:jdwp=transport=dt_socket",L"-agentpath:C:\\native.dll=private",L"--username=-javaagent:fake",L"-javaagent:"});
    check(agents.size()==3,"parse actual flags only");check(agents[0].path==L"C:\\Program Files\\agent.jar","preserve spaced path and omit options");check(!agents[1].file&&agents[1].path==L"jdwp","library not a file");check(agents[2].file,"native file agent");
    std::array<uintptr_t,233> q{};std::fill(q.begin()+4,q.end(),0x1010);auto code=[](uintptr_t a){return a>=0x1000&&a<0x2000;};
    check(JniTableCandidate(q,code),"normal table recognized");q[42]=0x3000;check(JniTableCandidate(q,code),"one foreign entry");q[3]=1;check(!JniTableCandidate(q,code),"all four reserved slots required");q[3]=0;q[100]=0;check(!JniTableCandidate(q,code),"incomplete table rejected");q[100]=0x1010;for(int i=10;i<30;++i)q[i]=0x4000;check(!JniTableCandidate(q,code),"unrelated pointer table rejected");
    check(ReviewJniDestination(42,true,true,true,false),"stable private executable destination review");check(!ReviewJniDestination(42,false,true,true,false),"race rejected");check(!ReviewJniDestination(42,true,false,true,false),"non-executable rejected");check(!ReviewJniDestination(42,true,true,false,false),"unknown mapping rejected");for(int i=96;i<=103;++i)check(!ReviewJniDestination(i,true,true,true,false),"fast accessor excluded");
    check(!InterestingObject(L"Global\\support-injector"),"broad injector string ignored");check(InterestingObject(L"Local\\{C0LD-fixture}"),"specific object lead");check(!ExperimentalNamespace("net/minecraft/client/Main"),"normal class ignored");check(ExperimentalNamespace("net/minecraft_fixture/Test"),"experimental candidate");check(!ExperimentalNamespace("net/minecraft_fixture/Test text"),"non-symbol rejected");
    check(HistoryPathMatches(L"file:_C:\\sample.jar",L"c:\\sample.jar"),"exact resource path");check(!HistoryPathMatches(L"file:_C:\\sample.jar.old",L"C:\\sample.jar"),"path suffix rejected");check(!HistoryPathMatches(L"C:\\x\\sample.jar",L"C:\\sample.jar"),"same basename is not correlation");check(!HistoryPathMatches(L"file:_C:\\sample.jar",L""),"empty path rejected");
    std::cout<<"PASS "<<tests<<" JVM review negative/positive checks; inert fixtures only\n";
}
