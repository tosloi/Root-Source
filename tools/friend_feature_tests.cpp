#include "scanner/ClientFamilyEvidence.hpp"
#include "scanner/ExecutionHistory.hpp"
#include "scanner/PrivateCodeText.hpp"
#include "scanner/ToolIndicators.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{unsigned checks=0;auto expect=[&](bool value){++checks;if(!value)throw std::runtime_error("friend feature control");};
 using namespace scanner;std::set<std::string> names;
 expect(ReadClientFamilyDeclarations(R"({"id":"meteor-client"})",names)&&names.contains("Meteor Client"));
 names.clear();expect(ReadClientFamilyDeclarations(R"({"id":"meteor-client-similar"})",names)&&names.empty());
 expect(!MatchClientPackage("meteordevelopment/meteorclientx/Example").family);
 expect(MatchClientPackage("meteordevelopment/meteorclient/Example").family!=nullptr);
 names.clear();expect(!ReadClientFamilyDeclarations("{bad",names)&&names.empty());
 expect(!ReadClientFamilyDeclarations(std::string(65537,' '),names));
 std::string nested;for(int i=0;i<30;++i)nested+="{\"a\":";nested+="{}";for(int i=0;i<30;++i)nested+='}';expect(!ReadClientFamilyDeclarations(nested,names));
 names.clear();expect(ReadClientFamilyDeclarations(R"({"quilt_loader":{"id":"meteor-client"}})",names)&&names.contains("Meteor Client"));
 expect(IsCheatDomain("sub.meteorclient.com"));expect(!IsCheatDomain("meteorclient.com.example.invalid"));expect(!IsCheatDomain("notmeteorclient.com"));
 ExecutionHistoryState state{};expect(!ExecutionHistoryLooksDisabled(state));
 state.sysMainKnown=true;state.sysMainRunning=false;expect(!ExecutionHistoryLooksDisabled(state));
 state.pcaKnown=true;state.pcaRunning=false;expect(ExecutionHistoryLooksDisabled(state));
 MEMORY_BASIC_INFORMATION page{};page.State=MEM_COMMIT;page.Type=MEM_PRIVATE;page.Protect=PAGE_EXECUTE_READ;expect(IsPrivateExecutable(page));
 page.Protect|=PAGE_GUARD;expect(!IsPrivateExecutable(page));page.Protect=PAGE_READWRITE;expect(!IsPrivateExecutable(page));page.Protect=PAGE_EXECUTE_READ;page.Type=MEM_IMAGE;expect(!IsPrivateExecutable(page));
 expect(MatchToolExecutable("opautoclicker.exe")!=nullptr);expect(MatchToolExecutable("opautoclicker.exe.bak")==nullptr);expect(MatchToolExecutable("C:\\temp\\opautoclicker.exe")==nullptr);
 std::cout<<"PASS "<<checks<<" imported feature boundary, metadata, history and memory-property controls\n";return 0;
 }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
