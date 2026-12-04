#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
#include "scanner/MsbuildProjectReview.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
int main(int argc,char** argv){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())throw std::runtime_error("Owned protected fixture integrity failed");
 struct Shutdown {~Shutdown(){protection::Shutdown();}} shutdown;
#endif

 using namespace scanner;unsigned checks=0;auto expect=[&](bool ok,const char* label){++checks;if(!ok)throw std::runtime_error(label);};std::atomic<bool> cancel=false;
 const std::string start="<Project><Target Name='Run'><OwnedTask /></Target><UsingTask TaskName='OwnedTask' TaskFactory='CodeTaskFactory'><Task><Code Language='cs'><![CDATA[";
 const std::string end="]]></Code></Task></UsingTask></Project>";
 const std::string macro="DllImport(\"user32.dll\") mouse_event GetAsyncKeyState Thread Sleep";
 auto r=InspectMsbuildProject(start+macro+end,cancel);std::cout<<"XML valid="<<r.valid<<" complete="<<r.complete<<" tasks="<<r.tasks<<" macro="<<r.inputAutomation<<" reason="<<r.reason<<'\n';expect(r.valid&&r.complete&&r.tasks==1&&r.inputAutomation,"inline input macro recognized without Java target or network payload");
 expect(!r.nativeInjection&&!r.managedPayload,"input macro not mislabeled remote injection");
 std::string densePrefix="<Project>";for(size_t i=0;i<20000;++i)densePrefix+="<ItemGroup/>";
 auto dense=InspectMsbuildProject(densePrefix+start.substr(std::string("<Project>").size())+macro+end,cancel);
 expect(dense.valid&&dense.complete&&dense.tasks==1&&dense.inputAutomation,"dense ordinary XML prefix preserves active tail task under original node/time bounds");
 auto denseBenign=InspectMsbuildProject(densePrefix+"</Project>",cancel);
 expect(denseBenign.valid&&denseBenign.complete&&!denseBenign.inlineTask&&!denseBenign.inputAutomation&&!denseBenign.nativeInjection&&!denseBenign.managedPayload,"dense ordinary XML stays complete and clean");
 auto benign=InspectMsbuildProject(start+"Log.LogMessage(\"ordinary build task\");"+end,cancel);expect(benign.valid&&benign.inlineTask&&!benign.inputAutomation&&!benign.nativeInjection&&!benign.managedPayload,"ordinary inline build remains clear");
 expect(InspectMsbuildProject(start+"OpenProcess WriteProcessMemory NtCreateThreadEx"+end,cancel).nativeInjection,"native remote-memory/execution capability combination");
 expect(!InspectMsbuildProject(start+"OpenProcess WriteProcessMemory"+end,cancel).nativeInjection,"memory write alone does not prove execution capability");
 expect(InspectMsbuildProject(start+"Assembly.Load(Convert.FromBase64String(data))"+end,cancel).managedPayload,"managed in-memory payload combination");
 auto unused=start+macro+end;unused.replace(unused.find("<OwnedTask />"),13,"<OtherTask />");expect(!InspectMsbuildProject(unused,cancel).inputAutomation,"unreferenced task declaration not reported as invoked target task");
 expect(!InspectMsbuildProject("<Project><!-- "+start+macro+end+" --></Project>",cancel).inputAutomation,"XML comments are not task bodies");
 expect(!InspectMsbuildProject("<Project><Message Text='mouse_event GetAsyncKeyState DllImport user32.dll Thread'/></Project>",cancel).inputAutomation,"capability words outside a task are not enough");
 auto malformed=InspectMsbuildProject(start+macro,cancel);expect(!malformed.valid&&!malformed.complete,"truncated XML incomplete");
 auto dtd=InspectMsbuildProject("<!DOCTYPE Project [<!ENTITY x SYSTEM 'file:///C:/Windows/win.ini'>]><Project>&x;</Project>",cancel);expect(!dtd.valid&&!dtd.complete,"DTD/entities rejected without external retrieval");
 expect(!InspectMsbuildProject(std::string(2*1024*1024+1,'x'),cancel).complete,"input size cap");
 std::string wide="\xff\xfe";for(char c:start+macro+end){wide+=c;wide+='\0';}expect(InspectMsbuildProject(wide,cancel).inputAutomation,"UTF16 source supported by XML decoder");
 cancel=true;expect(!InspectMsbuildProject(start+macro+end,cancel).complete,"cancellation visible");cancel=false;
 if(argc==4&&std::string(argv[1])=="--live"){
  HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_VM_READ|SYNCHRONIZE,FALSE,std::stoul(argv[2]));expect(process!=nullptr,"owned live process accessible");ScanSummary live;ReviewActiveMsbuildProject(process,live,cancel);CloseHandle(process);
  const bool expected=std::string(argv[3])=="present";size_t findings=0;for(const auto& d:live.detections)if(d.message=="Active MSBuild input automation (review)"&&d.fileHash.size()==64&&d.evidence.find("not compiled instruction analysis")!=std::string::npos)++findings;
  for(const auto& n:live.notes)std::cout<<n<<'\n';expect(findings==size_t(expected),"owned live project association and capability result");
 }
 if(argc==2){std::ifstream file(argv[1],std::ios::binary);expect(bool(file),"user supplied reference readable");std::string bytes((std::istreambuf_iterator<char>(file)),{});auto actual=InspectMsbuildProject(bytes,cancel);expect(actual.valid&&actual.complete&&actual.inputAutomation,"actual supplied Calibris project recognized as input automation");}
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())throw std::runtime_error("Owned fixture integrity changed during testing");
#endif
 std::cout<<"PASS "<<checks<<" parsed MSBuild project checks; no task compiled/executed and no event history required\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
