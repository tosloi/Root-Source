#ifdef ROOT_USE_VMP
#include "scanner/UserSignatures.hpp"
#include "protection/Integrity.hpp"
#endif
#include "scanner/JvmLaunchInputs.hpp"
#include "scanner/ModScanner.hpp"
#include "scanner/ManifestReferences.hpp"
#include "miniz.h"
#include <iostream>
#include <stdexcept>
int main(int argc,char** argv){
    if(argc>2&&std::string(argv[1])=="--fixture"){
        auto name=L"Local\\RootLaunchInputReady-"+scanner::LaunchWide(argv[2]);HANDLE ready=OpenEventW(EVENT_MODIFY_STATE,FALSE,name.c_str());if(ready){SetEvent(ready);CloseHandle(ready);}Sleep(15000);return 0;
    }
    try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct StopProtection{~StopProtection(){protection::Shutdown();}} stopProtection;
 if(scanner::UserSignatures.size()!=1005)return 11;
#endif

        size_t tests=0;auto expect=[&](bool ok,const char* label){++tests;if(!ok)throw std::runtime_error(label);};
        using namespace scanner;
        auto tokens=TokenizeJavaOptions(L"'-javaagent:C:\\Agent Folder\\agent.jar=PrivateCanary' -Xmx2G",false);
        expect(tokens.valid&&tokens.args.size()==2,"environment quotes");expect(StartupAgents(tokens.args)[0].path==L"C:\\Agent Folder\\agent.jar","agent options omitted");
        expect(!TokenizeJavaOptions(L"'-javaagent:bad.jar",false).valid,"unmatched quote rejected");
        auto arg=TokenizeJavaOptions(L"# ignored -javaagent:bad.jar\n\"-javaagent:C:\\\\Fixture\\\\agent.jar=PrivateCanary\"\n-Xmx2G",true);
        expect(arg.valid&&arg.args.size()==2,"argument-file comment");expect(StartupAgents(arg.args)[0].path==L"C:\\Fixture\\agent.jar","argument-file escapes");
        expect(StartupAgents(JavaLauncherPrefix({L"javaw.exe",L"-cp",L"libs",L"Main",L"-javaagent:game-argument.jar"},true)).empty(),"application argument excluded");
        expect(StartupAgents(JavaLauncherPrefix({L"javaw.exe",L"-jar",L"app.jar",L"-javaagent:game-argument.jar"},true)).empty(),"jar application argument excluded");
        expect(StartupAgents(JavaLauncherPrefix({L"-javaagent:a.jar",L"Main",L"-javaagent:b.jar"},false)).size()==1,"argument-file main boundary");
        size_t reads=0;auto reader=[&](const std::wstring& name,std::vector<std::wstring>& words){++reads;if(name==L"first.args"){words={L"-javaagent:before.jar",L"Main",L"-javaagent:application-only.jar"};return true;}return false;};
        auto ordered=OrderJavaLauncherInputs({L"--disable-@files"},{L"javaw.exe",L"@first.args"},reader);
        expect(reads==0&&StartupAgents(ordered.args).empty(),"JDK prepended disable affects visible argument files");
        ordered=OrderJavaLauncherInputs({}, {L"javaw.exe",L"@first.args",L"-javaagent:late.jar"},reader);
        expect(StartupAgents(ordered.args).size()==1&&StartupAgents(ordered.args)[0].path==L"before.jar","argument-file main stops later visible flags");
        ordered=OrderJavaLauncherInputs({L"-javaagent:environment.jar"},{L"javaw.exe",L"-jar",L"app.jar",L"-javaagent:application.jar"},reader);
        expect(StartupAgents(ordered.args).size()==1&&ordered.args.back()==L"app.jar","main JAR collected; app flags excluded");
        ordered=OrderJavaLauncherInputs({}, {L"javaw.exe",L"@missing.args",L"-javaagent:late.jar"},reader);
        expect(ordered.unavailable&&StartupAgents(ordered.args).empty(),"unreadable controlling argument file stops interpretation");
        std::wstring excessive;for(int i=0;i<5000;++i)excessive+=L"-Xmx1G ";expect(!TokenizeJavaOptions(excessive,false).valid,"option token count bounded");
        auto refs=LocalManifestReferences("Manifest-Version: 1.0\r\nClass-Path: linked%20agent.jar\r\n second.jar\r\n\r\nName: entry\r\nClass-Path: ignored.jar\r\n");
        expect(refs.references.size()==1&&refs.references[0].path=="linked agent.jarsecond.jar","folded lines concatenate; named sections ignored");
        refs=LocalManifestReferences("Class-Path: first.jar %00bad.jar https://example.invalid/remote.jar\nBoot-Class-Path: boot.jar\n\n");
        expect(refs.references.size()==2&&refs.unavailable==2,"local class/boot paths only");
        expect(LocalManifestReferences("Class-Path: first.jar\nClass-Path: second.jar\n").references.empty(),"ambiguous duplicate attribute rejected");
        expect(LocalManifestReferences(" continuation.jar\n").references.empty(),"orphan continuation rejected");
        std::atomic<bool> stop=true;expect(CollectJvmLaunchInputs(nullptr,"javaw.exe",stop).notes.empty(),"early cancellation");stop=false;
        wchar_t executable[32768]{};GetModuleFileNameW(nullptr,executable,32768);
#ifdef ROOT_USE_VMP
        // The collector under test is protected; the synthetic target has no scanner startup work.
        auto childExecutable=std::filesystem::path(executable).parent_path()/L"JvmLaunchInputChild.exe";
        expect(std::filesystem::is_regular_file(childExecutable),"designated inert launch child available");
        expect(wcscpy_s(executable,32768,childExecutable.c_str())==0,"designated child path fits");
#endif

        auto root=std::filesystem::temp_directory_path()/L"RootLaunchInputFixture";std::filesystem::create_directories(root);
        auto argsFile=root/L"launch.args";
        auto envJar=root/L"envAgent.jar";
        const std::string manifest="Manifest-Version: 1.0\r\nPremain-Class: fixture.Agent\r\nCan-Redefine-Classes: true\r\nClass-Path: linked%20agent.jar\r\n\r\n";
        mz_zip_archive zip{};expect(mz_zip_writer_init_file(&zip,envJar.string().c_str(),0)!=0,"inert agent archive");
        expect(mz_zip_writer_add_mem(&zip,"META-INF/MANIFEST.MF",manifest.data(),manifest.size(),MZ_BEST_COMPRESSION)!=0,"fixture manifest");
        expect(mz_zip_writer_finalize_archive(&zip)!=0,"fixture archive finalized");mz_zip_writer_end(&zip);
        auto linkedJar=root/L"linked agent.jar";
        const std::string linkedManifest="Manifest-Version: 1.0\r\nPremain-Class: fixture.LinkedAgent\r\nClass-Path: envAgent.jar\r\n\r\n";
        zip={};expect(mz_zip_writer_init_file(&zip,linkedJar.string().c_str(),0)!=0,"linked archive fixture");
        expect(mz_zip_writer_add_mem(&zip,"META-INF/MANIFEST.MF",linkedManifest.data(),linkedManifest.size(),MZ_BEST_COMPRESSION)!=0,"linked manifest");
        expect(mz_zip_writer_finalize_archive(&zip)!=0,"linked archive finalized");mz_zip_writer_end(&zip);
        {std::ofstream out(argsFile,std::ios::binary);out<<"# inert fixture\n-javaagent:argAgent.jar=PrivateCanary\n-cp extra.jar;library.zip\nMain\n-javaagent:ignored.jar\n";}
        std::wstring environment=L"JAVA_TOOL_OPTIONS=-javaagent:envAgent.jar=PrivateCanary";environment+=L'\0';
        environment+=L"JAVA_OPTS=-javaagent:wrapper-not-active.jar=PrivateCanary";environment+=L'\0';
        environment+=L"_JAVA_OPTIONS=-Xverify:none";environment+=L'\0';
        environment+=L"CLASSPATH=env classpath only.jar;env-classpath-only.zip";environment+=L'\0';
        environment+=L"PRIVATE_FIXTURE=PrivateCanary";environment+=L'\0';environment+=L'\0';
        auto readyName=L"Local\\RootLaunchInputReady-"+std::to_wstring(GetCurrentProcessId());
        HANDLE ready=CreateEventW(nullptr,TRUE,FALSE,readyName.c_str());expect(ready!=nullptr,"fixture readiness event");
        std::wstring cmd=L"\""+std::wstring(executable)+L"\" --fixture "+std::to_wstring(GetCurrentProcessId());STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION child{};
        expect(CreateProcessW(executable,cmd.data(),nullptr,nullptr,FALSE,CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW,environment.data(),root.c_str(),&startup,&child)!=FALSE,"owned child launch");
        struct Child{PROCESS_INFORMATION p;void Close(){if(p.hProcess){TerminateProcess(p.hProcess,0);WaitForSingleObject(p.hProcess,3000);CloseHandle(p.hThread);CloseHandle(p.hProcess);p={};}}~Child(){Close();}}owned{child};
        const auto readyResult=WaitForSingleObject(ready,3000);CloseHandle(ready);expect(readyResult==WAIT_OBJECT_0,"child initialized before environment snapshot");
        // Read only our designated child, with a synthetic environment.
        auto result=CollectJvmLaunchInputs(child.hProcess,"javaw.exe @\""+LaunchUtf8(argsFile.wstring())+"\"",stop);
        bool env=false,argfile=false;for(const auto& path:result.archives){env|=path.filename()==L"envAgent.jar";argfile|=path.filename()==L"argAgent.jar";expect(path.filename()!=L"ignored.jar","application tail not collected");}
        if(!env||!argfile)for(const auto& note:result.notes)std::cerr<<note<<'\n';
        expect(env,"target environment archive recovered");expect(argfile,"argument-file archive recovered");
        auto environmentRefs=[](const auto& collection){size_t count=0;for(const auto& path:collection.archives)if(path.filename()==L"env classpath only.jar"||path.filename()==L"env-classpath-only.zip")++count;return count;};
        expect(environmentRefs(result)==0,"argument-file explicit class path overrides environment references");
        auto envClasspath=CollectJvmLaunchInputs(child.hProcess,"javaw.exe fixture.Main",stop);
        expect(environmentRefs(envClasspath)==2,"target CLASSPATH preserves spaces and Windows list separators");
        expect(environmentRefs(CollectJvmLaunchInputs(child.hProcess,"javaw.exe fixture.Main -cp application-only.jar",stop))==2,"application-tail flags do not override launcher environment");
        expect(environmentRefs(CollectJvmLaunchInputs(child.hProcess,"javaw.exe -jar main.jar",stop))==0,"main JAR launch excludes environment class path");
        expect(environmentRefs(CollectJvmLaunchInputs(child.hProcess,"javaw.exe --module fixture/Main",stop))==2,"module launch retains the unnamed environment class path");
        expect(environmentRefs(CollectJvmLaunchInputs(child.hProcess,"javaw.exe --class-path=other.jar fixture.Main",stop))==0,"long-form explicit class path overrides environment");
        expect(environmentRefs(CollectJvmLaunchInputs(child.hProcess,"javaw.exe @missing-owned.args",stop))==0,"unavailable controlling file cannot attribute environment path");
        expect(SelectOrderedJavaClassPath(OrderJavaLauncherInputs({L"-cp",L"prepended.jar"},{L"javaw.exe",L"Main"},reader).args).specified,"prepended JDK class path overrides environment");
        expect(environmentRefs(CollectJvmLaunchInputs(child.hProcess,"",stop))==0,"unavailable command line cannot attribute an environment path");
        auto property=CollectJvmLaunchInputs(child.hProcess,"javaw.exe -Djava.class.path=property-only.jar fixture.Main",stop);bool propertyFound=false;
        for(const auto& path:property.archives)propertyFound|=path.filename()==L"property-only.jar";
        expect(propertyFound&&environmentRefs(property)==0,"native class-path property recovered and overrides environment");
        auto lastPath=CollectJvmLaunchInputs(child.hProcess,"javaw.exe -cp unused-first.jar -Djava.class.path=selected-last.jar fixture.Main",stop);bool firstFound=false,lastFound=false;
        for(const auto& path:lastPath.archives){firstFound|=path.filename()==L"unused-first.jar";lastFound|=path.filename()==L"selected-last.jar";}
        expect(lastFound&&!firstFound,"last native class-path selector prevents stale earlier archive attribution");
        auto jarPath=CollectJvmLaunchInputs(child.hProcess,"javaw.exe -Djava.class.path=unused-first.jar -jar main.jar",stop);bool stale=false;for(const auto& path:jarPath.archives)stale|=path.filename()==L"unused-first.jar";
        expect(!stale,"JAR launch overrides native class-path property as well as environment");
        for(const auto& note:envClasspath.notes)expect(note.find("PrivateCanary")==note.npos&&note.find("PRIVATE_FIXTURE")==note.npos,"classpath collection does not leak unrelated environment");
        bool wrapperGap=false;for(const auto& note:result.notes)wrapperGap|=note.find("wrapper convention")!=std::string::npos;
        expect(wrapperGap,"wrapper variable kept distinct from actual JVM option variables");
        for(const auto& path:result.archives)expect(path.filename()!=L"wrapper-not-active.jar","wrapper-only agent not attributed to startup");
        expect(result.findings.size()==1&&result.findings[0].severity==Severity::Warning&&result.findings[0].message.find("verification")!=std::string::npos,"selected target environment policy reaches structured review");
        bool classpath=false,zipPath=false;for(const auto& path:result.archives){classpath|=path.filename()==L"extra.jar";zipPath|=path.filename()==L"library.zip";}
        expect(classpath&&zipPath,"argument-file classpath archive references recovered");
        for(const auto& note:result.notes)expect(note.find("PrivateCanary")==note.npos&&note.find("PRIVATE_FIXTURE")==note.npos,"unrelated variable/secret omitted");
        auto disabled=CollectJvmLaunchInputs(child.hProcess,"javaw.exe --disable-@files @\""+LaunchUtf8(argsFile.wstring())+"\"",stop);
        bool disabledArg=false;for(const auto& path:disabled.archives)disabledArg|=path.filename()==L"argAgent.jar";expect(!disabledArg,"disable argument files respected");
        auto missing=CollectJvmLaunchInputs(child.hProcess,"javaw.exe @missing.args",stop);bool gap=false;for(const auto& note:missing.notes)gap|=note.find("argument file unavailable")!=note.npos;expect(gap,"missing file coverage gap");
        auto mainJar=CollectJvmLaunchInputs(child.hProcess,"javaw.exe -jar mainApp.jar -javaagent:application-only.jar",stop);
        bool foundMain=false,badTail=false;for(const auto& path:mainJar.archives){foundMain|=path.filename()==L"mainApp.jar";badTail|=path.filename()==L"application-only.jar";}
        expect(foundMain&&!badTail,"main application JAR reference without application-option false match");
        auto patched=CollectJvmLaunchInputs(child.hProcess,"javaw.exe --upgrade-module-path=upgrade.jar --patch-module=fixture.module=patch.jar;patch.zip --patch-module fixture.second=second.jar -Xbootclasspath:boot.jar Main --patch-module=fixture.tail=ignored-tail.jar",stop);
        std::set<std::wstring> patchedNames;for(const auto& path:patched.archives)patchedNames.insert(path.filename().wstring());
        expect(patchedNames.count(L"upgrade.jar")&&patchedNames.count(L"patch.jar")&&patchedNames.count(L"patch.zip")&&patchedNames.count(L"second.jar")&&patchedNames.count(L"boot.jar"),"upgrade, module-patch and legacy boot archives recovered");
        expect(!patchedNames.count(L"ignored-tail.jar"),"application module-patch flag excluded");
        auto malformedPatch=CollectJvmLaunchInputs(child.hProcess,"javaw.exe --patch-module=missing-module-separator Main",stop);
        bool patchGap=false;for(const auto& note:malformedPatch.notes)patchGap|=note.find("malformed module/path")!=note.npos;
        expect(patchGap,"malformed module patch reported as collection gap");
        ScanSummary archiveSummary;ScanMods("javaw.exe",archiveSummary,stop,nullptr,nullptr,&result.archives);
        bool routed=false;for(const auto& note:archiveSummary.notes)routed|=note.find("target-specific environment/argument-file")!=note.npos;expect(routed,"archive pipeline receives recovered references");
        bool analyzed=false;for(const auto& note:archiveSummary.notes)analyzed|=note.find("envAgent.jar")!=note.npos&&note.find("manifest")!=note.npos;
        expect(analyzed,"recovered environment archive analyzed end to end");expect(archiveSummary.detections.empty(),"benign instrumentation fixture stays contextual");
        bool linkedAnalyzed=false;size_t links=0;for(const auto& note:archiveSummary.notes){linkedAnalyzed|=note.find("linked agent.jar")!=note.npos&&note.find("manifest")!=note.npos;if(note.starts_with("Manifest class-path archive reference"))++links;}
        expect(linkedAnalyzed,"manifest-linked archive analyzed end to end");expect(links==1,"manifest cycle deduplicated");
        owned.Close();std::filesystem::remove(argsFile);std::filesystem::remove(envJar);std::filesystem::remove(linkedJar);std::filesystem::remove(root);
        
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS "<<tests<<" launch-input parser, owned-child environment, redaction, argument-file and archive routing checks\n";return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}
}
