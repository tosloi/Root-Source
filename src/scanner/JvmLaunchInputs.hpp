#pragma once
#include "scanner/JvmReviewEvidence.hpp"
#include "scanner/JvmArgumentPolicy.hpp"
#include "scanner/LocalArchiveRead.hpp"
#include "scanner/JavaWildcardArchives.hpp"
#include <Windows.h>
#include <shellapi.h>
#include <winternl.h>
#include <filesystem>
#include <fstream>
#include <set>
#include <chrono>
#include <atomic>
#include <deque>
#include <map>
namespace scanner {
struct JavaOptionTokens {std::vector<std::wstring> args;bool valid{true};};
// Java option/argument-file syntax is distinct from Windows command-line syntax.
inline JavaOptionTokens TokenizeJavaOptions(std::wstring_view value,bool argumentFile){
    JavaOptionTokens out;std::wstring token;wchar_t quote=0;bool active=false;
    auto flush=[&]{if(active){if(out.args.size()>=4096)out.valid=false;else out.args.push_back(token);}token.clear();active=false;};
    for(size_t i=0;i<value.size();++i){wchar_t c=value[i];
        if(!c){out.valid=false;break;}
        if(quote){if(c==quote){quote=0;continue;}
            if(argumentFile&&c==L'\\'&&i+1<value.size()){
                wchar_t next=value[++i];
                if(next==L'\r'||next==L'\n'){if(next==L'\r'&&i+1<value.size()&&value[i+1]==L'\n')++i;while(i+1<value.size()&&(value[i+1]==L' '||value[i+1]==L'\t'))++i;continue;}
                if(next==L'n')next=L'\n';else if(next==L'r')next=L'\r';else if(next==L't')next=L'\t';else if(next==L'f')next=L'\f';
                token+=next;continue;
            }
            token+=c;continue;
        }
        if(c==L'\''||c==L'"'){quote=c;active=true;continue;}
        if(argumentFile&&c==L'#'){flush();while(i+1<value.size()&&value[i+1]!=L'\n'&&value[i+1]!=L'\r')++i;continue;}
        if(c==L' '||c==L'\t'||c==L'\n'||c==L'\r'||c==L'\f'){flush();if(!out.valid)break;continue;}
        token+=c;active=true;
    }
    if(quote)out.valid=false;if(out.valid)flush();if(!out.valid)out.args.clear();return out;
}
struct JvmLaunchInputs {std::vector<StartupAgent> agents;std::vector<std::filesystem::path> archives;std::vector<std::string> notes;std::vector<Detection> findings;};
inline std::vector<std::wstring> JavaLauncherPrefix(const std::vector<std::wstring>& args,bool executable){
    std::vector<std::wstring> out;if(executable&&!args.empty())out.push_back(args[0]);
    for(size_t i=executable?1:0;i<args.size();++i){const auto& arg=args[i];
        if(arg==L"-jar"||arg==L"-m"||arg==L"--module"||arg==L"--"||arg.starts_with(L"--module="))break;
        if(arg.empty()||((arg[0]!=L'-')&&(arg[0]!=L'@')))break;
        out.push_back(arg);
        if(JavaOptionTakesValue(arg)){
            if(i+1<args.size())out.push_back(args[++i]);
        }
    }return out;
}
struct JavaLaunchWord {std::wstring value;bool argumentFile{};};
struct OrderedJavaOptions {std::vector<std::wstring> args;bool limited{},unavailable{};};
template<class Reader> OrderedJavaOptions OrderJavaLauncherInputs(const std::vector<std::wstring>& prepended,const std::vector<std::wstring>& command,Reader readFile){
    std::deque<JavaLaunchWord> queue;for(const auto& word:prepended)queue.push_back({word,false});for(size_t i=command.empty()?0:1;i<command.size();++i)queue.push_back({command[i],false});
    OrderedJavaOptions out;bool expand=true,valueRequired=false,jarValue=false;size_t examined=0;
    while(!queue.empty()&&examined++<4096){auto word=std::move(queue.front());queue.pop_front();auto& value=word.value;
        if(expand&&!word.argumentFile&&value.size()>1&&value[0]==L'@'&&value[1]!=L'@'){
            std::vector<std::wstring> content;if(!readFile(value.substr(1),content)){out.unavailable=true;break;}
            if(content.size()+queue.size()>4096){out.limited=true;break;}
            for(auto it=content.rbegin();it!=content.rend();++it)queue.push_front({*it,true});continue;
        }
        if(valueRequired){out.args.push_back(value);valueRequired=false;if(jarValue)break;continue;}
        if(value==L"--disable-@files"){expand=false;out.args.push_back(value);continue;}
        if(value==L"-jar"){out.args.push_back(value);valueRequired=jarValue=true;continue;}
        if(value==L"-m"||value==L"--module"||value==L"--"||value.starts_with(L"--module=")){break;}
        if(value.empty()||value[0]!=L'-')break;
        out.args.push_back(value);valueRequired=JavaOptionTakesValue(value);
    }
    if(examined>=4096&&!queue.empty())out.limited=true;return out;
}
struct OrderedJavaClassPath {bool specified{},jarLaunch{},expandWildcards{};std::wstring value;};
// Already ordered launcher words only. Application arguments must not reach
// this selector. A module launch does not discard the unnamed class path.
__declspec(noinline) inline OrderedJavaClassPath SelectOrderedJavaClassPath(const std::vector<std::wstring>& args){
    OrderedJavaClassPath out;
    for(size_t i=0;i<args.size();++i){const auto& word=args[i];
        if(word==L"-jar"){out.specified=out.jarLaunch=true;out.value.clear();break;}
        if(word==L"-cp"||word==L"-classpath"||word==L"--class-path"){
            out.specified=out.expandWildcards=true;out.value=i+1<args.size()?args[++i]:std::wstring{};continue;
        }
        if(word.starts_with(L"--class-path=")){out.specified=out.expandWildcards=true;out.value=word.substr(13);continue;}
        if(word.starts_with(L"-Djava.class.path=")){out.specified=true;out.expandWildcards=false;out.value=word.substr(18);continue;}
        if(JavaOptionTakesValue(word)&&i+1<args.size())++i;
    }
    return out;
}
inline std::wstring LaunchWide(const std::string& s){int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),nullptr,0);std::wstring out(n,0);if(n)MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),int(s.size()),out.data(),n);return out;}
inline std::string LaunchUtf8(const std::wstring& s){int n=WideCharToMultiByte(CP_UTF8,0,s.data(),int(s.size()),nullptr,0,nullptr,nullptr);std::string out(n,0);if(n)WideCharToMultiByte(CP_UTF8,0,s.data(),int(s.size()),out.data(),n,nullptr,nullptr);return out;}
__declspec(noinline) inline void AppendJvmLaunchArchive(JvmLaunchInputs& result,std::set<std::wstring>& seenArchives,const std::filesystem::path& path,const std::string& source){
        auto extension=path.extension().wstring();for(auto& c:extension)if(c>=L'A'&&c<=L'Z')c+=32;
        auto spelling=path.wstring();if((extension!=L".jar"&&extension!=L".zip")||spelling.size()<3||spelling[1]!=L':'||GetDriveTypeW(spelling.substr(0,3).c_str())!=DRIVE_FIXED)return;
        if(seenArchives.size()>=256){result.notes.push_back("Java launch archive reference count capped at 256.");return;}
        if(seenArchives.insert(spelling).second){result.archives.push_back(path);result.notes.push_back("Archive inspection reference from "+source+": "+LaunchUtf8(spelling)+". Reference presence is not proof of loading.");}
    }
struct JvmLaunchArchiveReview {
 JvmLaunchInputs& result;const std::filesystem::path& cwd;const std::atomic<bool>& cancel;
 std::set<std::wstring>& seenAgents;std::set<std::wstring>& seenArchives;
    JavaWildcardBudget wildcardBudget;
    void appendArchive(const std::filesystem::path& path,const std::string& source){AppendJvmLaunchArchive(result,seenArchives,path,source);};
    __declspec(noinline) void archivePath(std::wstring value,const std::string& source,bool expandWildcards=false){
        std::filesystem::path path(value);if(path.is_relative()){if(cwd.empty())return;path=cwd/path;}
        if(value.find_first_of(L"*?")!=value.npos){
            if(!expandWildcards||path.filename()!=L"*"||path.parent_path().wstring().find_first_of(L"*?")!=std::wstring::npos){result.notes.push_back("Wildcard Java archive path unsupported for this option or pattern; launch coverage incomplete.");return;}
            const auto candidates=ReadJavaWildcardArchives(path.parent_path(),wildcardBudget,cancel);
            if(!candidates.valid){result.notes.push_back("Java class-path wildcard references unavailable: "+candidates.reason+". No partial directory inventory attributed.");return;}
            for(const auto& file:candidates.files)appendArchive(file,source+" current wildcard directory snapshot");
            result.notes.push_back("Java class-path wildcard review: "+std::to_string(candidates.files.size())+" direct .jar/.JAR file references, "+std::to_string(candidates.unavailableEntries)+" directory/reparse candidates not inspected. Two matching handle inventories, fixed local volume and redirect rejection required. Shared bounds: 16 directories, 8192 directory records, one MiB names, 256 candidates per directory, one-second work, 256 total references. Current files may differ from launch-time content; loaded classes, wildcard order and historical directory state are unverified.");return;
        }
        appendArchive(path,source);
    };
    void archiveList(std::wstring_view value,const std::string& source,bool expandWildcards=false){
        size_t start=0;while(start<value.size()){auto end=value.find(L';',start);auto entry=value.substr(start,end==value.npos?value.npos:end-start);if(!entry.empty())archivePath(std::wstring(entry),source,expandWildcards);if(end==value.npos)break;start=end+1;}
    };
    __declspec(noinline) void add(const std::vector<std::wstring>& args,const std::string& source){
        auto policy=ReviewJavaArgumentPolicy(args,source,source!="JAVA_TOOL_OPTIONS"&&source!="_JAVA_OPTIONS");
        result.notes.insert(result.notes.end(),policy.notes.begin(),policy.notes.end());
        for(auto& item:policy.findings){
            auto old=std::find_if(result.findings.begin(),result.findings.end(),[&](const auto& d){return d.message==item.message;});
            if(old==result.findings.end())result.findings.push_back(std::move(item));else old->evidence+=" Also referenced in "+source+".";
        }
        for(auto agent:StartupAgents(args)){
            if(agent.path.size()>32766){result.notes.push_back("Oversized Java agent reference skipped.");continue;}
            if(agent.file){std::filesystem::path path(agent.path);if(path.is_relative()&&!cwd.empty())path=cwd/path;agent.path=path.wstring();}
            auto key=agent.kind+L":"+agent.path;if(!seenAgents.insert(key).second)continue;
            result.agents.push_back(agent);
            if(agent.file&&agent.kind==L"javaagent"&&std::filesystem::path(agent.path).is_absolute())archivePath(agent.path,source);
            result.notes.push_back("Java startup-agent reference recovered from "+source+": "+LaunchUtf8(agent.kind)+": "+LaunchUtf8(agent.path)+"; options omitted. Reference presence does not establish execution or cheating.");
        }
        for(size_t i=0;i<args.size();++i){std::wstring value;bool classPathOption=false;const auto& option=args[i];
            if((source=="command line"||source=="JDK_JAVA_OPTIONS"||source=="argument file"||source=="ordered launcher inputs")&&
               (option==L"-cp"||option==L"-classpath"||option==L"--class-path"||option==L"-p"||option==L"--module-path"||option==L"--upgrade-module-path")){
                classPathOption=option==L"-cp"||option==L"-classpath"||option==L"--class-path";
                if(i+1<args.size())value=args[++i];
            }else if(option.starts_with(L"--class-path=")){classPathOption=true;value=option.substr(13);}
            else if(source=="ordered launcher inputs"&&option.starts_with(L"-Djava.class.path=")){classPathOption=true;value=option.substr(18);}
            else if(option.starts_with(L"--module-path="))value=option.substr(14);
            else if(option.starts_with(L"--upgrade-module-path="))value=option.substr(22);
            else if(option.starts_with(L"--patch-module=")||option==L"--patch-module"){
                auto patch=option==L"--patch-module"?(i+1<args.size()?args[++i]:std::wstring{}):option.substr(15);
                auto separator=patch.find(L'=');
                if(separator==patch.npos||separator==0||separator+1==patch.size())result.notes.push_back("Java module-patch archive references unavailable: malformed module/path declaration; options omitted.");
                else value=patch.substr(separator+1);
            }
            else if(option.starts_with(L"-Xbootclasspath/a:")||option.starts_with(L"-Xbootclasspath/p:"))value=option.substr(18);
            else if(option.starts_with(L"-Xbootclasspath:"))value=option.substr(16);
            else if(source=="ordered launcher inputs"&&option==L"-jar"&&i+1<args.size())value=args[++i];
            if(value.empty()||(classPathOption&&source=="ordered launcher inputs"))continue;
            archiveList(value,source+" class/module path");
        }
        if(source=="ordered launcher inputs"){
            const auto selected=SelectOrderedJavaClassPath(args);
            if(selected.specified&&!selected.jarLaunch)archiveList(selected.value,"last recognized native-launcher class-path selector",selected.expandWildcards);
        }
    };
};
__declspec(noinline) inline JvmLaunchInputs CollectJvmLaunchInputs(HANDLE process,const std::string& command,const std::atomic<bool>& cancel){
    JvmLaunchInputs result;if(cancel.load())return result;
    std::filesystem::path cwd;uintptr_t parameters=0,environment=0;
    auto read=[&](uintptr_t address,void* out,size_t length){SIZE_T got{};return address&&ReadProcessMemory(process,reinterpret_cast<void*>(address),out,length,&got)&&got==length;};
    if(process){
        BOOL wow{};using Query=LONG(NTAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);
        auto query=reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));
        PROCESS_BASIC_INFORMATION info{};ULONG returned{};
        if(!IsWow64Process(process,&wow)||wow||!query||query(process,0,&info,sizeof(info),&returned)<0||
           !read(reinterpret_cast<uintptr_t>(info.PebBaseAddress)+0x20,&parameters,8))result.notes.push_back("Target Java launch environment unavailable: x64 process parameters not readable.");
        else {
            struct RemoteString{USHORT length,maximum;uintptr_t buffer;};RemoteString directory{};
            if(read(parameters+0x38,&directory,sizeof(directory))&&directory.length&&directory.length%2==0&&directory.length<=32766&&directory.length<=directory.maximum){
                std::wstring text(directory.length/2,0);if(read(directory.buffer,text.data(),directory.length))cwd=text;
            }
            if(!read(parameters+0x80,&environment,8))result.notes.push_back("Target Java environment pointer unavailable.");
        }
    }
    std::vector<std::pair<std::string,std::vector<std::wstring>>> sources;
    std::wstring environmentClassPath;bool classPathSeen=false,classPathAmbiguous=false;
    int argc{};auto argv=CommandLineToArgvW(LaunchWide(command).c_str(),&argc);
    if(argv){sources.push_back({"command line",std::vector<std::wstring>(argv,argv+argc)});LocalFree(argv);}
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(1);
    if(environment){
        std::wstring block;bool complete=false;uintptr_t cursor=environment;
        while(!cancel.load()&&block.size()<524288&&std::chrono::steady_clock::now()<deadline){
            MEMORY_BASIC_INFORMATION page{};if(VirtualQueryEx(process,reinterpret_cast<void*>(cursor),&page,sizeof(page))!=sizeof(page)||page.State!=MEM_COMMIT||page.Protect&(PAGE_GUARD|PAGE_NOACCESS))break;
            const auto pageBase=reinterpret_cast<uintptr_t>(page.BaseAddress);if(page.RegionSize>UINTPTR_MAX-pageBase||cursor<pageBase||cursor>=pageBase+page.RegionSize)break;
            size_t bytes=std::min<size_t>({4096,pageBase+page.RegionSize-cursor,(524288-block.size())*2});bytes-=bytes%2;if(!bytes)break;
            std::wstring part(bytes/2,0);if(!read(cursor,part.data(),bytes))break;size_t previous=block.size();block+=part;
            for(size_t i=previous?previous-1:0;i+1<block.size();++i)if(!block[i]&&!block[i+1]){block.resize(i+2);complete=true;break;}
            if(complete)break;cursor+=bytes;
        }
        uintptr_t repeated{};std::wstring repeatedBlock(block.size(),0);
        const bool stable=complete&&!cancel.load()&&read(environment,repeatedBlock.data(),repeatedBlock.size()*2)&&repeatedBlock==block;
        if(!stable||!read(parameters+0x80,&repeated,8)||repeated!=environment)result.notes.push_back("Target Java environment snapshot incomplete/changed; no environment options analyzed.");
        else {
            size_t pos=0,count=0;
            while(pos<block.size()&&block[pos]){auto end=block.find(L'\0',pos);if(end==block.npos)break;auto entry=block.substr(pos,end-pos);pos=end+1;
                auto equal=entry.find(L'=');if(equal==entry.npos)continue;auto key=entry.substr(0,equal);for(auto& c:key)if(c>=L'a'&&c<=L'z')c-=32;
                if(key==L"CLASSPATH"){
                    if(classPathSeen)classPathAmbiguous=true;else {classPathSeen=true;environmentClassPath=entry.substr(equal+1);}
                    ++count;continue;
                }
                if(key!=L"JAVA_TOOL_OPTIONS"&&key!=L"_JAVA_OPTIONS"&&key!=L"JDK_JAVA_OPTIONS"&&key!=L"JAVA_OPTS")continue;
                auto tokens=TokenizeJavaOptions(entry.substr(equal+1),false);
                if(!tokens.valid){result.notes.push_back("Target Java environment option quoting invalid; skipped.");continue;}
                if(key==L"JAVA_OPTS"){
                    if(!StartupAgents(tokens.args).empty())result.notes.push_back("Context only: selected process JAVA_OPTS contains agent-style references. This is a wrapper convention, not an automatically consumed JVM option variable; launcher use is unknown and these are not attributed as active startup agents. Values/options omitted.");
                    continue;
                }
                auto label=LaunchUtf8(key);sources.push_back({label,std::move(tokens.args)});++count;
            }
            result.notes.push_back("Target Java environment: "+std::to_string(count)+" relevant launch variables collected. Values omitted; snapshot may differ from launch-time values. Unrelated variables are not retained.");
        }
    }
    std::set<std::wstring> seenAgents,seenArchives;size_t files=0;
    JvmLaunchArchiveReview archiveReview{result,cwd,cancel,seenAgents,seenArchives};
    auto appendArchive=[&](const std::filesystem::path& path,const std::string& source){archiveReview.appendArchive(path,source);};
    auto archivePath=[&](std::wstring value,const std::string& source,bool expandWildcards=false){archiveReview.archivePath(std::move(value),source,expandWildcards);};
    auto archiveList=[&](std::wstring_view value,const std::string& source,bool expandWildcards=false){archiveReview.archiveList(value,source,expandWildcards);};
    auto add=[&](const std::vector<std::wstring>& args,const std::string& source){archiveReview.add(args,source);};
    std::vector<std::wstring> commandArgs,prepended;
    for(const auto& [source,args]:sources){if(source=="command line")commandArgs=args;else if(source=="JDK_JAVA_OPTIONS")prepended=args;else add(args,source);}
    std::map<std::wstring,std::vector<std::wstring>> cached;
    const auto ordered=OrderJavaLauncherInputs(prepended,commandArgs,[&](const std::wstring& value,std::vector<std::wstring>& content){
            if(cancel.load())return false;
            std::filesystem::path path(value);if(path.is_relative()){if(cwd.empty()){result.notes.push_back("Relative Java argument file unavailable: target working directory unknown.");return false;}path=cwd/path;}
            auto spelling=path.wstring();if(auto found=cached.find(spelling);found!=cached.end()){content=found->second;return true;}
            if(files++>=8||spelling.size()<3||spelling[1]!=L':'||GetDriveTypeW(spelling.substr(0,3).c_str())!=DRIVE_FIXED){result.notes.push_back("Java argument-file inspection limited to eight local fixed-drive files.");return false;}
            std::string bytes,failure;
            if(!ReadLocalArchive(path,256*1024,bytes,failure,cancel)){result.notes.push_back("Java argument file unavailable: "+failure);return false;}
            if(bytes.starts_with("\xef\xbb\xbf"))bytes.erase(0,3);
            const auto decoded=LaunchWide(bytes);if(!bytes.empty()&&decoded.empty()){result.notes.push_back("Java argument-file encoding unsupported; skipped.");return false;}
            auto tokens=TokenizeJavaOptions(decoded,true);if(!tokens.valid){result.notes.push_back("Java argument-file quoting invalid or token limit reached; skipped.");return false;}
            content=tokens.args;cached[spelling]=content;
            result.notes.push_back("Java argument file inspected as current local content; contents/options omitted. Nested @files are not expanded; historical launch content may differ.");
            return true;
    });
    add(ordered.args,"ordered launcher inputs");
    const auto selectedClassPath=SelectOrderedJavaClassPath(ordered.args);
    if(classPathSeen){
        if(classPathAmbiguous)result.notes.push_back("Target CLASSPATH declarations are ambiguous; no environment archive references attributed. Values omitted.");
        else if(!selectedClassPath.specified&&!ordered.unavailable&&!ordered.limited&&!commandArgs.empty()&&!command.empty()){
            archiveList(environmentClassPath,"CLASSPATH environment declaration",true);
            result.notes.push_back("Target CLASSPATH archive references considered only without an overriding ordered launcher class-path selector or JAR launch mode. Module launch alone does not discard this class path. Current environment/working-directory snapshots may differ from launch time; loaded classes and effective runtime class-loader state are unverified. Values omitted.");
        }else result.notes.push_back("Target CLASSPATH environment references not selected: explicit class-path selector/JAR launch or incomplete launcher ordering. Values omitted.");
    }
    if(ordered.unavailable||ordered.limited)result.notes.push_back("Ordered Java launcher inspection incomplete; unreadable argument file or 4096-token limit.");
    return result;
}
}
