#pragma once
#include "scanner/ClassAnalysis.hpp"
#include <map>
#include <string_view>
namespace scanner {
// Routing only: these bytes never establish identity or cause a finding.
__declspec(noinline) inline bool RouteExecutorClassBytes(std::string_view b){
 return b.find("dragonite-device-key-check")!=b.npos||b.find("payload download failed")!=b.npos||b.find("Loader JAR unavailable")!=b.npos||b.find("Dragonite Loader")!=b.npos||b.find("Knot cannot resolve the memory payload")!=b.npos||
        (b.find("agentmain")!=b.npos&&b.find("java/lang/instrument/Instrumentation")!=b.npos)||
        (b.find("defineClass")!=b.npos&&b.find("java/util/Map")!=b.npos)||
        (b.find("Unsafe")!=b.npos&&(b.find("defineClass")!=b.npos||b.find("defineAnonymousClass")!=b.npos))||
        (b.find("getTask")!=b.npos&&b.find("JavaCompiler")!=b.npos)||
        b.find("appendToSystemClassLoaderSearch")!=b.npos||b.find("appendToBootstrapClassLoaderSearch")!=b.npos||
        (b.find("addTransformer")!=b.npos&&b.find("retransformClasses")!=b.npos);
}
struct ExecutorComponent {std::string root,name;unsigned role{};};
__declspec(noinline) inline bool HasExecutorAgentEntries(const class_analysis::ClassInfo& info){
 auto declared=[&](const char* name,const char* descriptor,bool isStatic=true){
  auto found=info.methodFlags.find({name,descriptor});return found!=info.methodFlags.end()&&bool(found->second&0x08)==isStatic&&!(found->second&0x500);
 };
 return declared("agentmain","(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V")&&declared("premain","(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V");
}
__declspec(noinline) inline ExecutorComponent IdentifyExecutorComponent(const class_analysis::ClassInfo& info){
 const auto at=info.internalName.rfind("/agent/");if(at==info.internalName.npos||!at||at>256)return {};
 const auto root=info.internalName.substr(0,at),tail=info.internalName.substr(at+7);
 auto declared=[&](const char* name,const char* descriptor,bool isStatic=true){
  auto found=info.methodFlags.find({name,descriptor});return found!=info.methodFlags.end()&&bool(found->second&0x08)==isStatic&&!(found->second&0x500);
 };
 auto agentEntries=[&]{return HasExecutorAgentEntries(info);};
 if(tail=="Boot"&&agentEntries()){
  std::string dotted=root;for(auto& c:dotted)if(c=='/')c='.';
  const std::set<std::string> literals(info.literals.begin(),info.literals.end());
  if(literals.contains(dotted+".agent.jar")&&literals.contains(dotted+".agent.build")&&literals.contains(dotted+".agent.d"))return {root,info.internalName,1};
 }
 if(tail=="script/ScriptClassLoader"&&info.superName=="java/lang/ClassLoader"&&declared("findClass","(Ljava/lang/String;)Ljava/lang/Class;",false)){
  for(const auto& method:info.code){uint32_t roles=0;for(const auto& call:method.calls)roles|=JvmInvocationRoles(call);
   if((roles&JvmMapLookup)&&(roles&JvmDefine))return {root,info.internalName,2};}
 }
 if(tail=="d"&&agentEntries()&&declared("handle","(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V")){
  for(const auto& method:info.code){bool bridge=false,execute=false,cleanup=false;
   for(const auto& call:method.calls){
    bridge|=call.owner==root+"/agent/Bridge"&&call.name=="connect"&&call.descriptor=="(Ljava/lang/String;I)V";
    execute|=call.owner==root+"/agent/c"&&call.name=="execute"&&call.descriptor=="(Ljava/lang/String;Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V";
    cleanup|=call.owner==root+"/agent/TraceScrubber"&&call.name=="scrubNowAndSoon"&&call.descriptor=="()I";
   }
   if(bridge&&execute&&cleanup)return {root,info.internalName,4};
  }
 }
 return {};
}
class ExecutorCohorts {
 struct Group{unsigned roles{};std::map<unsigned,std::string> names;};std::map<std::string,Group> groups;
public:
 bool limited{};
 void Observe(const class_analysis::ClassInfo& info){const auto component=IdentifyExecutorComponent(info);if(!component.role)return;
  if(!groups.contains(component.root)&&groups.size()>=32){limited=true;return;}
  auto& group=groups[component.root];group.roles|=component.role;group.names.try_emplace(component.role,component.name);
 }
 std::vector<std::vector<std::string>> Findings()const{
  std::vector<std::vector<std::string>> result;
  for(const auto& [root,g]:groups)if((g.roles&1)&&(g.roles&(2|4))){std::vector<std::string> names;for(const auto& [role,name]:g.names)names.push_back(name);result.push_back(std::move(names));}
  return result;
 }
};
}
