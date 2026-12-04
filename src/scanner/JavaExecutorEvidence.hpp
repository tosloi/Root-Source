#pragma once
#include "scanner/ClassAnalysis.hpp"
namespace scanner {
__declspec(noinline) inline std::string VoraClassEvidence(const class_analysis::ClassInfo& info){
 const auto declared=[&](const char* name,const char* descriptor){return info.declaredMethods.contains({name,descriptor});};
 const std::set<std::string> literals(info.literals.begin(),info.literals.end());
 if(info.internalName=="com/vora/agent/Boot"&&declared("agentmain","(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V")&&
    declared("premain","(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V")&&literals.contains("vora.agent.jar")&&literals.contains("vora.agent.build"))
  return "declared Vora bootstrap class, both typed instrumentation entry points and its two agent-property keys";
 if(info.internalName=="com/vora/agent/script/ScriptClassLoader"&&info.superName=="java/lang/ClassLoader"&&
    declared("findClass","(Ljava/lang/String;)Ljava/lang/Class;"))for(const auto& method:info.code){
  uint32_t roles=0;for(const auto& call:method.calls)roles|=JvmInvocationRoles(call);
  if((roles&JvmDefine)&&(roles&JvmMapLookup))return "declared Vora script class loader, direct ClassLoader superclass, typed findClass and reachable Map.get/defineClass calls";
 }
 // Updated agent dispatch component: typed declarations plus connected method
 // references identify the supplied family; execution is still unverified.
 if(info.internalName=="com/vora/agent/d"&&declared("premain","(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V")&&
    declared("agentmain","(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V")&&
    declared("handle","(Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V"))for(const auto& method:info.code){
  bool bridge=false,executor=false,scrubber=false;
  for(const auto& call:method.calls){
   bridge|=call.owner=="com/vora/agent/Bridge"&&call.name=="connect"&&call.descriptor=="(Ljava/lang/String;I)V";
   executor|=call.owner=="com/vora/agent/c"&&call.name=="execute"&&call.descriptor=="(Ljava/lang/String;Ljava/lang/String;Ljava/lang/instrument/Instrumentation;)V";
   scrubber|=call.owner=="com/vora/agent/TraceScrubber"&&call.name=="scrubNowAndSoon"&&call.descriptor=="()I";
  }
  if(bridge&&executor&&scrubber)return "declared Vora dispatch class, typed agent entry points/handle and reachable bridge, script dispatch and cleanup calls in one method";
 }
 return {};
}
}
