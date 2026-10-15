#pragma once
#include "scanner/ClassAnalysis.hpp"
namespace scanner {
inline std::string VoraClassEvidence(const class_analysis::ClassInfo& info){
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
 return {};
}
}
