#pragma once
#include "scanner/ClassAnalysis.hpp"
#include <array>
#include <algorithm>
#include <map>
#include <string_view>
namespace scanner {
inline constexpr std::array<const char*,6> DragoniteMarkers{{"Dragonite",".dragonite","dragonite-device-key-check","Loader JAR unavailable","payload download failed","Dragonite Loader"}};
inline bool IsSuppliedDragoniteArchive(std::string_view hash){return hash=="e282a98836e5bc12f40b553a6561c1e1d813b81c2b3b85b7ed8f9349cf84bb7e";}
struct DragoniteComponent{std::string root;unsigned role{};};
// These identify static code components of the supplied loader, not execution.
inline DragoniteComponent IdentifyDragoniteComponent(const class_analysis::ClassInfo& info){
 auto literal=[&](const char* value){return std::find(info.literals.begin(),info.literals.end(),value)!=info.literals.end();};
 auto declared=[&](const std::string& name,const std::string& descriptor,bool isStatic){const auto i=info.methodFlags.find({name,descriptor});return i!=info.methodFlags.end()&&bool(i->second&8)==isStatic&&!(i->second&0x500);};
 const auto& name=info.internalName;if(name.size()>512||info.superName!="java/lang/Object")return {};
 auto rootFor=[&](const char* suffix){const std::string tail=suffix;return name.size()>tail.size()&&name.ends_with(tail)?name.substr(0,name.size()-tail.size()):std::string{};};
 if(auto root=rootFor("/compat/DeviceIdentity");!root.empty()){
  if(literal("Dragonite")&&literal(".dragonite")&&literal("dragonite-device-key-check")&&
     declared("loadOrCreate","(Ljava/nio/file/Path;)L"+root+"/compat/DeviceIdentity;",true)&&
     declared("proof","(Ljava/lang/String;JLjava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",false))return {root,1};
 }
 if(auto root=rootFor("/compat/NetBuf");!root.empty()){
  if(literal("payload download failed")&&declared("resolvePayload","()L"+root+"/compat/NetBuf$ResolvedPayload;",true)&&
     declared("downloadPayload","(L"+root+"/compat/KeyGate$AuthResult;Ljava/lang/String;Ljava/lang/String;)L"+root+"/compat/NetBuf$ResolvedPayload;",true)&&
     declared("deriveSessionKey","(Ljava/lang/String;)[B",true))return {root,2};
 }
 if(auto root=rootFor("/system/KnotBuf");!root.empty()){
  if(literal("net.fabricmc.loader.impl.lib.classtweaker.api.ClassTweakerReader")&&literal("net.fabricmc.loader.impl.lib.classtweaker.api.ClassTweaker")&&
     literal("net.fabricmc.loader.impl.accesswidener.AccessWidenerReader")&&literal("net.fabricmc.loader.impl.accesswidener.AccessWidener")&&
     declared("mountMemoryPayload","(Ljava/lang/ClassLoader;L"+root+"/system/ResourceArchive;)V",true)&&
     declared("loadAccessWidener","(L"+root+"/system/ResourceArchive;Ljava/lang/String;)V",false))return {root,4};
 }
 if(auto root=rootFor("/compat/LoaderRelease");!root.empty()&&literal("Loader JAR unavailable"))return {root,8};
 if(auto root=rootFor("/ApiMain");!root.empty()&&literal("Dragonite Loader")&&declared("main","([Ljava/lang/String;)V",true))return {root,16};
 return {};
}
class DragoniteCohorts {
 std::map<std::string,unsigned> groups;
public:
 void Observe(const class_analysis::ClassInfo& info){auto c=IdentifyDragoniteComponent(info);if(c.role&&(groups.contains(c.root)||groups.size()<32))groups[c.root]|=c.role;}
 bool Complete()const{for(const auto& [root,roles]:groups)if(roles==31)return true;return false;}
 bool CompleteRuntimeCore()const{for(const auto& [root,roles]:groups)if((roles&7)==7)return true;return false;}
};
}
