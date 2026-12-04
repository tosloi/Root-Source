#pragma once
#include "scanner/ClientFamilies.hpp"
#include "../../third_party/json.hpp"
#include <set>
#include <stdexcept>
namespace scanner {
// Naming declarations are review context. A parsed own class AND a separate
// metadata declaration must agree before the archive can receive a warning.
inline bool ReadClientFamilyDeclarations(std::string_view text,std::set<std::string>& names){
 if(text.size()>65536)return false;
 try{
  auto value=nlohmann::json::parse(text.begin(),text.end(),[](int depth,nlohmann::json::parse_event_t,nlohmann::json&){if(depth>16)throw std::runtime_error("metadata nesting limit");return true;},false);
  if(value.is_discarded()||!value.is_object())return false;
  auto observe=[&](const nlohmann::json& object){
   if(!object.is_object())return;
   for(auto key:{"id","modId"})if(object.contains(key)&&object[key].is_string())if(const auto* family=MatchClientModId(object[key].get_ref<const std::string&>()))names.insert(family->name);
   if(object.contains("package")&&object["package"].is_string())if(const auto match=MatchClientPackage(object["package"].get_ref<const std::string&>());match.family)names.insert(match.family->name);
  };
  observe(value);if(value.contains("quilt_loader"))observe(value["quilt_loader"]);return true;
 }catch(const std::exception&){return false;}
}
}
