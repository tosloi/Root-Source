#pragma once
#include "scanner/MemoryScanner.hpp"
#include "scanner/ContextObservations.hpp"
#include "json.hpp"
#include <Windows.h>
#include <filesystem>
#include <set>
#include <chrono>
#include <string>
namespace scanner {
inline bool BoundedObserverJson(std::string_view text){
 unsigned depth=0;bool quoted=false,escape=false;
 for(char c:text){if(quoted){if(escape)escape=false;else if(c=='\\')escape=true;else if(c=='"')quoted=false;continue;}
  if(c=='"')quoted=true;else if(c=='{'||c=='['){if(++depth>16)return false;}else if(c=='}'||c==']'){if(!depth)return false;--depth;}}
 return !depth&&!quoted;
}
struct JvmObserverReview {
 bool header{},limited{},baseline{},ended{};size_t classes{},reclaimed{},bindings{},errors{};uint64_t sequence{};
 std::vector<std::string> combatClasses,rotationClasses;
 std::set<uint64_t> tags,freed;std::vector<std::string> examples;
 bool Consume(const nlohmann::json& j,uint32_t pid,uint64_t birth){
  if(!j.is_object()||j.size()>20)return false;
  auto kind=j.value("kind",std::string{});const auto next=j.at("sequence").get<uint64_t>();
  if(next!=sequence+1)return false;sequence=next;
  if(!header){if(kind!="header"||j.at("schema")!=1||j.at("pid")!=pid||j.at("birth")!=birth)return false;header=true;return true;}
  if(kind=="header")return false;
  if(kind=="class_baseline"||kind=="class_prepared"){
   auto tag=j.at("tag").get<uint64_t>();auto name=j.at("signature").get<std::string>();
   if(!tag||name.empty()||name.size()>4096||!tags.insert(tag).second)return false;
   ++classes;if(examples.size()<32)examples.push_back(name);
  }else if(kind=="class_object_freed"){
   auto tag=j.at("tag").get<uint64_t>();if(!tags.contains(tag)||!freed.insert(tag).second)return false;++reclaimed;
  }else if(kind=="native_binding"){
   if(j.at("owner").get<std::string>().size()>4096||j.at("name").get<std::string>().size()>512||j.at("descriptor").get<std::string>().size()>4096)return false;
   ++bindings;
  }else if(kind=="class_code_review"){
   const auto name=j.at("class").get<std::string>();if(name.empty()||name.size()>4096)return false;
   if(combatClasses.size()+rotationClasses.size()>=128){limited=true;return true;}
   if(j.at("attack").get<bool>())combatClasses.push_back(name);
   if(j.at("rotation").get<bool>())rotationClasses.push_back(name);
  }else if(kind=="code_limit"||kind=="code_unavailable"){++errors;
  }else if(kind=="baseline_complete"){baseline=j.at("error")==0;if(!baseline)++errors;
  }else if(kind=="event_setup"||kind=="callback_setup"||kind=="capabilities"){if(j.at("error")!=0)++errors;
  }else if(kind=="limit")limited=true;
  else if(kind=="vm_death")ended=true;
  else return false;
  return true;
 }
};
inline void ReviewJvmObserverHistory(HANDLE process,ScanSummary& summary,const std::atomic<bool>& cancel){
 if(cancel.load())return;
 FILETIME born{},e{},k{},u{};auto pid=GetProcessId(process);
 if(!pid||!GetProcessTimes(process,&born,&e,&k,&u)){summary.activity.push_back({"jvm_observer","unavailable",0});return;}
 const auto birth=(uint64_t(born.dwHighDateTime)<<32)|born.dwLowDateTime;
 wchar_t temp[32768]{};const auto n=GetTempPathW(32768,temp);if(!n||n>=32768)return;
 const auto path=std::filesystem::path(temp)/L"RootJvmObserver"/(L"session-"+std::to_wstring(pid)+L"-"+std::to_wstring(birth)+L".jsonl");
 HANDLE file=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 if(file==INVALID_HANDLE_VALUE){summary.activity.push_back({"jvm_observer","unavailable",0});summary.notes.push_back("Optional JVM observer recording unavailable for this PID and creation time; no earlier class or unload history is inferred.");return;}
 struct Close{HANDLE h;~Close(){CloseHandle(h);}}close{file};
 FILE_ATTRIBUTE_TAG_INFO attributes{};LARGE_INTEGER size{};
 if(!GetFileInformationByHandleEx(file,FileAttributeTagInfo,&attributes,sizeof(attributes))||(attributes.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))||!GetFileSizeEx(file,&size)||size.QuadPart<=0||size.QuadPart>33*1024*1024){summary.activity.push_back({"jvm_observer","unavailable",0});return;}
 std::string bytes(size_t(size.QuadPart),'\0');DWORD got{};
 if(!ReadFile(file,bytes.data(),DWORD(bytes.size()),&got,nullptr)||got!=bytes.size()){summary.activity.push_back({"jvm_observer","unavailable",0});return;}
 JvmObserverReview review;size_t pos=0;bool invalid=false;const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
 try{while(pos<bytes.size()&&!cancel.load()){
  if(review.sequence>100001||std::chrono::steady_clock::now()>deadline){review.limited=true;break;}
  const auto end=bytes.find('\n',pos);if(end==bytes.npos){review.limited=true;break;}if(end-pos>32768||!BoundedObserverJson(std::string_view(bytes).substr(pos,end-pos))){invalid=true;break;}
  auto j=nlohmann::json::parse(bytes.begin()+pos,bytes.begin()+end, nullptr,false);if(j.is_discarded()||!review.Consume(j,pid,birth)){invalid=true;break;}pos=end+1;
 }}catch(...){invalid=true;}
 FILETIME again{};if(cancel.load())return;
 if(invalid||!review.header||!GetProcessTimes(process,&again,&e,&k,&u)||CompareFileTime(&born,&again)){summary.activity.push_back({"jvm_observer","unavailable",0});return;}
 for(const auto* entries:{&review.combatClasses,&review.rotationClasses})if(!entries->empty()){
  Detection d;d.message=entries==&review.combatClasses?"Recorded class-load combat code (review)":"Recorded class-load aim code (review)";d.hits=entries->size();d.severity=Severity::Suspicious;
  d.evidence="The optional startup observer analyzed class bytes supplied to a JVMTI class-file-load callback and recorded connected typed combat/rotation instruction patterns. The callback does not establish successful class definition, invocation or cheating. Legitimate combat/input/camera mods can match. Records persist after unloading but are local and not independently authenticated. Class: "+entries->front();summary.detections.push_back(std::move(d));
 }
 const bool limited=review.limited||review.errors||!review.baseline;
 summary.activity.push_back({"jvm_observer",limited?"limited":"observed",review.classes});
 summary.activity.push_back({"jvm_observer_history",limited?"limited":"observed",review.reclaimed});
 RecordContextObservation(summary,"Optional local JVMTI observer recorded "+std::to_string(review.classes)+" class identities, "+std::to_string(review.bindings)+" native bindings and "+std::to_string(review.reclaimed)+" tagged class-object reclamations for this PID and process creation time. Records are local and not independently authenticated. Reclamation can be normal GC/class unloading; it is not self-destruct or cheating. Capability records describe only Root's observer environment, not other agents. Earlier events and classes are retained even after unloading; missing or bounded-out events remain unknown.");
#ifdef ROOT_TECHNICAL_REPORT
 for(const auto& name:review.examples)summary.notes.push_back("Recorded JVM class identity (historical local observer, not proof of cheating): "+name);
#endif
}
}
