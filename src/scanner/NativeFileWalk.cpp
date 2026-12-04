#include "scanner/NativeFileWalk.hpp"
#include <algorithm>
#include <cctype>
namespace scanner::detail { namespace {
std::string Lower(std::string value) {
 std::transform(value.begin(),value.end(),value.begin(),[](unsigned char c){return char(std::tolower(c));});return value;
}
bool AnyPart(std::string_view text,const std::vector<std::string_view>& parts) {
 return std::any_of(parts.begin(),parts.end(),[&](auto p){return text.find(p)!=text.npos;});
}
}
__declspec(noinline) NativeFileWalk::NativeFileWalk(const std::filesystem::path& root)
 :current_(root,std::filesystem::directory_options::skip_permission_denied,error_){}
__declspec(noinline) bool NativeFileWalk::Next(const FileWalkPolicy& p,const std::atomic<bool>& cancel,
 size_t& visited,size_t maxVisited,size_t reported,size_t maxReported,FileWalkCandidate& out) {
 for(;;) {
  // The old for-loop advances after every processed candidate, including when
  // that candidate reaches the report limit or observes cancellation.
  if(advancePending_){current_.increment(error_);++visited;advancePending_=false;}
  if(current_==end_||cancel.load()||visited>=maxVisited||reported>=maxReported)return false;
  advancePending_=true;
  if(p.progress&&(visited&1023u)==0)p.progress(visited);
  if(error_||!current_->is_regular_file(error_))continue;
  FileWalkCandidate item;item.path=current_->path();item.lowerName=Lower(item.path.filename().string());
  if(std::find(p.excludedNames.begin(),p.excludedNames.end(),item.lowerName)!=p.excludedNames.end()||
     std::any_of(p.excludedPrefixes.begin(),p.excludedPrefixes.end(),[&](auto v){return item.lowerName.starts_with(v);}))continue;
  item.lowerPath=Lower(item.path.string());if(AnyPart(item.lowerPath,p.excludedPathParts))continue;
  const bool overrideAge=std::all_of(p.ageOverrideAll.begin(),p.ageOverrideAll.end(),[&](auto v){return item.lowerPath.find(v)!=item.lowerPath.npos;})&&AnyPart(item.lowerPath,p.ageOverrideAny);
  item.extension=Lower(item.path.extension().string());
  if(!p.extensions.empty()&&std::find(p.extensions.begin(),p.extensions.end(),item.extension)==p.extensions.end())continue;
  item.modified=current_->last_write_time(error_);item.timeError=bool(error_);
  const auto age=item.extension==p.alternateAgeExtension?p.alternateAge:p.age;
  if(!overrideAge&&(item.timeError||item.modified<p.now-age))continue;
  out=std::move(item);return true;
 }
}
}
