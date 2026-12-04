#pragma once
#include "scanner/EmbeddedPayload.hpp"
#include "scanner/JavaExecutorEvidence.hpp"
#include "scanner/ExecutorCohorts.hpp"
#include <deque>
#include <chrono>
#include <miniz.h>
#include <atomic>
#include <set>
namespace scanner {
struct EmbeddedExecutorArchive {size_t offset{},size{};std::vector<std::string> components;bool relocated{};};
struct EmbeddedExecutorReview {bool native{},limited{};size_t archives{},resources{},classes{};std::vector<EmbeddedExecutorArchive> findings;};
// Inspect complete bounded ZIPs inside a PE, including section data and overlays.
// EOCD/central-directory offsets select bytes; parsed class structure establishes identity.
inline EmbeddedExecutorReview InspectEmbeddedExecutors(std::string_view bytes,const std::atomic<bool>& cancel){
 EmbeddedExecutorReview out;if(bytes.size()>32*1024*1024){out.limited=true;return out;}
 if(!ValidateEmbeddedPe(bytes).extent)return out;out.native=true;
 size_t cursor=0,endRecords=0,decoded=0,codeBudget=512*1024,literalBudget=0,builderBudget=0;
 std::vector<std::pair<size_t,size_t>> inspected;size_t probes=0;auto started=std::chrono::steady_clock::now();
 while(!cancel.load()){
  const auto end=bytes.find(std::string_view("PK\x05\x06",4),cursor);if(end==bytes.npos)break;cursor=end+4;
  if(++endRecords>32){out.limited=true;break;}
  if(bytes.size()-end<22)continue;
  const auto disk=PayloadLe(bytes,end+4,2),directoryDisk=PayloadLe(bytes,end+6,2),diskCount=PayloadLe(bytes,end+8,2),count=PayloadLe(bytes,end+10,2);
  const auto directorySize=PayloadLe(bytes,end+12,4),directoryOffset=PayloadLe(bytes,end+16,4),comment=PayloadLe(bytes,end+20,2);
  if(disk||directoryDisk||!count||count!=diskCount||count>4096||directorySize>2*1024*1024||
     directorySize>end||directoryOffset>end-directorySize||comment>bytes.size()-end-22)continue;
  const size_t start=end-directorySize-directoryOffset,size=end+22+comment-start;
  if(size>16*1024*1024||bytes.substr(start,4)!=std::string_view("PK\x03\x04",4)||
     bytes.substr(end-directorySize,4)!=std::string_view("PK\x01\x02",4))continue;
  bool duplicate=false;for(const auto& previous:inspected)if(previous.second==size&&bytes.substr(previous.first,size)==bytes.substr(start,size))duplicate=true;
  if(duplicate)continue;inspected.emplace_back(start,size);
  if(out.archives>=8){out.limited=true;break;}
  mz_zip_archive zip{};if(!mz_zip_reader_init_mem(&zip,bytes.data()+start,size,0))continue;
  struct Close{mz_zip_archive& zip;~Close(){mz_zip_reader_end(&zip);}}close{zip};++out.archives;
  if(mz_zip_reader_get_num_files(&zip)!=count)continue;
  EmbeddedExecutorArchive found{start,size,{}};std::set<std::string> identities;ExecutorCohorts cohorts;
  // Prefixes only prioritize bounded complete reads. The full extraction must
  // pass ZIP CRC and class structure/call checks before evidence is accepted.
  std::deque<mz_uint> work;std::vector<mz_uint> ordinary;
  for(mz_uint entry=0;entry<count&&!cancel.load();++entry){
   if(probes>=4096||std::chrono::steady_clock::now()-started>std::chrono::seconds(2)){out.limited=true;ordinary.push_back(entry);continue;}
   ++probes;struct Prefix{std::string bytes;const std::atomic<bool>& cancel;};Prefix prefix{{},cancel};
   mz_zip_reader_extract_to_callback(&zip,entry,[](void* opaque,mz_uint64 offset,const void* data,size_t length)->size_t{
    auto& p=*static_cast<Prefix*>(opaque);if(p.cancel||offset)return 0;p.bytes.assign(static_cast<const char*>(data),std::min<size_t>(8192,length));return 0;
   },&prefix,0);
   if(RouteExecutorClassBytes(prefix.bytes))work.push_back(entry);else ordinary.push_back(entry);
  }
  for(auto entry:ordinary)work.push_back(entry);
  for(auto entry:work){if(cancel.load())break;
   mz_zip_archive_file_stat stat{};if(!mz_zip_reader_file_stat(&zip,entry,&stat))continue;
   if(stat.m_is_directory||stat.m_uncomp_size<10||stat.m_uncomp_size>256*1024)continue;
   if(out.resources>=512||stat.m_uncomp_size>8*1024*1024-decoded){out.limited=true;break;}
   ++out.resources;decoded+=static_cast<size_t>(stat.m_uncomp_size);
   std::string klass(static_cast<size_t>(stat.m_uncomp_size),'\0');
   if(!mz_zip_reader_extract_to_mem(&zip,entry,klass.data(),klass.size(),0))continue;
   if(klass.compare(0,4,"\xca\xfe\xba\xbe",4)!=0)continue;
   if(out.classes>=256){out.limited=true;break;}++out.classes;
   try{const auto info=class_analysis::ParseClass(klass,codeBudget,literalBudget,builderBudget);
    if(info.extent==klass.size()){
     cohorts.Observe(info);
     if(!VoraClassEvidence(info).empty()&&identities.insert(info.internalName).second)found.components.push_back(info.internalName);
    }
   }catch(const std::exception&){}
  }
  // Multiple independently parsed family components, not an archive filename,
  // launcher framework, unsigned status or arbitrary embedded ZIP.
  if(found.components.size()>=2&&!cancel.load())out.findings.push_back(std::move(found));
  else if(!cancel.load())for(auto& components:cohorts.Findings())out.findings.push_back({start,size,std::move(components),true});
  if(cohorts.limited)out.limited=true;
 }
 if(cancel.load())out.limited=true;return out;
}
}
