#pragma once
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>
namespace scanner::history {
using Bytes=std::span<const unsigned char>;
inline uint32_t U32(Bytes b,size_t p){uint32_t n{};if(p<=b.size()&&4<=b.size()-p)std::memcpy(&n,b.data()+p,4);return n;}
inline uint16_t U16(Bytes b,size_t p){uint16_t n{};if(p<=b.size()&&2<=b.size()-p)std::memcpy(&n,b.data()+p,2);return n;}
inline std::string Lower(std::string s){for(auto& c:s)c=char(std::tolower(static_cast<unsigned char>(c)));return s;}
inline bool Name(std::string_view s){return s.size()>=3&&s.size()<=16&&std::all_of(s.begin(),s.end(),[](unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_';});}
inline bool Snowflake(std::string_view s){return s.size()>=17&&s.size()<=20&&s.front()!='0'&&std::all_of(s.begin(),s.end(),[](char c){return c>='0'&&c<='9';});}
__declspec(noinline) inline void MinecraftNames(std::string_view s,std::set<std::string>& out){
 for(const std::string_view marker:{"\"mcUsername\":\"","Adding session: ","[LC Accounts] Loaded content for ["}){
  size_t at=0;while(out.size()<64&&(at=s.find(marker,at))!=s.npos){at+=marker.size();size_t end=at;while(end<s.size()&&end-at<=16&&(std::isalnum(static_cast<unsigned char>(s[end]))||s[end]=='_'))++end;
   if(end<s.size()&&Name(s.substr(at,end-at))&&(s[end]=='"'||s[end]==']'||std::isspace(static_cast<unsigned char>(s[end]))))out.insert(std::string(s.substr(at,end-at)));}
 }
}
__declspec(noinline) inline void DiscordReferences(std::string_view s,std::set<std::string>& ids,std::map<std::string,std::string>* names=nullptr){
 constexpr std::string_view marker="AudioContextSettingsMigrated:";size_t at=0;
 while(ids.size()<128&&(at=s.find(marker,at))!=s.npos){at+=marker.size();size_t end=at;while(end<s.size()&&end-at<=20&&std::isdigit(static_cast<unsigned char>(s[end])))++end;
  if(end<s.size()&&Snowflake(s.substr(at,end-at)))ids.insert(std::string(s.substr(at,end-at)));}
 // This is a cached user list, not a list of authenticated accounts.
 at=0;while(ids.size()<128&&(at=s.find("_state.users",at))!=s.npos){auto part=s.substr(at,std::min(size_t(8192),s.size()-at));size_t p=0;
  while(ids.size()<128&&(p=part.find("\"id\":\"",p))!=part.npos){p+=6;auto end=part.find('"',p);if(end==part.npos)break;
   auto next=part.find("\"id\":\"",end),user=part.find("\"username\":\"",end);
   if(Snowflake(part.substr(p,end-p))&&user!=part.npos&&user-end<128&&(next==part.npos||user<next)){
    auto id=std::string(part.substr(p,end-p));ids.insert(id);
    const auto begin=user+12,finish=part.find('"',begin),boundary=part.find_first_of("{}",end);
    const bool sameObject=boundary==part.npos||finish<boundary;
    if(names&&sameObject&&finish!=part.npos&&finish>begin&&finish-begin<=80){auto name=std::string(part.substr(begin,finish-begin));
     if(std::all_of(name.begin(),name.end(),[](unsigned char c){return c>=32&&c!=127&&c!='\\';}))names->try_emplace(id,std::move(name));}
   }p=end;}
  at+=11;
 }
}
inline bool ClearedLog(uint32_t id,std::string_view provider){return (id==104&&provider=="Microsoft-Windows-Eventlog")||(id==1102&&provider=="Microsoft-Windows-Eventlog");}
inline bool StorageEvent(uint32_t id,std::string_view provider){return id==507&&provider=="Microsoft-Windows-Storage-ClassPnP";}
__declspec(noinline) inline bool RegistryValueDeleted(uint32_t id,std::string_view provider,const std::string& operation,const std::string& object,const std::string& value){
 if(id!=4657||provider!="Microsoft-Windows-Security-Auditing"||operation!="%%1906")return false;
 auto key=Lower(object),name=Lower(value);
 const std::string ifeo="\\registry\\machine\\software\\microsoft\\windows nt\\currentversion\\image file execution options\\";
 if(key.starts_with(ifeo)&&name=="debugger"){auto leaf=key.substr(ifeo.size());return leaf.size()>4&&leaf.ends_with(".exe")&&leaf.find('\\')==leaf.npos;}
 return key.starts_with("\\registry\\machine\\system\\controlset")&&key.find("\\services\\bam\\")!=key.npos&&key.find("\\usersettings\\s-1-")!=key.npos&&name.find('\\')!=name.npos&&name.ends_with(".exe");
}
// History state pairs are meaningful; a late process start is not a restart.
struct ServiceSequence {
 std::map<std::string,bool> stopped;std::set<std::string> restarted;
 void Add(const std::string& name,const std::string& state){if(state=="stopped")stopped[name]=true;else if(state=="running"){if(stopped[name])restarted.insert(name);stopped[name]=false;}}
};
struct Prefetch {bool valid{};std::string executable;std::vector<std::string> files;};
inline std::string AsciiUtf16(Bytes bytes){if(bytes.size()%2)return {};std::string out;for(size_t i=0;i<bytes.size();i+=2){const auto ch=U16(bytes,i);if(!ch)break;if(ch<32||ch>126)return {};out.push_back(char(ch));}return out;}
inline Prefetch ParsePrefetch(Bytes b){
 Prefetch out;if(b.size()<0x70||std::memcmp(b.data()+4,"SCCA",4))return out;
 const auto version=U32(b,0);if(version!=17&&version!=23&&version!=26&&version!=30&&version!=31)return out;
 if(U32(b,12)!=b.size())return out;
 out.executable=AsciiUtf16(b.subspan(16,60));if(out.executable.empty())return out;
 const size_t offset=U32(b,0x64),length=U32(b,0x68);
 if(offset<0x70||offset>b.size()||length>b.size()-offset||length%2||length>4*1024*1024)return {};
 size_t start=offset;for(size_t p=offset;p<offset+length;p+=2)if(!U16(b,p)){if(p>start&&out.files.size()<4096){auto text=AsciiUtf16(b.subspan(start,p-start));if(!text.empty()&&text.size()<2048)out.files.push_back(std::move(text));}start=p+2;}
 if(start!=offset+length)return {};out.valid=true;return out;
}
inline bool ScriptReference(const std::string& s){auto l=Lower(s);return l.ends_with(".cmd")||l.ends_with(".bat")||l.ends_with(".tpm");}
// Parse only cell boundaries in stable REGF/HBIN data. Never scan arbitrary
// bytes for NK/VK signatures or treat a free value in isolation as BAM history.
struct HiveHistory {bool valid{};size_t freeIfeo{},freeBam{};};
// Format-only native indexing; no history verdicts or scanner rule strings.
struct HiveCell {size_t data,size;bool free;};
__declspec(noinline) inline bool IndexHiveCells(Bytes b,size_t hbins,std::map<uint32_t,HiveCell>& cells,std::vector<uint32_t>& freeCells,const std::function<bool()>& stop){
 for(size_t base=4096;base<4096+hbins;){if(stop&&stop())return false;if(base+32>b.size()||std::memcmp(b.data()+base,"hbin",4)||U32(b,base+4)!=base-4096)return false;
  const size_t length=U32(b,base+8);if(length<4096||length%4096||length>4096+hbins-base)return false;
  for(size_t p=base+32;p<base+length;){int32_t raw{};std::memcpy(&raw,b.data()+p,4);if(!raw||raw==INT32_MIN)return false;size_t size=raw<0?size_t(-int64_t(raw)):size_t(raw);
   if(size<8||size%8||size>base+length-p||cells.size()>=250000)return false;cells.emplace(uint32_t(p-4096),HiveCell{p+4,size-4,raw>0});if(raw>0)freeCells.push_back(uint32_t(p-4096));p+=size;}
  base+=length;
 }
 return true;
}
__declspec(noinline) inline HiveHistory ParseHive(Bytes b,const std::function<bool()>& stop={}){
 HiveHistory out;if(b.size()<8192||b.size()>128ull*1024*1024||std::memcmp(b.data(),"regf",4)||U32(b,4)!=U32(b,8))return out;
 uint32_t checksum=0;for(size_t i=0;i<0x1fc;i+=4)checksum^=U32(b,i);if(checksum==0xffffffff)checksum=0xfffffffe;else if(!checksum)checksum=1;
 if(checksum!=U32(b,0x1fc))return out;
 const size_t hbins=U32(b,0x28);if(!hbins||hbins%4096||hbins>b.size()-4096)return out;
 std::map<uint32_t,HiveCell> cells;std::vector<uint32_t> freeCells;
 if(!IndexHiveCells(b,hbins,cells,freeCells,stop))return out;
 auto cell=[&](uint32_t off)->const HiveCell*{auto it=cells.find(off);return it==cells.end()?nullptr:&it->second;};
 auto nkName=[&](const HiveCell& c){if(c.size<0x4c||std::memcmp(b.data()+c.data,"nk",2))return std::string{};const auto len=U16(b,c.data+0x48);if(!len||len>512||len>c.size-0x4c)return std::string{};
  if(U16(b,c.data+2)&0x20){auto s=std::string(reinterpret_cast<const char*>(b.data()+c.data+0x4c),len);if(std::any_of(s.begin(),s.end(),[](unsigned char ch){return ch<32||ch>126;}))return std::string{};return Lower(s);}
  return Lower(AsciiUtf16(b.subspan(c.data+0x4c,len)));};
 size_t examined=0;for(const auto off:freeCells){if((++examined%256)==0&&stop&&stop())return out;const auto& c=cells.at(off);auto name=nkName(c);if(name.empty())continue;
  std::vector<std::string> chain{name};std::set<uint32_t> seen{off};const HiveCell* current=&c;bool validChain=false;
  for(int depth=0;depth<32;++depth){auto parent=U32(b,current->data+0x10);if(parent==0xffffffff){validChain=true;break;}if(!seen.insert(parent).second)break;current=cell(parent);if(!current)break;auto n=nkName(*current);if(n.empty())break;chain.push_back(n);}
  if(!validChain)continue;
  auto contains=[&](std::string_view n){return std::find(chain.begin(),chain.end(),n)!=chain.end();};
  const bool ifeo=chain.size()>2&&chain[1]=="image file execution options"&&contains("currentversion")&&contains("windows nt")&&name.ends_with(".exe");
  const bool bam=contains("bam")&&contains("usersettings")&&name.starts_with("s-1-");if(!ifeo&&!bam)continue;
  const auto count=U32(b,c.data+0x24);auto list=cell(U32(b,c.data+0x28));if(!list||count>4096||uint64_t(count)*4>list->size)continue;bool matched=false;
  for(uint32_t i=0;i<count;++i){auto v=cell(U32(b,list->data+i*4));if(!v||v->size<20||std::memcmp(b.data()+v->data,"vk",2))continue;
   const auto len=U16(b,v->data+2);if(!len||len>2048||len>v->size-20)continue;
   auto vn=(U16(b,v->data+0x10)&1)?std::string(reinterpret_cast<const char*>(b.data()+v->data+20),len):AsciiUtf16(b.subspan(v->data+20,len));vn=Lower(vn);
   const auto raw=U32(b,v->data+4),size=raw&0x7fffffff,type=U32(b,v->data+0xc);auto data=cell(U32(b,v->data+8));
   if(raw&0x80000000)continue;if(!data||size>data->size)continue;
   if(ifeo&&vn=="debugger"&&(type==1||type==2)&&size>=4&&size<=32768&&!AsciiUtf16(b.subspan(data->data,size)).empty())matched=true;
   if(bam&&type==3&&size>=24&&vn.find('\\')!=vn.npos&&vn.ends_with(".exe")){uint64_t ft{};std::memcpy(&ft,b.data()+data->data,8);if(ft>=125911584000000000ull&&ft<157469184000000000ull)matched=true;}
  }
  if(matched){if(ifeo)++out.freeIfeo;else ++out.freeBam;}
 }
 out.valid=true;return out;
}
}
