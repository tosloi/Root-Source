#include "scanner/NativeFileWalk.hpp"
#include <Windows.h>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
using namespace scanner::detail;namespace fs=std::filesystem;
struct OwnedFiles {
 fs::path root;std::vector<fs::path> created;
 OwnedFiles(){root=fs::current_path()/"output"/("NativeFileWalkOwned-"+std::to_string(GetCurrentProcessId())+"-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  if(fs::exists(root)||!fs::create_directories(root))throw std::runtime_error("Owned directory creation failed");created.push_back(root);}
 void Dir(const fs::path& p){if(!fs::create_directory(root/p))throw std::runtime_error("Owned subdirectory failed");created.push_back(root/p);}
 void File(const fs::path& p,fs::file_time_type at){std::ofstream f(root/p);if(!f)throw std::runtime_error("Owned file failed");created.push_back(root/p);f<<"inert metadata only";f.close();fs::last_write_time(root/p,at);}
 ~OwnedFiles(){for(auto i=created.rbegin();i!=created.rend();++i){std::error_code ec;fs::remove(*i,ec);}}
};
int main(){try {
 unsigned checks=0;auto expect=[&](bool v,const char* name){if(!v)throw std::runtime_error(name);++checks;};OwnedFiles f;
 const auto now=fs::file_time_type::clock::now();f.Dir("skip");f.Dir("historical");
 f.File("fresh.TXT",now-std::chrono::minutes(5));f.File("stale.TXT",now-std::chrono::hours(2));
 f.File("current.EXE",now-std::chrono::minutes(5));f.File("older.EXE",now-std::chrono::minutes(20));
 f.File("omit.TXT",now);f.File("copy (1).TXT",now);f.File("skip/fresh.TXT",now);
 f.File("historical/marked.TXT",now-std::chrono::hours(24));f.File("historical/ordinary.TXT",now-std::chrono::hours(24));
 f.File("skip/historical_marked.TXT",now-std::chrono::hours(24));f.File("noise.BIN",now);
 FileWalkPolicy p;p.now=now;p.age=std::chrono::hours(1);p.alternateAge=std::chrono::minutes(10);p.alternateAgeExtension=".exe";
 p.excludedNames={"omit.txt"};p.excludedPrefixes={"copy ("};p.excludedPathParts={"\\skip\\","/skip/"};
 p.extensions={".txt",".exe"};p.ageOverrideAll={"historical"};p.ageOverrideAny={"marked"};std::atomic<bool> cancel=false;
 {NativeFileWalk w(f.root);FileWalkCandidate c;size_t visited=0;std::set<std::string> names;
  while(w.Next(p,cancel,visited,100,0,10,c)){names.insert(c.lowerName);expect(!c.timeError&&(c.extension==".txt"||c.extension==".exe"),"candidate metadata identity");}
  expect(names==std::set<std::string>{"fresh.txt","current.exe","marked.txt"},"case, exclusions, recency override and alternate extension age");
  expect(visited==13,"visited count includes all files and directories");}
 {NativeFileWalk w(f.root);FileWalkCandidate c;size_t v=0;while(w.Next(p,cancel,v,5,0,10,c)){}expect(v==5,"shared visited cap remains exact");}
 {NativeFileWalk w(f.root);FileWalkCandidate c;size_t v=0;expect(w.Next(p,cancel,v,100,0,1,c),"first candidate before report limit");auto before=v;expect(!w.Next(p,cancel,v,100,1,1,c)&&v==before+1,"pending for-loop advancement before report stop");}
 {NativeFileWalk w(f.root);FileWalkCandidate c;size_t v=0;cancel=true;expect(!w.Next(p,cancel,v,100,0,10,c)&&v==0,"cancellation before first entry");cancel=false;}
 {NativeFileWalk w(f.root);FileWalkCandidate c;size_t v=0;expect(w.Next(p,cancel,v,100,0,10,c),"candidate before cancellation");auto before=v;cancel=true;expect(!w.Next(p,cancel,v,100,0,10,c)&&v==before+1,"pending advancement before cancellation");cancel=false;}
 {NativeFileWalk w(f.root);FileWalkCandidate c;size_t v=0;expect(!w.Next(p,cancel,v,100,0,0,c)&&v==0,"zero report allowance does not traverse");}
 {NativeFileWalk w(f.root/"missing");FileWalkCandidate c;size_t v=0;expect(!w.Next(p,cancel,v,100,0,10,c)&&v==0,"missing root has no entries");}
 std::cout<<"PASS "<<checks<<" owned metadata-walk selection and stop checks\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
