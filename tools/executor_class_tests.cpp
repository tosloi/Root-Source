#include "scanner/JavaExecutorEvidence.hpp"
#include "scanner/JournalChecks.hpp"
#include "scanner/ModScanner.hpp"
#include <miniz.h>
#include <fstream>
#include <iostream>
#include <stdexcept>
static std::string Read(const char* path){std::ifstream f(path,std::ios::binary);if(!f)throw std::runtime_error("Fixture unavailable");return {std::istreambuf_iterator<char>(f),{}};}
static scanner::class_analysis::ClassInfo Parse(const std::string& b){size_t c=128*1024,l=0,a=0;return scanner::class_analysis::ParseClass(b,c,l,a);}
int main(int argc,char** argv){try{
 if(argc!=3&&argc!=4)throw std::runtime_error("Expected compiled bootstrap and loader fixture paths; no Java code will run");
 std::vector<std::string> files{Read(argv[1]),Read(argv[2])};if(argc==4)files.push_back(Read(argv[3]));
 for(const auto& bytes:files){const auto info=Parse(bytes);if(info.extent!=bytes.size()||scanner::VoraClassEvidence(info).empty())throw std::runtime_error("Actual compiled class missed");
  auto altered=bytes;size_t at=0;while((at=altered.find("com/vora/",at))!=std::string::npos){altered.replace(at,9,"com/test/");at+=9;}
  if(!scanner::VoraClassEvidence(Parse(altered)).empty())throw std::runtime_error("Ordinary renamed loader/bootstrap falsely identified");
  bool rejected=false;try{auto partial=Parse(bytes.substr(0,bytes.size()/2));rejected=scanner::VoraClassEvidence(partial).empty();}catch(...){rejected=true;}
  if(!rejected)throw std::runtime_error("Truncated class accepted");
 }
 auto spoof=Parse(files[0]);spoof.declaredMethods.clear();if(!scanner::VoraClassEvidence(spoof).empty())throw std::runtime_error("Name/key-only spoof accepted");
 spoof=Parse(files[1]);spoof.code.clear();if(!scanner::VoraClassEvidence(spoof).empty())throw std::runtime_error("Loader without reachable calls accepted");
 const auto dir=std::filesystem::absolute("output/executor-class-tests");std::filesystem::create_directories(dir/"mods");
 const auto jar=dir/"mods"/"unrelated-name.jar";mz_zip_archive zip{};
 if(!mz_zip_writer_init_file(&zip,jar.string().c_str(),0))throw std::runtime_error("Archive fixture unavailable");
 for(size_t i=0;i<files.size();++i){const auto entry="unrelated/"+std::to_string(i)+".class";if(!mz_zip_writer_add_mem(&zip,entry.c_str(),files[i].data(),files[i].size(),MZ_BEST_SPEED))throw std::runtime_error("Archive fixture write failed");}
 mz_zip_writer_finalize_archive(&zip);mz_zip_writer_end(&zip);
 std::atomic<bool> stop=false;scanner::ScanSummary archive;
 scanner::ScanMods("javaw.exe --gameDir \""+dir.string()+"\"",archive,stop);size_t found=0;
 for(const auto& d:archive.detections)if(d.message.starts_with("Vora Java executor components (review):")&&d.fileHash.size()==64)++found;
 if(found!=files.size())throw std::runtime_error("Archive path-independent component review missed");
 std::vector<void*> allocations;for(const auto& bytes:files){auto p=VirtualAlloc(nullptr,128*1024,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!p)throw std::runtime_error("Inert allocation unavailable");memcpy(p,bytes.data(),bytes.size());allocations.push_back(p);}
 scanner::ScanSummary memory;scanner::CheckMemoryInjections(GetCurrentProcess(),GetCurrentProcessId(),{},memory,stop);
 for(auto p:allocations)VirtualFree(p,0,MEM_RELEASE);
 size_t observed=0;for(const auto& d:memory.detections)if(d.message.starts_with("Vora executor class bytes observed (review):")&&d.evidence.find("do not prove")!=std::string::npos)++observed;
 std::filesystem::remove(jar);
 if(observed!=files.size())throw std::runtime_error("Inert memory copies missed or claims overstated");
 std::cout<<"PASS actual compiled bootstrap/loader, inherited defineClass calls, renamed archive entries, ordinary-loader negatives, typed-entry/call negatives, truncation, stable inert memory review; no agent or script executed\n";
 return 0;
 }catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
