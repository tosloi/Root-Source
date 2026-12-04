// Exact production Prefetch routine, isolated to owned fixture directories only.
#include "scanner/WindowsHistoryChecks.cpp"
#include "scanner/UserSignatures.hpp"
#include "scanner/JournalRecordEvidence.hpp"
#ifdef ROOT_USE_VMP
#include "protection/Integrity.hpp"
#endif
#include <fstream>
#include <iostream>
#include <stdexcept>
struct OwnedFiles {
 std::filesystem::path root;std::vector<std::filesystem::path> files;bool created{};
 ~OwnedFiles(){if(!created)return;std::error_code ec;for(const auto& file:files)std::filesystem::remove(file,ec);std::filesystem::remove(root/L"Prefetch",ec);std::filesystem::remove(root,ec);}
 void Clear(){for(const auto& file:files)if(!std::filesystem::remove(file))throw std::runtime_error("Owned fixture cleanup failed");files.clear();}
};
int main(){try{
#ifdef ROOT_USE_VMP
 if(!protection::Initialize()||!protection::Healthy())return 10;
 struct Stop{~Stop(){protection::Shutdown();}} stop;
#endif
 if(scanner::UserSignatures.size()!=1005)return 11;
 wchar_t self[32768]{};if(!GetModuleFileNameW(nullptr,self,32768))return 12;
 OwnedFiles owned{std::filesystem::path(self).parent_path()/(L"owned-prefetch-"+std::to_wstring(GetCurrentProcessId()))};
 if(std::filesystem::exists(owned.root))throw std::runtime_error("Owned fixture path already exists");
 std::filesystem::create_directories(owned.root/L"Prefetch");owned.created=true;
 auto put=[](std::vector<unsigned char>& b,size_t at,uint32_t value){memcpy(b.data()+at,&value,4);};
 auto valid=[&](){std::vector<unsigned char> data(384*1024);put(data,0,30);memcpy(data.data()+4,"SCCA",4);put(data,12,uint32_t(data.size()));
  const std::wstring exe=L"CMD.EXE";memcpy(data.data()+16,exe.data(),exe.size()*2);
  const std::wstring path=(owned.root/L"not-created"/L"owned.cmd").wstring();put(data,0x64,0x70);put(data,0x68,uint32_t((path.size()+1)*2));memcpy(data.data()+0x70,path.data(),path.size()*2);return data;};
 const auto data=valid();
 auto write=[&](size_t index,const std::vector<unsigned char>& bytes){auto file=owned.root/L"Prefetch"/(std::to_wstring(index)+L".pf");owned.files.push_back(file);std::ofstream stream(file,std::ios::binary);stream.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());if(!stream)throw std::runtime_error("Owned fixture write failed");};
 unsigned checks=0;std::atomic<bool> cancel{};
 auto review=[&](size_t expected){scanner::ScanSummary summary;scanner::history_review::Context context{summary,cancel};auto begin=std::chrono::steady_clock::now();scanner::history_review::Prefetch(context,owned.root);size_t parsed=0;for(const auto& row:summary.activity)if(row.code=="prefetch")parsed=row.count;
  auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-begin).count();std::cout<<"Owned Prefetch files="<<owned.files.size()<<" parsed="<<parsed<<" expected="<<expected<<" cancel="<<cancel.load()<<" elapsed_ms="<<ms<<std::endl;
  bool scriptContext=false;for(const auto& note:summary.notes)scriptContext|=note.find(std::to_string(expected)+" CMD script references")!=std::string::npos;
  if(parsed!=expected||!scriptContext||!summary.detections.empty())throw std::runtime_error("Original-limit Prefetch coverage mismatch");++checks;};
 review(0);write(0,data);review(1);owned.Clear();
 for(size_t i=0;i<128;++i)write(i,data);review(128);
 // A 129th file is outside the existing artifact cap; order does not matter.
 write(128,data);review(128);cancel=true;review(0);cancel=false;owned.Clear();
 write(0,std::vector<unsigned char>(4*1024*1024+1));review(0);owned.Clear();
 scanner::ScanSummary journal;scanner::UsnJournalRecord record;record.fileName=".attach_pid123";record.extension=".attach_pid";scanner::RecordJournalContext(journal,123,record);
 if(journal.notes.size()!=1||!journal.detections.empty())throw std::runtime_error("Owned journal context positive missing");++checks;
 record.fileName=".attach_pid123extra";scanner::RecordJournalContext(journal,123,record);if(journal.notes.size()!=1)throw std::runtime_error("Malformed journal filename accepted");++checks;
#ifdef ROOT_USE_VMP
 if(!protection::VerifyNow()||!protection::Healthy())return 14;
#endif
 std::cout<<"PASS "<<checks<<" owned Prefetch/journal runtime controls; 128 artifacts,48MiB,3second limits unchanged\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
