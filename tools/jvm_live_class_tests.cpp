#include "scanner/JvmLiveClasses.hpp"
#include <iostream>
#include <fstream>
int main(int argc,char**argv){unsigned checks=0;auto check=[&](bool v){++checks;if(!v)throw std::runtime_error("live class control");};try{
 std::string text="123:\njava.lang.Object/null\n|--thdi.q/0x1234\n|  |--thdi.c/0x1234\n|  |--thdi.h/0x1234\n|--thdi.a/0x1234\n";
 auto rows=scanner::ParseLiveClasses(text,123);check(rows.size()==4);check(scanner::HasThdiClassCohort(rows));check(scanner::ParseLiveClasses(text,124).empty());
 auto different=rows;different[2].loader="0x9999";check(!scanner::HasThdiClassCohort(different));auto noParent=rows;noParent[1].parent="java.lang.Object";check(!scanner::HasThdiClassCohort(noParent));auto partial=rows;partial.pop_back();check(!scanner::HasThdiClassCohort(partial));check(scanner::ParseLiveClasses("123:\n|  |--thdi.h/0x1\n",123).empty());check(scanner::ParseLiveClasses("123:\n|--thdi.q/not-hex\n",123).empty());
 std::string interfaces=R"(123:
java.lang.Object/null
|--fixture.Interface/null (intf)
)";
 check(scanner::ParseLiveClasses(interfaces,123).size()==1);
 if(argc==4&&std::string(argv[3])=="--negative"){auto pid=std::stoul(argv[1]);SetEnvironmentVariableW(L"ROOT_JCMD_PATH",std::filesystem::path(argv[2]).c_str());HANDLE p=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);check(p!=nullptr);scanner::ScanSummary summary;std::atomic<bool> cancel{};scanner::ReviewLiveJvmClasses(p,summary,cancel);CloseHandle(p);check(summary.activity.size()==1&&summary.activity[0].status=="observed");check(summary.detections.empty());}
 if(argc==3){auto pid=std::stoul(argv[1]);SetEnvironmentVariableW(L"ROOT_JCMD_PATH",std::filesystem::path(argv[2]).c_str());HANDLE p=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);check(p!=nullptr);scanner::ScanSummary summary;std::atomic<bool> cancel{};scanner::ReviewLiveJvmClasses(p,summary,cancel);CloseHandle(p);for(const auto& d:summary.detections)std::cout<<d.message<<"\n";check(summary.activity.size()==1&&summary.activity[0].status=="observed");check(summary.detections.size()==1);std::cout<<"LIVE classes="<<summary.activity[0].count<<"\n";}
 std::cout<<"PASS "<<checks<<" live structured class, loader, inheritance, PID and malformed controls\n";return 0;
 }catch(const std::exception&e){std::cerr<<e.what();return 1;}}
