#include "scanner/LocalArchiveRead.hpp"
#include <fstream>
#include <iostream>
#include <stdexcept>
int main(){try{
    unsigned count=0;auto expect=[&](bool value,const char* label){++count;if(!value)throw std::runtime_error(label);};
    auto root=std::filesystem::temp_directory_path()/L"RootLocalReadFixture";std::filesystem::create_directories(root);auto file=root/L"fixture.jar";
    {std::ofstream out(file,std::ios::binary);out<<"owned inert archive data";}
    std::atomic<bool> cancel=false;std::string bytes,reason;
    expect(scanner::ReadLocalArchive(file,1024,bytes,reason,cancel)&&bytes=="owned inert archive data","stable local byte read");
    expect(scanner::ReadLocalArchive(std::filesystem::path(L"\\\\?\\"+file.wstring()),1024,bytes,reason,cancel)&&bytes=="owned inert archive data","handle-derived extended local drive path");
    expect(!scanner::ReadLocalArchive(file,1,bytes,reason,cancel)&&bytes.empty(),"input bound before allocation");
    expect(!scanner::ReadLocalArchive(root/L"missing.jar",1024,bytes,reason,cancel),"missing file unavailable");
    expect(!scanner::ReadLocalArchive(root,1024,bytes,reason,cancel),"directory rejected");
    expect(!scanner::ReadLocalArchive(L"relative.jar",1024,bytes,reason,cancel),"unresolved relative path rejected");
    expect(!scanner::ReadLocalArchive(L"\\\\invalid.example\\share\\fixture.jar",1024,bytes,reason,cancel),"UNC rejected without open");
    expect(!scanner::ReadLocalArchive(L"\\\\?\\UNC\\invalid.example\\share\\fixture.jar",1024,bytes,reason,cancel),"extended UNC rejected without open");
    expect(!scanner::ReadLocalArchive(L"\\\\.\\PhysicalDrive0",1024,bytes,reason,cancel),"device namespace rejected without open");
    cancel=true;expect(!scanner::ReadLocalArchive(file,1024,bytes,reason,cancel)&&reason=="cancelled","cancellation");cancel=false;
    for(const DWORD access:{DWORD(GENERIC_WRITE),DWORD(DELETE)}){
        HANDLE competing=CreateFileW(file.c_str(),access,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
        expect(competing!=INVALID_HANDLE_VALUE,"owned competing handle available");
        const auto read=scanner::ReadLocalArchive(file,1024,bytes,reason,cancel);CloseHandle(competing);
        expect(!read&&bytes.empty(),"active write/delete access cannot yield trusted archive bytes");
        expect(scanner::ReadLocalArchive(file,1024,bytes,reason,cancel),"read recovers after competing handle closes");
    }
    auto link=root/L"redirect.jar";
    bool symbolic=CreateSymbolicLinkW(link.c_str(),file.c_str(),2)!=FALSE;
    if(symbolic){expect(!scanner::ReadLocalArchive(link,1024,bytes,reason,cancel),"symbolic redirect rejected");std::filesystem::remove(link);}
    else std::cout<<"SKIPPED symbolic-link fixture (creation privilege unavailable)\n";
    std::filesystem::remove(file);std::filesystem::remove(root);
    std::cout<<"PASS "<<count<<" local file bounds, cancellation, missing/UNC/redirect handling; owned files only\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<"\n";return 1;}}
