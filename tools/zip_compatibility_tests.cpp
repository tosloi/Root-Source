#include "scanner/ZipDirectoryCompatibility.hpp"
#include <miniz.h>
#include <iostream>
#include <stdexcept>

namespace {
unsigned checks=0;
void expect(bool value,const char* name){++checks;if(!value)throw std::runtime_error(name);}
void word(std::string& s,unsigned x){s+=char(x);s+=char(x>>8);}
void dword(std::string& s,unsigned x){word(s,x);word(s,x>>16);}
void put(std::string& s,size_t p,unsigned x){s[p]=char(x);s[p+1]=char(x>>8);}
struct Fixture {std::string bytes;size_t directoryCentral{},central{},end{},descriptor{};};
Fixture make(bool descriptor,bool signedDescriptor,bool omitDescriptor=false){
 Fixture f;auto& s=f.bytes;const std::string name="empty/";const unsigned flags=descriptor?8:0;
 dword(s,0x04034b50);word(s,20);word(s,flags);word(s,0);dword(s,0);dword(s,0);dword(s,descriptor&&!omitDescriptor?0:2);dword(s,0);word(s,name.size());word(s,0);s+=name;s.append("\x03\x00",2);
 if(descriptor&&!omitDescriptor){f.descriptor=s.size();if(signedDescriptor)dword(s,0x08074b50);dword(s,0);dword(s,2);dword(s,0);}
 const unsigned fileOffset=unsigned(s.size());const std::string file="ordinary.txt",content="ordinary content";const auto crc=mz_crc32(0,reinterpret_cast<const unsigned char*>(content.data()),content.size());
 dword(s,0x04034b50);word(s,20);word(s,0);word(s,0);dword(s,0);dword(s,crc);dword(s,content.size());dword(s,content.size());word(s,file.size());word(s,0);s+=file;s+=content;
 f.central=s.size();f.directoryCentral=s.size();
 auto central=[&](const std::string& n,unsigned fl,unsigned sum,unsigned compressed,unsigned bytes,unsigned offset){dword(s,0x02014b50);word(s,20);word(s,20);word(s,fl);word(s,0);dword(s,0);dword(s,sum);dword(s,compressed);dword(s,bytes);word(s,n.size());word(s,0);word(s,0);word(s,0);word(s,0);dword(s,0);dword(s,offset);s+=n;};
 central(name,flags,0,2,0,0);central(file,0,crc,content.size(),content.size(),fileOffset);
 f.end=s.size();dword(s,0x06054b50);word(s,0);word(s,0);word(s,2);word(s,2);dword(s,f.end-f.central);dword(s,f.central);word(s,0);return f;
}
}
int main(){try{
 for(unsigned form=0;form<4;++form){auto f=make(form!=0,form==2,form==3);const auto before=f.bytes;std::string fixed;
  expect(scanner::NormalizeEmptyZipDirectories(f.bytes,fixed),"supported empty-directory form");expect(f.bytes==before,"original bytes unchanged");
  mz_zip_archive z{};expect(mz_zip_reader_init_mem(&z,fixed.data(),fixed.size(),0)!=0,"strict ZIP reader accepts compatibility copy");
  char text[16]{};expect(mz_zip_reader_extract_file_to_mem(&z,"ordinary.txt",text,sizeof(text),0)!=0&&std::string_view(text,sizeof(text))=="ordinary content","ordinary file CRC and extraction preserved");mz_zip_reader_end(&z);
  put(fixed,8,8);expect(!scanner::NormalizeEmptyZipDirectories(fixed,f.bytes),"valid deflated directories need no repair");
 }
 for(unsigned mutation=0;mutation<10;++mutation){auto f=make(true,true);auto& s=f.bytes;switch(mutation){
  case 0:s[30]='X';break;case 1:s[36]=1;break;case 2:s[f.directoryCentral+16]=1;break;case 3:s[f.directoryCentral+24]=1;break;
  case 4:s[f.directoryCentral+46+5]='x';break;case 5:s[f.descriptor+8]=3;break;case 6:s[f.end+10]=3;break;
  case 7:s[f.directoryCentral+8]|=1;break;case 8:s[f.end+4]=1;break;case 9:s.resize(s.size()-1);break;
 }
 std::string fixed="old";expect(!scanner::NormalizeEmptyZipDirectories(s,fixed)&&fixed.empty(),"inconsistent, encrypted or nonempty records rejected");}
 std::string fixed;expect(!scanner::NormalizeEmptyZipDirectories("PK",fixed),"truncated archive rejected");
 std::cout<<"PASS "<<checks<<" ZIP directory compatibility controls; no extraction to disk\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
