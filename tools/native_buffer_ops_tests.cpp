#include "scanner/NativeBufferOps.hpp"
#include <array>
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <vector>
#include <cstring>
using namespace scanner::detail;
int main(){
 size_t checks=0;
 auto expect=[&](bool ok){if(!ok)throw std::runtime_error("Native buffer boundary check failed");++checks;};
 const std::vector<unsigned char> bytes{9,1,2,3,0,1,8,3,0,0};
 expect(FindBufferCandidate(bytes,0,bytes.size(),{{1,-1,3}})==1);
 expect(FindBufferCandidate(bytes,2,bytes.size(),{{1,-1,3}})==5);
 expect(FindBufferCandidate(bytes,0,1,{{1,2}})==NoBufferCandidate);
 expect(FindBufferCandidate(bytes,0,2,{{1,2,3}})==1); // end bounds starts, not complete-prefix extent
 expect(FindBufferCandidate(bytes,2,5,{{1,-1,3}})==NoBufferCandidate);
 expect(FindBufferCandidate(bytes,0,100,{{8,3,0,0,1}})==NoBufferCandidate);
 expect(FindBufferCandidate(bytes,0,100,{{},{256},{-1,2,3}})==1);
 expect(FindBufferCandidate(bytes,100,200,{{-1}})==NoBufferCandidate);
 expect(FindBufferCandidate({},0,10,{{1}})==NoBufferCandidate);
 expect(FindNonzeroByte(bytes,4,5)==NoBufferCandidate);
 expect(FindNonzeroByte(bytes,4,8)==5);
 expect(FindNonzeroByte(bytes,10,100)==NoBufferCandidate);
 expect(FindBufferText(std::string_view("x\0ab",4),std::string_view("\0a",2))==1);
 expect(FindBufferText("ababa","aba",1)==2);
 expect(FindBufferText("abc","",4)==std::string_view::npos);
 // Exhaustive candidate-window checks against expected fixed offset set.
 for(size_t begin=0;begin<=12;++begin)for(size_t end=0;end<=12;++end){
   size_t expected=NoBufferCandidate;
   for(size_t position:std::array<size_t,2>{1,5})if(position>=begin&&position<end){expected=position;break;}
   expect(FindBufferCandidate(bytes,begin,end,{{1,-1,3}})==expected);
 }
 // Differential guard check for the protected journal walk: the original
 // loop excludes offsets with exactly30 remaining bytes, for both formats.
 for(size_t length=0;length<=96;++length)for(size_t at=0;at+4<=length;++at){
  std::vector<unsigned char> sample(length,0);
  const std::array<unsigned char,4> prefix=at%2?std::array<unsigned char,4>{0xca,0xfe,0xba,0xbe}:std::array<unsigned char,4>{0x50,0x4b,0x03,0x04};
  for(size_t n=0;n<4;++n)sample[at+n]=prefix[n];
  std::vector<size_t> original,fast;
  for(size_t n=0;n+30<sample.size();++n)if((sample[n]==0x50&&sample[n+1]==0x4b&&sample[n+2]==3&&sample[n+3]==4)||(sample[n]==0xca&&sample[n+1]==0xfe&&sample[n+2]==0xba&&sample[n+3]==0xbe))original.push_back(n);
  const size_t end=sample.size()>30?sample.size()-30:0;
  for(size_t n=FindBufferCandidate(sample,0,end,{{0x50,0x4b,3,4},{0xca,0xfe,0xba,0xbe}});n!=NoBufferCandidate;n=FindBufferCandidate(sample,n+1,end,{{0x50,0x4b,3,4},{0xca,0xfe,0xba,0xbe}}))fast.push_back(n);
  expect(original==fast);
 }
 const std::vector<uint32_t> words{0,1,9,100,0x20000,0xffffffff,0x100000};
 for(size_t begin=0;begin<=8;++begin)for(size_t end=0;end<=8;++end)
  for(uint32_t minimum:std::array<uint32_t,6>{0,1,9,100,0x20000,0xffffffff}){
   size_t expected=NoBufferCandidate;
   if(begin<end&&begin<words.size()){
    const auto limit=words.begin()+std::min(end,words.size());
    const auto found=std::find_if(words.begin()+begin,limit,[&](uint32_t value){return value>=minimum;});
    if(found!=limit)expected=size_t(found-words.begin());
   }
   expect(FindU32AtLeast(words,begin,end,minimum)==expected);
  }

 // Exhaustive word patterns, caller start/end bounds and unaligned byte storage.
 for(unsigned pattern=0;pattern<256;++pattern){
  std::array<unsigned char,66> store{};std::span<unsigned char> input(store.data()+1,64);
  for(size_t word=0;word<8;++word){uint64_t value=(pattern&(1u<<word))?(uint64_t(1)<<(word*7)):0;memcpy(input.data()+word*8,&value,8);}
  for(size_t zeros=0;zeros<=8;++zeros)for(size_t begin=0;begin<=72;begin+=8)for(size_t end=0;end<=72;end+=8){
   size_t expected=NoBufferCandidate;
   for(size_t offset=begin;offset<end&&offset<64;offset+=8){
    if(zeros>=8||offset/8+zeros>=8)continue;
    bool prefix=std::all_of(input.begin()+offset,input.begin()+offset+zeros*8,[](unsigned char b){return b==0;});
    bool suffix=std::any_of(input.begin()+offset+zeros*8,input.begin()+offset+(zeros+1)*8,[](unsigned char b){return b!=0;});
    if(prefix&&suffix){expected=offset;break;}
   }
   expect(FindZeroU64Prefix(input,begin,end,zeros)==expected);
  }
 }
 expect(FindZeroU64Prefix({},0,100,4)==NoBufferCandidate);
 expect(FindZeroU64Prefix(bytes,0,100,static_cast<size_t>(-1))==NoBufferCandidate);
 std::cout<<"PASS "<<checks<<" generic buffer selection, wildcard, range and embedded-NUL checks\n";
}
