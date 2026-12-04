#pragma once
#include <string>
#include <vector>
#include <stdexcept>
#include <miniz.h>
namespace payload_fixture {
inline void Le(std::string& b,size_t at,uint32_t v,unsigned n=4){for(unsigned i=0;i<n;++i)b[at+i]=char(v>>(8*i));}
inline void Be(std::string& b,uint32_t v){for(int i=3;i>=0;--i)b+=char(v>>(8*i));}
// Inert synthetic PE structure. These fixtures are never loaded or executed.
inline std::string Native(){
    std::string b(1024,0);b[0]='M';b[1]='Z';Le(b,0x3c,64);b.replace(64,4,std::string("PE\0\0",4));
    Le(b,68,0x8664,2);Le(b,70,1,2);Le(b,84,240,2);Le(b,86,0x2022,2);
    Le(b,88,0x20b,2);Le(b,88+16,0x1000);Le(b,88+32,0x1000);Le(b,88+36,512);
    Le(b,88+56,0x2000);Le(b,88+60,512);Le(b,88+108,16);
    const size_t s=328;b.replace(s,5,".text");Le(b,s+8,512);Le(b,s+12,0x1000);Le(b,s+16,512);Le(b,s+20,512);Le(b,s+36,0x60000020);
    return b;
}
inline std::string Zlib(const std::string& b){
    mz_ulong size=mz_compressBound(static_cast<mz_ulong>(b.size()));std::string output(size,0);
    if(mz_compress2(reinterpret_cast<unsigned char*>(output.data()),&size,reinterpret_cast<const unsigned char*>(b.data()),static_cast<mz_ulong>(b.size()),MZ_BEST_COMPRESSION)!=MZ_OK)throw std::runtime_error("fixture compression failed");
    output.resize(size);return output;
}
inline std::string Base64(const std::string& b){
    constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";std::string out;
    for(size_t i=0;i<b.size();i+=3){uint32_t v=uint32_t(static_cast<unsigned char>(b[i]))<<16;
        if(i+1<b.size())v|=uint32_t(static_cast<unsigned char>(b[i+1]))<<8;if(i+2<b.size())v|=static_cast<unsigned char>(b[i+2]);
        out+=alphabet[(v>>18)&63];out+=alphabet[(v>>12)&63];out+=i+1<b.size()?alphabet[(v>>6)&63]:'=';out+=i+2<b.size()?alphabet[v&63]:'=';
    }return out;
}
inline std::string Chunk(const std::string& type,const std::string& data){
    std::string out;Be(out,static_cast<uint32_t>(data.size()));out+=type;out+=data;
    auto crc=mz_crc32(0,reinterpret_cast<const unsigned char*>(out.data()+4),out.size()-4);Be(out,static_cast<uint32_t>(crc));return out;
}
inline std::string Png(const std::string& extra={},const std::string& pixelPayload={}){
    std::string ihdr;Be(ihdr,512);Be(ihdr,1);ihdr.append("\x08\x02\0\0\0",5);
    std::string pixels(1537,0);if(!pixelPayload.empty())pixels.replace(1,pixelPayload.size(),pixelPayload);
    return std::string("\x89PNG\r\n\x1a\n",8)+Chunk("IHDR",ihdr)+extra+Chunk("IDAT",Zlib(pixels))+Chunk("IEND",{});
}
inline std::vector<std::pair<std::string,std::string>> Cases(){
    auto pe=Native(),encoded=Base64(pe);
    std::string keyword="asset";keyword+='\0';
    std::string itxt=keyword;itxt.append("\x01\0\0\0",4);itxt+=Zlib(encoded);
    return {{"trailing",Png()+pe},
            {"ancillary",Png(Chunk("ruSt",pe))},
            {"split",Png(Chunk("ruSt",pe.substr(0,37))+Chunk("ruSt",pe.substr(37,39))+Chunk("ruSt",pe.substr(76)))},
            {"base64",Png(Chunk("tEXt",keyword+encoded))},
            {"ztxt",Png(Chunk("zTXt",keyword+std::string(1,0)+Zlib(encoded)))},
            {"itxt",Png(Chunk("iTXt",itxt))},
            {"idat",Png({},pe)},
            {"split-encoded-ancillary",Png(Chunk("ruSt",encoded.substr(0,113))+Chunk("ruSt",encoded.substr(113)))},
            {"mixed-ancillary",Png(Chunk("ruSt",pe.substr(0,37))+Chunk("otHR",pe.substr(37,39))+Chunk("daTa",pe.substr(76)))},
            {"mixed-encoded-ancillary",Png(Chunk("ruSt",encoded.substr(0,113))+Chunk("otHR",encoded.substr(113)))}};
}
inline std::string HostResource(const std::string& data){
    auto host=Native();const size_t sectionSize=(128+data.size()+511)/512*512;
    host.resize(1024+sectionSize,0);Le(host,70,2,2);Le(host,86,0x22,2);Le(host,88+56,0x4000);
    Le(host,88+112+16,0x2000);Le(host,88+112+20,static_cast<uint32_t>(sectionSize));
    const size_t s=368;host.replace(s,5,".rsrc");Le(host,s+8,static_cast<uint32_t>(sectionSize));Le(host,s+12,0x2000);
    Le(host,s+16,static_cast<uint32_t>(sectionSize));Le(host,s+20,1024);Le(host,s+36,0x40000040);
    const size_t root=1024;
    for(size_t dir:{size_t(0),size_t(32),size_t(64)})Le(host,root+dir+14,1,2);
    Le(host,root+16,10);Le(host,root+20,0x80000020);Le(host,root+48,100);Le(host,root+52,0x80000040);
    Le(host,root+80,1033);Le(host,root+84,96);Le(host,root+96,0x2080);Le(host,root+100,static_cast<uint32_t>(data.size()));
    host.replace(root+128,data.size(),data);return host;
}
}
