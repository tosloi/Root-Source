#pragma once
#include <cstdint>
#include <string>
#include <string_view>

namespace scanner {
// Some JAR writers label the two-byte, empty DEFLATE stream in directory
// entries as STORED. Repair only that exact form in a private reader copy.
// The original archive and its identity hash remain unchanged.
inline bool NormalizeEmptyZipDirectories(std::string_view input,std::string& output) {
    output.clear();
    bool accepted=false;
    struct Rollback {std::string& value;bool& accepted;~Rollback(){if(!accepted)value.clear();}} rollback{output,accepted};
    auto fits=[&](size_t p,size_t n){return p<=input.size()&&n<=input.size()-p;};
    auto u16=[&](size_t p){return uint16_t(uint8_t(input[p]))|(uint16_t(uint8_t(input[p+1]))<<8);};
    auto u32=[&](size_t p){return uint32_t(u16(p))|(uint32_t(u16(p+2))<<16);};
    if(input.size()<22)return false;
    const size_t lower=input.size()>65557?input.size()-65557:0;
    size_t end=input.size()-22;
    for(;;){
        if(u32(end)==0x06054b50&&fits(end,22)&&size_t(u16(end+20))==input.size()-end-22)break;
        if(end==lower)return false;
        --end;
    }
    if(u16(end+4)||u16(end+6)||u16(end+8)!=u16(end+10))return false;
    const size_t count=u16(end+10),begin=u32(end+16),length=u32(end+12);
    if(!count||count>30000||begin>end||length!=end-begin)return false;
    size_t pos=begin,adjusted=0;
    for(size_t i=0;i<count;++i){
        if(!fits(pos,46)||pos>end||46>end-pos||u32(pos)!=0x02014b50)return false;
        const size_t name=u16(pos+28),extra=u16(pos+30),comment=u16(pos+32),record=46+name+extra+comment;
        if(!fits(pos,record)||record>end-pos||u16(pos+34))return false;
        const auto flags=u16(pos+8);
        if(name&&input[pos+46+name-1]=='/'&&u16(pos+10)==0&&u32(pos+20)==2&&u32(pos+24)==0&&u32(pos+16)==0){
            if(flags&~uint16_t(8|2048))return false;
            const size_t local=u32(pos+42);
            if(!fits(local,30)||local>=begin||30>begin-local||u32(local)!=0x04034b50||u16(local+6)!=flags||u16(local+8)!=0)return false;
            const size_t localName=u16(local+26),localExtra=u16(local+28),header=30+localName+localExtra;
            if(localName!=name||!fits(local,header)||header>begin-local||input.substr(local+30,name)!=input.substr(pos+46,name))return false;
            const size_t data=local+header;
            if(!fits(data,2)||2>begin-data||input.substr(data,2)!=std::string_view("\x03\x00",2)||u32(local+14)||u32(local+22))return false;
            bool clearDescriptor=false;
            if(flags&8){
                if(u32(local+18)!=0&&u32(local+18)!=2)return false;
                size_t descriptor=data+2;
                const size_t next=descriptor;
                if(fits(descriptor,4)&&u32(descriptor)==0x08074b50)descriptor+=4;
                const bool valid=fits(descriptor,12)&&descriptor<=begin&&12<=begin-descriptor&&!u32(descriptor)&&u32(descriptor+4)==2&&!u32(descriptor+8);
                if(!valid){
                    // A second writer defect sets the descriptor flag despite
                    // complete local sizes and no descriptor on empty directories.
                    // Accept only an immediate next ZIP record, never arbitrary data.
                    if(u32(local+18)!=2||!fits(next,30)||next>begin||
                       (u32(next)!=0x04034b50&&!(next==begin&&u32(next)==0x02014b50)))return false;
                    clearDescriptor=true;
                }
            }else if(u32(local+18)!=2)return false;
            if(output.empty())output.assign(input);
            output[pos+10]=8;output[pos+11]=0;output[local+8]=8;output[local+9]=0;++adjusted;
            if(clearDescriptor){output[pos+8]=char(flags&~8);output[local+6]=char(flags&~8);}
        }
        pos+=record;
    }
    if(pos!=end||!adjusted){output.clear();return false;}
    accepted=true;return true;
}
}
