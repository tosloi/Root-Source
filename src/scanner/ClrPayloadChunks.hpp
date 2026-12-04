#pragma once
#include "scanner/EmbeddedPayload.hpp"
#include <array>
#include <optional>
#include <stdexcept>
namespace scanner {
struct ClrChunkPayload {EmbeddedPayloadFinding payload;uint32_t method{},field{};size_t parts{};};
struct ClrChunkResult {bool managed{},complete{true};size_t initializers{},arrays{},limited{};std::string reason;std::vector<ClrChunkPayload> findings;};
namespace clr_payload {
struct View {
    std::string_view bytes;
    uint32_t U(size_t at,unsigned n)const{if(n>4||at>bytes.size()||n>bytes.size()-at)throw std::runtime_error("CLR field bounds");return PayloadLe(bytes,at,n);}
    std::string_view Slice(size_t at,size_t n)const{if(at>bytes.size()||n>bytes.size()-at)throw std::runtime_error("CLR slice bounds");return bytes.substr(at,n);}
    uint32_t Compressed(size_t& at)const{
        auto first=U(at++,1);if(first<128)return first;
        if((first&0xc0)==0x80){auto v=((first&63)<<8)|U(at++,1);if(v<128)throw std::runtime_error("noncanonical CLR length");return v;}
        if((first&0xe0)==0xc0){auto v=((first&31)<<24)|(U(at,1)<<16)|(U(at+1,1)<<8)|U(at+2,1);at+=3;if(v<16384)throw std::runtime_error("noncanonical CLR length");return v;}
        throw std::runtime_error("invalid CLR length");
    }
    std::string String(size_t at)const{if(at>=bytes.size())throw std::runtime_error("CLR string index");auto value=bytes.substr(at,257);auto end=value.find('\0');if(end==value.npos)throw std::runtime_error("CLR string name bound");return std::string(value.substr(0,end));}
    std::string_view Blob(size_t at)const{const auto length=Compressed(at);return Slice(at,length);}
    std::string UserString(size_t at)const{
        if(!at)return {};auto value=Blob(at);if(value.empty()||(value.size()-1)%2||value.size()>2*1024*1024||static_cast<unsigned char>(value.back())>1)throw std::runtime_error("CLR user string extent");
        std::string out;out.reserve(value.size()/2);for(size_t i=0;i+1<value.size();i+=2){if(value[i+1]!=0||static_cast<unsigned char>(value[i])>127)throw std::runtime_error("non-ASCII CLR candidate string");out+=value[i];}return out;
    }
};
struct Pe {
    View file;size_t op{},table{},count{};
    explicit Pe(std::string_view bytes):file{bytes}{auto valid=ValidateEmbeddedPe(bytes);if(!valid)throw std::runtime_error("invalid native host layout");auto nt=file.U(0x3c,4);op=nt+24;table=op+file.U(nt+20,2);count=file.U(nt+6,2);}
    size_t Offset(size_t rva,size_t n)const{
        if(rva>UINT32_MAX||n>UINT32_MAX-rva)throw std::runtime_error("CLR RVA overflow");
        for(size_t i=0;i<count;++i){auto s=table+i*40,va=size_t(file.U(s+12,4)),length=size_t(file.U(s+16,4)),raw=size_t(file.U(s+20,4));
            if(rva>=va&&rva-va<=length&&n<=length-(rva-va)){file.Slice(raw+(rva-va),n);return raw+(rva-va);}}
        throw std::runtime_error("CLR RVA not file-backed");
    }
    std::pair<uint32_t,uint32_t> Directory(size_t index)const{
        const bool wide=file.U(op,2)==0x20b;auto start=wide?112u:96u;
        if(file.U(op+(wide?108:92),4)<=index||op+start+(index+1)*8>table)return {};
        return {file.U(op+start+index*8,4),file.U(op+start+index*8+4,4)};
    }
};
}
// Recognize whole, branch-free static initializers containing only fixed
// System.String arrays and static stores. No CLR, reflection, JIT or assembly
// loader is invoked. Unsupported IL is incomplete coverage, never guessed.
inline ClrChunkResult InspectClrPayloadChunks(std::string_view bytes,const std::atomic<bool>& cancel){
    using namespace clr_payload;ClrChunkResult result;
    if(!ValidateEmbeddedPe(bytes))return result;
    try{
        Pe pe(bytes);auto directory=pe.Directory(14);if(!directory.first&&!directory.second)return result;result.managed=true;
        if(directory.second<72)throw std::runtime_error("short CLR header");auto cli=pe.Offset(directory.first,72);
        if(pe.file.U(cli,4)<72||pe.file.U(cli,4)>directory.second)throw std::runtime_error("CLR header size");
        const auto metadataRva=pe.file.U(cli+8,4),metadataSize=pe.file.U(cli+12,4);View metadata{pe.file.Slice(pe.Offset(metadataRva,metadataSize),metadataSize)};
        if(metadata.U(0,4)!=0x424a5342)throw std::runtime_error("CLR metadata signature");
        const size_t version=metadata.U(12,4);if(version>256)throw std::runtime_error("CLR metadata version bound");
        size_t at=(16+version+3)&~size_t(3);metadata.Slice(at,4);const auto streamCount=metadata.U(at+2,2);at+=4;
        if(streamCount>16)throw std::runtime_error("CLR stream count bound");
        std::map<std::string,View> streams;std::vector<std::pair<size_t,size_t>> ranges;
        for(size_t i=0;i<streamCount;++i){const size_t start=metadata.U(at,4),size=metadata.U(at+4,4);at+=8;
            auto name=metadata.String(at);if(name.size()>31||streams.contains(name))throw std::runtime_error("CLR stream name/duplicate");
            at=(at+name.size()+1+3)&~size_t(3);streams.emplace(name,View{metadata.Slice(start,size)});ranges.emplace_back(start,size);}
        for(size_t i=0;i<ranges.size();++i){auto [start,size]=ranges[i];if(start<at)throw std::runtime_error("CLR stream overlaps root header");
            for(size_t j=0;j<i;++j){auto [other,length]=ranges[j];if(size&&length&&start<other+length&&other<start+size)throw std::runtime_error("CLR stream overlap");}}
        if(!streams.contains("#~")||!streams.contains("#Strings")||!streams.contains("#Blob")||!streams.contains("#US"))throw std::runtime_error("required CLR streams unavailable");
        auto tables=streams.at("#~"),strings=streams.at("#Strings"),blobs=streams.at("#Blob"),user=streams.at("#US");
        if(tables.U(4,1)!=2)throw std::runtime_error("unsupported CLR table version");
        const auto heaps=tables.U(6,1);const unsigned strIndex=heaps&1?4:2,guidIndex=heaps&2?4:2,blobIndex=heaps&4?4:2;
        const uint64_t valid=uint64_t(tables.U(8,4))|(uint64_t(tables.U(12,4))<<32);at=24;
        std::array<uint32_t,64> rows{};for(unsigned i=0;i<64;++i)if(valid&(1ull<<i)){rows[i]=tables.U(at,4);at+=4;if(rows[i]>1000000)throw std::runtime_error("CLR table row bound");}
        if(rows[3]||rows[5])throw std::runtime_error("CLR pointer tables unsupported");
        auto index=[&](unsigned table){return rows[table]<65536?2u:4u;};
        auto coded=[&](std::initializer_list<unsigned> set,unsigned bits){uint32_t maximum=0;for(auto t:set)maximum=(std::max)(maximum,rows[t]);return maximum<(1u<<(16-bits))?2u:4u;};
        const auto scope=coded({0,26,35,1},2),typeRef=coded({2,1,27},2);
        std::array<size_t,18> sizes{2+strIndex+3*guidIndex,scope+2*strIndex,4+2*strIndex+typeRef+index(4)+index(6),index(4),2+strIndex+blobIndex,index(6),8+strIndex+blobIndex+index(8),
            index(8),4+strIndex,index(2)+typeRef,coded({2,1,26,6,27},3)+strIndex+blobIndex,2+coded({4,8,23},2)+blobIndex,
            coded({6,4,1,2,8,9,10,0,14,23,20,17,26,27,32,35,38,39,40,42,44,43},5)+coded({6,10},3)+blobIndex,
            coded({4,8},1)+blobIndex,2+coded({2,6,32},2)+blobIndex,6+index(2),4+index(4),blobIndex};
        std::array<size_t,18> offsets{};for(unsigned i=0;i<18;++i){offsets[i]=at;if(rows[i]>0){if(rows[i]>(tables.bytes.size()-(std::min)(at,tables.bytes.size()))/sizes[i])throw std::runtime_error("CLR table extent");tables.Slice(at,size_t(rows[i])*sizes[i]);at+=size_t(rows[i])*sizes[i];}}
        if(rows[6]>4096)throw std::runtime_error("CLR method row limit");
        auto stringType=[&](uint32_t token){const auto row=token&0xffffff;if(token>>24!=1||!row||row>rows[1])return false;
            auto r=offsets[1]+(row-1)*sizes[1];return strings.String(tables.U(r+scope,strIndex))=="String"&&strings.String(tables.U(r+scope+strIndex,strIndex))=="System";};
        auto arrayField=[&](uint32_t token){const auto row=token&0xffffff;if(token>>24!=4||!row||row>rows[4])return false;
            auto r=offsets[4]+(row-1)*sizes[4];return (tables.U(r,2)&0x10)&&blobs.Blob(tables.U(r+2+strIndex,blobIndex))==std::string_view("\x06\x1d\x0e",3);};
        auto concatArity=[&](uint32_t token)->unsigned{
            const auto row=token&0xffffff;if(token>>24!=10||!row||row>rows[10])return 0;
            const auto parentSize=coded({2,1,26,6,27},3);const auto at=offsets[10]+(row-1)*sizes[10];const auto parent=tables.U(at,parentSize);
            if((parent&7)!=1||!stringType(0x01000000u|(parent>>3))||strings.String(tables.U(at+parentSize,strIndex))!="Concat")return 0;
            const auto signature=blobs.Blob(tables.U(at+parentSize+strIndex,blobIndex));
            if(signature.size()<5||signature[0]!=0||signature[1]<2||signature[1]>4||signature[2]!=0x0e||signature.size()!=size_t(signature[1])+3)return 0;
            for(size_t i=3;i<signature.size();++i)if(signature[i]!=0x0e)return 0;
            return static_cast<unsigned char>(signature[1]);
        };
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);size_t work=0;
        for(uint32_t method=1;method<=rows[6];++method){
            if(cancel.load()||std::chrono::steady_clock::now()>=deadline){++result.limited;result.complete=false;result.reason="CLR time/cancellation limit";break;}
            auto row=offsets[6]+(method-1)*sizes[6];const auto flags=tables.U(row+6,2),rva=tables.U(row,4);
            if(!(flags&0x10)||strings.String(tables.U(row+8,strIndex))!=".cctor")continue;
            ++result.initializers;if(result.initializers>128){++result.limited;result.complete=false;result.reason="CLR initializer limit";break;}
            try{
                if((flags&0x1800)!=0x1800||(tables.U(row+4,2)&3)!=0||blobs.Blob(tables.U(row+8+strIndex,blobIndex))!=std::string_view("\0\0\x01",3))throw std::runtime_error("unsupported CLR initializer signature/implementation");
                size_t bodyAt=pe.Offset(rva,1),header=1,length=pe.file.U(bodyAt,1)>>2,maxStack=8,localCount=0;
                if((pe.file.U(bodyAt,1)&3)==3){auto format=pe.file.U(bodyAt,2);header=(format>>12)*4;
                    if(header!=12||((format&0xfff)!=3&&(format&0xfff)!=0x13))throw std::runtime_error("unsupported CLR fat body/handlers");
                    maxStack=pe.file.U(bodyAt+2,2);auto locals=pe.file.U(bodyAt+8,4);
                    if(locals){const auto localRow=locals&0xffffff;if(locals>>24!=0x11||!localRow||localRow>rows[17])throw std::runtime_error("CLR local signature token");
                        View signature{blobs.Blob(tables.U(offsets[17]+(localRow-1)*sizes[17],blobIndex))};size_t p=1;
                        if(signature.U(0,1)!=7||(localCount=signature.Compressed(p))>16)throw std::runtime_error("CLR local signature bound");
                        for(size_t i=0;i<localCount;++i){if(signature.U(p++,1)!=0x1d||signature.U(p++,1)!=0x0e)throw std::runtime_error("unsupported CLR local type");}
                        if(p!=signature.bytes.size())throw std::runtime_error("trailing CLR local signature");}
                    length=pe.file.U(bodyAt+4,4);}
                else if((pe.file.U(bodyAt,1)&3)!=2)throw std::runtime_error("unknown CLR method header");
                if(!length||length>65535)throw std::runtime_error("CLR method code bound");
                View code{pe.file.Slice(pe.Offset(rva,header+length)+header,length)};size_t pc=0;std::vector<ClrChunkPayload> pending;size_t arrays=0;
                auto skipNop=[&](){while(pc<code.bytes.size()&&code.U(pc,1)==0)++pc;};
                auto integer=[&]()->uint32_t{skipNop();auto op=code.U(pc++,1);if(op>=0x16&&op<=0x1e)return op-0x16;
                    if(op==0x1f){auto n=code.U(pc++,1);if(n>127)throw std::runtime_error("negative CLR array index");return n;}
                    if(op==0x20){auto n=code.U(pc,4);pc+=4;if(n>256)throw std::runtime_error("CLR integer bound");return n;}throw std::runtime_error("unsupported CLR integer expression");};
                bool ended=false;
                while(pc<code.bytes.size()){
                    if(cancel.load()||std::chrono::steady_clock::now()>=deadline){++result.limited;throw std::runtime_error("CLR initializer time/cancellation limit");}
                    skipNop();if(pc<code.bytes.size()&&code.U(pc,1)==0x2a){++pc;ended=pc==code.bytes.size();break;}
                    const auto count=integer();skipNop();if(!count||count>256||code.U(pc++,1)!=0x8d||!stringType(code.U(pc,4)))throw std::runtime_error("unsupported CLR array constructor");pc+=4;
                    std::optional<uint32_t> local;skipNop();auto store=code.U(pc,1);
                    if(store>=0x0a&&store<=0x0d){++pc;local=store-0x0a;}else if(store==0x13){++pc;local=code.U(pc++,1);}
                    if(local&&*local>=localCount)throw std::runtime_error("CLR array local index");
                    if(maxStack<(local?3u:4u))throw std::runtime_error("CLR array stack bound");
                    auto loadLocal=[&](){skipNop();auto op=code.U(pc++,1);uint32_t slot=UINT32_MAX;if(op>=6&&op<=9)slot=op-6;else if(op==0x11)slot=code.U(pc++,1);if(!local||slot!=*local)throw std::runtime_error("CLR array local relationship");};
                    std::vector<std::optional<std::string>> parts(count);size_t total=0,concats=0;
                    for(uint32_t i=0;i<count;++i){if(cancel.load()||std::chrono::steady_clock::now()>=deadline){++result.limited;throw std::runtime_error("CLR array time/cancellation limit");}if(local)loadLocal();else{skipNop();if(code.U(pc++,1)!=0x25)throw std::runtime_error("unsupported CLR array stack use");}const auto slot=integer();
                        if(slot>=count||parts[slot])throw std::runtime_error("CLR array index/string operation");
                        std::vector<std::string> values;size_t expressions=0;
                        for(;;){
                            skipNop();const auto op=code.U(pc,1);if(op==0xa2)break;
                            if(++expressions>64)throw std::runtime_error("CLR literal-expression instruction bound");
                            if(op==0x72){++pc;const auto token=code.U(pc,4);pc+=4;if(token>>24!=0x70)throw std::runtime_error("CLR user-string token type");
                                auto value=user.UserString(token&0xffffff);if(value.size()>8*1024*1024-work)throw std::runtime_error("CLR literal byte bound");
                                work+=value.size();values.push_back(std::move(value));
                                if(values.size()>16||values.size()+(local?2u:3u)>maxStack)throw std::runtime_error("CLR literal stack bound");
                            }else if(op==0x28){++pc;const auto arity=concatArity(code.U(pc,4));pc+=4;
                                if(!arity||values.size()<arity)throw std::runtime_error("unsupported CLR call in literal expression");
                                size_t size=0;for(size_t n=values.size()-arity;n<values.size();++n){if(values[n].size()>4*1024*1024-size)throw std::runtime_error("CLR concatenation extent");size+=values[n].size();}
                                if(size>8*1024*1024-work||size>4*1024*1024-total)throw std::runtime_error("CLR concatenation work bound");work+=size;
                                std::string joined;joined.reserve(size);for(size_t n=values.size()-arity;n<values.size();++n)joined+=values[n];
                                values.resize(values.size()-arity);values.push_back(std::move(joined));++concats;
                            }else throw std::runtime_error("unsupported CLR literal expression");
                        }
                        if(values.size()!=1||values[0].size()>4*1024*1024-total)throw std::runtime_error("CLR literal result/array byte bound");
                        total+=values[0].size();parts[slot]=std::move(values[0]);++pc;}
                    if(local)loadLocal();skipNop();if(code.U(pc++,1)!=0x80||!arrayField(code.U(pc,4)))throw std::runtime_error("CLR static array field/signature");const auto field=code.U(pc,4)&0xffffff;pc+=4;
                    if(++arrays>16)throw std::runtime_error("CLR array count bound");std::string joined;joined.reserve(total);for(const auto& value:parts)joined+=*value;
                    auto decoded=DecodePayloadBase64(joined,cancel,2*1024*1024,deadline);if(decoded.limited){++result.limited;throw std::runtime_error("CLR decoding bound");}
                    if(!decoded.valid)continue;
                    const auto route=std::string("CLR fixed string array / ")+(concats?"typed literal String.Concat / ":"");
                    if(const auto native=ValidateEmbeddedPe(decoded.bytes))pending.push_back({{route+"Base64 native file",0,native.extent,native.dll},method,field,count});
                    else if(IsPngPayload(decoded.bytes)){const auto png=InspectEmbeddedPayload(decoded.bytes,cancel,8*1024*1024);
                        if(!png.complete){result.complete=false;result.reason="CLR decoded PNG incomplete: "+png.reason;}
                        for(auto found:png.findings){found.route=route+"Base64 / "+found.route;if(pending.size()>=32)throw std::runtime_error("CLR result count bound");pending.push_back({std::move(found),method,field,count});}}
                }
                if(!ended)throw std::runtime_error("CLR initializer contains unsupported IL or trailing bytes");
                result.arrays+=arrays;
                if(pending.size()>32-result.findings.size())throw std::runtime_error("CLR file result count bound");
                result.findings.insert(result.findings.end(),pending.begin(),pending.end());
            }catch(const std::exception& e){result.complete=false;result.reason=e.what();}
        }
    }catch(const std::exception& e){result.complete=false;result.reason=e.what();result.findings.clear();}
    return result;
}
}
