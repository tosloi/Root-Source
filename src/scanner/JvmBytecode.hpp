#pragma once
#include <algorithm>
#include <cstdint>
#include <span>
#include <string>
#include <vector>
namespace scanner {
struct JvmCodeHandler {size_t start{},end{},handler{};};
struct JvmCodeCall {size_t pc{};uint16_t constant{};uint8_t opcode{};bool reachable{};};
struct JvmCodeStep {size_t pc{},length{};uint8_t opcode{};bool reachable{},branchEntry{};};
struct JvmDecodedCode {bool valid{},completeFlow{true};std::string reason;std::vector<JvmCodeCall> calls;size_t instructions{};std::vector<JvmCodeStep> steps;};
// Instruction/branch decoding only. This is not a JVM verifier, interpreter,
// data-flow proof, or evidence that the method was loaded or executed.
inline JvmDecodedCode DecodeJvmCode(std::span<const unsigned char> code,std::span<const JvmCodeHandler> handlers={}){
    JvmDecodedCode out;auto fail=[&](const char* reason){out.valid=false;out.reason=reason;out.calls.clear();return out;};
    if(code.empty()||code.size()>65535||handlers.size()>128)return fail("code/handler size bound");
    struct Instruction{size_t pc{},next{};bool fallthrough{true},unknownFlow{};std::vector<size_t> targets;};
    std::vector<Instruction> instructions;std::vector<int32_t> index(code.size(),-1);
    auto s4=[&](size_t at){uint32_t n=0;for(size_t i=0;i<4;++i)n=(n<<8)|code[at+i];return static_cast<int32_t>(n);};
    for(size_t pc=0;pc<code.size();){
        const auto op=code[pc];if(op>=0xca)return fail("reserved/unsupported opcode");
        Instruction instruction;instruction.pc=pc;size_t length=1;
        auto target=[&](int64_t relative){const int64_t destination=int64_t(pc)+relative;if(destination<0||uint64_t(destination)>=code.size())return false;
            instruction.targets.push_back(size_t(destination));return true;};
        if(op==0xaa||op==0xab){
            const size_t padding=(4-(pc+1)%4)%4;const size_t base=pc+1+padding;
            const size_t header=op==0xaa?12:8;
            if(base>code.size()||header>code.size()-base)return fail("truncated switch header");
            if(!target(s4(base)))return fail("switch default outside method");
            if(op==0xaa){const int64_t low=s4(base+4),high=s4(base+8);if(high<low)return fail("invalid table-switch range");
                const uint64_t count=uint64_t(high-low)+1;if(count>(code.size()-base-header)/4)return fail("truncated table-switch targets");
                length=1+padding+header+size_t(count)*4;
                for(size_t i=0;i<size_t(count);++i)if(!target(s4(base+header+i*4)))return fail("table-switch target outside method");
            }else{const int32_t pairs=s4(base+4);if(pairs<0||uint64_t(pairs)>(code.size()-base-header)/8)return fail("invalid lookup-switch pairs");
                length=1+padding+header+size_t(pairs)*8;int32_t previous{};
                for(size_t i=0;i<size_t(pairs);++i){const auto key=s4(base+header+i*8);if(i&&key<=previous)return fail("unsorted lookup-switch keys");previous=key;
                    if(!target(s4(base+header+i*8+4)))return fail("lookup-switch target outside method");}
            }instruction.fallthrough=false;
        }else if(op==0xc4){
            if(code.size()-pc<2)return fail("truncated wide prefix");const auto nested=code[pc+1];
            if(nested==0x84)length=6;
            else if((nested>=0x15&&nested<=0x19)||(nested>=0x36&&nested<=0x3a)||nested==0xa9)length=4;
            else return fail("invalid wide opcode");
            if(nested==0xa9){instruction.unknownFlow=true;instruction.fallthrough=false;}
        }else{
            if(op==0x10||op==0x12||(op>=0x15&&op<=0x19)||(op>=0x36&&op<=0x3a)||op==0xa9||op==0xbc)length=2;
            else if(op==0x11||op==0x13||op==0x14||op==0x84||(op>=0x99&&op<=0xa8)||(op>=0xb2&&op<=0xb8)||op==0xbb||op==0xbd||op==0xc0||op==0xc1||op==0xc6||op==0xc7)length=3;
            else if(op==0xc5)length=4;
            else if(op==0xb9||op==0xba||op==0xc8||op==0xc9)length=5;
            if(length>code.size()-pc)return fail("truncated instruction operands");
            if((op>=0x99&&op<=0xa8)||op==0xc6||op==0xc7){
                const auto relative=static_cast<int16_t>((uint16_t(code[pc+1])<<8)|code[pc+2]);
                if(!target(relative))return fail("branch outside method");
            }else if(op==0xc8||op==0xc9){if(!target(s4(pc+1)))return fail("wide branch outside method");}
            if(op==0xa7||op==0xc8||(op>=0xac&&op<=0xb1)||op==0xbf||op==0xa9)instruction.fallthrough=false;
            if(op==0xa8||op==0xa9||op==0xc9)instruction.unknownFlow=true;
            if(op==0xb9&&(!code[pc+3]||code[pc+4]))return fail("invalid interface invocation operands");
            if(op==0xba&&(code[pc+3]||code[pc+4]))return fail("invalid dynamic invocation operands");
            if(op==0xbc&&(code[pc+1]<4||code[pc+1]>11))return fail("invalid primitive array type");
            if(op==0xc5&&!code[pc+3])return fail("invalid array dimensions");
            if(op>=0xb6&&op<=0xba){const auto constant=uint16_t((uint16_t(code[pc+1])<<8)|code[pc+2]);if(!constant)return fail("zero invocation constant");
                out.calls.push_back({pc,constant,op,false});}
        }
        if(length>code.size()-pc)return fail("truncated variable-length instruction");
        index[pc]=int32_t(instructions.size());instruction.next=pc+length;
        instructions.push_back(std::move(instruction));pc+=length;
    }
    for(const auto& instruction:instructions)for(auto destination:instruction.targets)if(index[destination]<0)return fail("branch into instruction operand");
    std::vector<size_t> pending{0};
    size_t leaves=1;while(leaves<instructions.size())leaves*=2;
    // Interval stabbing index: a handler becomes reachable only after some
    // protected instruction is reached. Each stored interval link is consumed
    // once, avoiding a handlers-by-instructions scan on hostile Code arrays.
    struct HandlerLink{size_t handler;int32_t next;};
    std::vector<int32_t> handlerHeads(handlers.empty()?0:2*leaves,-1);
    std::vector<HandlerLink> handlerLinks;std::vector<bool> activeHandlers(handlers.size());
    size_t handlerIndex=0;
    for(const auto& handler:handlers){
        if(handler.start>=handler.end||handler.end>code.size()||handler.handler>=code.size()||index[handler.start]<0||
           (handler.end<code.size()&&index[handler.end]<0)||index[handler.handler]<0)return fail("invalid exception handler boundaries");
        auto left=leaves+size_t(index[handler.start]);
        auto right=leaves+(handler.end==code.size()?instructions.size():size_t(index[handler.end]));
        auto link=[&](size_t node){handlerLinks.push_back({handlerIndex,handlerHeads[node]});handlerHeads[node]=int32_t(handlerLinks.size()-1);};
        while(left<right){if(left&1)link(left++);if(right&1)link(--right);left/=2;right/=2;}
        ++handlerIndex;
    }
    std::vector<bool> reached(instructions.size());
    while(!pending.empty()){
        const auto pc=pending.back();pending.pop_back();const auto i=size_t(index[pc]);if(reached[i])continue;reached[i]=true;
        if(!handlerHeads.empty())for(auto node=leaves+i;node;node/=2){
            for(auto edge=handlerHeads[node];edge>=0;edge=handlerLinks[size_t(edge)].next){
                const auto handler=handlerLinks[size_t(edge)].handler;
                if(!activeHandlers[handler]){activeHandlers[handler]=true;pending.push_back(handlers[handler].handler);}
            }
            handlerHeads[node]=-1;
        }
        const auto& instruction=instructions[i];if(instruction.unknownFlow)out.completeFlow=false;
        for(auto target:instruction.targets)pending.push_back(target);
        if(instruction.fallthrough){
            if(instruction.next>=code.size())return fail("reachable method flow falls off code extent");
            pending.push_back(instruction.next);
        }
    }
    for(auto& call:out.calls)call.reachable=reached[size_t(index[call.pc])];
    std::vector<bool> entries(instructions.size());entries[0]=true;
    for(const auto& instruction:instructions)for(auto target:instruction.targets)entries[size_t(index[target])]=true;
    for(const auto& handler:handlers)entries[size_t(index[handler.handler])]=true;
    out.steps.reserve(instructions.size());
    for(size_t i=0;i<instructions.size();++i){const auto& instruction=instructions[i];out.steps.push_back({instruction.pc,instruction.next-instruction.pc,code[instruction.pc],reached[i],entries[i]});}
    out.instructions=instructions.size();out.valid=true;return out;
}
}
