#include "scanner/JvmBytecode.hpp"
#include <iostream>
#include <stdexcept>
int main(){try{
    using namespace scanner;unsigned count=0;auto expect=[&](bool ok,const char* name){++count;if(!ok)throw std::runtime_error(name);};
    auto decode=[](std::initializer_list<unsigned char> bytes){return DecodeJvmCode(std::span(bytes.begin(),bytes.size()));};
    auto basic=decode({0x01,0xb6,0,7,0x57,0xb1});expect(basic.valid&&basic.calls.size()==1&&basic.calls[0].constant==7&&basic.calls[0].reachable,"invocation instruction resolved");
    auto operand=decode({0x11,0xb6,7,0x57,0xb1});expect(operand.valid&&operand.calls.empty(),"opcode-looking immediate is not a call");
    auto dead=decode({0xb1,0xb8,0,7,0xb1});expect(dead.valid&&!dead.calls[0].reachable,"return terminates normal reachability");
    auto jump=decode({0xa7,0,6,0xb8,0,7,0xb1});expect(jump.valid&&!jump.calls[0].reachable,"jumped-over invocation excluded");
    expect(!decode({0xa7,0,1,0xb1}).valid,"branch into operand rejected");
    expect(!decode({0xa7,0xff,0xff,0xb1}).valid,"branch before method rejected");
    expect(!decode({0xb6,0}).valid,"truncated invoke");expect(!decode({0xb8,0,0,0xb1}).valid,"zero method index");
    expect(!decode({0xb9,0,1,0,0,0xb1}).valid,"zero interface count");expect(!decode({0xb9,0,1,1,1,0xb1}).valid,"nonzero interface padding");
    expect(!decode({0xba,0,1,1,0,0xb1}).valid,"nonzero invokedynamic padding");
    expect(decode({0xc4,0x15,0,2,0x57,0xb1}).valid,"wide local load");
    expect(decode({0xc4,0x84,0,2,0,1,0xb1}).valid,"wide increment");
    expect(!decode({0xc4,0xb6,0,1,0xb1}).valid,"wide cannot wrap invocation");
    expect(!decode({0xc4,0x84,0,1}).valid,"truncated wide increment");
    expect(!decode({0xca}).valid&&!decode({0xff}).valid,"reserved opcodes unavailable");
    expect(!decode({0x03}).valid,"fallthrough beyond method rejected");
    expect(decode({0xb1,0x00}).valid,"unreachable trailing NOP does not invalidate reachable code");
    auto padded=decode({0xb8,0,7,0xb1,0x00});
    expect(padded.valid&&padded.calls.size()==1&&padded.calls[0].reachable,"dead tail cannot hide a reachable invocation");
    auto unreachableLegacy=decode({0xb1,0xa9,0});
    expect(unreachableLegacy.valid&&unreachableLegacy.completeFlow,"unreachable legacy ret does not hide known flow");
    const std::vector<unsigned char> deadTail{0xb1,0};const std::vector<JvmCodeHandler> tailHandler{{0,1,1}};
    expect(!DecodeJvmCode(deadTail,tailHandler).valid,"fallthrough from conservative handler root remains unavailable");
    expect(!decode({0xbc,1,0xb1}).valid,"invalid primitive array type");
    expect(!decode({0xc5,0,1,0,0xb1}).valid,"zero multidimensional array dimensions");
    expect(!decode({0xaa,0,0,0,0}).valid,"truncated switch");
    std::vector<unsigned char> table{0xaa,0,0,0,0,0,0,20,0,0,0,0,0,0,0,0,0,0,0,20,0xb1};
    auto switched=DecodeJvmCode(table);expect(switched.valid&&switched.instructions==2,"table switch alignment and targets");
    table[15]=0xff;expect(!DecodeJvmCode(table).valid,"table count bounded by available bytes");
    std::vector<unsigned char> lookup{0xab,0,0,0,0,0,0,28,0,0,0,2,0,0,0,4,0,0,0,28,0,0,0,3,0,0,0,28,0xb1};
    expect(!DecodeJvmCode(lookup).valid,"lookup keys must be sorted");lookup[23]=5;expect(DecodeJvmCode(lookup).valid,"lookup switch targets");
    const std::vector<unsigned char> handlersCode{0xb1,0xb8,0,7,0xb1};const std::vector<JvmCodeHandler> handlers{{0,1,1}};
    auto handled=DecodeJvmCode(handlersCode,handlers);expect(handled.valid&&handled.calls[0].reachable,"exception handler is a conservative code root");
    const std::vector<unsigned char> deadHandlerCode{0xb1,0x00,0xb8,0,7,0xb1};const std::vector<JvmCodeHandler> deadHandlers{{1,2,2}};
    auto deadHandler=DecodeJvmCode(deadHandlerCode,deadHandlers);
    expect(deadHandler.valid&&deadHandler.calls.size()==1&&!deadHandler.calls[0].reachable,"unreachable protected range cannot activate a handler");
    const std::vector<unsigned char> middleCode{0xa7,0,4,0,0,0xb1,0xb8,0,7,0xb1};const std::vector<JvmCodeHandler> middleHandlers{{3,6,6}};
    auto middle=DecodeJvmCode(middleCode,middleHandlers);
    expect(middle.valid&&middle.calls[0].reachable,"branch into middle of protected range activates handler");
    const std::vector<unsigned char> chainedCode{0,0xb1,0,0xb1,0xb8,0,7,0xb1};const std::vector<JvmCodeHandler> chainedHandlers{{0,1,2},{2,3,4}};
    auto chained=DecodeJvmCode(chainedCode,chainedHandlers);
    expect(chained.valid&&chained.calls[0].reachable,"handler reachability propagates across protected handler code");
    std::vector<unsigned char> maximumCode(65535,0);maximumCode.back()=0xb1;
    std::vector<JvmCodeHandler> maximumHandlers(128,JvmCodeHandler{0,maximumCode.size(),maximumCode.size()-1});
    auto maximum=DecodeJvmCode(maximumCode,maximumHandlers);
    expect(maximum.valid&&maximum.instructions==65535,"maximum bounded code and overlapping handler set");
    expect(!decode({0xa9,0}).completeFlow,"legacy ret control-flow limitation explicit");
    std::vector<unsigned char> oversized(65536,0xb1);expect(!DecodeJvmCode(oversized).valid,"class-file code length bound");
    std::cout<<"PASS "<<count<<" JVM instruction, switch, branch, operand and reachability checks; no bytecode executed\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
