#include "scanner/UsnRecordParser.hpp"
#include <iostream>
#include <stdexcept>
#include <vector>
int main(){
    using namespace scanner;size_t checks{};
    auto expect=[&](bool value){++checks;if(!value)throw std::runtime_error("USN parser check "+std::to_string(checks));};
    auto fixture=[](bool v3){
        const std::wstring name=L"ordinary.dll";
        const auto fixed=v3?offsetof(USN_RECORD_V3,FileName):offsetof(USN_RECORD_V2,FileName);
        std::vector<unsigned char> bytes((fixed+name.size()*2+7)&~size_t(7));
        if(v3){USN_RECORD_V3 record{};record.RecordLength=DWORD(bytes.size());record.MajorVersion=3;
            record.FileNameOffset=WORD(fixed);record.FileNameLength=WORD(name.size()*2);record.Reason=USN_REASON_FILE_DELETE;
            record.ParentFileReferenceNumber.Identifier[0]=42;record.TimeStamp.QuadPart=123456;std::memcpy(bytes.data(),&record,fixed);
        }else{USN_RECORD_V2 record{};record.RecordLength=DWORD(bytes.size());record.MajorVersion=2;
            record.FileNameOffset=WORD(fixed);record.FileNameLength=WORD(name.size()*2);record.Reason=USN_REASON_RENAME_NEW_NAME;
            record.ParentFileReferenceNumber=99;record.TimeStamp.QuadPart=654321;std::memcpy(bytes.data(),&record,fixed);}
        std::memcpy(bytes.data()+fixed,name.data(),name.size()*2);return bytes;
    };
    auto put=[](auto& bytes,size_t offset,const auto& value){std::memcpy(bytes.data()+offset,&value,sizeof(value));};
    for(bool v3:{false,true}){
        const auto original=fixture(v3);auto parsed=ParseUsnRecord(original);
        expect(parsed.status==UsnParseStatus::Valid&&parsed.name==L"ordinary.dll"&&parsed.length==original.size());
        expect(parsed.parentId128==v3&&parsed.parentId[0]==(v3?42:99));
        expect(parsed.timestamp==(v3?123456:654321)&&parsed.reason==(v3?USN_REASON_FILE_DELETE:USN_REASON_RENAME_NEW_NAME));
        auto bytes=original;bytes.insert(bytes.begin(),0x77);
        expect(ParseUsnRecord(std::span<const unsigned char>(bytes).subspan(1)).status==UsnParseStatus::Valid);
        for(size_t cut=0;cut<original.size();++cut)expect(ParseUsnRecord(std::span<const unsigned char>(original).first(cut)).status==UsnParseStatus::Invalid);
        const auto offsetField=v3?offsetof(USN_RECORD_V3,FileNameOffset):offsetof(USN_RECORD_V2,FileNameOffset);
        const auto lengthField=v3?offsetof(USN_RECORD_V3,FileNameLength):offsetof(USN_RECORD_V2,FileNameLength);
        for(WORD bad:{WORD(2),WORD(59),WORD(65534)}){bytes=original;put(bytes,offsetField,bad);expect(ParseUsnRecord(bytes).status==UsnParseStatus::Invalid);}
        for(WORD bad:{WORD(0),WORD(3),WORD(65534)}){bytes=original;put(bytes,lengthField,bad);expect(ParseUsnRecord(bytes).status==UsnParseStatus::Invalid);}
        for(wchar_t bad:{L'\0',L'/',L'\\'}){bytes=original;const size_t fixed=v3?offsetof(USN_RECORD_V3,FileName):offsetof(USN_RECORD_V2,FileName);
            put(bytes,fixed,bad);expect(ParseUsnRecord(bytes).status==UsnParseStatus::Invalid);}
        bytes=original;put(bytes,offsetof(USN_RECORD_COMMON_HEADER,MajorVersion),WORD(4));
        expect(ParseUsnRecord(bytes).status==UsnParseStatus::Unsupported&&ParseUsnRecord(bytes).length==bytes.size());
        for(DWORD bad:{DWORD(0),DWORD(7),DWORD(original.size()-1),DWORD(0xffffffff)}){
            bytes=original;put(bytes,0,bad);expect(ParseUsnRecord(bytes).status==UsnParseStatus::Invalid);}
    }
    std::cout<<"PASS "<<checks<<" USN version 2/3, unaligned and malformed-record checks\n";
}
