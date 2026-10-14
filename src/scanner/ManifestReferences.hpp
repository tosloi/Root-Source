#pragma once
#include <string>
#include <vector>
#include <sstream>
#include <set>
namespace scanner {
struct ManifestReference {std::string attribute,path;};
struct ManifestReferenceResult {std::vector<ManifestReference> references;size_t unavailable{};};
inline ManifestReferenceResult LocalManifestReferences(const std::string& text){
    ManifestReferenceResult result;if(text.size()>65536||text.find('\0')!=text.npos){++result.unavailable;return result;}
    std::vector<std::string> lines;std::istringstream input(text);std::string line;
    while(std::getline(input,line)){
        if(!line.empty()&&line.back()=='\r')line.pop_back();if(line.empty())break;
        if(line.front()==' '){if(lines.empty()){++result.unavailable;return result;}lines.back()+=line.substr(1);}else lines.push_back(line);
    }
    std::set<std::string> seen;
    auto hex=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;};
    for(const auto& item:lines){auto colon=item.find(':');if(colon==item.npos)continue;auto key=item.substr(0,colon);for(auto& c:key)if(c>='A'&&c<='Z')c+=32;
        if(key!="class-path"&&key!="boot-class-path")continue;
        if(!seen.insert(key).second){++result.unavailable;result.references.clear();return result;}
        std::istringstream values(item.substr(colon+1));std::string value;
        while(values>>value){if(result.references.size()>=128){++result.unavailable;break;}
            std::string decoded;bool valid=true;
            for(size_t i=0;i<value.size();++i){unsigned char c=value[i];if(c=='%'){
                    if(i+2>=value.size()||hex(value[i+1])<0||hex(value[i+2])<0){valid=false;break;}c=static_cast<unsigned char>((hex(value[i+1])<<4)|hex(value[i+2]));i+=2;
                }if(c<32||c==127){valid=false;break;}decoded+=static_cast<char>(c);}
            // Only relative local archive URLs. Never fetch remote/file URLs,
            // UNC resources, URL fragments or arbitrary non-archive documents.
            if(!valid||decoded.empty()||decoded.front()=='/'||decoded.front()=='\\'||decoded.find_first_of(":?#")!=decoded.npos){++result.unavailable;continue;}
            auto lower=decoded;for(auto& c:lower)if(c>='A'&&c<='Z')c+=32;
            if(!lower.ends_with(".jar")&&!lower.ends_with(".zip")){++result.unavailable;continue;}
            result.references.push_back({key,decoded});
        }
    }
    return result;
}
}
