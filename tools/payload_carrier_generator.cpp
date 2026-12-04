#include "embedded_payload_fixtures.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
int main(int argc,char** argv){try{
    if(argc!=2)return 2;
    const std::filesystem::path directory=argv[1];std::filesystem::create_directories(directory);
    auto save=[&](const char* name,const std::string& bytes){std::ofstream out(directory/name,std::ios::binary);out.write(bytes.data(),bytes.size());if(!out)throw std::runtime_error("carrier fixture write");};
    save("payload-carrier.png",payload_fixture::Cases()[2].second);
    save("benign-carrier.png",payload_fixture::Png());
    auto array=[](const std::string& name,const std::string& bytes,size_t pieceSize=113){
        const auto encoded=payload_fixture::Base64(bytes);std::string source="static readonly string[] "+name+" = new string[] {";
        for(size_t at=0;at<encoded.size();at+=pieceSize){if(at)source+=",";source+="\""+encoded.substr(at,pieceSize)+"\"";}
        return source+"};\n";
    };
    auto concatArray=[](const std::string& name,const std::string& bytes){
        const auto encoded=payload_fixture::Base64(bytes);std::string source="static readonly string[] "+name+" = new string[] {";
        for(size_t at=0;at<encoded.size();at+=113){if(at)source+=",";const auto piece=encoded.substr(at,113);const size_t arity=2+(at/113)%3;
            source+="System.String.Concat(";for(size_t n=0;n<arity;++n){if(n)source+=",";const auto first=piece.size()*n/arity,last=piece.size()*(n+1)/arity;source+="\""+piece.substr(first,last-first)+"\"";}source+=")";}
        return source+"};\n";
    };
    const std::string main="static void Main() { System.Threading.Thread.Sleep(60000); } }\n";
    save("ClrPayloadCarrier.cs","class OwnedChunks {\n"+array("NativeParts",payload_fixture::Native())+array("PngParts",payload_fixture::Cases()[2].second)+main);
    save("ClrBenignCarrier.cs","class OwnedChunks {\n"+array("ImageParts",payload_fixture::Png())+"static readonly string[] Ordinary = {\"hello\",\"world\"};\n"+main);
    save("ClrDynamicCarrier.cs","class OwnedChunks {\nstatic string Identity(string value) { return value; }\nstatic readonly string[] Dynamic = { Identity(\"TV\"), Identity(\"o=\") };\n"+main);
    save("ClrConcatCarrier.cs","class OwnedChunks {\n"+concatArray("NativeParts",payload_fixture::Native())+concatArray("ImageParts",payload_fixture::Cases()[2].second)+main);
    save("ClrConcatBenignCarrier.cs","class OwnedChunks {\n"+concatArray("ImageParts",payload_fixture::Png())+"static readonly string[] Ordinary = {System.String.Concat(\"hello\",\"world\")};\n"+main);
    auto large=payload_fixture::Native();large.resize(1700352,0);const auto raw=static_cast<uint32_t>(large.size()-512);
    payload_fixture::Le(large,328+8,raw);payload_fixture::Le(large,328+16,raw);payload_fixture::Le(large,88+56,(4096+raw+4095)/4096*4096);
    save("ClrLargeCarrier.cs","class OwnedChunks {\n"+array("LargeParts",large,32768)+main);
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
