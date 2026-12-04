#pragma once
#include <Windows.h>
#include <miniz.h>
#include <filesystem>
#include <fstream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>
namespace mod_fixture {
inline std::string Class(const std::string& name,const std::vector<std::string>& strings={}){
    std::string bytes;auto u2=[&](unsigned value){bytes+=char(value>>8);bytes+=char(value);};
    bytes.append("\xca\xfe\xba\xbe",4);u2(0);u2(52);u2(unsigned(5+strings.size()));
    auto utf=[&](const std::string& text){bytes+=char(1);u2(unsigned(text.size()));bytes+=text;};
    utf(name);bytes+=char(7);u2(1);utf("java/lang/Object");bytes+=char(7);u2(3);
    for(const auto& text:strings)utf(text);
    u2(0x21);u2(2);u2(4);u2(0);u2(0);u2(0);u2(0);return bytes;
}
inline std::string Zip(const std::map<std::string,std::string>& entries){
    mz_zip_archive zip{};
    if(!mz_zip_writer_init_heap(&zip,0,4096))throw std::runtime_error("Fixture ZIP initialization failed");
    for(const auto& [name,bytes]:entries)if(!mz_zip_writer_add_mem(&zip,name.c_str(),bytes.data(),bytes.size(),MZ_BEST_COMPRESSION)){mz_zip_writer_end(&zip);throw std::runtime_error("Fixture ZIP member failed");}
    void* bytes{};size_t size{};const bool ok=mz_zip_writer_finalize_heap_archive(&zip,&bytes,&size)!=0;mz_zip_writer_end(&zip);
    if(!ok)throw std::runtime_error("Fixture ZIP finalization failed");
    std::string result(static_cast<char*>(bytes),size);mz_free(bytes);return result;
}
struct Owned {
    std::filesystem::path root;std::vector<std::filesystem::path> files;
    void Write(const char* name,const std::string& bytes){auto path=root/L"mods"/name;std::ofstream out(path,std::ios::binary);out.write(bytes.data(),bytes.size());if(!out)throw std::runtime_error("Fixture write failed");files.push_back(path);}
    void Create(){
        root=std::filesystem::temp_directory_path()/(L"RootModFixture-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
        if(!std::filesystem::create_directory(root))throw std::runtime_error("Fresh fixture directory unavailable");
        std::filesystem::create_directory(root/L"mods");
        const std::string metadata="{\"schemaVersion\":1,\"id\":\"root_fixture\",\"version\":\"1\"}";
        Write("namespace-only.jar",Zip({{"fabric.mod.json",metadata},{"whoami.mixins.json","{\"package\":\"me.foksha.whoami.mixin\"}"},
            {"me/foksha/whoami/mixin/LivingEntityRendererMixin.class",Class("me/foksha/whoami/mixin/LivingEntityRendererMixin",{"ordinary render mixin"})}}));
        Write("clean.jar",Zip({{"fabric.mod.json",metadata},{"example/OrdinaryMod.class",Class("example/OrdinaryMod",{"hello world"})}}));
        Write("unicode.jar",Zip({{"fabric.mod.json",metadata},{"example/Unicode.class",Class("example/Unicode",{"ordinary text"})}}));
        Write("capability.jar",Zip({{"fabric.mod.json",metadata},{"META-INF/MANIFEST.MF","Manifest-Version: 1.0\r\nPremain-Class: example.Agent\r\nCan-Redefine-Classes: false\r\n\r\n"},
            {"example/Capability.class",Class("example/Capability",{"getCodeSource","java/io/FileOutputStream","openStream","dev/skidfuscator/Test"})}}));
        std::map<std::string,std::string> shortNames{{"fabric.mod.json",metadata}},renamed{{"fabric.mod.json",metadata}};
        for(int i=0;i<20;++i){const auto shortName="p/"+std::string(1,char('a'+i));shortNames[shortName+".class"]=Class(shortName,{"AimAssist"});
            renamed[shortName+".class"]=Class("example/DescriptiveName",{"ordinary text"});}
        Write("obf.jar",Zip(shortNames));Write("filename-only.jar",Zip(renamed));
        const auto inner=Zip({{"fixture/Nested.class",Class("fixture/Nested",{"AimAssist"})}});
        Write("nested.jar",Zip({{"fabric.mod.json",metadata},{"inside.jar",inner}}));
        auto deep=inner;for(int i=0;i<4;++i)deep=Zip({{"META-INF/jars/level.jar",deep}});
        Write("deep-nested.jar",Zip({{"fabric.mod.json",metadata},{"META-INF/jars/deep.jar",deep}}));Write("invalid.jar","not an archive");
    }
    ~Owned(){std::error_code error;for(const auto& file:files)std::filesystem::remove(file,error);
        if(!root.empty()){std::filesystem::remove(root/L"mods",error);std::filesystem::remove(root,error);}}
};
}
