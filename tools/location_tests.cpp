#include "report/LocationHandler.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
int main(){
 auto expect=[](bool b){if(!b)throw std::runtime_error("Native location regression");};
 for(const auto& invalid:{"javascript:alert(1)","https://example.com","Event log: record 1","\\\\host\\share\\a.dll","C:/mods/../x.dll","C:/x.dll:stream","C:/a\"b.dll"})expect(report::CreateLocationLink(invalid).empty());
 const auto link=report::CreateLocationLink("C:/Example/mods/test.jar!META-INF/jars/nested.jar");
 const std::string prefix="rootscanner://location/";expect(link.starts_with(prefix));expect(link.size()==prefix.size()+32);
 auto file=std::filesystem::temp_directory_path()/"RootScanner"/"locations"/(link.substr(prefix.size())+".path");
 std::ifstream in(file,std::ios::binary|std::ios::ate);auto bytes=in.tellg();expect(bytes>0);
 std::wstring path(static_cast<size_t>(bytes)/sizeof(wchar_t),0);in.seekg(0);in.read(reinterpret_cast<char*>(path.data()),bytes);in.close();expect(path==L"C:/Example/mods/test.jar");
 std::filesystem::remove(file);
 std::cout<<"PASS native token creation, local path validation and nested archive resolution (no handler registration or Explorer launch)\n";
}
