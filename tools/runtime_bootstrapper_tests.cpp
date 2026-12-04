// Read-only integration: download/verify Microsoft's installer, never run it.
#include "../src/gui/RuntimeSetup.cpp"
#include <iostream>
int main(){try{
 const auto directory=std::filesystem::temp_directory_path()/(L"RootRuntimeVerifier-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
 if(!std::filesystem::create_directory(directory))throw std::runtime_error("fresh verifier directory unavailable");
 const auto file=directory/L"MicrosoftWebViewSetup.exe";
 struct Cleanup{std::filesystem::path file,dir;~Cleanup(){DeleteFileW(file.c_str());RemoveDirectoryW(dir.c_str());}}cleanup{file,directory};
 if(!gui::Download(file.wstring()))throw std::runtime_error("official bootstrapper download failed");
 {HANDLE h=CreateFileW(file.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
  if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("installer read lock unavailable");
  const bool valid=gui::MicrosoftInstaller(file.wstring());CloseHandle(h);if(!valid)throw std::runtime_error("Microsoft publisher/signature verification failed");}
 // A tampered file must not be accepted by the same production verifier.
 {HANDLE h=CreateFileW(file.c_str(),GENERIC_WRITE,0,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);if(h==INVALID_HANDLE_VALUE)throw std::runtime_error("owned mutation open failed");char bad=0;DWORD written{};const bool ok=WriteFile(h,&bad,1,&written,nullptr)&&written==1;CloseHandle(h);if(!ok)throw std::runtime_error("owned mutation failed");}
 if(gui::MicrosoftInstaller(file.wstring()))throw std::runtime_error("tampered installer accepted");
 std::cout<<"PASS official HTTPS bootstrapper download, Microsoft signature/publisher under read lock, tampered-file rejection; installer not executed\n";return 0;
 }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}}
