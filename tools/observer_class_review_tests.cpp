#include "ClassLoadReview.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
int main(int argc,char**argv){if(argc!=2)return 2;unsigned attack=0,rotation=0,classes=0;
 for(const auto& file:std::filesystem::directory_iterator(argv[1])){if(file.path().extension()!=L".class")continue;std::ifstream f(file.path(),std::ios::binary);std::string bytes((std::istreambuf_iterator<char>(f)),{});auto review=observer::ReviewClass(bytes);++classes;attack+=review.attack;rotation+=review.rotation;}
 auto bad=observer::ReviewClass("garbage");if(!bad.limited||bad.attack||bad.rotation)return 3;
 std::cout<<"classes="<<classes<<" attack="<<attack<<" rotation="<<rotation<<"\n";return attack&&rotation?0:1;}
