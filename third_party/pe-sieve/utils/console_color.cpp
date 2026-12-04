// Root standalone adapter: no ParamKit dependency in the static engine.
#include "console_color.h"
#include <iostream>
void pesieve::util::print_in_color(int color,const std::string& text,bool is_error) {
    const auto handle=GetStdHandle(is_error?STD_ERROR_HANDLE:STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info{};
    const bool console=GetConsoleScreenBufferInfo(handle,&info)!=FALSE;
    if(console)SetConsoleTextAttribute(handle,static_cast<WORD>(color));
    (is_error?std::cerr:std::cout)<<text;
    if(console)SetConsoleTextAttribute(handle,info.wAttributes);
}
