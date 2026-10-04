#pragma once
#include <string>
namespace report {
bool RegisterLocationHandler();
std::string CreateLocationLink(const std::string& source);
bool HandleLocationCommandLine();
}
