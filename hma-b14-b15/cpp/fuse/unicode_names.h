#pragma once

#include <string>
#include <string_view>

bool valid_utf8(std::string_view value);
bool has_default_ignorable_code_point(const std::string& value);
void remove_default_ignorable_code_point(std::string& value);
