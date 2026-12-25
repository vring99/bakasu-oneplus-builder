#include "unicode_names.h"

#include <cstdint>

namespace {
// Decode one scalar while rejecting overlong sequences, surrogates and truncated UTF-8.
bool next_scalar(std::string_view value, size_t& offset, uint32_t& scalar) {
    const auto first = static_cast<unsigned char>(value[offset++]);
    if (first < 0x80) {
        scalar = first;
        return true;
    }
    unsigned int trailing;
    uint32_t minimum;
    if (first >= 0xc2 && first <= 0xdf) {
        trailing = 1;
        minimum = 0x80;
        scalar = first & 0x1f;
    } else if (first >= 0xe0 && first <= 0xef) {
        trailing = 2;
        minimum = 0x800;
        scalar = first & 0x0f;
    } else if (first >= 0xf0 && first <= 0xf4) {
        trailing = 3;
        minimum = 0x10000;
        scalar = first & 0x07;
    } else {
        return false;
    }
    if (trailing > value.size() - offset) return false;
    for (unsigned int index = 0; index < trailing; ++index) {
        const auto byte = static_cast<unsigned char>(value[offset++]);
        if ((byte & 0xc0) != 0x80) return false;
        scalar = (scalar << 6) | (byte & 0x3f);
    }
    return scalar >= minimum && scalar <= 0x10ffff &&
            (scalar < 0xd800 || scalar > 0xdfff);
}

// Unicode 12.1 Default_Ignorable_Code_Point ranges used by the existing FuseFixer repair.
bool is_default_ignorable(uint32_t scalar) {
    return scalar == 0x00ad || scalar == 0x034f || scalar == 0x061c ||
            (scalar >= 0x115f && scalar <= 0x1160) ||
            (scalar >= 0x17b4 && scalar <= 0x17b5) ||
            (scalar >= 0x180b && scalar <= 0x180e) ||
            (scalar >= 0x200b && scalar <= 0x200f) ||
            (scalar >= 0x202a && scalar <= 0x202e) ||
            (scalar >= 0x2060 && scalar <= 0x206f) ||
            scalar == 0x3164 || (scalar >= 0xfe00 && scalar <= 0xfe0f) ||
            scalar == 0xfeff || scalar == 0xffa0 ||
            (scalar >= 0xfff0 && scalar <= 0xfff8) ||
            (scalar >= 0x1bca0 && scalar <= 0x1bca3) ||
            (scalar >= 0x1d173 && scalar <= 0x1d17a) ||
            (scalar >= 0xe0000 && scalar <= 0xe0fff);
}
}

bool valid_utf8(std::string_view value) {
    size_t offset = 0;
    uint32_t scalar;
    while (offset < value.size()) {
        if (!next_scalar(value, offset, scalar)) return false;
    }
    return true;
}

bool has_default_ignorable_code_point(const std::string& value) {
    size_t offset = 0;
    uint32_t scalar;
    while (offset < value.size()) {
        if (!next_scalar(value, offset, scalar)) return false;
        if (is_default_ignorable(scalar)) return true;
    }
    return false;
}

void remove_default_ignorable_code_point(std::string& value) {
    if (!valid_utf8(value)) return;
    std::string normalized;
    normalized.reserve(value.size());
    size_t offset = 0;
    while (offset < value.size()) {
        const size_t start = offset;
        uint32_t scalar;
        next_scalar(value, offset, scalar);
        if (!is_default_ignorable(scalar)) normalized.append(value, start, offset - start);
    }
    value = std::move(normalized);
}
