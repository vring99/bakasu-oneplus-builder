/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HMA_FUSE_ALIAS_NAMES_H
#define HMA_FUSE_ALIAS_NAMES_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#endif

#define HMA_ALIAS_NAME_MAX 255

/* Decode one complete filename scalar; malformed UTF-8 is never an alias. */
static inline bool hma_alias_scalar(const unsigned char *text, size_t length,
                                   size_t *position, unsigned int *scalar)
{
    unsigned int first, trailing, minimum, index, value;

    if (*position >= length)
        return false;
    first = text[(*position)++];
    if (first < 0x80) {
        *scalar = first;
        return first != 0 && first != '/';
    }
    if (first >= 0xc2 && first <= 0xdf) {
        trailing = 1; minimum = 0x80; value = first & 0x1f;
    } else if (first >= 0xe0 && first <= 0xef) {
        trailing = 2; minimum = 0x800; value = first & 0x0f;
    } else if (first >= 0xf0 && first <= 0xf4) {
        trailing = 3; minimum = 0x10000; value = first & 0x07;
    } else {
        return false;
    }
    if (trailing > length - *position)
        return false;
    for (index = 0; index < trailing; index++) {
        unsigned int byte = text[(*position)++];
        if ((byte & 0xc0) != 0x80)
            return false;
        value = (value << 6) | (byte & 0x3f);
    }
    if (value < minimum || value > 0x10ffff ||
        (value >= 0xd800 && value <= 0xdfff))
        return false;
    *scalar = value;
    return true;
}

/* Unicode 12.1 default-ignorable ranges; no on-disk Unicode table is changed. */
static inline bool hma_alias_ignorable(unsigned int value)
{
    return value == 0xad || value == 0x34f || value == 0x61c ||
        (value >= 0x115f && value <= 0x1160) ||
        (value >= 0x17b4 && value <= 0x17b5) ||
        (value >= 0x180b && value <= 0x180e) ||
        (value >= 0x200b && value <= 0x200f) ||
        (value >= 0x202a && value <= 0x202e) ||
        (value >= 0x2060 && value <= 0x206f) || value == 0x3164 ||
        (value >= 0xfe00 && value <= 0xfe0f) || value == 0xfeff ||
        value == 0xffa0 || (value >= 0xfff0 && value <= 0xfff8) ||
        (value >= 0x1bca0 && value <= 0x1bca3) ||
        (value >= 0x1d173 && value <= 0x1d17a) ||
        (value >= 0xe0000 && value <= 0xe0fff);
}

/* Reject uncertain names before taking an inode/dentry reference in a probe. */
static inline bool hma_alias_has_ignorable(const unsigned char *name, size_t length)
{
    size_t position = 0;
    unsigned int scalar;
    bool found = false;

    if (!length || length > HMA_ALIAS_NAME_MAX)
        return false;
    while (position < length) {
        if (!hma_alias_scalar(name, length, &position, &scalar))
            return false;
        found |= hma_alias_ignorable(scalar);
    }
    return found;
}

/* Return the next visible scalar, with ASCII folding used by the FUSE node tree. */
static inline int hma_alias_visible(const unsigned char *name, size_t length,
                                  size_t *position, unsigned int *value)
{
    while (*position < length) {
        if (!hma_alias_scalar(name, length, position, value))
            return -1;
        if (hma_alias_ignorable(*value))
            continue;
        if (*value >= 'A' && *value <= 'Z')
            *value += 'a' - 'A';
        return 1;
    }
    return 0;
}

/* A spelling match is only a candidate: the caller must also prove same inode/parent. */
static inline bool hma_alias_names_equal(const unsigned char *left, size_t left_length,
                                        const unsigned char *right, size_t right_length)
{
    size_t left_position = 0, right_position = 0, visible = 0;
    unsigned int a = 0, b = 0;
    bool dots_only = true;
    int left_next, right_next;

    if (!left_length || !right_length || left_length > HMA_ALIAS_NAME_MAX ||
        right_length > HMA_ALIAS_NAME_MAX)
        return false;
    for (;;) {
        left_next = hma_alias_visible(left, left_length, &left_position, &a);
        right_next = hma_alias_visible(right, right_length, &right_position, &b);
        if (left_next < 0 || right_next < 0 || left_next != right_next)
            return false;
        if (!left_next)
            return visible && !(dots_only && visible <= 2);
        if (a != b)
            return false;
        visible++;
        dots_only &= a == '.';
    }
}

#endif
