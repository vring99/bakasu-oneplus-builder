#include "path_policy.h"
#include "logging.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <mutex>
#include <sstream>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <unordered_map>
#include "unicode_names.h"

namespace fusefixer {
namespace {
// Encoding tables are shared by a filesystem, but the casefold flag is per directory.
std::mutex encoding_lock;
std::unordered_map<std::string, IgnorableRule> encoding_rules;

struct PreserveErrno {
    int value = errno;
    ~PreserveErrno() { errno = value; }
};

std::string unescape_mount_path(std::string_view value) {
    std::string result;
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\\' && i + 3 < value.size() &&
                value[i + 1] >= '0' && value[i + 1] <= '7' &&
                value[i + 2] >= '0' && value[i + 2] <= '7' &&
                value[i + 3] >= '0' && value[i + 3] <= '7') {
            result += static_cast<char>((value[i + 1] - '0') * 64 +
                    (value[i + 2] - '0') * 8 + value[i + 3] - '0');
            i += 3;
        } else {
            result += value[i];
        }
    }
    return result;
}

bool is_below(std::string_view path, std::string_view mount) {
    return mount == "/" || path == mount ||
            (path.starts_with(mount) && path.size() > mount.size() && path[mount.size()] == '/');
}

bool has_direct_mounts(const std::string& path) {
    // Even statfs on a FUSE fd can send a request back into this same daemon.
    FILE* mounts = fopen("/proc/self/mountinfo", "re");
    if (!mounts) return false;
    char* line = nullptr;
    size_t capacity = 0;
    bool found = false;
    bool direct = true;
    while (getline(&line, &capacity, mounts) >= 0) {
        std::istringstream fields{line};
        std::string id, parent, device, root, mount, options;
        if (!(fields >> id >> parent >> device >> root >> mount >> options)) continue;
        mount = unescape_mount_path(mount);
        if (!is_below(path, mount)) continue;
        found = true;
        std::string field;
        while (fields >> field && field != "-") {}
        std::string type;
        if (!(fields >> type)) { direct = false; break; }
        if (type == "fuse" || type.starts_with("fuse.") || type == "sdcardfs") {
            direct = false;
            break;
        }
    }
    free(line);
    fclose(mounts);
    return found && direct;
}

int open_direct_directory(const std::string& path) {
    if (path.empty() || path.front() != '/' || !has_direct_mounts(path)) return -1;
    int fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    for (size_t start = 1; start < path.size();) {
        const auto end = path.find('/', start);
        const auto part = path.substr(start, end == std::string::npos ? end : end - start);
        if (part == "." || part == "..") { close(fd); return -1; }
        if (!part.empty()) {
            const int next = openat(fd, part.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            close(fd);
            if (next < 0) return -1;
            fd = next;
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    const int readable = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    close(fd);
    return readable;
}

IgnorableRule observe_encoding(int fd) {
    const int copy = dup(fd);
    if (copy < 0) return IgnorableRule::Unknown;
    DIR* entries = fdopendir(copy);
    if (!entries) { close(copy); return IgnorableRule::Unknown; }
    IgnorableRule rule = IgnorableRule::Unknown;
    // Ignore '.', '..' and names that cannot fit another UTF-8 code point.
    // Two different ignorables distinguish a real encoding rule from one literal alias.
    while (const auto* entry = readdir(entries)) {
        const std::string name{entry->d_name};
        if (name == "." || name == ".." || name.size() > 252) continue;
        struct stat original{}, after{};
        if (fstatat(fd, name.c_str(), &original, AT_SYMLINK_NOFOLLOW)) continue;
        bool unknown = false;
        bool different = false;
        for (const auto* marker : {"\xe2\x80\x8d", "\xe2\x80\x8b"}) {
            const std::string alias = marker + name;
            struct stat other{};
            if (fstatat(fd, alias.c_str(), &other, AT_SYMLINK_NOFOLLOW)) {
                if (errno == ENOENT) different = true;
                else unknown = true;
            } else if (original.st_dev != other.st_dev || original.st_ino != other.st_ino) {
                different = true;
            }
        }
        if (fstatat(fd, name.c_str(), &after, AT_SYMLINK_NOFOLLOW) ||
                after.st_dev != original.st_dev || after.st_ino != original.st_ino) continue;
        if (different) { rule = IgnorableRule::Preserve; break; }
        if (!unknown) { rule = IgnorableRule::Fold; break; }
    }
    closedir(entries);
    return rule;
}
}

IgnorableRule lower_directory_rule(const std::string& parent_path) {
    const PreserveErrno preserve_errno;
    const int fd = open_direct_directory(parent_path);
    if (fd < 0) return IgnorableRule::Unknown;
    struct Close { int fd; ~Close() { close(fd); } } close_fd{fd};
    int flags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags)) return IgnorableRule::Unknown;
    constexpr int casefold = 0x40000000; // FS_CASEFOLD_FL; absent from some NDK headers.
    if (!(flags & casefold)) return IgnorableRule::Preserve;
    struct stat info{};
    struct statfs filesystem{};
    if (fstat(fd, &info) || fstatfs(fd, &filesystem)) return IgnorableRule::Unknown;
    std::string key = std::to_string(info.st_dev) + ":" + std::to_string(filesystem.f_type) + ":";
    key.append(reinterpret_cast<const char*>(&filesystem.f_fsid), sizeof(filesystem.f_fsid));
    {
        const std::lock_guard lock{encoding_lock};
        if (const auto found = encoding_rules.find(key); found != encoding_rules.end()) return found->second;
    }
    const auto observed = observe_encoding(fd);
    if (observed != IgnorableRule::Unknown) {
        const std::lock_guard lock{encoding_lock};
        const auto [_, inserted] = encoding_rules.emplace(key, observed);
        if (inserted) LOGI("lower casefold name rule: %s (device=%llu)",
                observed == IgnorableRule::Fold ? "ignore Unicode ignorables" : "retain Unicode ignorables",
                static_cast<unsigned long long>(info.st_dev));
    }
    return observed;
}

}
