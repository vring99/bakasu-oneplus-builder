#include "include/zygisk.hpp"
#include "fuse/media_provider.h"

#include <android/log.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace {
constexpr char kTag[] = "HMA-ProcessGuard";
constexpr uint32_t kMagic = 0x484d4155;
constexpr size_t kMaxPolicyBytes = 64 * 1024 * 1024;

#if defined(__aarch64__)
constexpr uint32_t kAuditArch = AUDIT_ARCH_AARCH64;
constexpr char kBackend[] = "loader/arm64-v8a.so";
#elif defined(__arm__)
constexpr uint32_t kAuditArch = AUDIT_ARCH_ARM;
constexpr char kBackend[] = "loader/armeabi-v7a.so";
#elif defined(__x86_64__)
constexpr uint32_t kAuditArch = AUDIT_ARCH_X86_64;
constexpr char kBackend[] = "loader/x86_64.so";
#elif defined(__i386__)
constexpr uint32_t kAuditArch = AUDIT_ARCH_I386;
constexpr char kBackend[] = "loader/x86.so";
#endif

bool transfer(int fd, void *data, size_t length, bool sending) {
    auto *bytes = static_cast<char *>(data);
    while (length != 0) {
        ssize_t size = sending ? send(fd, bytes, length, MSG_NOSIGNAL) : recv(fd, bytes, length, 0);
        if (size < 0 && errno == EINTR) continue;
        if (size <= 0) return false;
        bytes += size;
        length -= size;
    }
    return true;
}

void setSocketTimeout(int fd) {
    timeval timeout{2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}

class PolicyStore {
public:
    std::vector<uint32_t> targets(uint32_t uid) {
        std::lock_guard lock(mutex_);
        refresh();
        auto row = callers_.find(uid);
        return row == callers_.end() ? std::vector<uint32_t>{} : row->second;
    }

private:
    void refresh() {
        auto now = std::chrono::steady_clock::now();
        if (now < nextRefresh_) return;
        nextRefresh_ = now + std::chrono::milliseconds(50);
        if (path_.empty()) {
            DIR *directory = opendir("/data/misc");
            if (!directory) return;
            while (dirent *entry = readdir(directory)) {
                if (strncmp(entry->d_name, "hide_my_applist_", 16) != 0) continue;
                std::string candidate = std::string("/data/misc/") + entry->d_name + "/uid-policy.bin";
                if (access(candidate.c_str(), R_OK) == 0) { path_ = candidate; break; }
            }
            closedir(directory);
            if (path_.empty()) return;
        }
        struct stat metadata{};
        if (stat(path_.c_str(), &metadata) != 0) {
            path_.clear();
            callers_.clear();
            inode_ = 0;
            return;
        }
        if (metadata.st_ino == inode_ && metadata.st_mtim.tv_sec == modified_.tv_sec
                && metadata.st_mtim.tv_nsec == modified_.tv_nsec) return;
        int fd = open(path_.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return;
        if (fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_uid != 1000
                || metadata.st_size < 12 || static_cast<size_t>(metadata.st_size) > kMaxPolicyBytes) {
            close(fd);
            return;
        }
        std::vector<uint32_t> words(static_cast<size_t>(metadata.st_size) / 4);
        size_t readBytes = 0;
        while (readBytes < words.size() * 4) {
            ssize_t size = read(fd, reinterpret_cast<char *>(words.data()) + readBytes, words.size() * 4 - readBytes);
            if (size < 0 && errno == EINTR) continue;
            if (size <= 0) break;
            readBytes += size;
        }
        close(fd);
        if (readBytes != static_cast<size_t>(metadata.st_size) || readBytes % 4 != 0) return;
        for (auto &word : words) word = ntohl(word);
        if (words[0] != kMagic || words[1] != 1 || words[2] > 100000) return;
        std::unordered_map<uint32_t, std::vector<uint32_t>> next;
        size_t position = 3;
        for (uint32_t row = 0; row < words[2]; ++row) {
            if (position + 2 > words.size()) return;
            uint32_t uid = words[position++];
            uint32_t count = words[position++];
            if (uid % 100000 < 10000 || count > words.size() - position || next.count(uid)) return;
            auto &targets = next[uid];
            targets.assign(words.begin() + position, words.begin() + position + count);
            std::sort(targets.begin(), targets.end());
            position += count;
        }
        if (position != words.size()) return;
        callers_ = std::move(next);
        inode_ = metadata.st_ino;
        modified_ = metadata.st_mtim;
    }

    std::mutex mutex_;
    std::string path_;
    ino_t inode_ = 0;
    timespec modified_{};
    std::chrono::steady_clock::time_point nextRefresh_{};
    std::unordered_map<uint32_t, std::vector<uint32_t>> callers_;
};

PolicyStore &policy() {
    static PolicyStore store;
    return store;
}

void companion(int socket) {
    setSocketTimeout(socket);
    uint32_t request[2]{};
    if (!transfer(socket, request, sizeof(request), false) || request[0] != kMagic) return;
    struct stat guard{};
    if (lstat("/dev/hma_uid_guard", &guard) == 0 && S_ISCHR(guard.st_mode)) {
        // Kernel access checks run after an application's own seccomp notifier.
        // Do not stack a permanent ERRNO filter over the live kernel policy.
        uint32_t count = 0;
        transfer(socket, &count, sizeof(count), true);
        return;
    }
    std::vector<uint32_t> targets;
    if (request[1] % 100000 >= 10000 && request[1] % 100000 < 99000) {
        targets = policy().targets(request[1]);
        targets.erase(std::remove_if(targets.begin(), targets.end(), [&](uint32_t uid) {
            return uid == request[1] || uid / 100000 != request[1] / 100000 || uid % 100000 < 10000;
        }), targets.end());
    }
    uint32_t count = targets.size();
    if (!transfer(socket, &count, sizeof(count), true)) return;
    if (count) transfer(socket, targets.data(), count * sizeof(uint32_t), true);
}

bool installFilter(const std::vector<uint32_t> &targets) {
    if (targets.empty()) return true;
    // Keep every individual BPF program below the kernel's 4096-instruction limit.
    constexpr size_t kTargetsPerFilter = 1800;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    for (size_t start = 0; start < targets.size(); start += kTargetsPerFilter) {
        std::vector<sock_filter> instructions{
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kAuditArch, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpriority, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PRIO_USER, 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, args[1])),
        };
        size_t end = std::min(start + kTargetsPerFilter, targets.size());
        for (size_t index = start; index < end; ++index) {
            instructions.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, targets[index], 0, 1));
            instructions.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM));
        }
        instructions.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        sock_fprog program{static_cast<unsigned short>(instructions.size()), instructions.data()};
        if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program) != 0) return false;
    }
    return true;
}

zygisk::internal::module_abi *backend = nullptr;
zygisk::internal::api_table proxy{};
zygisk::internal::api_table *originalApi = nullptr;

bool registerBackend(zygisk::internal::api_table *, zygisk::internal::module_abi *module) {
    if (module->api_version != ZYGISK_API_VERSION) return false;
    backend = module;
    return true;
}

class ProcessGuard : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        media_provider_ = hma::fuse::prepare(api_, env_, *args);
        if (!media_provider_) api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        if (args->uid % 100000 < 10000 || args->uid % 100000 >= 99000) return;
        // 内核 hma_uid_guard 已激活时无需经 Zygisk companion 查询，避免在普通应用启动极早期产生额外短写 IPC。
        struct stat guard{};
        if (lstat("/dev/hma_uid_guard", &guard) == 0 && S_ISCHR(guard.st_mode)) return;
        int socket = api_->connectCompanion();
        if (socket < 0) return;
        setSocketTimeout(socket);
        uint32_t request[]{kMagic, static_cast<uint32_t>(args->uid)};
        uint32_t count = 0;
        if (!transfer(socket, request, sizeof(request), true)
                || !transfer(socket, &count, sizeof(count), false) || count > 10000) {
            close(socket);
            return;
        }
        std::vector<uint32_t> targets(count);
        bool received = !count || transfer(socket, targets.data(), count * sizeof(uint32_t), false);
        close(socket);
        if (!received || targets.empty()) return;
        bool applied = installFilter(targets);
        __android_log_print(applied ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR, kTag,
                "Process query policy UID %d, %u target UIDs, %s, errno=%d",
                args->uid, count, applied ? "active" : "unavailable", applied ? 0 : errno);
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs *) override {
        if (media_provider_) hma::fuse::after_specialize();
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *args) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        int moduleDirectory = api_->getModuleDir();
        int library = openat(moduleDirectory, kBackend, O_RDONLY | O_CLOEXEC);
        close(moduleDirectory);
        if (library < 0) return;
        char path[64];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", library);
        handle_ = dlopen(path, RTLD_NOW | RTLD_LOCAL);
        close(library);
        if (!handle_) {
            __android_log_print(ANDROID_LOG_ERROR, kTag, "Cannot load Java backend: %s", dlerror());
            return;
        }
        auto entry = reinterpret_cast<void (*)(zygisk::internal::api_table *, JNIEnv *)>(
                dlsym(handle_, "zygisk_module_entry"));
        if (!entry) return;
        proxy = *originalApi;
        proxy.registerModule = registerBackend;
        entry(&proxy, env_);
        if (backend) backend->preServerSpecialize(backend->impl, args);
    }

    void postServerSpecialize(const zygisk::ServerSpecializeArgs *args) override {
        if (backend) backend->postServerSpecialize(backend->impl, args);
        if (handle_) dlclose(handle_);
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
    void *handle_ = nullptr;
    bool media_provider_ = false;
};
}

extern "C" [[gnu::visibility("default")]]
void zygisk_module_entry(zygisk::internal::api_table *table, JNIEnv *env) {
    originalApi = table;
    zygisk::internal::entry_impl<ProcessGuard>(table, env);
}

REGISTER_ZYGISK_COMPANION(companion)
