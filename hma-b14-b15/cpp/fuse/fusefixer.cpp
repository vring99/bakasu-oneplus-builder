// Adapted from a13e300/FuseFixer and the local filesystem-aware compatibility implementation.
#include <atomic>
#include <mutex>
#include <string>
#include <string_view>
#include <link.h>
#include <unistd.h>
#include <sys/mman.h>
#include <elf.h>

#include "fusefixer.h"
#include "path_policy.h"
#include "unicode_names.h"
#include "elf_parser.hpp"
#include "maps_scan.hpp"
#include "logging.h"

struct fuse;
struct fuse_req;
struct fuse_entry_param;
using fuse_req_t = fuse_req*;

static HookFunction hook_func = nullptr;
static std::mutex hook_mutex;
static std::atomic<int> installed_hooks{-1};

void set_hook_function(HookFunction hook) { hook_func = hook; }
int fuse_hook_count() { return installed_hooks.load(std::memory_order_acquire); }

// Keep the node set's comparator unchanged. Its keys follow the lower directory's
// actual rules at creation, lookup, deletion and rename, instead of a global mode.
static std::string (*node_BuildPath_ptr)(const void* node);
static std::atomic<bool> node_key_repairs_ready{false};
static void* (*old_node_ForChild)(const void*, const std::string&, const void* callback);
static void* my_node_ForChild(const void* node, const std::string& name, const void* callback) {
    if (!has_default_ignorable_code_point(name) || !node_key_repairs_ready.load(std::memory_order_acquire)) {
        return old_node_ForChild(node, name, callback);
    }
    const auto parent_path = node_BuildPath_ptr(node);
    const auto key = fusefixer::normalize_child_name(parent_path, name);
    return old_node_ForChild(node, key, callback);
}

static void (*old_node_Rename)(void*, const std::string&, void* parent);
static void my_node_Rename(void* node, const std::string& name, void* parent) {
    if (!parent || !has_default_ignorable_code_point(name) ||
            !node_key_repairs_ready.load(std::memory_order_acquire)) {
        old_node_Rename(node, name, parent);
        return;
    }
    const auto key = fusefixer::normalize_child_name(node_BuildPath_ptr(parent), name);
    old_node_Rename(node, key, parent);
}

static void (*old_node_RenameChild)(void*, const std::string&, const std::string&, void*);
// Some MediaProvider builds inline Rename into this parent operation. Normalize
// each side with its own lower-directory rule before forwarding the rename.
static void my_node_RenameChild(void* parent, const std::string& old_name,
                                const std::string& new_name, void* new_parent) {
    if (!parent || !new_parent ||
            (!has_default_ignorable_code_point(old_name) && !has_default_ignorable_code_point(new_name)) ||
            !node_key_repairs_ready.load(std::memory_order_acquire)) {
        old_node_RenameChild(parent, old_name, new_name, new_parent);
        return;
    }
    const auto old_key = fusefixer::normalize_child_name(node_BuildPath_ptr(parent), old_name);
    const auto new_key = fusefixer::normalize_child_name(node_BuildPath_ptr(new_parent), new_name);
    old_node_RenameChild(parent, old_key, new_key, new_parent);
}

// FuseOp is an int-sized enum; node remains opaque (no layout or field offsets).
static void* (*old_make_node_entry)(fuse_req_t, void*, const std::string&,
        const std::string&, const std::string&, fuse_entry_param*, int*, int);
static void* my_make_node_entry(fuse_req_t req, void* parent, const std::string& name,
        const std::string& parent_path, const std::string& child_path,
        fuse_entry_param* entry, int* error, int op) {
    if (has_default_ignorable_code_point(child_path) &&
            node_key_repairs_ready.load(std::memory_order_acquire)) {
        const auto path = fusefixer::normalize_lower_path(child_path);
        if (path != child_path) {
            const auto slash = path.rfind('/');
            const auto key = path.substr(slash + 1);
            const auto parent_key = path.substr(0, slash);
            return old_make_node_entry(req, parent, key, parent_key, path, entry, error, op);
        }
    }
    return old_make_node_entry(req, parent, name, parent_path, child_path, entry, error, op);
}

bool (*old_is_package_owned_path)(const std::string& path, const std::string& fuse_path);
bool my_is_package_owned_path(const std::string& path, const std::string& fuse_path) {
    if (has_default_ignorable_code_point(path)) [[unlikely]] {
        std::string new_path{path};
        new_path = fusefixer::normalize_lower_path(new_path);
        auto r = old_is_package_owned_path(new_path, fuse_path);
        LOGD("fix is_package_owned_path: %s res=%d", escape_string(path).c_str(), r);
        return r;
    }
    return old_is_package_owned_path(path, fuse_path);
}

bool (*old_is_app_accessible_path)(struct fuse* fuse, const std::string& path, uid_t uid);
bool my_is_app_accessible_path(struct fuse* fuse, const std::string& path, uid_t uid) {
    if (has_default_ignorable_code_point(path)) [[unlikely]] {
        std::string new_path{path};
        new_path = fusefixer::normalize_lower_path(new_path);
        auto r = old_is_app_accessible_path(fuse, new_path, uid);
        LOGD("fix is_app_accessible_path: %s uid=%d res=%d", escape_string(path).c_str(), uid, r);
        return r;
    }
    return old_is_app_accessible_path(fuse, path, uid);
}

// Magic is here?
// https://cs.android.com/android/platform/superproject/main/+/main:packages/providers/MediaProvider/jni/FuseDaemon.cpp;l=699-701;drc=61197364367c9e404c7da6900658f1b16c42d0da
bool (*old_is_bpf_backing_path)(const std::string& path);
bool my_is_bpf_backing_path(const std::string& path) {
    bool res;
    if (has_default_ignorable_code_point(path)) [[unlikely]] {
        std::string new_path{path};
        new_path = fusefixer::normalize_lower_path(new_path);
        res = old_is_bpf_backing_path(new_path);
        LOGD("fix is_bpf_backing_path: %s res=%d", escape_string(path).c_str(), res);
    } else {
        res = old_is_bpf_backing_path(path);
    }
    return res;
}

// https://cs.android.com/android/platform/superproject/main/+/main:packages/providers/MediaProvider/jni/FuseUtils.cpp;l=50-52;drc=61197364367c9e404c7da6900658f1b16c42d0da
// Fix containsMount
// https://cs.android.com/android/platform/superproject/main/+/main:system/libbase/strings.cpp;l=119;drc=61197364367c9e404c7da6900658f1b16c42d0da
bool (*old_EqualsIgnoreCase)(std::string_view lhs, std::string_view rhs);
bool my_EqualsIgnoreCase(std::string_view lhs, std::string_view rhs) {
    const auto left = fusefixer::normalize_lower_path(lhs);
    const auto right = fusefixer::normalize_lower_path(rhs);
    return old_EqualsIgnoreCase(left, right);
}

void on_library_loaded(const char *name, void *) {
    if (name && fusefixer::is_fuse_library(name)) {
        // Runtime.nativeLoad and the initial scan may observe the same library.
        const std::lock_guard lock{hook_mutex};
        if (installed_hooks.load(std::memory_order_relaxed) >= 0) return;
        if (!hook_func) {
            LOGE("inline hook engine unavailable");
            return;
        }
        installed_hooks.store(0, std::memory_order_release);
        LOGI("hooking libfuse_jni");
        uintptr_t base_addr = 0;
        size_t load_sz = 0;
        auto callback = [&](dl_phdr_info& info) -> bool {
            if (!info.dlpi_name) return false;
            std::string_view name{info.dlpi_name};
            if (!fusefixer::is_fuse_library(name)) return false;
            if (!info.dlpi_phdr) return false;
            auto phdrs = info.dlpi_phdr;
            uintptr_t vaddr_min = UINTPTR_MAX, vaddr_max = 0;
            for (auto i = 0; i < info.dlpi_phnum; i++) {
                auto &phdr = phdrs[i];
                if (phdr.p_type == PT_LOAD) {
                    if (vaddr_min > phdr.p_vaddr) vaddr_min = phdr.p_vaddr;
                    if (vaddr_max < phdr.p_vaddr + phdr.p_memsz) vaddr_max = phdr.p_vaddr + phdr.p_memsz;
                }
            }
            load_sz = vaddr_max - vaddr_min;
            base_addr = info.dlpi_addr + vaddr_min;
            return true;
        };
        using Callback = decltype(callback);
        dl_iterate_phdr([](dl_phdr_info* info, size_t, void* data) -> int {
            return reinterpret_cast<Callback*>(data)->operator()(*info) ? 1 : 0;
        }, &callback);

        LOGD("base %p load sz %zu", (void*) base_addr, load_sz);

        size_t off = 0;
        std::string path{};

        uintptr_t exec_addr = 0, exec_sz = 0;
        int exec_perm = 0;

        maps_scan::MapInfo::ForEach([&](const maps_scan::MapInfo& info) -> bool {
            if (info.start == base_addr) {
                off = info.offset;
                path = info.path;
            }
            if (info.start >= base_addr && info.end <= base_addr + load_sz && info.path == path && (info.perms & PROT_EXEC) != 0) {
                exec_addr = info.start;
                exec_perm = info.perms;
                exec_sz = info.end - info.start;
                // meet executable, we can return
                return false;
            }
            return true;
        });

        if (path.empty()) {
            LOGE("not found in maps");
            return;
        }

        LOGD("so path %s off %zu exec addr %p sz %zu", path.c_str(), off, (void*) exec_addr, exec_sz);

        // make executable area rwx to prevent their vma from splitting
        // this fixes unwind
        {
            elf_parser::Elf elf{};
            if (!elf.InitFromFile(path, base_addr, true, off)) {
                LOGE("init elf failed");
                return;
            }

            // Restore permissions on every exit, including a failed hook.
            struct ExecPermissions {
                uintptr_t address;
                size_t size;
                int permissions;
                bool changed;
                ~ExecPermissions() {
                    if (changed && mprotect((void*) address, size, permissions)) {
                        PLOGE("restore executable permissions");
                    }
                }
            } permissions{exec_addr, exec_sz, exec_perm, false};
            if (exec_addr) {
                permissions.changed = mprotect((void*) exec_addr, exec_sz, exec_perm | PROT_WRITE) == 0;
                if (!permissions.changed) PLOGE("make executable mapping writable");
            }

            auto install_inline = [&](void* target, void* replacement, void** original) {
                if (!target) return -1;
                return hook_func(target, replacement, original);
            };

            constexpr char is_app_accessible_path[] =
                "_ZN13mediaprovider4fuseL22is_app_accessible_pathEP4fuseRKNSt6__ndk112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEEj";
            constexpr char is_app_accessible_path_alt[] =
                "_ZN13mediaprovider4fuseL22is_app_accessible_pathEP4fuseRKNSt3__112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEEj";
            constexpr char is_package_owned_path[] =
                "_ZL21is_package_owned_pathRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_";
            constexpr char is_package_owned_path_alt[] =
                "_ZL21is_package_owned_pathRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEES7_";
            constexpr char is_bpf_backing_path[] =
                "_ZL19is_bpf_backing_pathRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE";
            constexpr char is_bpf_backing_path_alt[] =
                "_ZL19is_bpf_backing_pathRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE";
            constexpr char make_node_entry[] =
                "_ZL15make_node_entryP8fuse_reqPN13mediaprovider4fuse4nodeERKNSt6__ndk112basic_stringIcNS5_11char_traitsIcEENS5_9allocatorIcEEEESD_SD_P16fuse_entry_paramPi6FuseOp";
            constexpr char make_node_entry_alt[] =
                "_ZL15make_node_entryP8fuse_reqPN13mediaprovider4fuse4nodeERKNSt3__112basic_stringIcNS5_11char_traitsIcEENS5_9allocatorIcEEEESD_SD_P16fuse_entry_paramPi6FuseOp";
            constexpr char node_for_child[] =
                "_ZNK13mediaprovider4fuse4node8ForChildERKNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEERKNS2_8functionIFbPS1_EEE";
            constexpr char node_for_child_alt[] =
                "_ZNK13mediaprovider4fuse4node8ForChildERKNSt3__112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEERKNS2_8functionIFbPS1_EEE";
            constexpr char node_rename[] =
                "_ZN13mediaprovider4fuse4node6RenameERKNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEEPS1_";
            constexpr char node_rename_alt[] =
                "_ZN13mediaprovider4fuse4node6RenameERKNSt3__112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEEPS1_";
            constexpr char node_rename_child[] =
                "_ZN13mediaprovider4fuse4node11RenameChildERKNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEESA_PS1_";
            constexpr char node_rename_child_alt[] =
                "_ZN13mediaprovider4fuse4node11RenameChildERKNSt3__112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEESA_PS1_";
            node_BuildPath_ptr = reinterpret_cast<decltype(node_BuildPath_ptr)>(elf.getSymbAddress(
                    "_ZNK13mediaprovider4fuse4node9BuildPathEv"));

            auto p = elf.getSymbAddress(make_node_entry);
            if (!p) p = elf.getSymbAddress(make_node_entry_alt);
            auto r = install_inline(p, (void*) my_make_node_entry, (void**) &old_make_node_entry);
            const bool make_ready = r == 0;
            if (r != 0) {
                LOGW("lower name lookup repair unavailable: %d", r);
            } else {
                installed_hooks.fetch_add(1, std::memory_order_release);
            }

            bool child_ready = false, rename_ready = false;
            p = elf.getSymbAddress(node_for_child);
            if (!p) p = elf.getSymbAddress(node_for_child_alt);
            r = node_BuildPath_ptr ? install_inline(p, (void*) my_node_ForChild, (void**) &old_node_ForChild) : -1;
            if (r != 0) LOGW("lower child-key repair unavailable: %d", r);
            else { child_ready = true; installed_hooks.fetch_add(1, std::memory_order_release); }
            p = elf.getSymbAddress(node_rename);
            if (!p) p = elf.getSymbAddress(node_rename_alt);
            r = node_BuildPath_ptr ? install_inline(p, (void*) my_node_Rename, (void**) &old_node_Rename) : -1;
            if (r != 0 && node_BuildPath_ptr) {
                p = elf.getSymbAddress(node_rename_child);
                if (!p) p = elf.getSymbAddress(node_rename_child_alt);
                r = install_inline(p, (void*) my_node_RenameChild, (void**) &old_node_RenameChild);
                if (r == 0) LOGI("lower rename-key repair uses node::RenameChild");
            }
            if (r != 0) LOGW("lower rename-key repair unavailable: %d", r);
            else { rename_ready = true; installed_hooks.fetch_add(1, std::memory_order_release); }
            node_key_repairs_ready.store(child_ready && rename_ready && make_ready,
                    std::memory_order_release);

            p = elf.getSymbAddress(is_app_accessible_path);
            if (!p) p = elf.getSymbAddress(is_app_accessible_path_alt);
            LOGD("is_app_accessible_path: %p", p);

            r = install_inline(p, (void *) my_is_app_accessible_path,
                               (void **) &old_is_app_accessible_path);
            if (r != 0) {
                LOGW("hook is_app_accessible_path unavailable: %d", r);
            } else {
                installed_hooks.fetch_add(1, std::memory_order_release);
            }

            p = elf.getSymbAddress(is_package_owned_path);
            if (!p) p = elf.getSymbAddress(is_package_owned_path_alt);
            LOGD("is_package_owned_path: %p", p);
            r = install_inline(p, (void *) my_is_package_owned_path, (void **) &old_is_package_owned_path);
            if (r != 0) {
                LOGE("hook is_package_owned_path failed: %d", r);
            } else {
                installed_hooks.fetch_add(1, std::memory_order_release);
            }

            p = elf.getSymbAddress(is_bpf_backing_path);
            if (!p) p = elf.getSymbAddress(is_bpf_backing_path_alt);
            LOGD("is_bpf_backing_path: %p", p);
            r = install_inline(p, (void *) my_is_bpf_backing_path, (void **) &old_is_bpf_backing_path);
            if (r != 0) {
                LOGE("hook is_bpf_backing_path failed: %d", r);
            } else {
                installed_hooks.fetch_add(1, std::memory_order_release);
            }


        }

        {
            elf_parser::Elf elf{};
            if (!elf.InitFromMemory((void*) base_addr, true)) {
                LOGE("init elf for dyn failed");
                return;
            }

            auto pgsz = getpagesize();
            auto mask = pgsz - 1;

#define PAGE_START(x) ((char*) ((x) & ~mask))
#define PAGE_END(x) PAGE_START(x + mask)

            auto do_hook_plt = [&](const char* show_name, const char* sym, void* hook, void** old, const char* alt = nullptr) {
                auto addrs = elf.FindPltAddr(sym);
                if (addrs.empty() && alt) {
                    addrs = elf.FindPltAddr(alt);
                }
                if (addrs.empty()) {
                    LOGE("no %s found", show_name);
                }
                bool patched = false;
                for (auto a: addrs) {
                    int original_permissions = 0;
                    maps_scan::MapInfo::ForEach([&](const maps_scan::MapInfo& mapping) {
                        if (!mapping.InRange(a)) return true;
                        original_permissions = mapping.perms;
                        return false;
                    });
                    if (!original_permissions) continue;
                    LOGD("hooking %s %p", show_name, (void*)a);
                    if (mprotect(PAGE_START(a), pgsz, original_permissions | PROT_WRITE) < 0) {
                        PLOGE("mprotect");
                    } else {
                        LOGD("hooked %s %p", show_name, (void*) a);
                        *old = *(void**) a;
                        __atomic_store_n((void**) a, hook, __ATOMIC_RELEASE);
                        __builtin___clear_cache(PAGE_START(a), PAGE_END(a));
                        patched = true;
                        if (mprotect(PAGE_START(a), pgsz, original_permissions)) {
                            PLOGE("restore PLT permissions");
                        }
                    }
                }
                return patched;
            };

            if (do_hook_plt("EqualsIgnoreCase", "_ZN7android4base16EqualsIgnoreCaseENSt6__ndk117basic_string_viewIcNS1_11char_traitsIcEEEES5_",
                        (void*) my_EqualsIgnoreCase, (void**) &old_EqualsIgnoreCase, "_ZN7android4base16EqualsIgnoreCaseENSt3__117basic_string_viewIcNS1_11char_traitsIcEEEES5_")) {
                installed_hooks.fetch_add(1, std::memory_order_release);
            }


        }
        LOGI("FUSE repair installed: %d/7 hooks", fuse_hook_count());
    }
}
