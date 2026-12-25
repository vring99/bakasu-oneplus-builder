// SPDX-License-Identifier: GPL-2.0-only
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <asm/ptrace.h>

#include "hma_fuse_alias.h"

#define HMA_MAGIC 0x484d4155
#define HMA_MAX_BYTES (1024 * 1024)

struct hma_policy {
    u32 rows;
    u32 words;
    u32 offsets[];
};

static struct hma_policy __rcu *active_policy;
static DEFINE_MUTEX(policy_lock);

static const __be32 *policy_words(const struct hma_policy *policy)
{
    return (const __be32 *)(policy->offsets + policy->rows);
}

/* 检查 caller 是否被策略禁止查询 target；不按 target<10000 早退以消除 UID 10000 边界耗时阶跃。 */
static bool denies_uid(u32 caller, u32 target)
{
    const struct hma_policy *policy;
    const __be32 *words;
    u32 left, right, offset, count;
    bool denied = false;
    bool valid_target;

    if (caller % 100000 < 10000)
        return false;
    valid_target = caller != target && target % 100000 >= 10000 &&
                   caller / 100000 == target / 100000;
    rcu_read_lock();
    policy = rcu_dereference(active_policy);
    if (!policy)
        goto done;
    words = policy_words(policy);
    left = 0;
    right = policy->rows;
    while (left < right) {
        u32 middle = left + (right - left) / 2;
        u32 uid = be32_to_cpu(words[policy->offsets[middle]]);
        if (uid < caller)
            left = middle + 1;
        else
            right = middle;
    }
    if (left >= policy->rows)
        goto done;
    offset = policy->offsets[left];
    if (be32_to_cpu(words[offset]) != caller)
        goto done;
    count = be32_to_cpu(words[offset + 1]);
    words += offset + 2;
    left = 0;
    right = count;
    while (left < right) {
        u32 middle = left + ((right - left) >> 1);
        u32 val = be32_to_cpu(words[middle]);
        left = val < target ? middle + 1 : left;
        right = val < target ? right : middle;
    }
    denied = valid_target && left < count && be32_to_cpu(words[left]) == target;
done:
    rcu_read_unlock();
    return denied;
}

static int priority_entry(struct kprobe *probe, struct pt_regs *regs)
{
    const struct pt_regs *arguments = (const struct pt_regs *)regs->regs[0];
    u32 caller, target;

    (void)probe;
    if ((int)arguments->regs[0] != 2)
        return 0;
    caller = __kuid_val(current_uid());
    target = (u32)arguments->regs[1];
    if (!denies_uid(caller, target))
        return 0;
    regs->regs[0] = (unsigned long)-EPERM;
    instruction_pointer_set(regs, regs->regs[30]);
    return 1;
}

static struct kprobe priority_probe = {
    .symbol_name = "__arm64_sys_getpriority",
    .pre_handler = priority_entry,
};

static ssize_t replace_policy(struct file *file, const char __user *input,
                              size_t length, loff_t *position)
{
    struct hma_policy *next, *previous;
    __be32 header[3], *words;
    u32 rows, index, cursor, previous_caller = 0;
    size_t allocation;
    int failure = -EINVAL;

    (void)file;
    (void)position;
    /* The device node is system-owned and SELinux permits only system_server.
     * Root remains able to clear the policy during module maintenance. */
    if (!uid_eq(current_euid(), KUIDT_INIT(1000)) &&
        (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || !capable(CAP_SYS_ADMIN)))
        return -EPERM;
    if (length < sizeof(header) || length > HMA_MAX_BYTES || length % 4)
        return -EINVAL;
    if (copy_from_user(header, input, sizeof(header)))
        return -EFAULT;
    rows = be32_to_cpu(header[2]);
    if (be32_to_cpu(header[0]) != HMA_MAGIC || be32_to_cpu(header[1]) != 1 ||
        rows > (length / 4 - 3) / 2)
        return -EINVAL;
    allocation = sizeof(*next) + rows * sizeof(u32) + length;
    next = kvzalloc(allocation, GFP_KERNEL);
    if (!next)
        return -ENOMEM;
    next->rows = rows;
    next->words = length / 4;
    words = (__be32 *)(next->offsets + rows);
    if (copy_from_user(words, input, length)) {
        failure = -EFAULT;
        goto invalid;
    }
    if (memcmp(words, header, sizeof(header)))
        goto invalid;
    cursor = 3;
    for (index = 0; index < rows; index++) {
        u32 caller, count, target_index, previous_target = 0;
        if (cursor + 2 > next->words)
            goto invalid;
        caller = be32_to_cpu(words[cursor]);
        count = be32_to_cpu(words[cursor + 1]);
        if (caller <= previous_caller || caller % 100000 < 10000 ||
            caller % 100000 >= 99000 || count > next->words - cursor - 2)
            goto invalid;
        next->offsets[index] = cursor;
        cursor += 2;
        for (target_index = 0; target_index < count; target_index++) {
            u32 target = be32_to_cpu(words[cursor + target_index]);
            if (target <= previous_target || target == caller ||
                target / 100000 != caller / 100000 || target % 100000 < 10000)
                goto invalid;
            previous_target = target;
        }
        previous_caller = caller;
        cursor += count;
    }
    if (cursor != next->words)
        goto invalid;
    mutex_lock(&policy_lock);
    previous = rcu_dereference_protected(active_policy, lockdep_is_held(&policy_lock));
    rcu_assign_pointer(active_policy, next);
    mutex_unlock(&policy_lock);
    synchronize_rcu();
    kvfree(previous);
    return length;
invalid:
    kvfree(next);
    return failure;
}

static const struct file_operations guard_operations = {
    .owner = THIS_MODULE,
    .write = replace_policy,
};

static struct miscdevice guard_device = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = "hma_uid_guard",
    .fops = &guard_operations,
    .mode = 0600,
};

static int __init guard_init(void)
{
    int error = register_kprobe(&priority_probe);
    if (error)
        return error;
    error = misc_register(&guard_device);
    if (error) {
        unregister_kprobe(&priority_probe);
        return error;
    }
    hma_fuse_alias_start();
    return 0;
}

static void __exit guard_exit(void)
{
    struct hma_policy *previous;

    hma_fuse_alias_stop();
    misc_deregister(&guard_device);
    unregister_kprobe(&priority_probe);
    mutex_lock(&policy_lock);
    previous = rcu_dereference_protected(active_policy, lockdep_is_held(&policy_lock));
    RCU_INIT_POINTER(active_policy, NULL);
    mutex_unlock(&policy_lock);
    synchronize_rcu();
    kvfree(previous);
}

module_init(guard_init);
module_exit(guard_exit);
MODULE_LICENSE("GPL");
MODULE_VERSION("2");
MODULE_DESCRIPTION("Configured cross-UID process queries and stable FUSE directory aliases");
