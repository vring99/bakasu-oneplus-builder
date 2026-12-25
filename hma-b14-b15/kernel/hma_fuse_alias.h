/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HMA_FUSE_ALIAS_H
#define HMA_FUSE_ALIAS_H

#ifdef HMA_FUSE_ALIAS_HOST_TEST
#include "fuse_alias_host.h"
#else
#include <linux/atomic.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/magic.h>
#include <linux/moduleparam.h>
#include <linux/string.h>
#include <asm/ptrace.h>
#endif
#include "hma_fuse_alias_names.h"

/* Older Android headers keep this UAPI value private to fs/fuse/fuse_i.h. */
#ifndef FUSE_SUPER_MAGIC
#define FUSE_SUPER_MAGIC 0x65735546
#endif

static bool hma_fuse_alias_enabled = true;
static bool hma_fuse_alias_active;
static atomic64_t hma_fuse_alias_hits = ATOMIC64_INIT(0);
module_param_named(fuse_alias_compat, hma_fuse_alias_enabled, bool, 0400);
MODULE_PARM_DESC(fuse_alias_compat, "Reuse connected FUSE directory aliases without renaming their dentries");
module_param_named(fuse_alias_active, hma_fuse_alias_active, bool, 0400);
MODULE_PARM_DESC(fuse_alias_active, "FUSE directory alias compatibility probe is registered");

/* Report successful alias reuse without retaining any inode, dentry or pathname. */
static int hma_fuse_alias_get_hits(char *buffer, const struct kernel_param *parameter)
{
    (void)parameter;
    return scnprintf(buffer, PAGE_SIZE, "%lld\n", (long long)atomic64_read(&hma_fuse_alias_hits));
}

static const struct kernel_param_ops hma_fuse_alias_hits_ops = {
    .get = hma_fuse_alias_get_hits,
};
module_param_cb(fuse_alias_hits, &hma_fuse_alias_hits_ops, NULL, 0400);
MODULE_PARM_DESC(fuse_alias_hits, "Number of connected FUSE directory aliases reused");

/* Match d_add_ci's positive-alias return contract, only after FUSE returned the same inode. */
static int hma_fuse_alias_entry(struct kprobe *probe, struct pt_regs *regs)
{
    struct inode *inode = (struct inode *)regs->regs[0];
    struct dentry *entry = (struct dentry *)regs->regs[1];
    struct dentry *alias, *found = NULL;

    (void)probe;
    if (!hma_fuse_alias_enabled || IS_ERR_OR_NULL(inode) || !entry ||
        !S_ISDIR(inode->i_mode) || !inode->i_sb ||
        inode->i_sb->s_magic != FUSE_SUPER_MAGIC || d_inode(entry) ||
        !hma_alias_has_ignorable(entry->d_name.name, entry->d_name.len))
        return 0;
    /* Follow d_find_alias's inode -> dentry lock order. Take a reference only
     * after matching: a rejected alias must never trigger dput/eviction from
     * the atomic kprobe context. The incoming name is pinned by active lookup. */
    spin_lock(&inode->i_lock);
    hlist_for_each_entry(alias, &inode->i_dentry, d_u.d_alias) {
        spin_lock(&alias->d_lock);
        if (alias != entry && !IS_ROOT(alias) && !d_unhashed(alias) &&
            !(alias->d_flags & DCACHE_DISCONNECTED) &&
            alias->d_lockref.count >= 0 && d_inode(alias) == inode &&
            alias->d_parent == entry->d_parent &&
            hma_alias_names_equal(alias->d_name.name, alias->d_name.len,
                                  entry->d_name.name, entry->d_name.len))
            found = dget_dlock(alias);
        spin_unlock(&alias->d_lock);
        if (found)
            break;
    }
    spin_unlock(&inode->i_lock);
    if (!found)
        return 0;
    /* dget_dlock provided the returned dentry reference. Its inode reference
     * pins inode while consuming the incoming lookup reference, as d_add_ci does. */
    iput(inode);
    atomic64_inc(&hma_fuse_alias_hits);
    regs->regs[0] = (__typeof__(regs->regs[0]))found;
    instruction_pointer_set(regs, regs->regs[30]);
    return 1;
}
NOKPROBE_SYMBOL(hma_fuse_alias_entry);

static struct kprobe hma_fuse_alias_probe = {
    .symbol_name = "d_splice_alias",
    .pre_handler = hma_fuse_alias_entry,
};

/* An unavailable optional probe must not disable the existing UID-policy device. */
static int hma_fuse_alias_start(void)
{
    int error;

    if (!hma_fuse_alias_enabled)
        return 0;
    error = register_kprobe(&hma_fuse_alias_probe);
    hma_fuse_alias_active = !error;
    if (error)
        pr_warn("hma_uid_guard: FUSE alias compatibility unavailable: %d\n", error);
    else
        pr_info("hma_uid_guard: FUSE directory alias compatibility active\n");
    return error;
}

/* Unregister before freeing module text; there are no persistent alias references. */
static void hma_fuse_alias_stop(void)
{
    if (hma_fuse_alias_active) {
        unregister_kprobe(&hma_fuse_alias_probe);
        hma_fuse_alias_active = false;
    }
}

#endif
