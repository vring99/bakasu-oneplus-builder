// SPDX-License-Identifier: GPL-2.0
//
// rkpvb - per-app RKP boot-state patch (loadable kernel module)
// ===========================================================================
//
// WHAT THIS DOES, IN ONE SENTENCE
//   Inside every app process when all_apps=1, or Duck and selected apps in
//   legacy mode, right before the app reads the RKP provisioning-info
//   extension's vb_state (CBOR map key 8) out of an attestation certificate,
//   rewrite that value so the app sees "green" instead of the device's real
//   orange/yellow/red boot state - without touching the certificate's signed
//   bytes, so the chain still verifies.
//
// WHY A KERNEL MODULE, AND WHY A HARDWARE BREAKPOINT
//   Duck Detector actively hunts for the usual userspace hooks: it CRC-checks
//   libc/libart/.text for inline hooks, walks the GOT/PLT for redirected
//   entries, and - the killer for uprobes - compares executable pages against
//   their backing file to catch the BRK byte a uprobe leaves as a privately
//   copied (COW) page. Anything that edits code or a GOT entry in Duck's
//   address space is therefore visible to Duck.
//
//   A CPU hardware breakpoint (an arm64 debug register, BRP) changes NO bytes
//   anywhere: not in .text, not in the GOT, not as a COW page. It is set only
//   on app-owned threads in all_apps mode or selected threads in legacy mode,
//   as a per-task perf breakpoint; the global boot state is never altered. It is
//   not a ptrace breakpoint either, so the NT_ARM_HW_BREAK regset Duck reads
//   from a traced child of its own stays empty.
//
// WHERE THE BREAKPOINT SITS
//   Conscrypt reads an X.509 extension value with
//       NativeCrypto_X509_get_ext_oid -> ASN1ToByteArray<ASN1_OCTET_STRING>(
//           ..., X509_EXTENSION_get_data(ext), i2d_ASN1_OCTET_STRING)
//   i2d_ASN1_OCTET_STRING(obj, out) serialises the extension's OCTET STRING.
//   x0 on entry is the ASN1_STRING* whose ->data/->length is the extension
//   value - for OID 1.3.6.1.4.1.11129.2.1.30 that payload is the CBOR map that
//   carries vb_state at key 8. We breakpoint the FIRST instruction of
//   i2d_ASN1_OCTET_STRING (its VA, identical in every zygote child, is computed
//   by the userspace helper and passed as bp_addr) and edit that parsed buffer
//   in place before conscrypt copies it up to Java. getEncoded() and every
//   signature check use BoringSSL's saved original DER, so rewriting this parsed
//   copy leaves all signatures valid.
//
// STEPPING PAST THE BREAKPOINT (arm64) - read this before touching the handler
//   A breakpoint exception is taken BEFORE the instruction runs. arm64 has no
//   "resume flag" (x86 has RF), so returning to the same PC hits the same
//   breakpoint again. The kernel's breakpoint handler only steps a thread past
//   a hit when the perf event uses perf's DEFAULT overflow handler; with a
//   custom handler (ours, or ptrace's) it assumes the owner moves the thread on.
//   The first build of this module did not, so a hooked Duck thread re-hit
//   i2d_ASN1_OCTET_STRING forever at 100% CPU: Duck's TEE scan froze on its
//   very first getExtensionValue() and Android reported or killed the app.
//
//   rkpvb_step_over() therefore does, on EVERY hit, exactly what
//   arch/arm64/kernel/hw_breakpoint.c does for a default handler: mark this
//   thread's breakpoints suspended (thread.debug.bps_disabled), switch the EL0
//   breakpoint slots off on this CPU, and arm a one-instruction software step.
//   When the step completes, the kernel's own single-step handler
//   (reinstall_suspended_bps / try_step_suspended_breakpoints) sees
//   bps_disabled, switches the slots back on and ends the step - no SIGTRAP
//   ever reaches the app. The per-task flag also keeps the slots off across a
//   context switch or migration in between: hw_breakpoint_thread_switch() and
//   the install path both honour it. Unchanged from 5.10 to 6.18.
//
// THE EDIT (size-safe)
//   The CBOR value is a definite-length text string: 0x60|len then the bytes.
//   A definite map header counts PAIRS, not bytes, so shrinking one value does
//   not disturb the map header.
//     * value length >= 5 (e.g. "orange"/"yellow"): rewrite it as the 6-byte
//       item 0x65 "green", shift the trailing CBOR bytes left by the
//       difference, and shrink the ASN1_STRING->length so conscrypt copies up
//       the shorter buffer.
//     * value length < 5 (e.g. "red"): "green" would not fit, so instead flip
//       the map KEY from 8 to 9 (its last byte, 0x08 -> 0x09). Duck then
//       finds no vb_state at key 8 and - per its own logic, a missing/unverified
//       state produces no row - raises no warning.
//   The walker understands every definite-length CBOR item (1/2/4/8-byte
//   arguments, tags, simple values, floats) so an undocumented nested key 5
//   before key 8 is skipped correctly; it bails out, changing nothing, on
//   anything it cannot measure (indefinite lengths, nesting deeper than
//   CBOR_MAX_DEPTH).
//
// WHO GETS THE PATCH
//   all_apps=1 covers every Android application UID, SDK sandbox UID and
//   isolated/app-zygote UID in every user profile, independent of a package
//   list. The loader uses this mode. It needs no process-state table: every
//   hit rechecks the current UID. Legacy all_apps=0 retains Duck Detector
//   and the apps the user picked in the WebUI, passed in the root-only
//   "apps" parameter as uid:package pairs (rkpvb_apps.h). Writing that file
//   while loaded swaps the list live: new apps are armed at once, removed ones
//   disarmed, no reload.
//     * The uid is only a cheap filter deciding which processes are worth
//       arming. Before patching a process we read THAT process's own argv[0]:
//       for Duck it must be exactly TARGET_PKG - the same bytes AND the NUL
//       right after them, so Duck's ":ksu_timing"-style helpers and look-alike
//       packages do not match; for a picked app its package, or its package
//       and ":" for its other processes. A process is re-checked on each hit
//       until it matches (the zygote renames argv[0] only during
//       bindApplication); a match is remembered per process instance, and a
//       hit in an app no longer on the list is never patched.
//     * A process instance is identified by its tgid AND its leader's start
//       time, so a later, unrelated process that reuses a target's old pid can
//       never inherit its state.
//
// CONTEXT SAFETY
//   The breakpoint handler and the kprobe pre-handlers run in atomic context
//   (debug exception / preemption-disabled), so they must not sleep: they only
//   touch the small process-state table under a spinlock, do nofault user
//   copies, flip this thread's own debug state, and defer anything that can
//   sleep. All register/unregister of breakpoints (which can sleep) happens in
//   process context, guarded by a mutex, never from a handler.
//
// LIFECYCLE / HOT (UN)LOAD
//   commit_creds (kprobe)      - a zygote child just took an app uid; if it is
//                                a target's, optionally track the process and
//                                queue a task_work that arms this thread
//                                before it runs any more user code.
//   wake_up_new_task (kprobe)  - a new thread of a target process, or a forked
//                                app process in all_apps mode; queue a task_work
//                                so it self-arms before it
//                                runs. (Breakpoints are deliberately NOT
//                                perf-inherited: a fork child Duck traces must
//                                keep all of its debug slots free.)
//   module init                - hot load while targets already run: snapshot
//                                every eligible thread without a fixed cap;
//                                selected-mode processes are also tracked.
//   apps written               - the same scan for the new list, after
//                                disarming threads of apps no longer on it.
//   arm time                   - dead armed entries are reaped here (process
//                                context), bounding memory without an exit hook.
//   module exit                - drop both kprobes, wait for any queued
//                                task_work (module code) to finish, then free
//                                every breakpoint; rmmod works at runtime.
//
//   Kernels without kprobes (many non-GKI ones) get the same two hooks from
//   tracepoints instead: task_rename stands in for commit_creds (a zygote
//   child names itself right after it takes the app uid, before any app code
//   runs) and sched_process_fork for wake_up_new_task. Used only when the
//   kprobes cannot be registered.
//
// OLDER AND CUSTOM KERNELS
//   CI builds one object per GKI KMI. Any other kernel (non-GKI 4.9 to 5.4,
//   custom builds) gets its own object from its own source and config through
//   the fork workflow (docs/custom-lkm.md); this file compiles from 4.9 on.
//   Such an object is only as right as the source it was built from, so
//   layout_ok() refuses to start when task_struct does not read back sanely.
//
// This file is original work for RKP-Mfr-Auto-Match. It shares no code with any
// private StrongBox-hiding module; only the generic "generic-GKI object loaded
// by maxsteeel/lkmloader, built per KMI in a DDK container" shape is in common.

#include <linux/version.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/sched.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/sched/mm.h>
#endif
#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/rcupdate.h>
#include <linux/thread_info.h>
#include <linux/err.h>
#include <linux/ratelimit.h>
#include <linux/pid.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/jiffies.h>
#include <linux/workqueue.h>
#include <linux/ktime.h>
#ifdef CONFIG_TRACEPOINTS
#include <linux/tracepoint.h>
#endif
#include <asm/debug-monitors.h>
#include <asm/hw_breakpoint.h>
#include <asm/sysreg.h>

#define RKPVB_TAG "km_rkp: "

// Duck Detector: always checked strictly by argv[0] when its UID is armed.
static const char TARGET_PKG[] = "com.eltavine.duckdetector";

// The apps parameter's format and parser (pure C, tested on the host).
#include "rkpvb_apps.h"

// ---- module parameters (root-only sysfs permissions) ----
static unsigned long bp_addr;   // VA of i2d_ASN1_OCTET_STRING in every zygote child
module_param(bp_addr, ulong, 0400);
MODULE_PARM_DESC(bp_addr, "user VA of primary entry");

// Optional display/verification breakpoints inherited from zygote64.
static unsigned long bp_encode;  // VA of i2d_X509 in libcrypto.so
module_param(bp_encode, ulong, 0400);
MODULE_PARM_DESC(bp_encode, "user VA of encode entry");

static unsigned long bp_verify;  // VA of EVP_DigestVerify in libcrypto.so
module_param(bp_verify, ulong, 0400);
MODULE_PARM_DESC(bp_verify, "user VA of verify entry");

static int der_mode;             // 0=off, 1=classic cert_info (A12-16), 2=flat CRYPTO_BUFFER 0xc0 (A17+), 3=flat CRYPTO_BUFFER 0xb0 (GMS 2026+)
module_param(der_mode, int, 0400);
MODULE_PARM_DESC(der_mode, "DER struct layout mode");

static unsigned long bp_name;    // VA of i2d_X509_NAME in libcrypto.so
module_param(bp_name, ulong, 0400);
MODULE_PARM_DESC(bp_name, "user VA of name entry");

static int name_mode;            // 0=off, 1=A12-16 pointer entry->value, 2=A17+ inline entry->value
module_param(name_mode, int, 0400);
MODULE_PARM_DESC(name_mode, "name entry layout mode");

static bool sb_subject = true;
module_param(sb_subject, bool, 0600);
MODULE_PARM_DESC(sb_subject, "enable subject display prefix mode");

static int duck_uid = -1;       // Special target appid selector
module_param(duck_uid, int, 0400);
MODULE_PARM_DESC(duck_uid, "special target uid");

// Opt-in broad mode; retained for legacy callers.
static bool all_apps;
module_param(all_apps, bool, 0400);
MODULE_PARM_DESC(all_apps, "cover all app UIDs");

// On-demand pulse mode: keep armed_now=0 at idle and arm only UIDs pulsed by RS before cert delivery.
static bool on_demand;
module_param(on_demand, bool, 0600);
MODULE_PARM_DESC(on_demand, "arm breakpoints only during active pulse windows");

static bool hide_mfr;
module_param(hide_mfr, bool, 0600);
MODULE_PARM_DESC(hide_mfr, "remove provisioning map key 3");

static int debug;               // 1 = verbose dmesg (default 0: completely silent)
module_param(debug, int, 0600);
MODULE_PARM_DESC(debug, "verbose logging");

#define dlog(fmt, ...) do { if (debug) pr_info(RKPVB_TAG fmt, ##__VA_ARGS__); } while (0)

static atomic_t patched_count = ATOMIC_INIT(0);
static int patched_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%d\n", atomic_read(&patched_count));
}
static int patched_set(const char *val, const struct kernel_param *kp)
{
	return -EPERM;
}
static const struct kernel_param_ops patched_ops = {
	.set = patched_set,
	.get = patched_get,
};
module_param_cb(patched, &patched_ops, NULL, 0400);
MODULE_PARM_DESC(patched, "patch count (read-only)");

static bool shutting_down;

// ---- targets: static list + timed on-demand pulse slots (atomic-safe) --------
#define RKPVB_TGT_PULSE 10000
#define RKPVB_MAX_PULSE 32
#define RKPVB_PULSE_DEFAULT_SEC 20
#define RKPVB_PULSE_MIN_SEC 3
#define RKPVB_PULSE_MAX_SEC 120
#define RKPVB_MAX_VERIFY_TGIDS 32

struct rkpvb_pulse_slot {
	int appid;
	unsigned long expires;
	pid_t alt_tgid;
	unsigned long alt_bp_addr;
	unsigned long alt_bp_encode;
	unsigned long alt_bp_verify;
	int alt_der_mode;
};

struct rkpvb_verify_tgid {
	pid_t tgid;
	u64 born;
	unsigned long verify_addr;
};

static struct vb_app apps_tab[RKPVB_MAX_APPS];
static int apps_n;
static struct rkpvb_pulse_slot pulse_tab[RKPVB_MAX_PULSE];
static int pulse_n;
static struct rkpvb_verify_tgid verify_tgids[RKPVB_MAX_VERIFY_TGIDS];
static int verify_tgids_n;
static atomic_t pulse_total = ATOMIC_INIT(0);
static atomic_t verify_armed_total = ATOMIC_INIT(0);
static DEFINE_SPINLOCK(targets_lock);

// Check whether appid currently has an unexpired on-demand pulse window (targets_lock held).
static bool pulse_active_locked(int appid)
{
	int i;
	unsigned long now = jiffies;

	for (i = 0; i < pulse_n; i++) {
		if (pulse_tab[i].appid == appid && time_before(now, pulse_tab[i].expires))
			return true;
	}
	return false;
}

// Look up optional per-process secondary Conscrypt entry points for (uid, tgid).
static bool pulse_lookup_alt(kuid_t uid, pid_t tgid,
			     unsigned long *alt_addr, unsigned long *alt_enc,
			     unsigned long *alt_ver, int *alt_dmode)
{
	int appid = (int)(__kuid_val(uid) % RKPVB_AID_USER_OFFSET), i;
	unsigned long flags, now = jiffies;
	bool found = false;

	if (alt_addr) *alt_addr = 0;
	if (alt_enc) *alt_enc = 0;
	if (alt_ver) *alt_ver = 0;
	if (alt_dmode) *alt_dmode = 0;

	if (appid < RKPVB_AID_APP_START || appid > RKPVB_AID_APP_END || tgid <= 0)
		return false;

	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < pulse_n; i++) {
		if (pulse_tab[i].appid == appid &&
		    pulse_tab[i].alt_tgid == tgid &&
		    pulse_tab[i].alt_bp_addr &&
		    time_before(now, pulse_tab[i].expires)) {
			if (alt_addr) *alt_addr = pulse_tab[i].alt_bp_addr;
			if (alt_enc) *alt_enc = pulse_tab[i].alt_bp_encode;
			if (alt_ver) *alt_ver = pulse_tab[i].alt_bp_verify;
			if (alt_dmode) *alt_dmode = pulse_tab[i].alt_der_mode;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&targets_lock, flags);
	return found;
}

// Collect any lazy verify entry addresses already marked for (tgid, born).
static int verify_tgid_addrs(pid_t tgid, u64 born, unsigned long *out, int cap)
{
	unsigned long flags;
	int i, n = 0;

	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < verify_tgids_n && n < cap; i++) {
		if (verify_tgids[i].tgid == tgid && verify_tgids[i].born == born &&
		    verify_tgids[i].verify_addr)
			out[n++] = verify_tgids[i].verify_addr;
	}
	spin_unlock_irqrestore(&targets_lock, flags);
	return n;
}

// Record (tgid, born, verify_addr) as requiring lazy verify arming; returns true if newly added.
static bool verify_tgid_mark(pid_t tgid, u64 born, unsigned long verify_addr)
{
	unsigned long flags;
	int i;

	if (!verify_addr)
		return false;
	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < verify_tgids_n; i++) {
		if (verify_tgids[i].tgid == tgid && verify_tgids[i].born == born &&
		    verify_tgids[i].verify_addr == verify_addr) {
			spin_unlock_irqrestore(&targets_lock, flags);
			return false;
		}
	}
	if (verify_tgids_n < RKPVB_MAX_VERIFY_TGIDS) {
		verify_tgids[verify_tgids_n].tgid = tgid;
		verify_tgids[verify_tgids_n].born = born;
		verify_tgids[verify_tgids_n].verify_addr = verify_addr;
		verify_tgids_n++;
	} else {
		memmove(&verify_tgids[0], &verify_tgids[1],
			sizeof(verify_tgids[0]) * (RKPVB_MAX_VERIFY_TGIDS - 1));
		verify_tgids[RKPVB_MAX_VERIFY_TGIDS - 1].tgid = tgid;
		verify_tgids[RKPVB_MAX_VERIFY_TGIDS - 1].born = born;
		verify_tgids[RKPVB_MAX_VERIFY_TGIDS - 1].verify_addr = verify_addr;
	}
	spin_unlock_irqrestore(&targets_lock, flags);
	return true;
}

// Remove (tgid) from verify_tgids when its breakpoints are disarmed.
static void verify_tgid_clear(pid_t tgid)
{
	unsigned long flags;
	int i = 0;

	spin_lock_irqsave(&targets_lock, flags);
	while (i < verify_tgids_n) {
		if (verify_tgids[i].tgid == tgid) {
			verify_tgids[i] = verify_tgids[--verify_tgids_n];
		} else {
			i++;
		}
	}
	spin_unlock_irqrestore(&targets_lock, flags);
}

// strscpy() is __must_check before 4.19; a name that did not fit (never: the
// parser caps them) comes out empty, which no argv[0] matches.
static void copy_pkg(char *dst, const char *src, size_t len)
{
	if (strscpy(dst, src, len) < 0)
		dst[0] = '\0';
}

// Which target a uid belongs to: 0 = Duck, 1..n = static picked app,
// RKPVB_TGT_PULSE = timed on-demand pulse target, -1 = none.
static int target_of(kuid_t uid, char *pkg, size_t len)
{
	unsigned int raw_uid = __kuid_val(uid);
	int appid = (int)(raw_uid % RKPVB_AID_USER_OFFSET), i, r = -1;
	unsigned long flags;

	if (READ_ONCE(all_apps))
		return rkpvb_all_app_uid(raw_uid) ? 2 : -1;
	if (appid < RKPVB_AID_APP_START || appid > RKPVB_AID_APP_END)
		return -1;
	if (READ_ONCE(on_demand)) {
		bool active;
		spin_lock_irqsave(&targets_lock, flags);
		active = pulse_active_locked(appid);
		spin_unlock_irqrestore(&targets_lock, flags);
		if (!active)
			return -1;
		if (duck_uid >= 0 && appid == duck_uid % RKPVB_AID_USER_OFFSET) {
			if (pkg)
				copy_pkg(pkg, TARGET_PKG, len);
			return 0;
		}
		return RKPVB_TGT_PULSE;
	}
	if (duck_uid >= 0 && appid == duck_uid % RKPVB_AID_USER_OFFSET) {
		if (pkg)
			copy_pkg(pkg, TARGET_PKG, len);
		return 0;
	}
	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < apps_n; i++) {
		if (apps_tab[i].appid == appid) {
			if (pkg)
				copy_pkg(pkg, apps_tab[i].pkg, len);
			r = 1 + i;
			break;
		}
	}
	if (r < 0 && pulse_active_locked(appid))
		r = RKPVB_TGT_PULSE;
	spin_unlock_irqrestore(&targets_lock, flags);
	return r;
}

static bool is_isolated_uid(kuid_t uid)
{
	unsigned int appid = __kuid_val(uid) % RKPVB_AID_USER_OFFSET;

	return appid >= RKPVB_AID_ISOLATED_START && appid <= RKPVB_AID_ISOLATED_END;
}

static bool is_duck_uid(kuid_t uid)
{
	unsigned int raw_uid = __kuid_val(uid);
	int appid = (int)(raw_uid % RKPVB_AID_USER_OFFSET);

	return duck_uid >= 0 && appid == duck_uid % RKPVB_AID_USER_OFFSET;
}

static bool is_target(kuid_t uid)
{
	return target_of(uid, NULL, 0) >= 0;
}

// ---- process-state table (touched from atomic handlers: spinlock only) -----
//  state: 0 = empty slot / not tracked
//         'U' = tracked (has Duck's appid), argv[0] not yet confirmed
//         'Y' = argv[0] confirmed exactly TARGET_PKG, patch allowed
//  A process is (tgid, leader start time). Slots are never left to fill up:
//  Duck starts 4-5 processes with its uid per launch (main, :ksu_timing,
//  :srcu_timing, :zygisk_fd_detector, its app zygote), so when the table is
//  full the least recently seen process - normally long dead - gives up its
//  slot. (The first build had 8 slots that were never freed, so after about
//  two Duck launches new Duck processes went untracked and the patch silently
//  stopped working.)
#define MAX_TRACKED 64
static struct {
	pid_t tgid;
	char state;
	u64 born;       // group leader's start_time
	u64 last;       // LRU stamp
} tracked[MAX_TRACKED];
static u64 tracked_tick;
static DEFINE_SPINLOCK(tracked_lock);

static u64 proc_born(struct task_struct *t)
{
	return t->group_leader->start_time;
}

static char tgid_state(pid_t tgid, u64 born)
{
	unsigned long flags;
	char s = 0;
	int i;
	spin_lock_irqsave(&tracked_lock, flags);
	for (i = 0; i < MAX_TRACKED; i++)
		if (tracked[i].state && tracked[i].tgid == tgid && tracked[i].born == born) {
			s = tracked[i].state;
			tracked[i].last = ++tracked_tick;
			break;
		}
	spin_unlock_irqrestore(&tracked_lock, flags);
	return s;
}

// Insert or update. 'U' never downgrades an already confirmed 'Y'.
static void set_tgid_state(pid_t tgid, u64 born, char state)
{
	unsigned long flags;
	int i, slot = -1, lru = 0;
	spin_lock_irqsave(&tracked_lock, flags);
	for (i = 0; i < MAX_TRACKED; i++) {
		if (tracked[i].state && tracked[i].tgid == tgid && tracked[i].born == born) {
			if (state == 'Y' || tracked[i].state != 'Y')
				tracked[i].state = state;
			tracked[i].last = ++tracked_tick;
			goto out;
		}
		if (!tracked[i].state) {
			if (slot < 0)
				slot = i;
		} else if (tracked[i].last < tracked[lru].last) {
			lru = i;
		}
	}
	if (slot < 0)
		slot = lru;     // full: evict the least recently seen process
	tracked[slot].tgid = tgid;
	tracked[slot].born = born;
	tracked[slot].state = state;
	tracked[slot].last = ++tracked_tick;
out:
	spin_unlock_irqrestore(&tracked_lock, flags);
}

// ---- CBOR surgery on the parsed extension value ---------------------------
// Pure byte logic, kept in its own header so tests/rkpvb_cbor.test.sh can run it
// on the build host against real-shaped provisioning maps.
#include "rkpvb_cbor.h"

// ---- user memory access that works on tagged pointers (atomic context) -----
// Android tags heap pointers: TBI puts 0xb4 in the top byte of every malloc()
// result (MTE, when on, puts a tag there too). The kernel's
// copy_{from,to}_user_nofault() now range-check the raw address with
// __access_ok() (6.1.y since ~6.1.150, 6.12, 6.18), which rejects every
// tagged pointer. The ASN1_STRING and its data come from BoringSSL's malloc,
// so the first build could not read a single one ("cannot read the
// ASN1_STRING") and never patched anything. Range-check the untagged address
// here, then access through the original pointer: the arm64 uaccess routines
// keep the tag (they only clear bit 55), so an MTE process stays tag-correct.
#ifdef TASK_SIZE_MAX
#define USER_TOP TASK_SIZE_MAX
#else
#define USER_TOP (UL(1) << VA_BITS)              // 5.10 has no TASK_SIZE_MAX
#endif

// Before 5.4 there was no tagged-address ABI, so bionic does not tag pointers
// there; dropping the top byte is still what the hardware ignores (TBI).
#ifndef untagged_addr
#define untagged_addr(addr) ((unsigned long)(addr) & ~(0xffUL << 56))
#endif

static bool user_range_ok(unsigned long uaddr, size_t n)
{
	unsigned long a = untagged_addr(uaddr);
	return n <= USER_TOP && a <= USER_TOP - n;
}

static int peek_user(void *dst, unsigned long uaddr, size_t n)
{
	unsigned long left;
	if (!uaddr || !user_range_ok(uaddr, n))
		return -EFAULT;
	pagefault_disable();
	left = __copy_from_user_inatomic(dst, (const void __user *)uaddr, n);
	pagefault_enable();
	return left ? -EFAULT : 0;
}

static int poke_user(unsigned long uaddr, const void *src, size_t n)
{
	unsigned long left;
	if (!uaddr || !user_range_ok(uaddr, n))
		return -EFAULT;
	pagefault_disable();
	left = __copy_to_user_inatomic((void __user *)uaddr, src, n);
	pagefault_enable();
	return left ? -EFAULT : 0;
}

// ---- the process check (atomic context) -----------------------------------
// argv[0] must be the target's package: the same bytes AND the NUL right after
// them; a picked app's other processes ("pkg:remote") pass too, Duck's never.
static bool cmdline_matches(const char *pkg, bool other_procs)
{
	struct mm_struct *mm = current->mm;
	char buf[RKPVB_PKG_MAX + 1];         // the name plus the byte after it
	size_t n = strlen(pkg);
	unsigned long start;
	if (!mm || !n || n >= RKPVB_PKG_MAX)
		return false;
	start = READ_ONCE(mm->arg_start);
	if (!start)
		return false;
	if (peek_user(buf, start, n + 1))
		return false;
	if (memcmp(buf, pkg, n))
		return false;
	return buf[n] == '\0' || (other_procs && (buf[n] == ':' || buf[n] == '_'));
}

// Match Duck main process, app-zygote, and isolated/child services (uid 90000..99999)
// so owner and isolated grantee always see identical getEncoded() certificate bytes.
static bool is_duck_current(void)
{
	struct mm_struct *mm;
	unsigned long start;
	char probe;

	if (is_duck_uid(current_uid()))
		return true;
	if (cmdline_matches(TARGET_PKG, true))
		return true;
	if (is_isolated_uid(current_uid())) {
		mm = current->mm;
		start = mm ? READ_ONCE(mm->arg_start) : 0;
		if (!start || peek_user(&probe, start, 1))
			return true;
	}
	return false;
}

// ---- stepping past our breakpoint (atomic context) ------------------------
// See "STEPPING PAST THE BREAKPOINT" at the top. This mirrors the user-mode
// branch of the kernel's breakpoint handler for a default perf handler; the
// kernel's single-step handler undoes it.
#define BCR_E           0x1ULL                  // DBGBCR<n>_EL1.E (enable)
#define BCR_PMC_MASK    (0x3ULL << 1)           // DBGBCR<n>_EL1.PMC
#define BCR_PMC_EL0     ((u64)AARCH64_BREAKPOINT_EL0 << 1)

#define BCR_R(n) case n: AARCH64_DBG_READ(n, bcr, v); break
#define BCR_W(n) case n: AARCH64_DBG_WRITE(n, bcr, v); break

static u64 bcr_read(int n)
{
	u64 v = 0;
	switch (n) {
	BCR_R(0); BCR_R(1); BCR_R(2); BCR_R(3); BCR_R(4); BCR_R(5); BCR_R(6); BCR_R(7);
	BCR_R(8); BCR_R(9); BCR_R(10); BCR_R(11); BCR_R(12); BCR_R(13); BCR_R(14); BCR_R(15);
	}
	return v;
}

static void bcr_write(int n, u64 v)
{
	switch (n) {
	BCR_W(0); BCR_W(1); BCR_W(2); BCR_W(3); BCR_W(4); BCR_W(5); BCR_W(6); BCR_W(7);
	BCR_W(8); BCR_W(9); BCR_W(10); BCR_W(11); BCR_W(12); BCR_W(13); BCR_W(14); BCR_W(15);
	}
}

// breakpoint slots this CPU implements (ID_AA64DFR0_EL1.BRPs + 1); never touch
// a DBGBCR beyond them, an unimplemented one is UNDEFINED.
static int brps_here(void)
{
	int n = (int)((read_sysreg(id_aa64dfr0_el1) >> 12) & 0xf) + 1;
	return n > ARM_MAX_BRP ? ARM_MAX_BRP : n;
}

static void rkpvb_step_over(struct pt_regs *regs)
{
	struct debug_info *di = &current->thread.debug;
	int i, n;

	// Ours are EL0 breakpoints, so the hit is always from user mode. If this
	// thread's breakpoints are already suspended, a step past this very hit is
	// already set up (a duplicate slot fired in the same exception): arming a
	// second one would end in a stray SIGTRAP.
	if (!user_mode(regs) || di->bps_disabled)
		return;

	// toggle_bp_registers(AARCH64_DBG_REG_BCR, DBG_ACTIVE_EL0, 0)
	di->bps_disabled = 1;
	n = brps_here();
	for (i = 0; i < n; i++) {
		u64 ctrl = bcr_read(i);
		if ((ctrl & BCR_E) && (ctrl & BCR_PMC_MASK) == BCR_PMC_EL0)
			bcr_write(i, ctrl & ~BCR_E);
	}

	// A pending watchpoint step re-enables breakpoints too when it completes.
	if (di->wps_disabled)
		return;

	if (test_thread_flag(TIF_SINGLESTEP)) {
		di->suspended_step = 1;              // someone else is stepping already
	} else {
		set_thread_flag(TIF_SINGLESTEP);     // user_enable_single_step(current)
		regs->pstate |= DBG_SPSR_SS;
	}
}

// ---- the breakpoint handler (atomic context) ------------------------------
// struct asn1_string_st { int length; int type; unsigned char *data; long flags; }
struct asn1_string_peek { int length; int type; unsigned long data; };

#define PATCH_MAX 512   // the provisioning map is ~20-200 bytes
#include "rkpvb_der.h"

// What one hit did, for the debug=1 log line (one per hit, rate-limited).
enum hit_result {
	HIT_UNTRACKED, HIT_NOT_TARGET, HIT_BAD_PTR, HIT_SIZE, HIT_READ_FAIL,
	HIT_NO_EDIT, HIT_GREEN, HIT_KEY8_HIDDEN, HIT_WRITE_FAIL,
};
static const char * const hit_name[] = {
	"untracked process", "argv[0] is not the app", "cannot read the ASN1_STRING",
	"value size out of range", "cannot read the value", "no vb_state edit",
	"vb_state -> green", "vb_state key 8 -> 9", "cannot write the value",
};
struct hit_info {
	enum hit_result result;
	unsigned long ptr;                       // x0 (the ASN1_STRING*), as passed
	int len;                                 // ASN1_STRING->length, when read
	int nhead;                               // bytes of head[] filled
	unsigned char head[8];                   // first bytes of the value
};

// Re-check the target gate used by the parsed-view hook and the two DER
// breakpoints.  A selected-app process is only accepted after its argv[0] was
// confirmed; broad mode uses the same all-app UID predicate as before.
static bool rkpvb_current_eligible(void)
{
	bool broad = READ_ONCE(all_apps);
	pid_t tgid = current->tgid;
	u64 born = proc_born(current);
	char state = broad ? 'Y' : tgid_state(tgid, born);
	char pkg[RKPVB_PKG_MAX];
	int tgt;

	if (!state)
		return false;
	tgt = target_of(current_uid(), broad ? NULL : pkg, sizeof(pkg));
	if (tgt < 0)
		return false;
	if (!broad && tgt != RKPVB_TGT_PULSE && state != 'Y') {
		if (!cmdline_matches(pkg, tgt > 0))
			return false;
		set_tgid_state(tgid, born, 'Y');
		dlog("confirmed pid=%d (%s)\n", tgid, pkg);
	}
	return true;
}

static bool rkpvb_queue_deferred_poke(unsigned long data_addr, const void *data_buf,
				      unsigned int data_len, unsigned long len_addr,
				      int len_val, unsigned long cache_addr,
				      unsigned int cache_len, bool inc_der);
static void rkpvb_queue_arm_verify(struct task_struct *task, unsigned long verify_addr);

// Rewrite only the current eligible app's parsed extension buffer on a breakpoint hit.
static void rkpvb_patch_hit(struct pt_regs *regs, struct hit_info *hi)
{
	struct asn1_string_peek st;
	unsigned long obj;
	unsigned char kbuf[PATCH_MAX];
	char pkg[RKPVB_PKG_MAX];
	int newlen, tgt;
	bool did_edit;
	bool broad = READ_ONCE(all_apps);
	pid_t tgid = current->tgid;
	u64 born = proc_born(current);
	char state = broad ? 'Y' : tgid_state(tgid, born);

	hi->result = HIT_UNTRACKED;
	if (!state)
		return;                              // not a process we track
	tgt = target_of(current_uid(), broad ? NULL : pkg, sizeof(pkg));
	if (tgt < 0)
		return;                              // its app was taken off the list
	hi->result = HIT_NOT_TARGET;
	if (!broad && tgt != RKPVB_TGT_PULSE && state != 'Y') {
		if (!cmdline_matches(pkg, tgt > 0))
			return;
		set_tgid_state(tgid, born, 'Y');
		dlog("confirmed pid=%d (%s)\n", tgid, pkg);
	}

	hi->result = HIT_BAD_PTR;
	obj = regs->regs[0];                     // x0 = ASN1_STRING*
	hi->ptr = obj;
	if (peek_user(&st, obj, sizeof(st)))
		return;
	hi->len = st.length;
	hi->result = HIT_SIZE;
	if (st.length <= 0 || st.length > (int)sizeof(kbuf) || !st.data)
		return;
	hi->result = HIT_READ_FAIL;
	if (peek_user(kbuf, st.data, st.length))
		return;
	hi->nhead = min_t(int, st.length, (int)sizeof(hi->head));
	memcpy(hi->head, kbuf, hi->nhead);

	hi->result = HIT_NO_EDIT;
	newlen = patch_vb(kbuf, st.length, &did_edit);
	if (READ_ONCE(hide_mfr)) {
		bool did_mfr = false;
		newlen = patch_hide_mfr(kbuf, newlen, &did_mfr);
		if (did_mfr)
			did_edit = true;
	}
	if (!did_edit)
		return;

	hi->result = HIT_WRITE_FAIL;
	if (poke_user(st.data, kbuf, newlen)) {
		if (rkpvb_queue_deferred_poke(st.data, kbuf, (unsigned int)newlen,
					      newlen != st.length ? obj : 0, newlen,
					      0, 0, false))
			hi->result = newlen != st.length ? HIT_GREEN : HIT_KEY8_HIDDEN;
		return;
	}
	hi->result = newlen != st.length ? HIT_GREEN : HIT_KEY8_HIDDEN;
	if (newlen != st.length) {               // tell conscrypt the new size
		int nl = newlen;
		if (poke_user(obj, &nl, sizeof(nl))) {
			if (!rkpvb_queue_deferred_poke(0, NULL, 0, obj, nl, 0, 0, false))
				hi->result = HIT_WRITE_FAIL;
		}
	}
}

static DEFINE_RATELIMIT_STATE(hit_rs, 5 * HZ, 60);

// ---- getEncoded() display DER and signed-TBS verification -------------------
// NA 1.5.28 compares the runtime getExtensionValue() view with a fresh parse of
// Certificate.getEncoded().  The parsed-view hook above only edits the former.
// These two breakpoints make the second view agree without changing NA:
//   bp_encode (NativeCrypto_i2d_X509): edit the parsed extension object to the
//       shorter "green" CBOR before BoringSSL serialises the whole certificate.
//       The marshaller then recalculates every enclosing DER length itself.
//   bp_verify (x509_verify_signature): the certificate reparsed from that green
//       DER verifies against the original signature.  For certificates whose
//       signature was recorded when bp_encode edited them, rebuild the signed
//       orange TBS in the CBB buffer and pass its longer length to BoringSSL.
#define RKPVB_DER_TBS_MAX 4096
#define RKPVB_DER_CBOR_MAX 640
#define RKPVB_SIG_SLOTS 64

struct rkpvb_sig_slot {
	u64 hash;
	unsigned int len;
	pid_t tgid;
	unsigned long mm;
	unsigned long tbs;              // detached original CRYPTO_BUFFER data
	unsigned int tbs_len;
};
static struct rkpvb_sig_slot rkpvb_sig_slots[RKPVB_SIG_SLOTS];
static unsigned int rkpvb_sig_next;
static DEFINE_SPINLOCK(rkpvb_sig_lock);
static unsigned char rkpvb_der_in[RKPVB_DER_TBS_MAX];
static DEFINE_SPINLOCK(rkpvb_der_lock);
static atomic_t rkpvb_der_displayed = ATOMIC_INIT(0);
static atomic_t rkpvb_der_verified = ATOMIC_INIT(0);
static atomic_t rkpvb_name_patched = ATOMIC_INIT(0);

// Compute a 64-bit FNV-1a fingerprint of a user-space byte span.
static int rkpvb_bytes_fp(unsigned long udata, unsigned int len, u64 *fp)
{
	unsigned char chunk[128];
	u64 h = 14695981039346656037ULL;
	unsigned int off = 0, n, i;

	if (!udata || len == 0 || len > 1024)
		return -1;
	while (off < len) {
		n = len - off;
		if (n > (unsigned int)sizeof(chunk))
			n = (unsigned int)sizeof(chunk);
		if (peek_user(chunk, udata + off, n))
			return -1;
		for (i = 0; i < n; i++) {
			h ^= chunk[i];
			h *= 1099511628211ULL;
		}
		off += n;
	}
	h ^= (u64)len;
	h *= 1099511628211ULL;
	*fp = h;
	return 0;
}

// Read an ASN1_STRING through the tagged-pointer-safe user accessors and return
// a 64-bit fingerprint of its bytes.  Used only for certificate signatures.
static int rkpvb_signature_fp(unsigned long asn1, u64 *fp, unsigned int *lenp)
{
	struct asn1_string_peek st;

	if (peek_user(&st, asn1, sizeof(st)) || st.length <= 0 ||
	    st.length > 1024 || !st.data)
		return -1;
	if (rkpvb_bytes_fp(st.data, (unsigned int)st.length, fp))
		return -1;
	*lenp = (unsigned int)st.length;
	return 0;
}

// Remember a signature whose certificate received a green display DER.  The
// verification hook only restores orange TBS bytes for these exact signatures;
// an originally green hardware certificate is never touched.
static void rkpvb_record_signature(unsigned long sig_asn1,
				   unsigned long tbs, unsigned int tbs_len)
{
	u64 fp;
	unsigned long flags;
	unsigned int len;
	int i;

	if (rkpvb_signature_fp(sig_asn1, &fp, &len))
		return;
	spin_lock_irqsave(&rkpvb_sig_lock, flags);
	for (i = 0; i < RKPVB_SIG_SLOTS; i++) {
		if (rkpvb_sig_slots[i].len == len && rkpvb_sig_slots[i].hash == fp &&
		    rkpvb_sig_slots[i].tgid == current->tgid &&
		    rkpvb_sig_slots[i].mm == (unsigned long)current->mm) {
			rkpvb_sig_slots[i].tbs = tbs;
			rkpvb_sig_slots[i].tbs_len = tbs_len;
			spin_unlock_irqrestore(&rkpvb_sig_lock, flags);
			return;
		}
	}
	rkpvb_sig_slots[rkpvb_sig_next].hash = fp;
	rkpvb_sig_slots[rkpvb_sig_next].len = len;
	rkpvb_sig_slots[rkpvb_sig_next].tgid = current->tgid;
	rkpvb_sig_slots[rkpvb_sig_next].mm = (unsigned long)current->mm;
	rkpvb_sig_slots[rkpvb_sig_next].tbs = tbs;
	rkpvb_sig_slots[rkpvb_sig_next].tbs_len = tbs_len;
	rkpvb_sig_next = (rkpvb_sig_next + 1) % RKPVB_SIG_SLOTS;
	spin_unlock_irqrestore(&rkpvb_sig_lock, flags);
}

// Purge cached signature/TBS records belonging to a disarmed process.
static void rkpvb_purge_sig_tgid(pid_t tgid)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&rkpvb_sig_lock, flags);
	for (i = 0; i < RKPVB_SIG_SLOTS; i++) {
		if (rkpvb_sig_slots[i].tgid == tgid) {
			rkpvb_sig_slots[i].hash = 0;
			rkpvb_sig_slots[i].len = 0;
			rkpvb_sig_slots[i].tgid = 0;
			rkpvb_sig_slots[i].mm = 0;
			rkpvb_sig_slots[i].tbs = 0;
			rkpvb_sig_slots[i].tbs_len = 0;
		}
	}
	spin_unlock_irqrestore(&rkpvb_sig_lock, flags);
}

// Check whether this signature (and therefore this edited certificate) was
// recorded by the getEncoded display path and return its detached original TBS.
static bool rkpvb_signature_recorded(u64 fp, unsigned int len,
				     unsigned long *tbs, unsigned int *tbs_len)
{
	unsigned long flags;
	int i;
	bool found = false;

	*tbs = 0;
	*tbs_len = 0;
	spin_lock_irqsave(&rkpvb_sig_lock, flags);
	for (i = 0; i < RKPVB_SIG_SLOTS; i++) {
		if (rkpvb_sig_slots[i].len == len && rkpvb_sig_slots[i].hash == fp &&
		    rkpvb_sig_slots[i].tgid == current->tgid &&
		    rkpvb_sig_slots[i].mm == (unsigned long)current->mm) {
			*tbs = rkpvb_sig_slots[i].tbs;
			*tbs_len = rkpvb_sig_slots[i].tbs_len;
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&rkpvb_sig_lock, flags);
	return found;
}

// i2d_X509 entry: x0 is X509*. Supports both classic cert_info layout (mode=1,
// Android 12-16 BoringSSL ASN1_ENCODING {enc, len, CRYPTO_BUFFER *buf}) and flat
// CRYPTO_BUFFER layout (mode=2, Android 17+), for either system or per-process BoringSSL.
static void rkpvb_encode_hit_with(struct pt_regs *regs, int mode, unsigned long ver_addr)
{
	unsigned long x509 = regs->regs[0];
	unsigned long cinf = 0, sig_asn1 = 0, exts = 0, items = 0, ext, obj, oid_data = 0, os = 0;
	struct asn1_string_peek st;
	unsigned char kbuf[PATCH_MAX];
	unsigned char oid[sizeof(rkpvb_der_rkp_oid)];
	int count = 0, i, oid_len = 0, newlen;
	bool did = false, need_detach = false;
	unsigned long cached_buf = 0, tbs_data = 0, tbs_len = 0;
	unsigned long flags;
	int c_tag, c_coff, c_clen, t_tag, t_coff, t_clen;

	if (!x509 || (mode != 1 && mode != 2 && mode != 3) ||
	    is_duck_current() || !rkpvb_current_eligible())
		return;

	if (mode == 1) {
		if (peek_user(&cinf, x509 + 0x00, sizeof(cinf)) || !cinf)
			return;
		if (peek_user(&sig_asn1, x509 + 0x10, sizeof(sig_asn1)) || !sig_asn1)
			return;
		if (peek_user(&exts, cinf + 0x48, sizeof(exts)) || !exts)
			return;
	} else {
		unsigned long exts_off = (mode == 3) ? 0xb0UL : 0xc0UL;
		unsigned long sig_off = (mode == 3) ? 0xc8UL : 0xd8UL;
		if (peek_user(&exts, x509 + exts_off, sizeof(exts)) || !exts)
			return;
		sig_asn1 = x509 + sig_off;
	}

	if (peek_user(&count, exts, sizeof(count)) || count <= 0 || count > 128)
		return;
	if (peek_user(&items, exts + 8, sizeof(items)) || !items)
		return;

	for (i = 0; i < count; i++) {
		if (peek_user(&ext, items + (unsigned long)i * 8, sizeof(ext)) || !ext)
			continue;
		if (peek_user(&obj, ext, sizeof(obj)) || !obj)
			continue;
		if (peek_user(&oid_len, obj + 0x14, sizeof(oid_len)) ||
		    oid_len != (int)sizeof(oid))
			continue;
		if (peek_user(&oid_data, obj + 0x18, sizeof(oid_data)) || !oid_data)
			continue;
		if (peek_user(oid, oid_data, sizeof(oid)) ||
		    memcmp(oid, rkpvb_der_rkp_oid, sizeof(oid)))
			continue;
		if (peek_user(&os, ext + 0x10, sizeof(os)) || !os)
			continue;
		if (peek_user(&st, os, sizeof(st)) || st.length <= 0 ||
		    st.length > PATCH_MAX || !st.data)
			continue;
		if (peek_user(kbuf, st.data, st.length))
			continue;

		did = false;
		newlen = patch_vb(kbuf, st.length, &did);
		if (READ_ONCE(hide_mfr)) {
			bool did_mfr = false;
			newlen = patch_hide_mfr(kbuf, newlen, &did_mfr);
			if (did_mfr)
				did = true;
		}

		// Extract original cached signed TBS (if still attached).
		// BoringSSL ASN1_ENCODING is {unsigned char *enc, long len, CRYPTO_BUFFER *buf}
		// (24 bytes at cinf+0x50); len==0 means uncached/modified and buf may be non-NULL.
		tbs_data = 0;
		tbs_len = 0;
		if (mode == 1) {
			unsigned long enc_ptr = 0, enc_len = 0;
			unsigned char first_b = 0;
			if (!peek_user(&enc_ptr, cinf + 0x50, sizeof(enc_ptr)) &&
			    !peek_user(&enc_len, cinf + 0x58, sizeof(enc_len)) &&
			    enc_ptr && enc_len > 32 && enc_len <= RKPVB_DER_TBS_MAX &&
			    !peek_user(&first_b, enc_ptr, 1) && first_b == 0x30) {
				tbs_data = enc_ptr;
				tbs_len = enc_len;
			}
		} else {
			unsigned long buf_off = (mode == 3) ? 0xe0UL : 0xf0UL;
			if (!peek_user(&cached_buf, x509 + buf_off, sizeof(cached_buf)) &&
			    cached_buf) {
				unsigned long buf_data = 0, buf_len = 0;
				if (!peek_user(&buf_data, cached_buf + 8, sizeof(buf_data)) &&
				    !peek_user(&buf_len, cached_buf + 0x10, sizeof(buf_len)) &&
				    buf_data && buf_len > 32 && buf_len <= RKPVB_DER_TBS_MAX) {
					spin_lock_irqsave(&rkpvb_der_lock, flags);
					if (!peek_user(rkpvb_der_in, buf_data, buf_len) &&
					    !rkpvb_der_parse(rkpvb_der_in, (int)buf_len,
							     &c_tag, &c_coff, &c_clen) &&
					    c_tag == 0x30 && c_clen > 0 &&
					    c_coff + c_clen == (int)buf_len &&
					    !rkpvb_der_parse(rkpvb_der_in + c_coff, c_clen,
							     &t_tag, &t_coff, &t_clen) &&
					    t_tag == 0x30 && t_coff + t_clen <= c_clen) {
						tbs_data = buf_data + c_coff;
						tbs_len = (unsigned long)(t_coff + t_clen);
					}
					spin_unlock_irqrestore(&rkpvb_der_lock, flags);
				}
			}
		}

		// Handle getExtensionValue()-before-getEncoded(): ext->value was already
		// edited by bp_addr, while cached TBS still holds the original bytes.
		need_detach = did;
		if (!need_detach && tbs_data && tbs_len > 32 && tbs_len <= RKPVB_DER_TBS_MAX) {
			const unsigned char *orig_val = NULL;
			int orig_vlen = 0;
			spin_lock_irqsave(&rkpvb_der_lock, flags);
			if (!peek_user(rkpvb_der_in, tbs_data, tbs_len) &&
			    rkpvb_der_find_rkp_value(rkpvb_der_in, (int)tbs_len,
						     &orig_val, &orig_vlen)) {
				if (orig_vlen != newlen || memcmp(orig_val, kbuf, newlen) != 0)
					need_detach = true;
			}
			spin_unlock_irqrestore(&rkpvb_der_lock, flags);
		}
		if (!need_detach)
			return;

		if (tbs_data && tbs_len > 32 && tbs_len <= RKPVB_DER_TBS_MAX) {
			rkpvb_record_signature(sig_asn1, tbs_data, (unsigned int)tbs_len);
			if (ver_addr && verify_tgid_mark(current->tgid, proc_born(current), ver_addr))
				rkpvb_queue_arm_verify(current, ver_addr);
		}

		{
			unsigned long cache_addr = 0;
			unsigned int cache_len = 0;
			unsigned long enc_zero[3] = { 0, 0, 0 };

			if (mode == 1) {
				cache_addr = cinf + 0x50;
				cache_len = (unsigned int)sizeof(enc_zero);
			} else if (cached_buf) {
				cache_addr = x509 + ((mode == 3) ? 0xe0UL : 0xf0UL);
				cache_len = (unsigned int)sizeof(unsigned long);
			}

			if (did && poke_user(st.data, kbuf, newlen)) {
				rkpvb_queue_deferred_poke(st.data, kbuf, (unsigned int)newlen,
							  os, newlen, cache_addr, cache_len, true);
				return;
			}
			if (did && poke_user(os, &newlen, sizeof(newlen))) {
				rkpvb_queue_deferred_poke(0, NULL, 0,
							  os, newlen, cache_addr, cache_len, true);
				return;
			}
			if (cache_addr && poke_user(cache_addr, enc_zero, cache_len)) {
				rkpvb_queue_deferred_poke(0, NULL, 0,
							  0, 0, cache_addr, cache_len, true);
				return;
			}
		}

		atomic_inc(&patched_count);
		atomic_inc(&rkpvb_der_displayed);
		dlog("i2d_X509 mode=%d re-encoded RKP pid=%d tid=%d comm=%s x0=%lx x1=%lx len=%d->%d tbs=%lu\n",
		     mode, current->tgid, current->pid, current->comm, x509, (unsigned long)regs->regs[1],
		     st.length, newlen, tbs_len);
		return;
	}
}

// EVP_DigestVerify entry: x1=sig, x2=sig_len, x3=tbs, x4=tbs_len.
// Works uniformly across Android 12-17 and secondary BoringSSL instances.
static void rkpvb_verify_hit_with(struct pt_regs *regs, int mode)
{
	unsigned long sig = regs->regs[1], sig_len = regs->regs[2];
	unsigned long tbs = regs->regs[3], ulen = regs->regs[4];
	unsigned long rec_tbs = 0;
	unsigned int rec_len = 0;
	u64 fp;
	unsigned char first_byte = 0;

	if (!sig || !tbs || !mode || is_duck_current() || !rkpvb_current_eligible())
		return;
	if (sig_len == 0 || sig_len > 1024 || ulen < 32 || ulen > RKPVB_DER_TBS_MAX)
		return;
	if (rkpvb_bytes_fp(sig, (unsigned int)sig_len, &fp)) {
		if (sig_len >= 40 && sig_len <= 160 && ulen >= 200 && ulen <= 2000)
			dlog("EVP_DigestVerify fp_fail pid=%d tid=%d comm=%s sig_len=%lu ulen=%lu\n",
			     current->tgid, current->pid, current->comm, sig_len, ulen);
		return;
	}
	if (!rkpvb_signature_recorded(fp, (unsigned int)sig_len, &rec_tbs, &rec_len)) {
		if (sig_len >= 40 && sig_len <= 160 && ulen >= 200 && ulen <= 2000)
			dlog("EVP_DigestVerify miss_rec pid=%d tid=%d comm=%s sig_len=%lu ulen=%lu fp=%llx\n",
			     current->tgid, current->pid, current->comm, sig_len, ulen, (unsigned long long)fp);
		return;
	}
	if (rec_tbs && rec_len > 32 && rec_len <= RKPVB_DER_TBS_MAX &&
	    !peek_user(&first_byte, rec_tbs, 1) && first_byte == 0x30) {
		regs->regs[3] = rec_tbs;
		regs->regs[4] = rec_len;
		atomic_inc(&rkpvb_der_verified);
		dlog("EVP_DigestVerify swapped signed TBS pid=%d tid=%d comm=%s %lu->%u\n",
		     current->tgid, current->pid, current->comm, ulen, rec_len);
	} else {
		dlog("EVP_DigestVerify bad_tbs pid=%d tid=%d comm=%s rec_tbs=%lx rec_len=%u b0=0x%02x\n",
		     current->tgid, current->pid, current->comm, rec_tbs, rec_len, first_byte);
	}
}

// Check whether buf[0..len) consists exclusively of ASCII hexadecimal digits.
static bool rkpvb_is_hex_ascii(const unsigned char *buf, int len)
{
	int i;

	if (len <= 0)
		return false;
	for (i = 0; i < len; i++) {
		unsigned char c = buf[i];
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
			return false;
	}
	return true;
}

// i2d_X509_NAME entry (Duck-only): x0 is X509_NAME*.
// When an X509_NAME matches Google's RKP O=TEE attestation issuer/subject
// (O="TEE" plus a 16..64-byte hex CN), rewrite the first 9 bytes of that CN in place
// to "StrongBox" (same byte length, preserving DER lengths, issuer==subject matching
// and original TBS signature verification).
static void rkpvb_name_hit(struct pt_regs *regs)
{
	static const unsigned char oid_cn[3] = { 0x55, 0x04, 0x03 };
	static const unsigned char oid_o[3] = { 0x55, 0x04, 0x0a };
	static const unsigned char sb_tag[9] = "StrongBox";
	unsigned long xname = regs->regs[0];
	unsigned long entries = 0, items = 0, entry = 0, obj = 0, oid_data = 0;
	unsigned long val_ptr = 0, cn_data = 0;
	unsigned char oid[3], val_o[3], cn_orig[64];
	unsigned char der_buf[256];
	struct asn1_string_peek st;
	int count = 0, oid_len = 0, cn_len = 0, i;
	bool has_o_tee = false;

	if (!xname || (name_mode != 1 && name_mode != 2) ||
	    !READ_ONCE(sb_subject) || !is_duck_current() || !rkpvb_current_eligible())
		return;

	if (peek_user(&entries, xname + 0x00, sizeof(entries)) || !entries)
		return;
	if (peek_user(&count, entries, sizeof(count)) || count < 2 || count > 8)
		return;
	if (peek_user(&items, entries + 8, sizeof(items)) || !items)
		return;

	for (i = 0; i < count; i++) {
		if (peek_user(&entry, items + (unsigned long)i * 8, sizeof(entry)) || !entry)
			continue;
		if (peek_user(&obj, entry + 0x00, sizeof(obj)) || !obj)
			continue;
		if (peek_user(&oid_len, obj + 0x14, sizeof(oid_len)) || oid_len != 3)
			continue;
		if (peek_user(&oid_data, obj + 0x18, sizeof(oid_data)) || !oid_data)
			continue;
		if (peek_user(oid, oid_data, 3))
			continue;

		if (name_mode == 1) {
			if (peek_user(&val_ptr, entry + 0x08, sizeof(val_ptr)) || !val_ptr)
				continue;
		} else {
			val_ptr = entry + 0x08;
		}
		if (peek_user(&st, val_ptr, sizeof(st)) || st.length <= 0 || !st.data)
			continue;

		if (!memcmp(oid, oid_o, 3)) {
			if (st.length == 3 && !peek_user(val_o, st.data, 3) &&
			    !memcmp(val_o, "TEE", 3))
				has_o_tee = true;
		} else if (!memcmp(oid, oid_cn, 3)) {
			if (st.length >= 16 && st.length <= (int)sizeof(cn_orig) &&
			    !peek_user(cn_orig, st.data, st.length) &&
			    rkpvb_is_hex_ascii(cn_orig, st.length)) {
				cn_data = st.data;
				cn_len = st.length;
			}
		}
	}

	if (!has_o_tee || !cn_data)
		return;

	if (poke_user(cn_data, sb_tag, sizeof(sb_tag)))
		rkpvb_queue_deferred_poke(cn_data, sb_tag, sizeof(sb_tag), 0, 0, 0, 0, false);

	// Sync any already-cached X509_NAME DER bytes in place (independent heap copy).
	{
		unsigned long der_ptr = 0, der_len = 0;
		if (name_mode == 2) {
			unsigned long cache = 0;
			if (!peek_user(&cache, xname + 0x08, sizeof(cache)) && cache) {
				if (peek_user(&der_ptr, cache + 0x10, sizeof(der_ptr)) ||
				    peek_user(&der_len, cache + 0x18, sizeof(der_len)))
					der_ptr = 0;
			}
		} else {
			unsigned long bmem = 0;
			if (!peek_user(&bmem, xname + 0x10, sizeof(bmem)) && bmem) {
				if (peek_user(&der_len, bmem + 0x00, sizeof(der_len)) ||
				    peek_user(&der_ptr, bmem + 0x08, sizeof(der_ptr)))
					der_ptr = 0;
			}
		}
		if (der_ptr && der_len >= (unsigned long)cn_len && der_len <= sizeof(der_buf) &&
		    !peek_user(der_buf, der_ptr, der_len)) {
			int pos;
			for (pos = 0; pos <= (int)der_len - cn_len; pos++) {
				if (!memcmp(der_buf + pos, cn_orig, cn_len)) {
					if (poke_user(der_ptr + (unsigned long)pos, sb_tag, sizeof(sb_tag)))
						rkpvb_queue_deferred_poke(der_ptr + (unsigned long)pos,
									  sb_tag, sizeof(sb_tag),
									  0, 0, 0, 0, false);
					break;
				}
			}
		}
	}

	atomic_inc(&rkpvb_name_patched);
	dlog("i2d_X509_NAME mode=%d StrongBox CN prefix applied pid=%d tid=%d cn_len=%d\n",
	     name_mode, current->tgid, current->pid, cn_len);
}

// Dispatch hardware breakpoint hits across primary and per-process secondary Conscrypt entries.
static void rkpvb_bp_handler(struct perf_event *bp,
			     struct perf_sample_data *data,
			     struct pt_regs *regs)
{
	struct hit_info hi = { 0 };
	unsigned long pc = regs->pc;

	if (pc == READ_ONCE(bp_addr)) {
		rkpvb_patch_hit(regs, &hi);              // never changes control flow
		if (hi.result == HIT_GREEN || hi.result == HIT_KEY8_HIDDEN)
			atomic_inc(&patched_count);

		if (debug && __ratelimit(&hit_rs))
			pr_info(RKPVB_TAG "hit pid=%d tid=%d x0=%lx len=%d head=%*phN: %s\n",
				current->tgid, current->pid, hi.ptr, hi.len, hi.nhead, hi.head,
				hit_name[hi.result]);
	} else if (bp_encode && pc == READ_ONCE(bp_encode)) {
		rkpvb_encode_hit_with(regs, der_mode, bp_verify);
	} else if (bp_verify && pc == READ_ONCE(bp_verify)) {
		rkpvb_verify_hit_with(regs, der_mode);
	} else if (bp_name && pc == READ_ONCE(bp_name)) {
		rkpvb_name_hit(regs);
	} else {
		unsigned long alt_addr = 0, alt_enc = 0, alt_ver = 0;
		int alt_dmode = 0;

		if (pulse_lookup_alt(current_uid(), current->tgid,
				     &alt_addr, &alt_enc, &alt_ver, &alt_dmode)) {
			if (pc == alt_addr) {
				rkpvb_patch_hit(regs, &hi);
				if (hi.result == HIT_GREEN || hi.result == HIT_KEY8_HIDDEN)
					atomic_inc(&patched_count);
				if (debug && __ratelimit(&hit_rs))
					pr_info(RKPVB_TAG "hit-alt pid=%d tid=%d x0=%lx len=%d head=%*phN: %s\n",
						current->tgid, current->pid, hi.ptr, hi.len,
						hi.nhead, hi.head, hit_name[hi.result]);
			} else if (alt_enc && pc == alt_enc) {
				rkpvb_encode_hit_with(regs, alt_dmode, alt_ver);
			} else if (alt_ver && pc == alt_ver) {
				rkpvb_verify_hit_with(regs, alt_dmode);
			}
		}
	}
	rkpvb_step_over(regs);                   // always: move the thread on
}

// ---- arming / freeing (process context: lock-free bp register/unregister) -
#define RKPVB_BP_MAX 6
struct armed {
	struct list_head node;
	struct hlist_node hash_node;
	struct perf_event *bps[RKPVB_BP_MAX];
	unsigned long bp_addrs[RKPVB_BP_MAX];
	unsigned int nbps;
	bool installing;
	bool cancel;
	struct task_struct *task;
};

static LIST_HEAD(armed_list);
static DEFINE_HASHTABLE(armed_hash, 12);
static DEFINE_MUTEX(armed_lock);
static atomic_t armed_now = ATOMIC_INIT(0);
static atomic_t arm_total = ATOMIC_INIT(0);
static atomic_t arm_fail = ATOMIC_INIT(0);
static atomic_t reap_total = ATOMIC_INIT(0);
static atomic_t poke_cow_ok = ATOMIC_INIT(0);
static atomic_t poke_cow_fail = ATOMIC_INIT(0);
static atomic64_t arm_max_us = ATOMIC64_INIT(0);
static atomic_t arm_inflight = ATOMIC_INIT(0);
static atomic_t ptrace_yield_total = ATOMIC_INIT(0);
static atomic_t ptrace_yield_pid = ATOMIC_INIT(0);

#define RKPVB_PTRACE_TRACEME    0L
#define RKPVB_PTRACE_ATTACH     16L
#define RKPVB_PTRACE_SETREGSET  0x4205L
#define RKPVB_PTRACE_SEIZE      0x4206L
#define RKPVB_NT_ARM_HW_BREAK   0x402UL

// Return true when task is currently attached to a ptrace tracer so we leave
// every hardware breakpoint slot free for ptrace self-tests and debuggers.
static inline bool task_is_ptraced(const struct task_struct *t)
{
	return t && READ_ONCE(t->ptrace) != 0;
}

// task_works queued by the kprobes and not yet run. Their callback is module
// code, so exit waits for this to reach zero before the module can go.
static atomic_t pending_tw = ATOMIC_INIT(0);

// Process-context fallback for writes that hit a COW / clean read-only PTE in
// atomic breakpoint context (e.g. after fork()). Runs in TWA_RESUME before the
// thread executes the breakpointed instruction in user space.
struct rkpvb_deferred_poke {
	struct callback_head cb;
	unsigned long data_addr;
	unsigned int data_len;
	unsigned long len_addr;
	int len_val;
	unsigned long cache_addr;
	unsigned int cache_len;
	bool inc_der;
	unsigned char data_buf[PATCH_MAX];
};

static void rkpvb_deferred_poke_tw(struct callback_head *head)
{
	struct rkpvb_deferred_poke *dp =
		container_of(head, struct rkpvb_deferred_poke, cb);
	static const unsigned long zeros[3] = { 0, 0, 0 };
	bool ok = true;

	if (!(current->flags & PF_EXITING)) {
		if (dp->data_addr && dp->data_len &&
		    copy_to_user((void __user *)dp->data_addr, dp->data_buf, dp->data_len))
			ok = false;
		if (ok && dp->len_addr &&
		    copy_to_user((void __user *)dp->len_addr, &dp->len_val, sizeof(dp->len_val)))
			ok = false;
		if (ok && dp->cache_addr && dp->cache_len &&
		    copy_to_user((void __user *)dp->cache_addr, zeros, dp->cache_len))
			ok = false;
		if (ok) {
			atomic_inc(&poke_cow_ok);
			atomic_inc(&patched_count);
			if (dp->inc_der)
				atomic_inc(&rkpvb_der_displayed);
			dlog("deferred COW poke succeeded pid=%d tid=%d comm=%s der=%d\n",
			     current->tgid, current->pid, current->comm, dp->inc_der);
		} else {
			atomic_inc(&poke_cow_fail);
			dlog("deferred COW poke FAILED pid=%d tid=%d data=%lx len=%lx cache=%lx\n",
			     current->tgid, current->pid, dp->data_addr, dp->len_addr, dp->cache_addr);
		}
	}
	kfree(dp);
	atomic_dec(&pending_tw);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
#define RKPVB_TWA TWA_RESUME
#else
#define RKPVB_TWA true
#endif

static bool rkpvb_queue_deferred_poke(unsigned long data_addr, const void *data_buf,
				      unsigned int data_len, unsigned long len_addr,
				      int len_val, unsigned long cache_addr,
				      unsigned int cache_len, bool inc_der)
{
	struct rkpvb_deferred_poke *dp;

	if (READ_ONCE(shutting_down) || data_len > PATCH_MAX || cache_len > sizeof(unsigned long) * 3)
		return false;
	dp = kzalloc(sizeof(*dp), GFP_ATOMIC);
	if (!dp)
		return false;
	dp->data_addr = data_addr;
	dp->data_len = data_len;
	if (data_addr && data_len && data_buf)
		memcpy(dp->data_buf, data_buf, data_len);
	dp->len_addr = len_addr;
	dp->len_val = len_val;
	dp->cache_addr = cache_addr;
	dp->cache_len = cache_len;
	dp->inc_der = inc_der;
	init_task_work(&dp->cb, rkpvb_deferred_poke_tw);
	atomic_inc(&pending_tw);
	if (task_work_add(current, &dp->cb, RKPVB_TWA)) {
		atomic_dec(&pending_tw);
		kfree(dp);
		return false;
	}
	return true;
}

static void arm_free_list(struct list_head *dead)
{
	struct armed *a, *tmp;
	unsigned int i;

	list_for_each_entry_safe(a, tmp, dead, node) {
		list_del(&a->node);
		for (i = 0; i < a->nbps; i++)
			unregister_hw_breakpoint(a->bps[i]);
		put_task_struct(a->task);
		kfree(a);
	}
}

static struct armed *armed_find_locked(struct task_struct *task)   // armed_lock held
{
	struct armed *it;
	hash_for_each_possible(armed_hash, it, hash_node, (unsigned long)task)
		if (it->task == task)
			return it;
	return NULL;
}

static bool armed_locked(struct task_struct *task)   // armed_lock held
{
	return armed_find_locked(task) != NULL;
}

static void disarm_non_targets(void);
static struct delayed_work reap_work;
static bool reap_work_on;
static struct work_struct ptrace_disarm_work;
static bool ptrace_work_on;

// Disarm a single thread if currently armed (or cancel an in-flight arm) so
// ptrace gets all hardware breakpoint slots immediately.
static void disarm_task(struct task_struct *task)
{
	LIST_HEAD(dead);
	struct armed *a;
	bool detached = false;

	if (!task)
		return;
	mutex_lock(&armed_lock);
	a = armed_find_locked(task);
	if (a) {
		if (a->installing) {
			a->cancel = true;
			detached = true;
		} else {
			list_move(&a->node, &dead);
			hash_del(&a->hash_node);
			atomic_dec(&armed_now);
			detached = true;
		}
	}
	mutex_unlock(&armed_lock);
	if (!list_empty(&dead))
		arm_free_list(&dead);
	if (detached)
		atomic_inc(&ptrace_yield_total);
}

// Async worker: disarm any armed thread that entered ptrace or matches the
// target pid observed in __arm64_sys_ptrace.
static void ptrace_disarm_work_fn(struct work_struct *work)
{
	LIST_HEAD(dead);
	struct armed *a, *tmp;
	pid_t target_pid;
	int yielded = 0;

	if (READ_ONCE(shutting_down))
		return;
	target_pid = (pid_t)atomic_xchg(&ptrace_yield_pid, 0);

	mutex_lock(&armed_lock);
	list_for_each_entry_safe(a, tmp, &armed_list, node) {
		bool match = task_is_ptraced(a->task) ||
			     (target_pid > 0 && a->task->pid == target_pid);
		if (!match)
			continue;
		if (a->installing) {
			a->cancel = true;
			yielded++;
		} else {
			list_move(&a->node, &dead);
			hash_del(&a->hash_node);
			atomic_dec(&armed_now);
			yielded++;
		}
	}
	mutex_unlock(&armed_lock);

	if (!list_empty(&dead))
		arm_free_list(&dead);
	if (yielded)
		atomic_add(yielded, &ptrace_yield_total);
}

// Expire timed on-demand pulse windows and return remaining active count.
static int pulse_prune_expired(bool *expired_any)
{
	unsigned long flags, now = jiffies;
	int i = 0, rem;
	bool dropped = false;

	spin_lock_irqsave(&targets_lock, flags);
	while (i < pulse_n) {
		if (time_after_eq(now, pulse_tab[i].expires)) {
			pulse_tab[i] = pulse_tab[--pulse_n];
			dropped = true;
		} else {
			i++;
		}
	}
	rem = pulse_n;
	spin_unlock_irqrestore(&targets_lock, flags);
	if (expired_any)
		*expired_any = dropped;
	return rem;
}

// Async reaper: expires timed pulse windows, detaches exited threads under a
// short lock, and unregisters hardware breakpoints outside armed_lock.
static void reap_work_fn(struct work_struct *work)
{
	LIST_HEAD(dead);
	struct armed *a, *tmp;
	bool expired = false;
	int n = 0, active_pulses;
	unsigned long delay_jiffies;

	if (READ_ONCE(shutting_down))
		return;

	active_pulses = pulse_prune_expired(&expired);
	if (expired)
		disarm_non_targets();

	mutex_lock(&armed_lock);
	list_for_each_entry_safe(a, tmp, &armed_list, node) {
		if (!a->installing &&
		    (a->task->exit_state || !pid_alive(a->task) || task_is_ptraced(a->task))) {
			list_move(&a->node, &dead);
			hash_del(&a->hash_node);
			atomic_dec(&armed_now);
			n++;
		}
	}
	mutex_unlock(&armed_lock);

	if (n) {
		arm_free_list(&dead);
		atomic_add(n, &reap_total);
	}

	if (!READ_ONCE(shutting_down)) {
		if (active_pulses > 0)
			delay_jiffies = 2 * HZ;
		else if (atomic_read(&armed_now) > 0)
			delay_jiffies = 10 * HZ;
		else
			delay_jiffies = 5 * HZ;
		schedule_delayed_work(&reap_work, delay_jiffies);
	}
}

static int stats_get(char *buf, const struct kernel_param *kp)
{
	unsigned long flags;
	int pnow;

	spin_lock_irqsave(&targets_lock, flags);
	pnow = pulse_n;
	spin_unlock_irqrestore(&targets_lock, flags);
	return scnprintf(buf, PAGE_SIZE,
			 "armed_now=%d arm_total=%d arm_fail=%d arm_max_us=%lld reap_total=%d der_disp=%d der_ver=%d cow_ok=%d cow_fail=%d name_sb=%d pulse_now=%d pulse_total=%d ver_arm=%d pt_yield=%d\n",
			 atomic_read(&armed_now), atomic_read(&arm_total),
			 atomic_read(&arm_fail), (long long)atomic64_read(&arm_max_us),
			 atomic_read(&reap_total), atomic_read(&rkpvb_der_displayed),
			 atomic_read(&rkpvb_der_verified), atomic_read(&poke_cow_ok),
			 atomic_read(&poke_cow_fail), atomic_read(&rkpvb_name_patched),
			 pnow, atomic_read(&pulse_total), atomic_read(&verify_armed_total),
			 atomic_read(&ptrace_yield_total));
}
static int stats_set(const char *val, const struct kernel_param *kp)
{
	return -EPERM;
}
static const struct kernel_param_ops stats_ops = {
	.set = stats_set,
	.get = stats_get,
};
module_param_cb(stats, &stats_ops, NULL, 0400);
MODULE_PARM_DESC(stats, "runtime counters (root only)");

// Append addr to a deduplicated local address list up to limit slots.
static void add_bp_unique(unsigned long *addrs, unsigned int *n, unsigned int limit,
			  unsigned long addr)
{
	unsigned int i;

	if (!addr || *n >= limit)
		return;
	for (i = 0; i < *n; i++) {
		if (addrs[i] == addr)
			return;
	}
	addrs[(*n)++] = addr;
}

// Check whether an armed thread already owns a breakpoint at addr (armed_lock held).
static bool armed_has_addr_locked(const struct armed *a, unsigned long addr)
{
	unsigned int i;

	for (i = 0; i < a->nbps; i++) {
		if (a->bp_addrs[i] == addr)
			return true;
	}
	return false;
}

// Install the per-task breakpoint set outside armed_lock so bursts of new app
// threads arm concurrently without serializing on a single global mutex.
// Supports optional per-process secondary Conscrypt entries bounded by CPU BRP slots.
static void arm_task(struct task_struct *task)
{
	struct perf_event_attr attr;
	struct armed *a;
	struct perf_event *bp, *local_bps[RKPVB_BP_MAX];
	unsigned long addrs[RKPVB_BP_MAX], local_addrs[RKPVB_BP_MAX];
	unsigned long ver_addrs[2];
	unsigned long alt_addr = 0, alt_enc = 0, alt_ver = 0;
	unsigned int i, nwant = 0, nbps = 0, max_slots, base_limit;
	int alt_dmode = 0, nver, v;
	u64 t0, dt_us, prev_max;
	bool failed = false, cancelled = false, has_alt = false, added_verify = false;
	kuid_t tuid;

	if (READ_ONCE(shutting_down) || !bp_addr)
		return;
	if (task_is_ptraced(task)) {
		atomic_inc(&ptrace_yield_total);
		return;
	}
	tuid = task_uid(task);
	if (!is_target(tuid))
		return;

	max_slots = (unsigned int)brps_here();
	if (max_slots > RKPVB_BP_MAX)
		max_slots = RKPVB_BP_MAX;
	if (max_slots < 2)
		max_slots = 2;

	if (!is_duck_uid(tuid))
		has_alt = pulse_lookup_alt(tuid, task->tgid,
					   &alt_addr, &alt_enc, &alt_ver, &alt_dmode);

	// Leave at least one hardware slot free for lazy verify arming when >= 3 slots exist.
	base_limit = (max_slots >= 3) ? (max_slots - 1) : max_slots;
	if (has_alt) {
		if (max_slots >= 5) {
			add_bp_unique(addrs, &nwant, base_limit, bp_addr);
			add_bp_unique(addrs, &nwant, base_limit, bp_encode);
			add_bp_unique(addrs, &nwant, base_limit, alt_addr);
			add_bp_unique(addrs, &nwant, base_limit, alt_enc);
		} else {
			add_bp_unique(addrs, &nwant, base_limit, alt_addr);
			add_bp_unique(addrs, &nwant, base_limit, alt_enc);
			add_bp_unique(addrs, &nwant, base_limit, bp_addr);
		}
	} else {
		add_bp_unique(addrs, &nwant, base_limit, bp_addr);
		add_bp_unique(addrs, &nwant, base_limit,
			      is_duck_uid(tuid) ? bp_name : bp_encode);
	}

	if (!is_duck_uid(tuid)) {
		nver = verify_tgid_addrs(task->tgid, proc_born(task), ver_addrs, 2);
		for (v = 0; v < nver; v++) {
			unsigned int before = nwant;
			add_bp_unique(addrs, &nwant, max_slots, ver_addrs[v]);
			if (nwant > before)
				added_verify = true;
		}
	}
	if (!nwant)
		return;

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return;

	atomic_inc(&arm_inflight);
	mutex_lock(&armed_lock);
	if (READ_ONCE(shutting_down) || !pid_alive(task) ||
	    task_is_ptraced(task) || !is_target(task_uid(task)) || armed_locked(task)) {
		mutex_unlock(&armed_lock);
		atomic_dec(&arm_inflight);
		kfree(a);
		return;
	}
	get_task_struct(task);
	a->task = task;
	a->installing = true;
	a->cancel = false;
	a->nbps = 0;
	list_add(&a->node, &armed_list);
	hash_add(armed_hash, &a->hash_node, (unsigned long)task);
	atomic_inc(&armed_now);
	mutex_unlock(&armed_lock);

	t0 = ktime_get_ns();
	for (i = 0; i < nwant; i++) {
		hw_breakpoint_init(&attr);
		attr.bp_addr = addrs[i];
		attr.bp_len = HW_BREAKPOINT_LEN_4;
		attr.bp_type = HW_BREAKPOINT_X;
		bp = register_user_hw_breakpoint(&attr, rkpvb_bp_handler, NULL, task);
		if (IS_ERR_OR_NULL(bp)) {            // NULL: kernel built without hw breakpoints
			dlog("register bp %u (0x%lx) on tid=%d failed: %ld\n",
			     i, addrs[i], task->pid, PTR_ERR(bp));
			failed = true;
			break;
		}
		local_bps[nbps] = bp;
		local_addrs[nbps] = addrs[i];
		nbps++;
	}
	dt_us = (ktime_get_ns() - t0) >> 10;
	prev_max = (u64)atomic64_read(&arm_max_us);
	if (dt_us > prev_max)
		atomic64_cmpxchg(&arm_max_us, (s64)prev_max, (s64)dt_us);

	if (failed || !nbps) {
		atomic_inc(&arm_fail);
		while (nbps)
			unregister_hw_breakpoint(local_bps[--nbps]);
		mutex_lock(&armed_lock);
		list_del(&a->node);
		hash_del(&a->hash_node);
		atomic_dec(&armed_now);
		mutex_unlock(&armed_lock);
		put_task_struct(task);
		kfree(a);
		atomic_dec(&arm_inflight);
		return;
	}

	mutex_lock(&armed_lock);
	if (a->cancel || READ_ONCE(shutting_down)) {
		list_del(&a->node);
		hash_del(&a->hash_node);
		atomic_dec(&armed_now);
		cancelled = true;
	} else {
		for (i = 0; i < nbps; i++) {
			a->bps[i] = local_bps[i];
			a->bp_addrs[i] = local_addrs[i];
		}
		a->nbps = nbps;
		a->installing = false;
	}
	mutex_unlock(&armed_lock);

	if (cancelled) {
		while (nbps)
			unregister_hw_breakpoint(local_bps[--nbps]);
		put_task_struct(task);
		kfree(a);
		atomic_dec(&arm_inflight);
		return;
	}

	atomic_inc(&arm_total);
	if (added_verify)
		atomic_inc(&verify_armed_total);
	atomic_dec(&arm_inflight);
	if (debug >= 2)
		pr_info(RKPVB_TAG "armed tid=%d nbps=%u (%lluus)\n",
			task->pid, nbps, (unsigned long long)dt_us);
}

// Lazily append verify_addr to already-armed threads of tgid once i2d_X509 has
// edited an RKP certificate. Snapshots task refs under armed_lock, registers
// outside armed_lock, and re-validates under armed_lock to prevent UAF.
static void rkpvb_arm_verify_tgid(pid_t tgid, unsigned long verify_addr)
{
	struct task_struct **tasks = NULL;
	size_t cap = 0, n = 0, i;
	struct armed *a;
	struct perf_event_attr attr;
	struct perf_event *bp;
	unsigned int max_slots;

	if (READ_ONCE(shutting_down) || !verify_addr)
		return;
	max_slots = (unsigned int)brps_here();
	if (max_slots > RKPVB_BP_MAX)
		max_slots = RKPVB_BP_MAX;

	atomic_inc(&arm_inflight);
	mutex_lock(&armed_lock);
	list_for_each_entry(a, &armed_list, node) {
		if (!a->installing && a->nbps < max_slots &&
		    !armed_has_addr_locked(a, verify_addr) &&
		    a->task->tgid == tgid && pid_alive(a->task) &&
		    !task_is_ptraced(a->task))
			cap++;
	}
	if (cap > 0) {
		tasks = kcalloc(cap, sizeof(*tasks), GFP_KERNEL);
		if (tasks) {
			list_for_each_entry(a, &armed_list, node) {
				if (n >= cap)
					break;
				if (!a->installing && a->nbps < max_slots &&
				    !armed_has_addr_locked(a, verify_addr) &&
				    a->task->tgid == tgid && pid_alive(a->task)) {
					get_task_struct(a->task);
					tasks[n++] = a->task;
				}
			}
		}
	}
	mutex_unlock(&armed_lock);

	for (i = 0; i < n; i++) {
		struct task_struct *t = tasks[i];
		bool attached = false;

		if (!READ_ONCE(shutting_down) && pid_alive(t) && is_target(task_uid(t))) {
			hw_breakpoint_init(&attr);
			attr.bp_addr = verify_addr;
			attr.bp_len = HW_BREAKPOINT_LEN_4;
			attr.bp_type = HW_BREAKPOINT_X;
			bp = register_user_hw_breakpoint(&attr, rkpvb_bp_handler, NULL, t);
			if (!IS_ERR_OR_NULL(bp)) {
				mutex_lock(&armed_lock);
				a = armed_find_locked(t);
				if (a && !a->installing && !a->cancel &&
				    a->nbps < max_slots &&
				    !armed_has_addr_locked(a, verify_addr) &&
				    !READ_ONCE(shutting_down)) {
					a->bps[a->nbps] = bp;
					a->bp_addrs[a->nbps] = verify_addr;
					a->nbps++;
					attached = true;
				}
				mutex_unlock(&armed_lock);
				if (attached)
					atomic_inc(&verify_armed_total);
				else
					unregister_hw_breakpoint(bp);
			}
		}
		put_task_struct(t);
	}
	kfree(tasks);
	atomic_dec(&arm_inflight);
}

struct rkpvb_verify_work {
	struct callback_head cb;
	unsigned long verify_addr;
};

// Process-context callback queued from i2d_X509 to lazily attach verify_addr
// before the thread returns to user space and calls certificate.verify().
static void rkpvb_arm_verify_tw(struct callback_head *head)
{
	struct rkpvb_verify_work *vw =
		container_of(head, struct rkpvb_verify_work, cb);

	if (!(current->flags & PF_EXITING))
		rkpvb_arm_verify_tgid(current->tgid, vw->verify_addr);
	kfree(vw);
	atomic_dec(&pending_tw);
}

// Queue lazy verify_addr attachment for current's process on TWA_RESUME.
static void rkpvb_queue_arm_verify(struct task_struct *task, unsigned long verify_addr)
{
	struct rkpvb_verify_work *vw;

	if (READ_ONCE(shutting_down) || !verify_addr)
		return;
	vw = kzalloc(sizeof(*vw), GFP_ATOMIC);
	if (!vw)
		return;
	vw->verify_addr = verify_addr;
	init_task_work(&vw->cb, rkpvb_arm_verify_tw);
	atomic_inc(&pending_tw);
	if (task_work_add(task, &vw->cb, RKPVB_TWA)) {
		atomic_dec(&pending_tw);
		kfree(vw);
	}
}

// task_work body: a tracked thread self-arms just before returning to user.
static void arm_tw(struct callback_head *head)
{
	if (!(current->flags & PF_EXITING))
		arm_task(current);
	kfree(head);
	atomic_dec(&pending_tw);                // last touch; exit waits for zero
}

// task_work_add()'s last argument uses RKPVB_TWA defined above.

static void queue_arm(struct task_struct *task)
{
	struct callback_head *tw;
	if (READ_ONCE(shutting_down))
		return;
	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return;
	init_task_work(tw, arm_tw);
	atomic_inc(&pending_tw);
	if (task_work_add(task, tw, RKPVB_TWA)) {    // task is dying; nothing to do
		atomic_dec(&pending_tw);
		kfree(tw);
	}
}

// ---- kprobes (atomic context) ---------------------------------------------
// Arm a zygote child when its credentials first enter an eligible app UID.
static int kp_commit_creds(struct kprobe *p, struct pt_regs *regs)
{
	struct cred *new = (struct cred *)regs->regs[0];
	if (!new || READ_ONCE(shutting_down))
		return 0;
	if (is_target(new->uid) && !is_target(current_cred()->uid)) {
		if (!READ_ONCE(all_apps))
			set_tgid_state(current->tgid, proc_born(current),
				       is_duck_uid(new->uid) ? 'U' :
				       (READ_ONCE(on_demand) ? 'Y' : 'U'));
		queue_arm(current);
		dlog("tracking pid=%d (uid %u)\n", current->tgid, __kuid_val(new->uid));
	}
	return 0;
}

// Arm new app-owned threads before they first return to user mode.
static int kp_wake_new(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *t = (struct task_struct *)regs->regs[0];
	if (!t || READ_ONCE(shutting_down))
		return 0;
	if (t->tgid == t->pid || !is_target(task_uid(t)))
		return 0;
	if (READ_ONCE(all_apps) || tgid_state(t->tgid, proc_born(t)))
		queue_arm(t);
	return 0;
}

// task_work body: synchronously disarm current before returning to userspace
// after PTRACE_TRACEME so all BRP slots are free before the tracer writes them.
static void disarm_self_tw(struct callback_head *head)
{
	if (!(current->flags & PF_EXITING))
		disarm_task(current);
	kfree(head);
	atomic_dec(&pending_tw);
}

// Queue a synchronous TWA_RESUME disarm on task without sleeping.
static void queue_disarm_task(struct task_struct *task)
{
	struct callback_head *tw;

	if (!task || READ_ONCE(shutting_down))
		return;
	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return;
	init_task_work(tw, disarm_self_tw);
	atomic_inc(&pending_tw);
	if (task_work_add(task, tw, RKPVB_TWA)) {
		atomic_dec(&pending_tw);
		kfree(tw);
	}
}

// Yield hardware breakpoint slots when an app initiates ptrace self-tests
// (PTRACE_TRACEME, PTRACE_ATTACH, PTRACE_SEIZE, or NT_ARM_HW_BREAK write).
static int kp_sys_ptrace(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *uregs;
	long req;
	pid_t pid;
	unsigned long addr;

	if (READ_ONCE(shutting_down) || atomic_read(&armed_now) <= 0)
		return 0;
	uregs = (const struct pt_regs *)regs->regs[0];
	if (!uregs)
		return 0;
	req = (long)uregs->regs[0];
	pid = (pid_t)uregs->regs[1];
	addr = (unsigned long)uregs->regs[2];

	if (req == RKPVB_PTRACE_TRACEME) {
		queue_disarm_task(current);
	} else if (req == RKPVB_PTRACE_ATTACH || req == RKPVB_PTRACE_SEIZE ||
		   (req == RKPVB_PTRACE_SETREGSET && addr == RKPVB_NT_ARM_HW_BREAK)) {
		if (pid > 0)
			atomic_set(&ptrace_yield_pid, pid);
		if (ptrace_work_on)
			schedule_work(&ptrace_disarm_work);
	}
	return 0;
}

static struct kprobe kp_cc = { .symbol_name = "commit_creds" };
static struct kprobe kp_wn = { .symbol_name = "wake_up_new_task" };
static struct kprobe kp_pt = { .symbol_name = "__arm64_sys_ptrace" };
static bool kp_cc_on, kp_wn_on, kp_pt_on;

// ---- the same two hooks from tracepoints, for kernels without kprobes -------
#ifdef CONFIG_TRACEPOINTS
static struct tracepoint *tp_rename, *tp_fork;
static bool tp_rename_on, tp_fork_on;

static void tp_find(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "task_rename"))
		tp_rename = tp;
	else if (!strcmp(tp->name, "sched_process_fork"))
		tp_fork = tp;
}

// A zygote child (or USAP) names itself in SpecializeCommon right after it
// takes the app uid and before any app code runs: the stand-in for the
// commit_creds hook. Renames done by exec (helpers Duck runs keep its uid) and
// by threads of a process already tracked are skipped, as there.
static void tp_on_rename(void *data, struct task_struct *task, const char *comm)
{
	if (task != current || READ_ONCE(shutting_down))
		return;
	if (current->in_execve)                 // 4.9 to 6.18 all have it
		return;
	if (!is_target(current_uid()))
		return;
	if (!READ_ONCE(all_apps)) {
		if (tgid_state(current->tgid, proc_born(current)))
			return;
		set_tgid_state(current->tgid, proc_born(current),
			       is_duck_uid(current_uid()) ? 'U' :
			       (READ_ONCE(on_demand) ? 'Y' : 'U'));
	}
	queue_arm(current);
	dlog("tracking pid=%d (uid %u, rename)\n", current->tgid, __kuid_val(current_uid()));
}

// A new thread of a tracked process, before it first runs: as wake_up_new_task.
static void tp_on_fork(void *data, struct task_struct *parent, struct task_struct *child)
{
	if (READ_ONCE(shutting_down))
		return;
	if (child->tgid == child->pid || !is_target(task_uid(child)))
		return;
	if (READ_ONCE(all_apps) || tgid_state(child->tgid, proc_born(child)))
		queue_arm(child);
}

static int tp_hooks_on(void)
{
	int ret;
	for_each_kernel_tracepoint(tp_find, NULL);
	if (!tp_rename || !tp_fork)
		return -ENOENT;
	ret = tracepoint_probe_register(tp_rename, (void *)tp_on_rename, NULL);
	if (ret)
		return ret;
	tp_rename_on = true;
	ret = tracepoint_probe_register(tp_fork, (void *)tp_on_fork, NULL);
	if (ret)
		return ret;
	tp_fork_on = true;
	return 0;
}

static void tp_hooks_off(void)
{
	if (tp_rename_on)
		tracepoint_probe_unregister(tp_rename, (void *)tp_on_rename, NULL);
	if (tp_fork_on)
		tracepoint_probe_unregister(tp_fork, (void *)tp_on_fork, NULL);
	if (tp_rename_on || tp_fork_on)
		tracepoint_synchronize_unregister();     // no probe still running
	tp_rename_on = tp_fork_on = false;
}
#else
static int tp_hooks_on(void) { return -ENOSYS; }
static void tp_hooks_off(void) { }
#endif

static const char *hooks = "none";

// ---- hot-load scan: target app processes may already be running -------------
// Count and snapshot without a fixed thread cap; new threads racing the second
// pass are handled by the fork hook installed before this scan.
static void scan_running(void)
{
	struct task_struct *g, *t, **threads;
	size_t capacity = 0, n = 0, i;
	int procs = 0;
	bool overflow = false;

	rcu_read_lock();
	for_each_process(g) {
		if (!is_target(task_uid(g)))
			continue;
		for_each_thread(g, t)
			capacity++;
	}
	rcu_read_unlock();
	if (!capacity)
		return;
	if (capacity > SIZE_MAX / sizeof(*threads))
		return;
	threads = vzalloc(capacity * sizeof(*threads));
	if (!threads) {
		dlog("scan: could not allocate %zu thread references\n", capacity);
		return;
	}

	// Track every live process with a target's appid (main process, helper
	// processes, app zygote) and snapshot their threads under one rcu section,
	// taking a ref on each; arm outside rcu, since register_user_hw_breakpoint
	// sleeps. argv[0] still decides, per hit, which of them may ever be patched.
	rcu_read_lock();
	for_each_process(g) {
		if (!is_target(task_uid(g)))
			continue;
		if (!READ_ONCE(all_apps))
			set_tgid_state(g->tgid, proc_born(g), 'U');
		procs++;
		for_each_thread(g, t) {
			if (task_is_ptraced(t)) {
				atomic_inc(&ptrace_yield_total);
				continue;
			}
			if (n >= capacity) {
				overflow = true;
				break;
			}
			get_task_struct(t);
			threads[n++] = t;
		}
	}
	rcu_read_unlock();

	for (i = 0; i < n; i++) {
		arm_task(threads[i]);
		put_task_struct(threads[i]);
	}
	vfree(threads);
	if (overflow)
		dlog("scan: app threads grew during snapshot; new threads use fork hook\n");
	if (n)
		dlog("scan: examined %zu thread(s) in %d target process(es)\n", n, procs);
}

// Snapshot and arm only threads belonging to one specific appid (fast path for on-demand pulse).
static void scan_running_appid(int appid)
{
	struct task_struct *g, *t, **threads;
	size_t capacity = 0, n = 0, i;
	int procs = 0;

	if (appid < RKPVB_AID_APP_START || appid > RKPVB_AID_APP_END)
		return;

	rcu_read_lock();
	for_each_process(g) {
		if ((int)(__kuid_val(task_uid(g)) % RKPVB_AID_USER_OFFSET) != appid)
			continue;
		for_each_thread(g, t)
			capacity++;
	}
	rcu_read_unlock();
	if (!capacity || capacity > SIZE_MAX / sizeof(*threads))
		return;
	threads = vzalloc(capacity * sizeof(*threads));
	if (!threads)
		return;

	rcu_read_lock();
	for_each_process(g) {
		kuid_t uid = task_uid(g);
		if ((int)(__kuid_val(uid) % RKPVB_AID_USER_OFFSET) != appid)
			continue;
		if (!READ_ONCE(all_apps))
			set_tgid_state(g->tgid, proc_born(g),
				       is_duck_uid(uid) ? 'U' : 'Y');
		procs++;
		for_each_thread(g, t) {
			if (task_is_ptraced(t)) {
				atomic_inc(&ptrace_yield_total);
				continue;
			}
			if (n >= capacity)
				break;
			get_task_struct(t);
			threads[n++] = t;
		}
	}
	rcu_read_unlock();

	for (i = 0; i < n; i++) {
		arm_task(threads[i]);
		put_task_struct(threads[i]);
	}
	vfree(threads);
	if (n)
		dlog("pulse scan: appid=%d threads=%zu procs=%d\n", appid, n, procs);
}

// Disarm all currently armed threads belonging to one specific appid (used when
// an active pulse updates its per-process secondary Conscrypt addresses).
static void disarm_appid(int appid)
{
	LIST_HEAD(dead);
	struct armed *a, *tmp;
	int n = 0;

	mutex_lock(&armed_lock);
	list_for_each_entry_safe(a, tmp, &armed_list, node) {
		int a_appid;
		rcu_read_lock();
		a_appid = (int)(__kuid_val(task_uid(a->task)) % RKPVB_AID_USER_OFFSET);
		rcu_read_unlock();
		if (a_appid == appid) {
			if (a->installing) {
				a->cancel = true;
			} else {
				list_move(&a->node, &dead);
				hash_del(&a->hash_node);
				atomic_dec(&armed_now);
				n++;
			}
		}
	}
	mutex_unlock(&armed_lock);
	if (n) {
		list_for_each_entry(a, &dead, node) {
			verify_tgid_clear(a->task->tgid);
			rkpvb_purge_sig_tgid(a->task->tgid);
		}
		arm_free_list(&dead);
		dlog("rearm-disarmed %d thread(s) for appid=%d\n", n, appid);
	}
}

// After the apps list shrank or a pulse window expired: free breakpoints of
// threads whose app is no longer a target and clear stale per-process caches.
static void disarm_non_targets(void)
{
	LIST_HEAD(dead);
	struct armed *a, *tmp;
	int n = 0;
	mutex_lock(&armed_lock);
	list_for_each_entry_safe(a, tmp, &armed_list, node) {
		bool keep;
		rcu_read_lock();
		keep = is_target(task_uid(a->task));
		rcu_read_unlock();
		if (!keep) {
			if (a->installing) {
				a->cancel = true;
			} else {
				list_move(&a->node, &dead);
				hash_del(&a->hash_node);
				atomic_dec(&armed_now);
				n++;
			}
		}
	}
	mutex_unlock(&armed_lock);
	if (n) {
		list_for_each_entry(a, &dead, node) {
			verify_tgid_clear(a->task->tgid);
			rkpvb_purge_sig_tgid(a->task->tgid);
		}
		arm_free_list(&dead);
		dlog("disarmed %d thread(s)\n", n);
	}
}

// ---- the apps parameter: root-only, swappable while loaded -----------------
// cfg_lock orders a write against init (sysfs exists before init runs) and
// exit (it outlives exit until the module is freed).
static DEFINE_MUTEX(cfg_lock);
static bool live;                        // init done: writes arm and disarm

// Replace (or with leading '+', append to) the selected-app list without narrowing all-app coverage.
static int apps_set(const char *val, const struct kernel_param *kp)
{
	struct vb_app *tab;
	unsigned long flags;
	bool append = false;
	const char *p = val;
	int n, i, j;

	while (*p == ' ' || *p == '\t' || *p == '\n')
		p++;
	if (*p == '+') {
		append = true;
		p++;
	}
	tab = kcalloc(RKPVB_MAX_APPS, sizeof(*tab), GFP_KERNEL);
	if (!tab)
		return -ENOMEM;
	n = rkpvb_parse_apps(p, tab, RKPVB_MAX_APPS);
	if (n < 0) {
		kfree(tab);
		dlog("apps: invalid format\n");
		return -EINVAL;
	}
	mutex_lock(&cfg_lock);
	spin_lock_irqsave(&targets_lock, flags);
	if (append) {
		for (i = 0; i < n && apps_n < RKPVB_MAX_APPS; i++) {
			bool dup = false;
			for (j = 0; j < apps_n; j++) {
				if (apps_tab[j].appid == tab[i].appid) {
					dup = true;
					break;
				}
			}
			if (!dup)
				apps_tab[apps_n++] = tab[i];
		}
		n = apps_n;
	} else {
		memcpy(apps_tab, tab, sizeof(apps_tab));
		apps_n = n;
	}
	spin_unlock_irqrestore(&targets_lock, flags);
	if (live && !READ_ONCE(shutting_down)) {
		if (!READ_ONCE(all_apps)) {
			disarm_non_targets();
			scan_running();
			dlog("apps: %d\n", n);
		}
	}
	mutex_unlock(&cfg_lock);
	kfree(tab);
	return 0;
}

static int apps_get(char *buf, const struct kernel_param *kp)
{
	unsigned long flags;
	int i, len = 0;
	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < apps_n && len < PAGE_SIZE - RKPVB_PKG_MAX - 16; i++)
		len += scnprintf(buf + len, PAGE_SIZE - len, "%s%d:%s", i ? "," : "",
				 apps_tab[i].appid, apps_tab[i].pkg);
	spin_unlock_irqrestore(&targets_lock, flags);
	len += scnprintf(buf + len, PAGE_SIZE - len, "\n");
	return len;
}

static const struct kernel_param_ops apps_ops = {
	.set = apps_set,
	.get = apps_get,
};
module_param_cb(apps, &apps_ops, NULL, 0600);
MODULE_PARM_DESC(apps, "static app list uid:package,... (root only)");

// Activate or extend a short on-demand window for one app UID.
// Accepted formats:
//   "<uid>" or "<uid>:<ttl_sec>"
//   "<uid>:<ttl_sec>:<tgid>:<alt_addr_hex>:<alt_enc_hex>:<alt_ver_hex>:<alt_der_mode>"
//   "0" or "clear" to drop all active pulses.
static int pulse_set(const char *val, const struct kernel_param *kp)
{
	unsigned long raw_uid = 0, ttl = RKPVB_PULSE_DEFAULT_SEC;
	unsigned long alt_tgid_ul = 0, alt_addr = 0, alt_enc = 0, alt_ver = 0, alt_dmode_ul = 0;
	unsigned long flags, exp;
	const char *p = val;
	char buf[160];
	char *toks[7];
	size_t nlen;
	int ntok = 0, appid, i, slot = -1, earliest = 0;
	pid_t alt_tgid = 0;
	int alt_dmode = 0;
	bool alt_changed = false;

	while (*p == ' ' || *p == '\t' || *p == '\n')
		p++;
	nlen = strcspn(p, " \t\r\n");
	if (!nlen || nlen >= sizeof(buf))
		return -EINVAL;
	memcpy(buf, p, nlen);
	buf[nlen] = '\0';

	if (!strcmp(buf, "0") || !strcmp(buf, "clear")) {
		mutex_lock(&cfg_lock);
		spin_lock_irqsave(&targets_lock, flags);
		pulse_n = 0;
		spin_unlock_irqrestore(&targets_lock, flags);
		if (live && !READ_ONCE(shutting_down))
			disarm_non_targets();
		mutex_unlock(&cfg_lock);
		return 0;
	}

	{
		char *s = buf;
		while (ntok < 7) {
			char *c = strchr(s, ':');
			toks[ntok++] = s;
			if (!c)
				break;
			*c = '\0';
			s = c + 1;
		}
		if (strchr(toks[ntok - 1], ':'))
			return -EINVAL;
	}

	if (kstrtoul(toks[0], 10, &raw_uid))
		return -EINVAL;
	if (ntok >= 2 && kstrtoul(toks[1], 10, &ttl))
		return -EINVAL;
	if (ntok != 1 && ntok != 2 && ntok != 7)
		return -EINVAL;

	if (ntok == 7) {
		if (kstrtoul(toks[2], 10, &alt_tgid_ul) ||
		    kstrtoul(toks[3], 16, &alt_addr) ||
		    kstrtoul(toks[4], 16, &alt_enc) ||
		    kstrtoul(toks[5], 16, &alt_ver) ||
		    kstrtoul(toks[6], 10, &alt_dmode_ul))
			return -EINVAL;
		if (alt_tgid_ul > 0 && alt_tgid_ul <= (unsigned long)INT_MAX &&
		    alt_addr && user_range_ok(alt_addr, 4)) {
			alt_tgid = (pid_t)alt_tgid_ul;
			if (alt_enc && (!user_range_ok(alt_enc, 4) ||
					alt_dmode_ul < 1 || alt_dmode_ul > 3)) {
				alt_enc = 0;
				alt_ver = 0;
				alt_dmode_ul = 0;
			}
			if (alt_ver && !user_range_ok(alt_ver, 4))
				alt_ver = 0;
			alt_dmode = (int)alt_dmode_ul;
		} else {
			alt_addr = 0;
			alt_enc = 0;
			alt_ver = 0;
		}
	}

	appid = (int)(raw_uid % RKPVB_AID_USER_OFFSET);
	if (appid < RKPVB_AID_APP_START || appid > RKPVB_AID_APP_END)
		return -EINVAL;
	if (ttl < RKPVB_PULSE_MIN_SEC)
		ttl = RKPVB_PULSE_MIN_SEC;
	if (ttl > RKPVB_PULSE_MAX_SEC)
		ttl = RKPVB_PULSE_MAX_SEC;

	exp = jiffies + ttl * HZ;
	mutex_lock(&cfg_lock);
	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < pulse_n; i++) {
		if (pulse_tab[i].appid == appid) {
			slot = i;
			break;
		}
		if (time_before(pulse_tab[i].expires, pulse_tab[earliest].expires))
			earliest = i;
	}
	if (slot >= 0) {
		if (time_after(exp, pulse_tab[slot].expires))
			pulse_tab[slot].expires = exp;
		if (alt_tgid &&
		    (pulse_tab[slot].alt_tgid != alt_tgid ||
		     pulse_tab[slot].alt_bp_addr != alt_addr ||
		     pulse_tab[slot].alt_bp_encode != alt_enc ||
		     pulse_tab[slot].alt_bp_verify != alt_ver ||
		     pulse_tab[slot].alt_der_mode != alt_dmode)) {
			pulse_tab[slot].alt_tgid = alt_tgid;
			pulse_tab[slot].alt_bp_addr = alt_addr;
			pulse_tab[slot].alt_bp_encode = alt_enc;
			pulse_tab[slot].alt_bp_verify = alt_ver;
			pulse_tab[slot].alt_der_mode = alt_dmode;
			alt_changed = true;
		}
	} else {
		int dst = (pulse_n < RKPVB_MAX_PULSE) ? pulse_n++ : earliest;
		pulse_tab[dst].appid = appid;
		pulse_tab[dst].expires = exp;
		pulse_tab[dst].alt_tgid = alt_tgid;
		pulse_tab[dst].alt_bp_addr = alt_addr;
		pulse_tab[dst].alt_bp_encode = alt_enc;
		pulse_tab[dst].alt_bp_verify = alt_ver;
		pulse_tab[dst].alt_der_mode = alt_dmode;
		alt_changed = (alt_tgid != 0);
	}
	spin_unlock_irqrestore(&targets_lock, flags);
	atomic_inc(&pulse_total);

	if (live && !READ_ONCE(shutting_down)) {
		if (alt_changed)
			disarm_appid(appid);
		scan_running_appid(appid);
		if (reap_work_on)
			mod_delayed_work(system_wq, &reap_work, 2 * HZ);
	}
	mutex_unlock(&cfg_lock);
	if (alt_tgid)
		dlog("pulse alt: appid=%d tgid=%d addr=0x%lx enc=0x%lx ver=0x%lx mode=%d\n",
		     appid, alt_tgid, alt_addr, alt_enc, alt_ver, alt_dmode);
	return 0;
}

static int pulse_get(char *buf, const struct kernel_param *kp)
{
	unsigned long flags, now = jiffies;
	int i, len = 0;

	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < pulse_n && len < PAGE_SIZE - 32; i++) {
		long rem = time_after(pulse_tab[i].expires, now) ?
			   (long)((pulse_tab[i].expires - now) / HZ) : 0;
		len += scnprintf(buf + len, PAGE_SIZE - len, "%s%d:%lds",
				 i ? "," : "", pulse_tab[i].appid, rem);
	}
	spin_unlock_irqrestore(&targets_lock, flags);
	len += scnprintf(buf + len, PAGE_SIZE - len, "\n");
	return len;
}

static const struct kernel_param_ops pulse_ops = {
	.set = pulse_set,
	.get = pulse_get,
};
module_param_cb(pulse, &pulse_ops, NULL, 0600);
MODULE_PARM_DESC(pulse, "timed on-demand target pulse uid[:ttl_sec] (root only)");

// ---------------------------------------------------------------------------
static void rkpvb_teardown(void)
{
	LIST_HEAD(dead);
	struct armed *a, *tmp;
	int i;

	WRITE_ONCE(shutting_down, true);
	if (kp_cc_on)
		unregister_kprobe(&kp_cc);           // waits for running pre-handlers
	if (kp_wn_on)
		unregister_kprobe(&kp_wn);
	if (kp_pt_on)
		unregister_kprobe(&kp_pt);
	kp_cc_on = kp_wn_on = kp_pt_on = false;
	tp_hooks_off();

	if (ptrace_work_on) {
		cancel_work_sync(&ptrace_disarm_work);
		ptrace_work_on = false;
	}
	if (reap_work_on) {
		cancel_delayed_work_sync(&reap_work);
		reap_work_on = false;
	}

	// A queued self-arm runs module code when its thread next returns to user
	// space - normally within microseconds of being queued. Wait for all of
	// them and any lock-free arm_task() registrations before freeing.
	for (i = 0; (atomic_read(&pending_tw) > 0 || atomic_read(&arm_inflight) > 0) && i < 500; i++)
		msleep(10);
	if (atomic_read(&pending_tw) > 0 || atomic_read(&arm_inflight) > 0)
		dlog("%d arm request(s) / %d inflight still active at unload\n",
		     atomic_read(&pending_tw), atomic_read(&arm_inflight));
	synchronize_rcu();
	msleep(20);                              // let the last arm_tw return

	mutex_lock(&armed_lock);
	list_for_each_entry_safe(a, tmp, &armed_list, node) {
		if (!a->installing) {
			list_move(&a->node, &dead);
			hash_del(&a->hash_node);
			atomic_dec(&armed_now);
		}
	}
	mutex_unlock(&armed_lock);
	arm_free_list(&dead);
}

// A custom build is only as right as the source and config it came from. Read
// a few task_struct fields of the loader's own task two ways; on a struct
// layout that does not match the running kernel they disagree, and loading
// stops before anything is hooked.
static bool layout_ok(void)
{
	struct task_struct *t = current;
	return t->mm && t->mm == t->active_mm &&
	       t->group_leader && t->group_leader->tgid == t->tgid &&
	       t->pid == pid_nr(task_pid(t)) && t->tgid == pid_nr(task_tgid(t));
}

// kprobes first (what every GKI build has used); tracepoints when this kernel
// has no kprobes or refuses these two.
static int hooks_on(void)
{
	int ret;
	kp_cc.pre_handler = kp_commit_creds;
	kp_wn.pre_handler = kp_wake_new;
	ret = register_kprobe(&kp_cc);
	if (!ret) {
		kp_cc_on = true;
		ret = register_kprobe(&kp_wn);
		if (!ret) {
			kp_wn_on = true;
			kp_pt.pre_handler = kp_sys_ptrace;
			if (!register_kprobe(&kp_pt))
				kp_pt_on = true;
			else
				dlog("optional ptrace yield kprobe unavailable\n");
			hooks = "kprobes";
			return 0;
		}
		unregister_kprobe(&kp_cc);
		kp_cc_on = false;
	}
	dlog("kprobes unavailable (%d); trying tracepoints\n", ret);
	ret = tp_hooks_on();
	if (!ret) {
		hooks = "tracepoints";
		return 0;
	}
	tp_hooks_off();
	return ret;
}

// Validate layout/address/scope, install hooks, then cover already-running apps.
static int __init rkpvb_init(void)
{
	int ret;

	if (!layout_ok())
		return -ENOEXEC;
	if (!bp_addr)
		return -EINVAL;
	if (!all_apps && !READ_ONCE(on_demand) && duck_uid < 0 && !apps_n)
		return -EINVAL;
	mutex_lock(&cfg_lock);

	INIT_WORK(&ptrace_disarm_work, ptrace_disarm_work_fn);
	ptrace_work_on = true;

	ret = hooks_on();
	if (ret) {
		mutex_unlock(&cfg_lock);
		rkpvb_teardown();
		return ret;
	}

	if (!READ_ONCE(on_demand))
		scan_running();
	INIT_DELAYED_WORK(&reap_work, reap_work_fn);
	reap_work_on = true;
	schedule_delayed_work(&reap_work, READ_ONCE(on_demand) ? (5 * HZ) : (10 * HZ));
	live = true;
	mutex_unlock(&cfg_lock);

	dlog("loaded; bp_addr=0x%lx bp_encode=0x%lx bp_verify=0x%lx bp_name=0x%lx der_mode=%d name_mode=%d on_demand=%d all_apps=%d duck_uid=%d apps=%d hooks=%s\n",
	     bp_addr, bp_encode, bp_verify, bp_name, der_mode, name_mode, on_demand, all_apps, duck_uid, apps_n, hooks);
	return 0;
}

static void __exit rkpvb_exit(void)
{
	mutex_lock(&cfg_lock);                   // no apps/pulse write runs past this
	WRITE_ONCE(shutting_down, true);
	mutex_unlock(&cfg_lock);
	rkpvb_teardown();
	dlog("unloaded\n");
}

module_init(rkpvb_init);
module_exit(rkpvb_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Android");
MODULE_DESCRIPTION("Kernel certificate display helper");
