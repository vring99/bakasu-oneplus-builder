// rkpvb_jstr - find the java.lang.String objects that android.os.Build's MANUFACTURER fields hold in zygote64,
// see what a running app holds there, and (for the feasibility test) rewrite them in one app.
//
// Why: android.os.Build is initialised once, in zygote, while it preloads classes. Every app is forked from zygote64
// and inherits that heap copy-on-write, at the same addresses. So the String behind Build.MANUFACTURER (and
// Build.MANUFACTURER_FOR_ATTESTATION) can be found once in zygote64, and its characters rewritten in one app's own copy
// of the page: that app alone then reads another manufacturer through Build, with no code, hook or library put into
// it. The kernel object is meant to do this rewrite at app start; this helper finds the objects and lets it be tried
// by hand first.
//
// Usage (root):
//   rkpvb_jstr find  <pid> <manufacturer> <model> [<other Build values>...]
//   rkpvb_jstr check <pid> <klass> <slot>:<obj> [...]
//   rkpvb_jstr patch <pid> <klass> <old> <new> <slot>:<obj> [...]
//
// find reads the ART heap and boot image mappings of <pid> (zygote64): String objects holding the values, the String
// class (the one most of them share), then every 32-bit static slot that points at a String holding <manufacturer>.
// Build's static reference fields sit side by side in name order: ... BRAND, BRAND_FOR_ATTESTATION, ..., DEVICE, ...,
// ID, MANUFACTURER, MANUFACTURER_FOR_ATTESTATION, [fields an OEM adds: two on HyperOS 3], MODEL, ... So the manufacturer
// slots that come last before a MODEL slot (within 8 slots, the run of them nearest to it) are the two fields; BRAND
// often holds the same text (Xiaomi, samsung) but lies further back, past DEVICE and the rest. Each one with at least
// two more Build values around it is reported as JSTR_FIELD=<slot>:<obj>:<neighbours>; other references to a
// manufacturer String as JSTR_OTHER.
// check reads each slot in <pid> and says what it points at: the same String (and its value now) or another one (a
// Zygisk module set the field: JSTR_SEEN=<slot>|replaced|<value>).
// patch rewrites each String that its slot still points at and that still holds <old>, in place, through
// /proc/<pid>/mem: the characters, the length and the cached hash. <new> must keep the object's size step.
//
// Only pages that are in memory or swapped are read (/proc/<pid>/pagemap): reading an untouched page of zygote's
// large, mostly empty heap reservations would map the zero page there, and every app forked later would copy those
// page tables.
//
// ART layout used (64-bit, Android 8 on): heap references are 32-bit addresses below 4 GiB; a String is
// { u32 klass; u32 monitor; i32 count; u32 hash; u8 chars[] } with count = length << 1 for a compressed (8-bit)
// string, and objects are 8-byte aligned. A new value must keep 16 + length rounded up to 8 unchanged.

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#define MAX_REGIONS 512
#define MAX_VALUES 12
#define MAX_CANDS 96            // Strings per value
#define CHUNK (1u << 20)
#define LEAD 256                // bytes carried over between chunks (> the neighbour window)
#define WIN 24                  // neighbour slots looked at on each side
#define MAX_SCAN (768ull << 20)

struct region { uint64_t start, end; char name[160]; };
static struct region regions[MAX_REGIONS];
static int nregions;

struct cand { uint32_t obj, klass; int value; };
static struct cand cands[MAX_CANDS * MAX_VALUES];
static int ncands, nper[MAX_VALUES];

static int memfd = -1, pmfd = -1;
static size_t pagesz = 4096;

static int open_proc(int pid, int write)
{
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/mem", pid);
	memfd = open(path, (write ? O_RDWR : O_RDONLY) | O_CLOEXEC);
	if (memfd < 0) { fprintf(stderr, "rkpvb_jstr: %s: %s\n", path, strerror(errno)); return -1; }
	snprintf(path, sizeof(path), "/proc/%d/pagemap", pid);
	pmfd = open(path, O_RDONLY | O_CLOEXEC);   // without it every page is read (tests on a host may lack it)
	return 0;
}

static int rd(uint64_t addr, void *buf, size_t n) { return pread(memfd, buf, n, (off_t)addr) == (ssize_t)n ? 0 : -1; }
static uint32_t u32at(const unsigned char *p) { uint32_t v; memcpy(&v, p, 4); return v; }

// The mappings ART keeps objects in: its spaces and the boot image (".art"), where class objects hold the static
// fields of boot classes such as android.os.Build. Below 4 GiB only: heap references are 32-bit.
static int interesting(const char *name)
{
	if (getenv("JSTR_TEST_ALL_ANON"))    // host tests: any unnamed private mapping
		return name[0] == '\0';
	int anon = !strncmp(name, "[anon:dalvik-", 13);
	if (strstr(name, ".art") && (anon || name[0] == '/')) return 1;
	if (!anon || !strstr(name, "space")) return 0;
	return !strstr(name, "bitmap") && !strstr(name, "from-space") && !strstr(name, "mark") &&
	       !strstr(name, "live words") && !strstr(name, "chunk-info") && !strstr(name, "page-status") && !strstr(name, "info map");
}

static int load_maps(int pid)
{
	char path[64], line[512];
	snprintf(path, sizeof(path), "/proc/%d/maps", pid);
	FILE *f = fopen(path, "re");
	if (!f) { fprintf(stderr, "rkpvb_jstr: %s: %s\n", path, strerror(errno)); return -1; }
	while (fgets(line, sizeof(line), f) && nregions < MAX_REGIONS) {
		unsigned long long s, e;
		char perms[8], name[256] = "";
		if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %255[^\n]", &s, &e, perms, name) < 3) continue;
		if (perms[0] != 'r' || e > (1ull << 32)) continue;
		char *n = name; while (*n == ' ') n++;
		if (!interesting(n)) continue;
		regions[nregions].start = s; regions[nregions].end = e;
		snprintf(regions[nregions].name, sizeof(regions[nregions].name), "%s", n);
		nregions++;
	}
	fclose(f);
	return 0;
}

// Is this page there to read without faulting a new one in: in memory, or swapped out? No pagemap: assume so.
static int page_there(uint64_t addr)
{
	uint64_t e;
	if (pmfd < 0) return 1;
	if (pread(pmfd, &e, 8, (off_t)(addr / pagesz * 8)) != 8) return 1;
	return ((e >> 63) & 1) || ((e >> 62) & 1);
}

// Every present byte of the regions in chunks; cb gets a chunk with up to LEAD bytes of the one before in front, so a
// match across the boundary is whole. A run of absent pages ends the lead-in (nothing spans a hole).
typedef void (*chunk_cb)(uint64_t base, const unsigned char *buf, size_t len, void *ctx);
static uint64_t scanned;
static void walk(chunk_cb cb, void *ctx)
{
	unsigned char *buf = malloc(CHUNK + LEAD);
	if (!buf) return;
	scanned = 0;
	for (int i = 0; i < nregions && scanned < MAX_SCAN; i++) {
		size_t have = 0;
		uint64_t a = regions[i].start;
		while (a < regions[i].end && scanned < MAX_SCAN) {
			if (!page_there(a)) { a += pagesz; have = 0; continue; }
			uint64_t b = a;                         // a run of present pages, at most CHUNK long
			while (b < regions[i].end && b - a < CHUNK && page_there(b)) b += pagesz;
			size_t n = (size_t)(b - a);
			if (rd(a, buf + have, n)) { have = 0; a = b; continue; }
			cb(a - have, buf, have + n, ctx);
			scanned += n;
			size_t keep = have + n < LEAD ? have + n : LEAD;
			memmove(buf, buf + have + n - keep, keep);
			have = (b < regions[i].end && page_there(b)) ? keep : 0;
			a = b;
		}
	}
	free(buf);
}

// ---- find: the String objects that hold one of the values ----
static const char *values[MAX_VALUES];
static size_t vlens[MAX_VALUES];
static int nvalues;

static void find_strings(uint64_t base, const unsigned char *buf, size_t len, void *ctx)
{
	(void)ctx;
	for (int v = 0; v < nvalues; v++) {
		size_t l = vlens[v];
		const unsigned char *p = buf + 16, *end = buf + len;
		while (p + l <= end && (p = memmem(p, (size_t)(end - p), values[v], l))) {
			uint64_t obj = base + (uint64_t)(p - buf) - 16;
			if ((obj & 7) == 0 && obj < (1ull << 32) && (int32_t)u32at(p - 8) == (int32_t)(l << 1) && nper[v] < MAX_CANDS) {
				int dup = 0;
				for (int k = 0; k < ncands && !dup; k++) dup = cands[k].obj == (uint32_t)obj;
				if (!dup) { cands[ncands].obj = (uint32_t)obj; cands[ncands].klass = u32at(p - 16); cands[ncands].value = v; ncands++; nper[v]++; }
			}
			p++;
		}
	}
}

static uint32_t klass;
static int value_of(uint32_t w)
{
	if ((w & 7) || w < 0x1000) return -1;
	for (int k = 0; k < ncands; k++) if (cands[k].obj == w && cands[k].klass == klass) return cands[k].value;
	return -1;
}

// ---- find: the slots that point at a manufacturer String, with their neighbours ----
#define MAX_REFS 32
#define GAP 8                   // slots looked back from MODEL for the manufacturer fields
struct ref { uint64_t slot; uint32_t obj; int score, field; };
static struct ref refs[MAX_REFS];
static int nrefs;
// a reference to a manufacturer String at buf + off: kept once, with the number of other Build values around it
static struct ref *note_ref(uint64_t base, const unsigned char *buf, size_t len, size_t off)
{
	uint64_t slot = base + off;
	for (int k = 0; k < nrefs; k++) if (refs[k].slot == slot) return &refs[k];
	if (nrefs >= MAX_REFS) return NULL;
	int seen[MAX_VALUES] = { 0 }, score = 0;
	for (int d = -WIN; d <= WIN; d++) {
		long o = (long)off + d * 4;
		if (!d || o < 0 || (size_t)o + 4 > len) continue;
		int v = value_of(u32at(buf + o));
		if (v > 0 && !seen[v]) { seen[v] = 1; score++; }
	}
	struct ref *r = &refs[nrefs++];
	r->slot = slot; r->obj = u32at(buf + off); r->score = score; r->field = 0;
	return r;
}
static void find_slots(uint64_t base, const unsigned char *buf, size_t len, void *ctx)
{
	(void)ctx;
	for (size_t off = (4 - (base & 3)) & 3; off + 4 <= len; off += 4) {
		int v0 = value_of(u32at(buf + off));
		if (v0 == 0) note_ref(base, buf, len, off);
		if (v0 != 1) continue;
		// a MODEL reference: the run of manufacturer references nearest before it are Build.MANUFACTURER and
		// Build.MANUFACTURER_FOR_ATTESTATION
		int got = 0;
		for (int d = 1; d <= GAP && off >= (size_t)d * 4; d++) {
			size_t o = off - (size_t)d * 4;
			if (value_of(u32at(buf + o)) == 0) {
				struct ref *r = note_ref(base, buf, len, o);
				if (r) r->field = 1;
				got = 1;
			} else if (got) break;
		}
	}
}

static int cmd_find(int pid, int argc, char **argv)
{
	for (int i = 0; i < argc && nvalues < MAX_VALUES; i++) {
		if (!argv[i][0] || strlen(argv[i]) > 64) continue;
		values[nvalues] = argv[i]; vlens[nvalues] = strlen(argv[i]); nvalues++;
	}
	if (nvalues < 2) { puts("JSTR_FIND=bad-args"); return 1; }
	if (load_maps(pid) || open_proc(pid, 0)) { puts("JSTR_FIND=no-access"); return 1; }
	printf("JSTR_REGIONS=%d\nJSTR_PAGEMAP=%s\n", nregions, pmfd >= 0 ? "yes" : "no");
	walk(find_strings, NULL);
	printf("JSTR_SCANNED_MB=%llu\n", (unsigned long long)(scanned >> 20));
	// java.lang.String: the class most found Strings share, counted over different values first
	int best = 0;
	for (int i = 0; i < ncands; i++) {
		int n = 0, vs = 0, seenv[MAX_VALUES] = { 0 };
		for (int k = 0; k < ncands; k++)
			if (cands[k].klass == cands[i].klass) { n++; if (!seenv[cands[k].value]) { seenv[cands[k].value] = 1; vs++; } }
		if (vs * 1000 + n > best) { best = vs * 1000 + n; klass = cands[i].klass; }
	}
	int nman = 0;
	for (int k = 0; k < ncands; k++) nman += cands[k].value == 0 && cands[k].klass == klass;
	printf("JSTR_KLASS=0x%x\nJSTR_CANDIDATES=%d\n", klass, nman);
	if (!nman) { puts("JSTR_FIND=not-found"); return 1; }
	walk(find_slots, NULL);
	int fields = 0, others = 0;
	for (int k = 0; k < nrefs; k++) {
		int field = refs[k].field && refs[k].score >= 2;
		if (field) fields++; else if (others++ >= 8) continue;
		printf("%s=0x%llx:0x%x:%d\n", field ? "JSTR_FIELD" : "JSTR_OTHER", (unsigned long long)refs[k].slot, refs[k].obj, refs[k].score);
	}
	printf("JSTR_LEN=%zu\nJSTR_CAP=%zu\n", vlens[0], ((16 + vlens[0] + 7) & ~(size_t)7) - 16);
	puts(fields ? "JSTR_FIND=ok" : "JSTR_FIND=no-field");
	return fields ? 0 : 1;
}

// ---- check / patch ----
// the String at obj: its value (printable, at most 64 characters) when it is a compressed String of klass
static int string_at(uint32_t obj, char *out, size_t outsz, uint32_t *count)
{
	unsigned char h[16], c[128];
	if ((obj & 7) || obj < 0x1000 || rd(obj, h, 16) || u32at(h) != klass) return -1;
	int32_t cnt = (int32_t)u32at(h + 8);
	if (cnt < 0 || (cnt & 1)) return -2;              // not compressed (UTF-16): never touched
	size_t l = (size_t)cnt >> 1;
	if (l >= sizeof(c) || l >= outsz || rd(obj + 16, c, l)) return -3;
	for (size_t i = 0; i < l; i++) out[i] = (c[i] >= 0x20 && c[i] < 0x7f) ? (char)c[i] : '?';
	out[l] = 0;
	if (count) *count = (uint32_t)cnt;
	return 0;
}

static int parse_pair(const char *s, uint64_t *slot, uint32_t *obj)
{
	char *e;
	*slot = strtoull(s, &e, 0);
	if (*e != ':') return -1;
	*obj = (uint32_t)strtoul(e + 1, &e, 0);
	return *e ? -1 : 0;
}

static int cmd_check(int pid, int argc, char **argv)
{
	if (open_proc(pid, 0)) { puts("JSTR_CHECK=no-access"); return 1; }
	for (int i = 0; i < argc; i++) {
		uint64_t slot; uint32_t obj, cur; char v[128];
		if (parse_pair(argv[i], &slot, &obj) || rd(slot, &cur, 4)) { printf("JSTR_SEEN=%s|unreadable|\n", argv[i]); continue; }
		int r = string_at(cur, v, sizeof(v), NULL);
		printf("JSTR_SEEN=0x%llx|%s|%s\n", (unsigned long long)slot, cur == obj ? "same" : r ? "other" : "replaced", r ? "" : v);
	}
	puts("JSTR_CHECK=ok");
	return 0;
}

static int cmd_patch(int pid, const char *old, const char *nw, int argc, char **argv)
{
	size_t lo = strlen(old), ln = strlen(nw);
	for (size_t i = 0; i < ln; i++)
		if ((unsigned char)nw[i] < 0x20 || (unsigned char)nw[i] > 0x7e) { puts("JSTR_PATCH=not-ascii"); return 1; }
	if (!lo || !ln || lo > 64 || (16 + lo + 7) / 8 != (16 + ln + 7) / 8) { puts("JSTR_PATCH=does-not-fit"); return 1; }
	if (open_proc(pid, 1)) { puts("JSTR_PATCH=no-access"); return 1; }
	int done = 0;
	for (int i = 0; i < argc; i++) {
		uint64_t slot; uint32_t obj, cur, cnt; char v[128];
		if (parse_pair(argv[i], &slot, &obj) || rd(slot, &cur, 4)) { printf("JSTR_DONE=%s|unreadable\n", argv[i]); continue; }
		if (cur != obj) { printf("JSTR_DONE=0x%llx|replaced\n", (unsigned long long)slot); continue; }
		if (string_at(obj, v, sizeof(v), &cnt) || strcmp(v, old)) { printf("JSTR_DONE=0x%llx|mismatch\n", (unsigned long long)slot); continue; }
		size_t cap = ((16 + lo + 7) & ~(size_t)7) - 16;
		unsigned char chars[80] = { 0 };
		memcpy(chars, nw, ln);
		uint32_t hdr[2] = { (uint32_t)(ln << 1), 0 };     // count, hash (worked out again on first use)
		if (pwrite(memfd, chars, cap, (off_t)obj + 16) != (ssize_t)cap || pwrite(memfd, hdr, 8, (off_t)obj + 8) != 8) {
			printf("JSTR_DONE=0x%llx|write-failed\n", (unsigned long long)slot);
			continue;
		}
		int ok = !string_at(obj, v, sizeof(v), NULL) && !strcmp(v, nw);
		printf("JSTR_DONE=0x%llx|%s\n", (unsigned long long)slot, ok ? "ok" : "readback");
		done += ok;
	}
	puts(done ? "JSTR_PATCH=ok" : "JSTR_PATCH=none");
	return done ? 0 : 1;
}

int main(int argc, char **argv)
{
	long ps = sysconf(_SC_PAGESIZE);
	if (ps > 0) pagesz = (size_t)ps;
	if (argc < 3) goto usage;
	int pid = atoi(argv[2]);
	if (pid <= 0) goto usage;
	if (!strcmp(argv[1], "find") && argc >= 5) return cmd_find(pid, argc - 3, argv + 3);
	if (!strcmp(argv[1], "check") && argc >= 5) { klass = (uint32_t)strtoul(argv[3], NULL, 0); return cmd_check(pid, argc - 4, argv + 4); }
	if (!strcmp(argv[1], "patch") && argc >= 7) { klass = (uint32_t)strtoul(argv[3], NULL, 0); return cmd_patch(pid, argv[4], argv[5], argc - 6, argv + 6); }
usage:
	fprintf(stderr, "usage: rkpvb_jstr find <pid> <manufacturer> <model> [values...] | check <pid> <klass> <slot>:<obj>... |"
		" patch <pid> <klass> <old> <new> <slot>:<obj>...\n");
	return 2;
}
