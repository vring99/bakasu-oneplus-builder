/* SPDX-License-Identifier: GPL-2.0 */
// rkpvb_mfr.h - the manufacturer an app reads through android.os.Build, set by the kernel object as the app starts.
//
// zygote64 sets Build.MANUFACTURER and Build.MANUFACTURER_FOR_ATTESTATION once, while it preloads android.os.Build,
// and every app inherits those String objects at the same addresses. The loader finds them in zygote64
// (lkm/helper/jni/rkpvb_jstr.c) and hands the object the "mfr" parameter:
//
//     zp=<zygote64 pid>;k=<String class>;o=<addr>:<value it holds>[,...];a=<value A>;b=<value B>;m=<appid>[-<appid>]:<0|1|2>,...
//
// When a zygote64 child takes an app uid (commit_creds), the object looks the app up in m (by appid, so for every
// user; a range covers the apps installed side by side): 0 = leave Build alone, 1 = value A, 2 = value B. An app not
// in m (installed after the loader looked) is left to the Zygisk part. Before the app runs any code, in its own
// process, it
// rewrites each object that still is that String holding exactly the value given for it: the characters, the length
// and the cached hash. Only that app's copy of the page changes (copy-on-write); zygote and every other app keep
// theirs, and the object stays where Build expects it.
//
// A value must keep the object's size (16 bytes of header and its length rounded up to 8), so a value of 1 to 8
// characters can replace one of 1 to 8, 9 to 16 one of 9 to 16, and so on; the loader leaves an app to Zygisk where it
// does not fit. Pure C with no kernel API, so tests/rkpvb_mfr.test.sh runs the very same parser on the build host. A
// value is taken whole or not at all.

#ifndef RKPVB_MFR_H
#define RKPVB_MFR_H

#define RKPVB_MFR_OBJS 4
#define RKPVB_MFR_VAL 64                // longest value
#define RKPVB_MFR_MAP 512
#define RKPVB_MFR_APP_START 10000
#define RKPVB_MFR_APP_END 19999

struct mfr_obj {
	unsigned int addr;
	int len;
	char old[RKPVB_MFR_VAL + 1];
};

struct mfr_map {
	unsigned short lo, hi;          // appids - RKPVB_MFR_APP_START, both ends in
	unsigned char idx;              // 0 none, 1 value A, 2 value B
};

struct mfr_cfg {
	int zpid;
	unsigned int klass;
	int nobjs;
	struct mfr_obj objs[RKPVB_MFR_OBJS];
	char val[2][RKPVB_MFR_VAL + 1];
	int val_len[2];
	int nmap;
	struct mfr_map map[RKPVB_MFR_MAP];
};

// the size step an object of n characters takes: 16 bytes of header, n bytes, rounded up to 8
static inline int rkpvb_mfr_step(int n) { return (16 + n + 7) / 8; }

static inline int rkpvb_mfr_valch(char c)
{
	return c >= 0x20 && c <= 0x7e && c != ';' && c != ',' && c != ':' && c != '=';
}

static inline int rkpvb_mfr_key(const char **p, const char *key)
{
	int n = 0;
	while (key[n]) {
		if ((*p)[n] != key[n])
			return 0;
		n++;
	}
	*p += n;
	return 1;
}

static inline int rkpvb_mfr_num(const char **p, unsigned long *out, int hex, int maxdigits)
{
	unsigned long v = 0;
	int d = 0;
	if (hex && (*p)[0] == '0' && ((*p)[1] == 'x' || (*p)[1] == 'X'))
		*p += 2;
	for (;; (*p)++) {
		char c = **p;
		int x = c >= '0' && c <= '9' ? c - '0' : hex && c >= 'a' && c <= 'f' ? c - 'a' + 10 :
			hex && c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
		if (x < 0)
			break;
		if (++d > maxdigits)
			return -1;
		v = v * (hex ? 16 : 10) + (unsigned long)x;
	}
	if (!d)
		return -1;
	*out = v;
	return 0;
}

static inline int rkpvb_mfr_str(const char **p, char *out, int *len)
{
	int n = 0;
	while (rkpvb_mfr_valch(**p)) {
		if (n >= RKPVB_MFR_VAL)
			return -1;
		out[n++] = *(*p)++;
	}
	out[n] = '\0';
	*len = n;
	return n ? 0 : -1;
}

// Fills c and returns 1, or 0 for an empty value (rewriting off), or -1 to reject.
static inline int rkpvb_parse_mfr(const char *val, struct mfr_cfg *c)
{
	const char *p = val;
	unsigned long v;
	int i;

	while (*p == ' ' || *p == '\n' || *p == '\t')
		p++;
	if (!*p) {
		c->nobjs = 0;
		c->nmap = 0;
		return 0;
	}
	if (!rkpvb_mfr_key(&p, "zp=") || rkpvb_mfr_num(&p, &v, 0, 7) || v < 2)
		return -1;
	c->zpid = (int)v;
	if (!rkpvb_mfr_key(&p, ";k=") || rkpvb_mfr_num(&p, &v, 1, 8) || !v)
		return -1;
	c->klass = (unsigned int)v;
	if (!rkpvb_mfr_key(&p, ";o="))
		return -1;
	c->nobjs = 0;
	for (;;) {
		struct mfr_obj *o;
		if (c->nobjs >= RKPVB_MFR_OBJS || rkpvb_mfr_num(&p, &v, 1, 8) || v < 0x1000 || (v & 7))
			return -1;
		o = &c->objs[c->nobjs++];
		o->addr = (unsigned int)v;
		if (*p++ != ':' || rkpvb_mfr_str(&p, o->old, &o->len))
			return -1;
		if (*p != ',')
			break;
		p++;
	}
	for (i = 0; i < 2; i++) {
		if (!rkpvb_mfr_key(&p, i ? ";b=" : ";a=") || rkpvb_mfr_str(&p, c->val[i], &c->val_len[i]))
			return -1;
	}
	if (!rkpvb_mfr_key(&p, ";m="))
		return -1;
	c->nmap = 0;
	while (*p >= '0' && *p <= '9') {
		unsigned long lo, hi;
		if (rkpvb_mfr_num(&p, &lo, 0, 5))
			return -1;
		hi = lo;
		if (*p == '-') {
			p++;
			if (rkpvb_mfr_num(&p, &hi, 0, 5))
				return -1;
		}
		if (lo < RKPVB_MFR_APP_START || hi > RKPVB_MFR_APP_END || hi < lo || c->nmap >= RKPVB_MFR_MAP)
			return -1;
		if (*p++ != ':' || *p < '0' || *p > '2')
			return -1;
		c->map[c->nmap].lo = (unsigned short)(lo - RKPVB_MFR_APP_START);
		c->map[c->nmap].hi = (unsigned short)(hi - RKPVB_MFR_APP_START);
		c->map[c->nmap].idx = (unsigned char)(*p++ - '0');
		c->nmap++;
		if (*p != ',')
			break;
		p++;
	}
	while (*p == ' ' || *p == '\n' || *p == '\t')
		p++;
	return *p ? -1 : 1;
}

// What app appid gets: 0 none (also when it is not in the map), 1 value A, 2 value B.
static inline int rkpvb_mfr_pick(const struct mfr_cfg *c, int appid)
{
	int i, off = appid - RKPVB_MFR_APP_START;
	if (appid < RKPVB_MFR_APP_START || appid > RKPVB_MFR_APP_END)
		return 0;
	for (i = 0; i < c->nmap; i++)
		if (off >= c->map[i].lo && off <= c->map[i].hi)
			return c->map[i].idx;
	return 0;
}

// May object o take value idx? It must be a different value of the same size step.
static inline int rkpvb_mfr_fits(const struct mfr_cfg *c, const struct mfr_obj *o, int idx)
{
	const char *nv;
	int nl, i;
	if (idx < 1 || idx > 2)
		return 0;
	nv = c->val[idx - 1];
	nl = c->val_len[idx - 1];
	if (rkpvb_mfr_step(nl) != rkpvb_mfr_step(o->len))
		return 0;
	if (nl != o->len)
		return 1;
	for (i = 0; i < nl; i++)
		if (nv[i] != o->old[i])
			return 1;
	return 0;                       // the same value: nothing to do
}

#endif
