/* Host regression for the RKP DER display / signature split.
 *
 * Build with -fno-builtin: this file provides the three byte helpers used by
 * the included headers so it also links as a freestanding PE on Windows.
 */
#include <stdint.h>
#include <stdbool.h>

typedef uint64_t u64;
#define dlog(...) ((void)0)
#define memcpy rkpvb_test_memcpy
#define memmove rkpvb_test_memmove
#define memcmp rkpvb_test_memcmp

static void *rkpvb_test_memcpy(void *dst, const void *src, unsigned long n)
{
	unsigned char *d = dst;
	const unsigned char *s = src;
	while (n--)
		*d++ = *s++;
	return dst;
}

static void *rkpvb_test_memmove(void *dst, const void *src, unsigned long n)
{
	unsigned char *d = dst;
	const unsigned char *s = src;
	if (d < s) {
		while (n--)
			*d++ = *s++;
	} else if (d > s) {
		while (n--)
			d[n] = s[n];
	}
	return dst;
}

static int rkpvb_test_memcmp(const void *a, const void *b, unsigned long n)
{
	const unsigned char *x = a, *y = b;
	while (n--) {
		if (*x != *y)
			return *x < *y ? -1 : 1;
		x++;
		y++;
	}
	return 0;
}

#include "../lkm/kernel/rkpvb_cbor.h"
#include "../lkm/kernel/rkpvb_der.h"
#include "rkpvb_der_fixture.h"

#ifdef _WIN32
/* clang's MSVC target emits a call to this stack probe for the large test
 * frame; the freestanding local runner links no CRT. */
void __chkstk(void) {}
#endif

/* Return a non-zero failing check number, or zero when every case passes. */
int main(void)
{
	unsigned char a[2048], b[2048], scratch[640];
	bool did;
	int n, changed;

	/* CBOR orange -> green shrinks the value by one byte and fixes its head. */
	rkpvb_test_memcpy(a, RKPVB_FIX_ORIG_CBOR, sizeof(RKPVB_FIX_ORIG_CBOR));
	did = false;
	n = patch_vb(a, (int)sizeof(RKPVB_FIX_ORIG_CBOR), &did);
	if (!did || n != (int)sizeof(RKPVB_FIX_GREEN_CBOR) ||
	    rkpvb_test_memcmp(a, RKPVB_FIX_GREEN_CBOR, sizeof(RKPVB_FIX_GREEN_CBOR)))
		return 1;
	rkpvb_test_memcpy(a, RKPVB_FIX_ORIG_CBOR, sizeof(RKPVB_FIX_ORIG_CBOR));
	did = false;
	n = patch_vb_orange_green(a, (int)sizeof(RKPVB_FIX_ORIG_CBOR), &did);
	if (!did || n != (int)sizeof(RKPVB_FIX_GREEN_CBOR) ||
	    rkpvb_test_memcmp(a, RKPVB_FIX_GREEN_CBOR, sizeof(RKPVB_FIX_GREEN_CBOR)))
		return 1;
	/* Re-running the edit on an already green map must be a no-op. */
	did = false;
	n = patch_vb_orange_green(a, n, &did);
	if (did || n != (int)sizeof(RKPVB_FIX_GREEN_CBOR))
		return 2;

	/* The verification direction restores the exact original CBOR bytes. */
	did = false;
	n = cbor_restore_orange(RKPVB_FIX_GREEN_CBOR, (int)sizeof(RKPVB_FIX_GREEN_CBOR),
				b, (int)sizeof(b), &did);
	if (!did || n != (int)sizeof(RKPVB_FIX_ORIG_CBOR) ||
	    rkpvb_test_memcmp(b, RKPVB_FIX_ORIG_CBOR, sizeof(RKPVB_FIX_ORIG_CBOR)))
		return 3;
	did = false;
	n = cbor_restore_orange(RKPVB_FIX_ORIG_CBOR, (int)sizeof(RKPVB_FIX_ORIG_CBOR),
				b, (int)sizeof(b), &did);
	if (did || n != 0)
		return 4;

	/* The whole captured TBSCertificate crosses every enclosing DER length. */
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_ORIG_TBS, (int)sizeof(RKPVB_FIX_ORIG_TBS),
				  RKPVB_DER_TO_GREEN, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (!changed || n != (int)sizeof(RKPVB_FIX_GREEN_TBS) ||
	    rkpvb_test_memcmp(b, RKPVB_FIX_GREEN_TBS, sizeof(RKPVB_FIX_GREEN_TBS)))
		return 5;

	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_GREEN_TBS, (int)sizeof(RKPVB_FIX_GREEN_TBS),
				  RKPVB_DER_TO_ORANGE, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (!changed || n != (int)sizeof(RKPVB_FIX_ORIG_TBS) ||
	    rkpvb_test_memcmp(b, RKPVB_FIX_ORIG_TBS, sizeof(RKPVB_FIX_ORIG_TBS)))
		return 6;

	/* A certificate without map[8] is returned untouched. */
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_CERT2_TBS, (int)sizeof(RKPVB_FIX_CERT2_TBS),
				  RKPVB_DER_TO_ORANGE, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (n != 0 || changed)
		return 7;
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_CERT2_TBS, (int)sizeof(RKPVB_FIX_CERT2_TBS),
				  RKPVB_DER_TO_GREEN, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (n != 0 || changed)
		return 8;

	/* A different extension OID with the same CBOR body is not a target. */
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_SYN_WRONG_OID, (int)sizeof(RKPVB_FIX_SYN_WRONG_OID),
				  RKPVB_DER_TO_ORANGE, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (n != 0 || changed)
		return 9;

	/* The synthetic boundary case makes the OCTET STRING length header go
	 * from 0x81 0x80 (128) to 0x7f (127) and back, growing/shrinking every
	 * enclosing length consistently. */
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_SYN_GREEN, (int)sizeof(RKPVB_FIX_SYN_GREEN),
				  RKPVB_DER_TO_ORANGE, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (!changed || n != (int)sizeof(RKPVB_FIX_SYN_ORANGE) ||
	    rkpvb_test_memcmp(b, RKPVB_FIX_SYN_ORANGE, sizeof(RKPVB_FIX_SYN_ORANGE)))
		return 10;
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_SYN_ORANGE, (int)sizeof(RKPVB_FIX_SYN_ORANGE),
				  RKPVB_DER_TO_GREEN, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (!changed || n != (int)sizeof(RKPVB_FIX_SYN_GREEN) ||
	    rkpvb_test_memcmp(b, RKPVB_FIX_SYN_GREEN, sizeof(RKPVB_FIX_SYN_GREEN)))
		return 11;

	/* Truncated and malformed DER must fail rather than write a shortened or
	 * guessed TBS; callers only commit b after success. */
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_GREEN_TBS, (int)sizeof(RKPVB_FIX_GREEN_TBS) - 1,
				  RKPVB_DER_TO_ORANGE, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (n >= 0)
		return 12;
	rkpvb_test_memcpy(a, RKPVB_FIX_GREEN_TBS, sizeof(RKPVB_FIX_GREEN_TBS));
	a[1] = 0x84;
	a[2] = 0x7f;
	a[3] = 0xff;
	a[4] = 0xff;
	a[5] = 0xff;
	changed = 0;
	n = rkpvb_der_rewrite_tbs(a, (int)sizeof(RKPVB_FIX_GREEN_TBS),
				  RKPVB_DER_TO_ORANGE, b, (int)sizeof(b),
				  scratch, (int)sizeof(scratch), &changed);
	if (n >= 0)
		return 13;

	/* A too-small output or scratch buffer must fail cleanly too. */
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_GREEN_TBS, (int)sizeof(RKPVB_FIX_GREEN_TBS),
				  RKPVB_DER_TO_ORANGE, b, 32,
				  scratch, (int)sizeof(scratch), &changed);
	if (n >= 0)
		return 14;
	changed = 0;
	n = rkpvb_der_rewrite_tbs(RKPVB_FIX_GREEN_TBS, (int)sizeof(RKPVB_FIX_GREEN_TBS),
				  RKPVB_DER_TO_ORANGE, b, (int)sizeof(b),
				  scratch, 8, &changed);
	if (n >= 0)
		return 15;
	return 0;
}
