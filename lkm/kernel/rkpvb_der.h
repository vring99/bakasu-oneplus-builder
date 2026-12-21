// SPDX-License-Identifier: GPL-2.0
//
// rkpvb_der.h - bounded DER reserialisation for the RKP display / signature
// split.  Included by rkpvb.c (atomic context: no allocation, no sleeping,
// bounded recursion) and by tests/rkpvb_der_test.c, which compiles it on the
// host.  The includer provides u64, bool, memcmp/memcpy/memmove and
// patch_vb_orange_green()/cbor_restore_orange() from rkpvb_cbor.h.
//
// The display path changes a parsed X.509 extension's OCTET STRING from the
// signed "orange" CBOR map to the shorter "green" map before BoringSSL
// serialises the certificate.  Verification of a certificate rebuilt from that
// display DER therefore has to reconstruct the original, one byte longer TBS
// before BoringSSL hashes it.  This header walks the DER tree and recalculates
// every enclosing length, including the rare 0x7f <-> 0x80 length-header
// transition, instead of relying on equal-length or tail-byte tricks.

#ifndef RKPVB_DER_H
#define RKPVB_DER_H

#define RKPVB_DER_MAX_DEPTH 16
#define RKPVB_DER_TO_GREEN 1
#define RKPVB_DER_TO_ORANGE 2

// DER content of id-rkp (1.3.6.1.4.1.11129.2.1.30), the only extension whose
// extnValue carries the provisioning map edited here.
static const unsigned char rkpvb_der_rkp_oid[] = {
	0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e
};

// Return the number of DER length octets needed for a content length of n.
static inline int rkpvb_der_len_bytes(int n)
{
	if (n < 0x80)
		return 1;
	if (n <= 0xff)
		return 2;
	if (n <= 0xffff)
		return 3;
	if (n <= 0xffffff)
		return 4;
	return 5;
}

// Write a canonical DER definite length (short or long form) to p.
static inline void rkpvb_der_write_len(unsigned char *p, int n)
{
	int bytes, i;

	if (n < 0x80) {
		p[0] = (unsigned char)n;
		return;
	}
	bytes = rkpvb_der_len_bytes(n) - 1;
	p[0] = (unsigned char)(0x80 | bytes);
	for (i = bytes; i > 0; i--) {
		p[i] = (unsigned char)(n & 0xff);
		n >>= 8;
	}
}

// Parse one single-tag-octet definite-length DER TLV at in[0..avail).
// On success fills tag, the content offset and content length and returns 0.
// Truncated, indefinite, overlong or high-tag-number encodings return -1.
static inline int rkpvb_der_parse(const unsigned char *in, int avail, int *tag,
			   int *coff, int *clen)
{
	unsigned int v;
	int l, p, n, i;

	if (avail < 2 || (in[0] & 0x1f) == 0x1f)
		return -1;
	l = in[1];
	p = 2;
	if (l & 0x80) {
		n = l & 0x7f;
		if (n == 0 || n > 4 || n > avail - 2)
			return -1;
		v = 0;
		for (i = 0; i < n; i++)
			v = (v << 8) | in[2 + i];
		if (v < 0x80 || v > 0x7fffffffU)
			return -1;                       // non-minimal / cannot fit
		l = (int)v;
		p = 2 + n;
	}
	if (l < 0 || l > avail - p)
		return -1;
	*tag = in[0];
	*coff = p;
	*clen = l;
	return 0;
}

// Recursively copy one DER node from in to out[*pos], applying the CBOR edit
// selected by mode to every OCTET STRING leaf (only the one RKP map matches).
// Sets *changed when a leaf was edited. Returns 0 on success, -1 on any
// malformed/overlong input or when out/scratch cannot hold the result.
static inline int rkpvb_der_rewrite_node(const unsigned char *in, int avail, int depth,
				  int mode, int allow, unsigned char *out, int *pos, int cap,
				  unsigned char *scratch, int scratch_cap,
				  int *changed)
{
	const unsigned char *content;
	int tag, coff, clen, i, body, bodylen, hdrpos, lenbytes, shift;
	int clen2;

	if (depth > RKPVB_DER_MAX_DEPTH)
		return -1;
	if (rkpvb_der_parse(in, avail, &tag, &coff, &clen))
		return -1;

	if (tag & 0x20) {
		int child_allow = allow;

		// An Extension is a SEQUENCE whose first child is the extnID OID.
		// Only OCTET STRINGs below the RKP OID sequence are eligible for
		// the CBOR edit; unrelated extensions stay byte-for-byte identical.
		if (!child_allow && clen >= 2) {
			int otag, ocoff, oclen;

			if (!rkpvb_der_parse(in + coff, clen, &otag, &ocoff, &oclen) &&
			    otag == 0x06 &&
			    oclen == (int)sizeof(rkpvb_der_rkp_oid) &&
			    !memcmp(in + coff + ocoff, rkpvb_der_rkp_oid, oclen))
				child_allow = 1;
		}
		// Reserve five length octets; recover any slack after the children
		// have been emitted and their total length is known.
		if (*pos > cap - 6)
			return -1;
		out[(*pos)++] = (unsigned char)tag;
		hdrpos = *pos;
		*pos += 5;
		body = *pos;
		for (i = 0; i < clen; ) {
			int ct, cc, cl;

			if (rkpvb_der_parse(in + coff + i, clen - i, &ct, &cc, &cl))
				return -1;
			if (rkpvb_der_rewrite_node(in + coff + i, clen - i, depth + 1,
						   mode, child_allow, out, pos, cap, scratch,
						   scratch_cap, changed))
				return -1;
			i += cc + cl;
		}
		bodylen = *pos - body;
		lenbytes = rkpvb_der_len_bytes(bodylen);
		shift = 5 - lenbytes;
		if (shift > 0)
			memmove(out + hdrpos + lenbytes, out + body, bodylen);
		rkpvb_der_write_len(out + hdrpos, bodylen);
		*pos -= shift;
		return 0;
	}

	content = in + coff;
	clen2 = clen;
	if (allow && tag == 0x04) {
		bool did = false;

		if (clen <= 0 || clen > scratch_cap - 1)
			return -1;
		if (mode == RKPVB_DER_TO_GREEN) {
			memcpy(scratch, content, clen);
			clen2 = patch_vb_orange_green(scratch, clen, &did);
			if (did) {
				content = scratch;
				*changed = 1;
			}
		} else {
			int n = cbor_restore_orange(content, clen, scratch,
						    scratch_cap, &did);
			if (did && n > 0) {
				content = scratch;
				clen2 = n;
				*changed = 1;
			}
		}
	}

	lenbytes = rkpvb_der_len_bytes(clen2);
	if (*pos > cap - 1 - lenbytes || clen2 > cap - *pos - lenbytes)
		return -1;
	out[(*pos)++] = (unsigned char)tag;
	rkpvb_der_write_len(out + *pos, clen2);
	*pos += lenbytes;
	if (clen2) {
		memcpy(out + *pos, content, clen2);
		*pos += clen2;
	}
	return 0;
}

// Rewrite a complete TBSCertificate from the display representation to the
// signed representation (RKPVB_DER_TO_ORANGE) or the other way round.
// Returns the new length and sets *changed, 0 when this is not the target RKP
// TBS, or -1 when the input is not a well-formed DER SEQUENCE or buffers are
// too small.  Nothing is written to out unless the whole walk succeeds.
static inline int rkpvb_der_rewrite_tbs(const unsigned char *in, int n, int mode,
				 unsigned char *out, int cap,
				 unsigned char *scratch, int scratch_cap,
				 int *changed)
{
	int tag, coff, clen, pos = 0;

	if (n <= 0)
		return -1;
	if (rkpvb_der_parse(in, n, &tag, &coff, &clen) || tag != 0x30 ||
	    !(tag & 0x20) || coff + clen != n)
		return -1;
	*changed = 0;
	if (rkpvb_der_rewrite_node(in, n, 0, mode, 0, out, &pos, cap,
				   scratch, scratch_cap, changed))
		return -1;
	if (!*changed)
		return 0;
	return pos;
}

// Locate the first RKP extension OCTET STRING value inside a DER TBSCertificate.
// Returns true when found and populates *val_out and *val_len_out.
static inline bool rkpvb_der_find_rkp_value(const unsigned char *tbs, int tbs_len,
					    const unsigned char **val_out,
					    int *val_len_out)
{
	int i, otag, ocoff, oclen, vtag, vcoff, vclen;
	int oid_total = 2 + (int)sizeof(rkpvb_der_rkp_oid);

	if (!tbs || tbs_len < oid_total + 2)
		return false;
	for (i = 0; i <= tbs_len - oid_total - 2; i++) {
		if (tbs[i] != 0x06 || tbs[i + 1] != (unsigned char)sizeof(rkpvb_der_rkp_oid))
			continue;
		if (memcmp(tbs + i + 2, rkpvb_der_rkp_oid, sizeof(rkpvb_der_rkp_oid)))
			continue;
		if (rkpvb_der_parse(tbs + i, tbs_len - i, &otag, &ocoff, &oclen) ||
		    otag != 0x06 || oclen != (int)sizeof(rkpvb_der_rkp_oid))
			continue;
		{
			int next = i + ocoff + oclen;
			if (next >= tbs_len)
				continue;
			// Skip optional BOOLEAN critical field (tag 0x01) if present.
			if (!rkpvb_der_parse(tbs + next, tbs_len - next, &vtag, &vcoff, &vclen) &&
			    vtag == 0x01) {
				next += vcoff + vclen;
				if (next >= tbs_len)
					continue;
			}
			if (!rkpvb_der_parse(tbs + next, tbs_len - next, &vtag, &vcoff, &vclen) &&
			    vtag == 0x04) {
				*val_out = tbs + next + vcoff;
				*val_len_out = vclen;
				return true;
			}
		}
	}
	return false;
}

#endif // RKPVB_DER_H
