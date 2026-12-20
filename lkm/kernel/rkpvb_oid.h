// SPDX-License-Identifier: GPL-2.0
//
// Exact DER content-octet matcher for the Android RKP provisioning-info OID.
// The includer provides bool and memcmp().

#ifndef RKPVB_OID_H
#define RKPVB_OID_H

#define RKPVB_PROVISIONING_OID_LEN 10

static bool rkpvb_is_provisioning_oid(const unsigned char *data, int len)
{
	static const unsigned char oid[RKPVB_PROVISIONING_OID_LEN] = {
		0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e,
	};

	return data && len == (int)sizeof(oid) && !memcmp(data, oid, sizeof(oid));
}

#endif
