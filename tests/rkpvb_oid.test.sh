#!/bin/sh
# Build and exercise the exact matcher for OID 1.3.6.1.4.1.11129.2.1.30.
cd "$(dirname "$0")/.."
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

CC=""
for c in cc gcc clang; do command -v "$c" >/dev/null 2>&1 && { CC="$c"; break; }; done
if [ -z "$CC" ]; then echo "skip rkpvb_oid: no C compiler"; exit 0; fi

cat > "$T/h.c" <<'EOF'
#include <stdbool.h>
#include <string.h>
#include "rkpvb_oid.h"

static int expect(bool actual, bool wanted)
{
	return actual == wanted ? 0 : 1;
}

int main(void)
{
	static const unsigned char rkp[] = {
		0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e,
	};
	unsigned char adjacent[sizeof(rkp)];

	memcpy(adjacent, rkp, sizeof(rkp));
	adjacent[sizeof(adjacent) - 1] = 0x1d;
	return expect(rkpvb_is_provisioning_oid(rkp, sizeof(rkp)), true) |
	       expect(rkpvb_is_provisioning_oid(adjacent, sizeof(adjacent)), false) |
	       expect(rkpvb_is_provisioning_oid(rkp, sizeof(rkp) - 1), false) |
	       expect(rkpvb_is_provisioning_oid(rkp, sizeof(rkp) + 1), false) |
	       expect(rkpvb_is_provisioning_oid(NULL, sizeof(rkp)), false);
}
EOF

if ! "$CC" -std=c99 -Wall -Werror -I lkm/kernel -o "$T/h" "$T/h.c"; then
	echo "FAIL rkpvb_oid build"
	exit 1
fi
if "$T/h"; then
	echo "PASS rkpvb_oid"
else
	echo "FAIL rkpvb_oid cases"
	exit 1
fi
