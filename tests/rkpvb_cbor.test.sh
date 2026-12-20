#!/bin/sh
# The CBOR edit of the Duck-only vb_state kernel object (lkm/kernel/rkpvb_cbor.h), run on the build host.
# The kernel object itself only runs on a device; its byte logic is plain C, so it is compiled here with stand-ins
# for the kernel's u64 and dlog() and fed provisioning maps shaped like real RKP ones: orange/yellow become green
# (shrinking the buffer), red hides key 8, and anything the walker cannot measure is left byte for byte untouched.
cd "$(dirname "$0")/.."
fail=0
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

CC=""
for c in cc gcc clang; do command -v "$c" >/dev/null 2>&1 && { CC="$c"; break; }; done
if [ -z "$CC" ]; then echo "skip rkpvb_cbor: no C compiler"; exit 0; fi

cat > "$T/h.c" <<'EOF'
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint64_t u64;
#define dlog(...) do { } while (0)
#include "rkpvb_cbor.h"

static int nib(int c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; }

int main(int argc, char **argv)
{
	unsigned char buf[600];
	const char *h = argc > 1 ? argv[1] : "";
	int n = 0, len, i;
	bool ed;
	while (*h && n < (int)sizeof(buf)) {
		if (*h == ' ') { h++; continue; }
		buf[n++] = (unsigned char)(nib(h[0]) << 4 | nib(h[1]));
		h += 2;
	}
	len = patch_vb(buf, n, &ed);
	printf("%s ", ed ? "E" : "-");
	for (i = 0; i < len; i++) printf("%02X", buf[i]);
	printf("\n");
	return 0;
}
EOF
if ! "$CC" -std=c99 -Wall -Werror -I lkm/kernel -o "$T/h" "$T/h.c" 2>"$T/cc.log"; then
  echo "FAIL rkpvb_cbor.h does not build on the host:"; sed 's/^/       /' "$T/cc.log"; exit 1
fi

# run <name> <input-hex> <expected "E|- HEX">
run() {
  got=$("$T/h" "$2")
  want=$(printf '%s' "$3" | tr -d ' ')
  got_n=$(printf '%s' "$got" | tr -d ' ')
  if [ "$got_n" = "$want" ]; then echo "ok   $1"; else echo "FAIL $1: got='$got' want='$3'"; fail=1; fi
}

G=476F6F676C65          # "Google"
TEE=746565              # "tee"
OR=6F72616E6765         # "orange"
YE=79656C6C6F77         # "yellow"
GR=677265656E           # "green"
RED=726564              # "red"

run "orange -> green, buffer one byte shorter" \
    "A4 01 07 03 66 $G 04 63 $TEE 08 66 $OR" \
  "E A4 01 07 03 66 $G 04 63 $TEE 08 65 $GR"
run "yellow -> green" \
    "A2 03 66 $G 08 66 $YE" \
  "E A2 03 66 $G 08 65 $GR"
run "green is left alone" \
    "A2 03 66 $G 08 65 $GR" \
  "- A2 03 66 $G 08 65 $GR"
run "red: key 8 hidden as key 9" \
    "A2 03 66 $G 08 63 $RED" \
  "E A2 03 66 $G 09 63 $RED"
run "map[8] first: the rest moves left intact" \
    "A3 08 66 $OR 03 66 $G 04 63 $TEE" \
  "E A3 08 65 $GR 03 66 $G 04 63 $TEE"
# key 5 (undocumented, nested): a tag over a 4-byte uint, true, null and a double; key 1 as an 8-byte uint
run "nested key 5 with tags, simple values, floats, 4/8-byte ints is skipped" \
    "A4 01 1B 0000000000000007 05 A2 6161 C1 1A 00010000 6162 83 F5 F6 FB 3FF0000000000000 03 66 $G 08 66 $OR" \
  "E A4 01 1B 0000000000000007 05 A2 6161 C1 1A 00010000 6162 83 F5 F6 FB 3FF0000000000000 03 66 $G 08 65 $GR"
run "a text key before key 8 is skipped as a whole item" \
    "A2 6178 01 08 66 $OR" \
  "E A2 6178 01 08 65 $GR"
run "non-canonical key 8 (18 08) with red" \
    "A1 18 08 63 $RED" \
  "E A1 18 09 63 $RED"
run "non-canonical text header (78 06) rewritten as 65 green" \
    "A2 08 78 06 $OR 03 66 $G" \
  "E A2 08 65 $GR 03 66 $G"
run "indefinite-length item before key 8: untouched" \
    "A2 05 9F 01 02 FF 08 66 $OR" \
  "- A2 05 9F 01 02 FF 08 66 $OR"
run "nesting deeper than the limit before key 8: untouched" \
    "A2 05 818181818181818181818181818181818181 00 08 66 $OR" \
  "- A2 05 818181818181818181818181818181818181 00 08 66 $OR"
run "not a map (DER SEQUENCE): untouched" \
    "30 06 02 01 01 02 01 02" \
  "- 30 06 02 01 01 02 01 02"
run "key 8 with a word that is not a boot state: untouched" \
    "A1 08 66 707572706C65" \
  "- A1 08 66 707572706C65"
run "map with a missing last pair: key 8 seen before it is still patched" \
    "A3 03 66 $G 08 66 $OR" \
  "E A3 03 66 $G 08 65 $GR"
run "truncated value (text says 6, has 4): untouched" \
    "A2 03 66 $G 08 66 6F72616E" \
  "- A2 03 66 $G 08 66 6F72616E"
run "a string length beyond the buffer is refused" \
    "A2 05 7B 7FFFFFFFFFFFFFFF 08 66 $OR" \
  "- A2 05 7B 7FFFFFFFFFFFFFFF 08 66 $OR"
run "an array count beyond the buffer is refused" \
    "A2 05 9B 7FFFFFFFFFFFFFFF 08 66 $OR" \
  "- A2 05 9B 7FFFFFFFFFFFFFFF 08 66 $OR"

[ "$fail" = 0 ] && echo "PASS rkpvb_cbor" || echo "SOME FAILED"
exit $fail
