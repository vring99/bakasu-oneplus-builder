#!/bin/sh
# The kernel object's mfr parameter (lkm/kernel/rkpvb_mfr.h): which Build manufacturer String objects to rewrite and
# what each app gets. Parsed in the kernel on a root-only write; the very same parser runs here. A value is taken whole
# or not at all, and a value that would change an object's size is never written.
cd "$(dirname "$0")/.."
CC=$(command -v cc || command -v gcc || command -v clang)
[ -n "$CC" ] || { echo "SKIP rkpvb_mfr (no C compiler)"; exit 0; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat > "$T/t.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include "rkpvb_mfr.h"
static struct mfr_cfg c;
int main(int argc, char **argv)
{
	int r = rkpvb_parse_mfr(argc > 1 ? argv[1] : "", &c), i;
	if (r < 0) { printf("reject\n"); return 0; }
	if (!r) { printf("off\n"); return 0; }
	printf("zp=%d k=0x%x", c.zpid, c.klass);
	for (i = 0; i < c.nobjs; i++) printf(" o=0x%x:%s", c.objs[i].addr, c.objs[i].old);
	printf(" a=%s b=%s m=%d", c.val[0], c.val[1], c.nmap);
	for (i = 2; i < argc; i++) {           /* appids: what each gets, and which objects it may take */
		int appid = atoi(argv[i]) % 100000, idx = rkpvb_mfr_pick(&c, appid), j;
		printf(" %s->%d", argv[i], idx);
		for (j = 0; j < c.nobjs; j++) printf("%c", rkpvb_mfr_fits(&c, &c.objs[j], idx) ? 'w' : '-');
	}
	printf("\n");
	return 0;
}
C
"$CC" -std=c99 -Wall -Werror -I lkm/kernel -o "$T/t" "$T/t.c" || { echo "FAIL rkpvb_mfr does not compile"; exit 1; }
fail=0
c() { name=$1; want=$2; shift 2; got=$("$T/t" "$@"); if [ "$got" = "$want" ]; then echo "ok   $name"; else echo "FAIL $name: got '$got' want '$want'"; fail=1; fi; }
BASE='zp=1654;k=0x707480e8;o=0x71986d00:Google,0x71986d18:Xiaomi;a=Xiaomi;b=Google;m=10000-10230:1,10234:0,10456:2,10500-10600:1'
H="zp=1654 k=0x707480e8 o=0x71986d00:Google o=0x71986d18:Xiaomi a=Xiaomi b=Google m=4"
c "empty: off" "off" ""
c "newline: off" "off" "
"
c "a whole config" "$H" "$BASE"
c "in a range: A; only the object not already A is written" "$H 10100->1w-" "$BASE" 10100
c "listed as none" "$H 10234->0--" "$BASE" 10234
c "listed as B" "$H 10456->2-w" "$BASE" 10456
c "another user: by appid" "$H 1010456->2-w 1010100->1w-" "$BASE" 1010456 1010100
c "between ranges (installed later): none, left to Zygisk" "$H 10300->0--" "$BASE" 10300
c "not an app uid: none" "$H 1000->0--" "$BASE" 1000
c "a value of another size step is never written" \
  "zp=1654 k=0x1 o=0x40001000:Google a=HMD Global b=Fairphone m=1 10999->1-" 'zp=1654;k=0x1;o=0x40001000:Google;a=HMD Global;b=Fairphone;m=10999:1' 10999
c "empty map" "zp=9 k=0x10 o=0x2000:x a=y b=z m=0" 'zp=9;k=0x10;o=0x2000:x;a=y;b=z;m='
c "four objects at most" "reject" 'zp=9;k=0x10;o=0x2000:x,0x2008:x,0x2010:x,0x2018:x,0x2020:x;a=y;b=z;m='
c "an unaligned object" "reject" 'zp=9;k=0x10;o=0x2004:x;a=y;b=z;m='
c "an object in the first page" "reject" 'zp=9;k=0x10;o=0x8:x;a=y;b=z;m='
c "an address over 32 bits" "reject" 'zp=9;k=0x10;o=0x100000000:x;a=y;b=z;m='
c "no value" "reject" 'zp=9;k=0x10;o=0x2000:x;a=;b=z;m='
c "a value with a separator" "reject" 'zp=9;k=0x10;o=0x2000:x;a=y;z;b=z;m='
c "a value with a control character" "reject" "$(printf 'zp=9;k=0x10;o=0x2000:x;a=y\001;b=z;m=')"
c "a value over 64 characters" "reject" "zp=9;k=0x10;o=0x2000:x;a=$(printf '%065d' 0);b=z;m="
c "a system uid in the map" "reject" 'zp=9;k=0x10;o=0x2000:x;a=y;b=z;m=1000:1'
c "a range past the app uids" "reject" 'zp=9;k=0x10;o=0x2000:x;a=y;b=z;m=19990-20010:1'
c "a range backwards" "reject" 'zp=9;k=0x10;o=0x2000:x;a=y;b=z;m=10200-10100:1'
c "an index out of range" "reject" 'zp=9;k=0x10;o=0x2000:x;a=y;b=z;m=10100:3'
c "junk after it" "reject" 'zp=9;k=0x10;o=0x2000:x;a=y;b=z;m=10100:1;rm'
c "fields out of order" "reject" 'k=0x10;zp=9;o=0x2000:x;a=y;b=z;m='
c "no zygote pid" "reject" 'zp=;k=0x10;o=0x2000:x;a=y;b=z;m='
c "a trailing newline (sysfs)" "zp=9 k=0x10 o=0x2000:x a=y b=z m=1" 'zp=9;k=0x10;o=0x2000:x;a=y;b=z;m=10100:1
'
# 512 ranges fit, 513 do not
M=$(i=10000; while [ $i -lt 10512 ]; do printf '%s:1,' $i; i=$((i + 1)); done)
c "512 ranges" "zp=9 k=0x10 o=0x2000:x a=y b=z m=512" "zp=9;k=0x10;o=0x2000:x;a=y;b=z;m=${M%,}"
c "513 ranges" "reject" "zp=9;k=0x10;o=0x2000:x;a=y;b=z;m=${M}10600:1"
[ $fail = 0 ] && echo "PASS rkpvb_mfr" || { echo "SOME FAILED"; exit 1; }
