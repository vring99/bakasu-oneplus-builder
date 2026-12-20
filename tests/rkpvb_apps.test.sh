#!/bin/sh
# The kernel object's apps parameter ("uid:package,...", lkm/kernel/rkpvb_apps.h) is parsed in the kernel, on a
# root-only write. Run the very same parser on the build host: a value is taken whole or not at all.
cd "$(dirname "$0")/.."
CC=$(command -v cc || command -v gcc || command -v clang)
[ -n "$CC" ] || { echo "SKIP rkpvb_apps (no C compiler)"; exit 0; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
cat > "$T/t.c" <<'C'
#include <stdio.h>
#include <string.h>
#include "rkpvb_apps.h"
int main(int argc, char **argv)
{
	struct vb_app tab[RKPVB_MAX_APPS];
	int n = rkpvb_parse_apps(argc > 1 ? argv[1] : "", tab, RKPVB_MAX_APPS), i;
	if (n < 0) { printf("reject\n"); return 0; }
	printf("%d", n);
	for (i = 0; i < n; i++) printf(" %d=%s", tab[i].appid, tab[i].pkg);
	printf("\n");
	return 0;
}
C
"$CC" -std=c99 -Wall -Werror -I lkm/kernel -o "$T/t" "$T/t.c" || { echo "FAIL rkpvb_apps does not compile"; exit 1; }
fail=0
v() { got=$("$T/t" "$2"); if [ "$got" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: got '$got' want '$3'"; fail=1; fi; }
v "empty"                 ""                                       "0"
v "bare newline (sysfs)"  "
"                                                                  "0"
v "one app"               "10400:com.bank.app"                     "1 10400=com.bank.app"
v "two apps + newline"    "10400:com.bank.app,10500:org.other
"                                                                  "2 10400=com.bank.app 10500=org.other"
v "work profile uid"      "1010400:com.bank.app"                   "1 10400=com.bank.app"
v "underscore and digits" "10123:com.a_b.c9"                       "1 10123=com.a_b.c9"
v "system uid refused"    "1000:android"                           "reject"
v "app range end"         "20000:com.x"                            "reject"
v "no uid"                ":com.x"                                 "reject"
v "no package"            "10400:"                                 "reject"
v "no colon"              "10400com.x"                             "reject"
v "space in a name"       "10400:com.x y"                          "reject"
v "shell characters"      "10400:com.x;reboot"                     "reject"
v "trailing comma"        "10400:com.x,"                           "reject"
v "huge uid"              "12345678901:com.x"                      "reject"
long=$(printf 'a%.0s' $(seq 1 127)); v "127-char name"  "10400:$long" "1 10400=$long"
long2="${long}b"; v "128-char name refused" "10400:$long2"         "reject"
many=""; i=0; while [ $i -lt 32 ]; do many="$many${many:+,}$((10100 + i)):p.k$i"; i=$((i + 1)); done
case "$("$T/t" "$many")" in 32\ *) echo "ok   32 apps fit";; *) echo "FAIL 32 apps"; fail=1;; esac
v "33 apps refused" "$many,10200:p.k32" "reject"
[ $fail = 0 ] && echo "PASS rkpvb_apps" || { echo "SOME FAILED"; exit 1; }
