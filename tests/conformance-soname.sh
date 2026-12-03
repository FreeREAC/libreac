#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
#
# THE SONAME OF BOTH LIBRARIES IS 1, READ FROM THE BUILT OBJECTS (spec 2026-12-03-soname-1).
# readelf -d of libreac.so.<version> must say SONAME libreac.so.1, and of libreac-transport.so.<version>
# libreac-transport.so.1. The text of the spec and debian/rules is held by tests/conformance-packaging.sh; this
# reads what the linker wrote, which is what rpm and dpkg generate every consumer's dependency from.
#
#   LIBREAC_SHARED_DIR=<dir>  the directory holding the shared objects a package build ships (%check,
#                             override_dh_auto_test): a missing object there is red.
#   unset                     the source root is read; with no shared object built there (a plain `make test`)
#                             it exits 77, reported as SKIP.
# The planted pair runs first: an object linked with SONAME libreac.so.1 must pass and one linked with
# libreac.so.1.12.2 (what 1.12.2 shipped) must be refused, so the check cannot pass or fail vacuously.
#
# Exit 0 conforms, 1 a wrong or missing SONAME, 2 the planted pair did not behave (NOT A RESULT), 77 nothing built.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
hdr=$ROOT/include/reac/reac.h
ver=$(awk '/^#define LIBREAC_VERSION_(MAJOR|MINOR|PATCH)/ { v = v (v == "" ? "" : ".") $3 } END { print v }' "$hdr")
sover=$(awk '/^#define LIBREAC_SOVERSION / { print $3 }' "$hdr")
[ -n "$ver" ] || { echo "NOT A RESULT: cannot read the version from reac.h"; exit 2; }
# the owner's ruling, not only the header's word: the header cannot move it either
[ "$sover" = 1 ] || { echo "FAIL: reac.h defines LIBREAC_SOVERSION '${sover:-nothing}', the ruling is 1"; exit 1; }
command -v readelf >/dev/null 2>&1 || { echo "NOT A RESULT: readelf is not installed"; exit 2; }

# soname_of <file>: the SONAME the dynamic section carries, empty if none
soname_of() {
	readelf -d "$1" 2>/dev/null | sed -n 's/.*(SONAME).*\[\(.*\)\]$/\1/p'
}
# check <file> <want>: prints an offence, returns 1 on one
check() {
	[ -f "$1" ] || { echo "  $1 is missing"; return 1; }
	got=$(soname_of "$1")
	[ "$got" = "$2" ] || { echo "  $1 carries SONAME '${got:-none}', want '$2'"; return 1; }
}

P=$(mktemp -d)
trap 'rm -rf "$P"' EXIT
CC=${CC:-cc}
echo 'int libreac_planted(void) { return 1; }' >"$P/p.c"
$CC -shared -fPIC -Wl,-soname,libreac.so.1 -o "$P/good.so" "$P/p.c" &&
	$CC -shared -fPIC -Wl,-soname,libreac.so.1.12.2 -o "$P/bad.so" "$P/p.c" ||
	{ echo "NOT A RESULT: cannot link the planted objects"; exit 2; }
check "$P/good.so" libreac.so.1 >/dev/null || { echo "NOT A RESULT: the planted SONAME libreac.so.1 was refused"; exit 2; }
if check "$P/bad.so" libreac.so.1 >/dev/null; then
	echo "NOT A RESULT: the planted SONAME libreac.so.1.12.2 was accepted"; exit 2
fi

dir=${LIBREAC_SHARED_DIR:-}
if [ -z "$dir" ]; then
	dir=$ROOT
	if [ ! -f "$dir/libreac.so.$ver" ] && [ ! -f "$dir/libreac-transport.so.$ver" ]; then
		echo "conformance-soname: no shared object built in $dir (a package build passes LIBREAC_SHARED_DIR)"
		exit 77
	fi
fi
bad=0
out=$(check "$dir/libreac.so.$ver" "libreac.so.$sover") || bad=1
out2=$(check "$dir/libreac-transport.so.$ver" "libreac-transport.so.$sover") || bad=1
if [ $bad = 1 ]; then
	echo "FAIL: the shared objects do not carry SONAME $sover:"
	[ -z "$out" ] || echo "$out"
	[ -z "$out2" ] || echo "$out2"
	exit 1
fi
echo "conformance-soname: PASS (libreac.so.$ver and libreac-transport.so.$ver carry SONAME libreac.so.$sover, libreac-transport.so.$sover)"
