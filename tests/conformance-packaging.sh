#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
#
# THE VERSION AND THE SONAME HAVE ONE DEFINITION EACH, AND EVERY PACKAGE COPY MUST AGREE WITH THEM.
# include/reac/reac.h defines the version and LIBREAC_SOVERSION, the soname of both libraries, which
# is 1 for good (owner ruling 2026-12-03, spec 2026-12-03-soname-1): libreac.so.1 and
# libreac-transport.so.1, the real files keeping the version. rpm and dpkg cannot read a header, so
# packaging/libreac.spec and debian/ carry copies, which must say so:
#   ARM 1  the version sites of version-sites.txt (the three LIBREAC_VERSION_ numbers of the header, the spec's
#          Version and the top of debian/changelog) name one version, read by the shared version-sites check;
#   ARM 2  the spec's %global sover equals LIBREAC_SOVERSION, it links libreac.so with the soname
#          libreac.so.%{sover} and ships that link; debian/rules reads SOVERSION from the header and
#          links with it; debian/control's library package is libreac<sover>, with its
#          debian/libreac<sover>.install;
#   ARM 3  the same for libreac-transport: the spec's and debian/rules' soname, and the
#          libreac-transport<sover> package of debian/control with its .install;
#   ARM 4  debian/control builds the Python binding's conformance gate with python3;
#   ARM 5  libreac-transport requires the libreac of its own build (spec `= %{version}-%{release}`,
#          debian/control `libreac<sover> (= ${binary:Version})`): the soname no longer tells two
#          releases apart (FreeREAC/libreac#89);
#   ARM 6  libreac-transport refuses the reac-pw built before struct reac_pacer, struct reac_ring and
#          struct reac_tap grew, which it would write past the end of: the spec's Conflicts and
#          debian/control's Breaks name one version;
#   ARM 7  libreac refuses the reac-pw built before reac_downstream_build and reac_decode took the
#          size of the caller's buffer, in the same two places;
#   ARM 8  libreac refuses the reac-aes67 built before that too, in the same two places.
# What the linker wrote is read by tests/conformance-soname.sh.
# OPENMIXER_DOTGITHUB names the checkout of the shared rules that holds that check; `none` is what the spec's %check and
# debian/rules say, because a package build has no such checkout: ARM 1 is then not judged and says so (CI judged it).
# Unset, or a directory that is not there, stays an offence.
# It walks files, not `git ls-files`, so it also runs from the source tarball (%check). It carries a
# planted good/bad pair, so it cannot pass (or fail) vacuously.
#
# Exit 0 conforms, 1 an arm found an offence, 2 the planted pair did not behave (NOT A RESULT).
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)

# check <tree>: prints offences, returns 1 if any.
check() {
	t=$1 bad=0
	hdr=$t/include/reac/reac.h spec=$t/packaging/libreac.spec
	sover=$(awk '/^#define LIBREAC_SOVERSION / { print $3 }' "$hdr")
	spec_sover=$(sed -n 's/^%global sover *//p' "$spec")
	deb_lib=$(sed -n 's/^Package: libreac\([0-9][0-9.]*\)$/\1/p' "$t/debian/control")
	deb_tlib=$(sed -n 's/^Package: libreac-transport\([0-9][0-9.]*\)$/\1/p' "$t/debian/control")
	deb_python=$(sed -n '/^Build-Depends:/p' "$t/debian/control")
	tr_dep=$(sed -n '/^Package: libreac-transport[0-9]/,/^$/{s/^Depends: *//p}' "$t/debian/control")
	tr_req=$(sed -n '/^%package -n libreac-transport$/,/^%description/{s/^Requires: *//p}' "$spec")

	tr_con=$(sed -n '/^%package -n libreac-transport$/,/^%description/{s/^Conflicts: *reac-pw < \([0-9.]*\)$/\1/p}' "$spec")
	tr_brk=$(sed -n '/^Package: libreac-transport[0-9]/,/^$/{s/^Breaks:.*[ ,]reac-pw (<< \([0-9.]*\)).*/\1/p}' "$t/debian/control")

	lib_con=$(sed -n '1,/^%description$/{s/^Conflicts: *reac-pw < \([0-9.]*\)$/\1/p}' "$spec")
	lib_brk=$(sed -n '/^Package: libreac[0-9]/,/^$/{s/^Breaks:.*[ ,]reac-pw (<< \([0-9.]*\)).*/\1/p}' "$t/debian/control")
	aes_con=$(sed -n '1,/^%description$/{s/^Conflicts: *reac-aes67 < \([0-9.]*\)$/\1/p}' "$spec")
	aes_brk=$(sed -n '/^Package: libreac[0-9]/,/^$/{s/^Breaks:.*[ ,]reac-aes67 (<< \([0-9.]*\)).*/\1/p}' "$t/debian/control")

	if [ "${OPENMIXER_DOTGITHUB:-}" = none ]; then
		echo "  ARM 1: the version sites are not judged: a package build has no checkout of Open-Mixer/.github; CI judged them"
	elif [ -d "${OPENMIXER_DOTGITHUB:-}" ]; then   # version-sites.txt: the list a version raise moves, read by the shared action's script
		vs=$(sh "$OPENMIXER_DOTGITHUB/.github/actions/version-sites/check.sh" "$t" 2>&1) || { echo "  ARM 1: $vs"; bad=1; }
	else
		echo "  ARM 1: OPENMIXER_DOTGITHUB (a checkout of Open-Mixer/.github at openmixer-v1) is not set: the version sites cannot be read"; bad=1
	fi
	[ "$sover" = 1 ] || { echo "  ARM 2: reac.h defines LIBREAC_SOVERSION '${sover:-nothing}', the ruling is 1"; bad=1; }
	[ "$spec_sover" = "$sover" ] || { echo "  ARM 2: the spec's %global sover is '${spec_sover:-missing}', reac.h says $sover"; bad=1; }
	grep -q -- '-soname,libreac\.so\.%{sover} ' "$spec" || { echo "  ARM 2: the spec's libreac soname is not libreac.so.%{sover}"; bad=1; }
	grep -q '^%{_libdir}/libreac\.so\.%{sover}$' "$spec" || { echo "  ARM 2: the spec's %files do not ship libreac.so.%{sover}"; bad=1; }
	grep -q '^SOVERSION = $(shell awk .*LIBREAC_SOVERSION.* include/reac/reac.h)$' "$t/debian/rules" ||
		{ echo "  ARM 2: debian/rules does not read SOVERSION from reac.h"; bad=1; }
	grep -q -- '-soname,libreac\.so\.$(SOVERSION) ' "$t/debian/rules" || { echo "  ARM 2: debian/rules' libreac soname is not libreac.so.\$(SOVERSION)"; bad=1; }
	[ "$deb_lib" = "$sover" ] || { echo "  ARM 2: debian/control names libreac$deb_lib, the soname is $sover"; bad=1; }
	[ -f "$t/debian/libreac$sover.install" ] || { echo "  ARM 2: debian/libreac$sover.install is missing (the install file is named after the package)"; bad=1; }
	grep -q -- '-soname,libreac-transport\.so\.%{sover} ' "$spec" || { echo "  ARM 3: the spec's libreac-transport soname is not libreac-transport.so.%{sover}"; bad=1; }
	grep -q '^%{_libdir}/libreac-transport\.so\.%{sover}$' "$spec" || { echo "  ARM 3: the spec's %files do not ship libreac-transport.so.%{sover}"; bad=1; }
	grep -q -- '-soname,libreac-transport\.so\.$(SOVERSION) ' "$t/debian/rules" || { echo "  ARM 3: debian/rules' libreac-transport soname is not libreac-transport.so.\$(SOVERSION)"; bad=1; }
	[ "$deb_tlib" = "$sover" ] || { echo "  ARM 3: debian/control names libreac-transport$deb_tlib, the soname is $sover"; bad=1; }
	[ -f "$t/debian/libreac-transport$sover.install" ] || { echo "  ARM 3: debian/libreac-transport$sover.install is missing"; bad=1; }
	printf '%s\n' "$deb_python" | grep -Eq '^Build-Depends:.*(^|,)[[:space:]]*python3([[:space:]]*,|[[:space:]]*$)' ||
		{ echo "  ARM 4: debian/control must Build-Depend on python3 for tests/conformance-python-soname.sh"; bad=1; }
	printf '%s\n' "$tr_req" | grep -qx '%{name}%{?_isa} = %{version}-%{release}' ||
		{ echo "  ARM 5: the spec's libreac-transport does not require %{name}%{?_isa} = %{version}-%{release}"; bad=1; }
	printf '%s\n' "$tr_dep" | grep -q "libreac$sover (= \${binary:Version})" ||
		{ echo "  ARM 5: debian/control's libreac-transport$sover does not depend on libreac$sover (= \${binary:Version})"; bad=1; }
	[ -n "$tr_con" ] && [ "$tr_con" = "$tr_brk" ] ||
		{ echo "  ARM 6: the spec's libreac-transport conflicts with reac-pw < '${tr_con:-nothing}', debian/control's breaks reac-pw (<< '${tr_brk:-nothing}')"; bad=1; }
	[ -n "$lib_con" ] && [ "$lib_con" = "$lib_brk" ] ||
		{ echo "  ARM 7: the spec's libreac conflicts with reac-pw < '${lib_con:-nothing}', debian/control's breaks reac-pw (<< '${lib_brk:-nothing}')"; bad=1; }
	[ -n "$aes_con" ] && [ "$aes_con" = "$aes_brk" ] ||
		{ echo "  ARM 8: the spec's libreac conflicts with reac-aes67 < '${aes_con:-nothing}', debian/control's breaks reac-aes67 (<< '${aes_brk:-nothing}')"; bad=1; }
	return $bad
}

if ! out=$(check "$ROOT"); then
	echo "FAIL: the package copies disagree with include/reac/reac.h:"
	echo "$out"
	exit 1
fi

# The planted pair, once this tree conforms: a copy of its packaging files must conform, and a copy
# with drifted version and sonames must fail each arm.
P=$(mktemp -d)
trap 'rm -rf "$P"' EXIT
plant() { # <name>: a copy of the files the arms read
	mkdir -p "$P/$1/include/reac" "$P/$1/packaging" "$P/$1/debian"
	cp "$ROOT/include/reac/reac.h" "$P/$1/include/reac/"
	cp "$ROOT/version-sites.txt" "$P/$1/"
	cp "$ROOT/packaging/libreac.spec" "$P/$1/packaging/"
	cp "$ROOT/debian/changelog" "$ROOT/debian/control" "$ROOT/debian/rules" "$P/$1/debian/"
	cp "$ROOT"/debian/*.install "$P/$1/debian/"
}
plant good
plant bad
sed -i 's/^Version: .*/Version:        0.0.1/; s/^%global sover .*/%global sover 7/; s/-soname,libreac\.so\.%{sover}/-soname,libreac.so.%{version}/; s/-soname,libreac-transport\.so\.%{sover}/-soname,libreac-transport.so.%{version}/; /^Requires: *%{name}%{?_isa} = %{version}-%{release}$/d; /^Conflicts: *reac-/d' "$P/bad/packaging/libreac.spec"
sed -i 's/^Package: libreac[0-9.]*$/Package: libreac1.12.2/; s/^Package: libreac-transport[0-9.]*$/Package: libreac-transport1.12.2/; s/^Depends: libreac[0-9]* (= ${binary:Version}), ${shlibs/Depends: ${shlibs/' "$P/bad/debian/control"
sed -i 's/-soname,libreac\.so\.$(SOVERSION)/-soname,libreac.so.$(VERSION)/; s/-soname,libreac-transport\.so\.$(SOVERSION)/-soname,libreac-transport.so.1/' "$P/bad/debian/rules"
sed -i 's/\(^Build-Depends:.*\)python3/\1python3-missing/' "$P/bad/debian/control"
if ! check "$P/good" >/dev/null; then
	echo "NOT A RESULT: the planted conforming tree was refused"; check "$P/good"; exit 2
fi
# The same tree as build-deb.yml stamps it outside a release tag, both ways, must conform too.
for stamp in '+git1795538786.71135ed' '~git1795538786.71135ed'; do
	plant stamped
	sed -i "1s/^\([^ ]* (\)\([^)]*\))/\1\2$stamp)/" "$P/stamped/debian/changelog"
	if ! check "$P/stamped" >/dev/null; then
		echo "NOT A RESULT: the planted tree stamped $stamp was refused"; check "$P/stamped"; exit 2
	fi
	rm -rf "$P/stamped"
done
# ...and a stamp does not hide a drifted version under it.
plant stamped
sed -i '1s/^\([^ ]* (\)[^)]*)/\10.0.1+git1795538786.71135ed)/' "$P/stamped/debian/changelog"
if [ "${OPENMIXER_DOTGITHUB:-}" = none ] || check "$P/stamped" | grep -q 'debian/changelog names 0.0.1,'; then
	rm -rf "$P/stamped"
else
	echo "NOT A RESULT: a drifted version under a +git stamp was accepted"; exit 2
fi
out=$(check "$P/bad")
if [ $? -eq 0 ]; then
	echo "NOT A RESULT: the planted drifted tree was accepted"; exit 2
fi
plant macro
sed -i 's/^#define LIBREAC_VERSION_PATCH .*/#define LIBREAC_VERSION_PATCH 999/' "$P/macro/include/reac/reac.h"
if [ "${OPENMIXER_DOTGITHUB:-}" != none ] && check "$P/macro" >/dev/null; then
	echo "NOT A RESULT: a tree with one version macro of reac.h left behind was not refused"; exit 2
fi
for arm in 1 2 3 4 5 6 7 8; do
	[ "$arm" = 1 ] && [ "${OPENMIXER_DOTGITHUB:-}" = none ] && continue
	echo "$out" | grep -q "ARM $arm" || { echo "NOT A RESULT: the planted tree did not trip ARM $arm"; exit 2; }
done

echo "conformance-packaging: PASS (the version and the soname 1 agree across reac.h, the spec and debian/)"
