#!/bin/bash
# users.sh USER PACKAGES
# The tests of a program that uses libreac, on the packages just built from this change, before the change is merged.
#   USER      a repository of FreeREAC; its own tests/on-installed-libreac.sh says how it is built and tested
#   PACKAGES  the directory with the RPMs just built
# It replaces the libreac that is installed: for a throw-away Fedora container, as root, with the FreeREAC channel
# added. USERS_FROM (default https://github.com/FreeREAC) is where the users are cloned from.
# Exit: 0 the user's tests pass, or fail in the same way on the published library; 1 this change breaks the user;
# 2 not measured: another library than the one just built was installed, or no test ran.
set -uo pipefail
[ $# = 2 ] || { echo "usage: users.sh USER PACKAGES" >&2; exit 64; }
user=$1 packages=$2
names=(libreac libreac-devel libreac-transport libreac-transport-devel libreac-tests)
work=$(mktemp -d)

say(){ [ -z "${GITHUB_ACTIONS:-}" ] || printf '::%s::' "$1"; echo "$user: $2"; }
unmeasured(){ say error "not measured: $1"; exit 2; }

# The packages just built are the ones installed, and nobody touched their files since. The version cannot say it: a
# change seldom raises it. Every build has its own header.
built(){
	local as='%{NAME} %{SHA256HEADER}\n'
	[ "$(rpm -qp --qf "$as" "${files[@]}" | sort)" = "$(rpm -q --qf "$as" "${names[@]}" | sort)" ] && rpm -V "${names[@]}"
}

# try NAME: the user's tests in a fresh clone; what failed goes to NAME.failed, how many ran to $ran
try(){
	local log=$work/$1/build/meson-logs/testlog.json rc
	git clone -q --depth 1 "${USERS_FROM:-https://github.com/FreeREAC}/$user" "$work/$1" || unmeasured "no clone of $user"
	"$work/$1/tests/on-installed-libreac.sh" build; rc=$?
	[ $rc -le 1 ] || unmeasured "its tests/on-installed-libreac.sh ended with $rc"
	ran=0 failed=$work/$1.failed
	[ ! -f "$log" ] || ran=$(python3 -I -c '
import json, sys
tests = [json.loads(line) for line in open(sys.argv[1])]
tests = [t for t in tests if t["result"] != "SKIP"]
open(sys.argv[2], "w").writelines(t["name"] + "\n" for t in tests if t["result"] not in ("OK", "EXPECTEDFAIL"))
print(len(tests))' "$log" "$failed")
	[ $rc = 0 ] || [ -s "$failed" ] || echo "the build" > "$failed"
	[ $rc = 1 ] || [ "$ran" -gt 0 ] || unmeasured "no test ran"
	return $rc
}

files=()
for n in "${names[@]}"; do files+=("$(ls "$packages/$n"-[0-9]*.rpm)") || unmeasured "no $n package in $packages"; done
dnf install -y "${files[@]}" || unmeasured "the packages of this change do not install"
try changed; rc=$?
built || unmeasured "the library it was tested on is not the one just built"
[ $rc = 1 ] || { say notice "$ran tests ran on the libreac of this change, all pass"; exit 0; }

# Red. The same tests on the published library say whose defect it is.
{ rpm -e --nodeps "${names[@]}" && dnf install -y "${names[@]}"; } || unmeasured "red on this change, and the published libreac does not install"
! built >/dev/null || unmeasured "red on this change, and the published libreac did not take its place"
try published
[ "$(cat "$work/published.failed" 2>/dev/null)" != "the build" ] || grep -qx "the build" "$work/changed.failed" ||
	unmeasured "red on this change ($(paste -sd, "$work/changed.failed")), and it does not build on the published libreac"
new=$(comm -23 <(sort "$work/changed.failed") <(sort "$work/published.failed" 2>/dev/null) | paste -sd, | sed 's/,/, /g')
[ -z "$new" ] || { say error "this change breaks it, the published libreac does not: $new"; exit 1; }
say warning "red already, on the published libreac too: $(paste -sd, "$work/changed.failed" | sed 's/,/, /g')"
