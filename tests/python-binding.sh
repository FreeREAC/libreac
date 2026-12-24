#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
#
# THE PYTHON BINDING'S OWN TESTS, AGAINST THE LIBRARY THIS TREE BUILDS.
# It builds a shared object from every src/*.c, puts it alone on LD_LIBRARY_PATH and runs
# python/test_libreac.py, which carries its own runner. A missing compiler or Python is a
# failure: both are needed for libreac's build and for its binding.
#
# Exit 0: every test passed. 77: every test that could run passed, but the grammar arm had no
# grammar (reac-protocol's generated spec/reac.py under $REAC_PROTOCOL, and kaitaistruct).
# Anything else is a failure.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CC=${CC:-cc}
CFLAGS=${CFLAGS:--O2 -std=c11 -Wall -Wextra}
PYTHON=${PYTHON:-python3}
B="$ROOT/build/python-binding"

abi=$(awk '/^#define LIBREAC_SOVERSION / { print $3 }' "$ROOT/include/reac/reac.h")   # the soname, 1
[ -n "$abi" ] || { echo "python-binding: cannot read the soname from reac.h" >&2; exit 2; }

rm -rf "$B"
mkdir -p "$B"
trap 'rm -rf "$B"' EXIT
"$CC" $CFLAGS -fPIC -shared -I"$ROOT/include" \
	-Wl,-soname,"libreac.so.$abi" "$ROOT"/src/*.c -lm -o "$B/libreac.so.$abi"

# The caller's path may be relative to the tree, and the run is not in the tree.
proto=$(cd "$ROOT" && cd "${REAC_PROTOCOL:-../reac-protocol}" 2>/dev/null && pwd) || proto=${REAC_PROTOCOL:-}
cd "$B"
env -i PATH="$PATH" LD_LIBRARY_PATH="$B" REAC_PROTOCOL="$proto" \
	PYTHONDONTWRITEBYTECODE=1 "$PYTHON" "$ROOT/python/test_libreac.py"
