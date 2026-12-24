#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
"""Regenerate the frame tables of tests/slave_identity_golden.inc.

    python3 -I tools/slave-identity-golden.py <reac-captures checkout>

Reads the two captures the .inc names (git-lfs objects; the distilled corpus keeps
every control frame that is not a grant whole, and samples grants in runs far
longer than these windows), drops mirror copies through reac-captures'
analysis/reac_pcap.py, and prints the two tables. The header comment of the .inc
is hand-kept; only the tables come from here.
"""
import os
import sys

if len(sys.argv) != 2:
    sys.exit(__doc__)
ROOT = sys.argv[1]
sys.path.insert(0, os.path.join(ROOT, 'analysis'))
from reac_pcap import iter_packets  # noqa: E402

DESK = 'ca154c'
RUNS = [
    ('M5000_COURTS_OUR_SLAVE',
     'captures/unk-s1608-unk-clean__reacpw-slave-m5000-established-2026-07-11.pcap',
     1.2199, 1.2902, lambda fr: fr[6:12].hex().endswith(DESK)),
    ('M5000_COURTS_REAL_S1608',
     'captures/m5000-s1608-96k-mirror__real-s1608-coldboot-m5000-2026-07-11.pcap',
     27.3485, 27.3754, lambda fr: True),
]


def table(name, path, a, b, keep):
    t0 = None
    base = None
    rows = []
    for ts, _wl, fr in iter_packets(os.path.join(ROOT, path)):
        if t0 is None:
            t0 = ts
        t = ts - t0
        if t < a or t > b or len(fr) < 50:
            continue
        if fr[16:18] not in (b'\xcd\xea', b'\xcf\xea'):
            continue
        if fr[18:20] == b'\x01\x00':      # scene-transfer chunk: nothing the slave reads
            continue
        if not keep(fr):
            continue
        if base is None:
            base = t
        rows.append((round((t - base) * 1e6), fr[:50]))
    print(f'/* {name}: {len(rows)} frames */')
    print(f'static const struct golden_frame {name}[] = {{')
    for us, fr in rows:
        print(f"\t{{ {us:6d}, {{ {', '.join(f'0x{x:02x}' for x in fr)} }} }},")
    print('};\n')


for run in RUNS:
    table(*run)
