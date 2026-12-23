#!/usr/bin/env python3
# Oracle for switch_needs_rotation / one_switch_per_rotation (kemtls_pdk_chain_fixed.spthy).
# Solve the operator's decision first (SRV_W carries it, RotateOK is its only source), and leave the
# server's history (SrvState, Chain, Succ) and attacker knowledge last: solving them walks back without end.
import sys, re
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
def rank(g):
    if '⇒ ⊥' in g or '∥' in g: return 0
    if 'RotateOK' in g or 'SRV_W' in g or 'Fr( ~r' in g: return 1
    if any(f in g for f in ('SrvState', 'Chain', 'Succ', 'Prev', 'KU(')): return 3
    return 2
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
