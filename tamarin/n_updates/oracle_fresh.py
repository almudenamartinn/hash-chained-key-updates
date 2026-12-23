#!/usr/bin/env python3
# Oracle for hs_needs_sk: show quickly that the satellite's fresh k3 is not a ground key.
#   0. where a revealed ground key comes from (!MCCur, MC_W, MC_RW, !Succ, !MCNext, Chain): a short walk
#      back to its Fr, which clashes with the satellite's Fr(~k3)
#   1. attacker knowledge of fresh names
#   2. other attacker knowledge, then the rest
#   3. protocol state (MCState, SatState, SAT_*): last
import sys, re
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
def rank(g):
    if '⇒ ⊥' in g or 'last(' in g: return 0
    if any(f in g for f in ('!MCCur', 'MC_W', 'MC_RW', '!Succ', '!MCNext', 'Chain(')): return 0
    if 'KU( ~' in g: return 1
    if any(f in g for f in ('MCState', 'SatState', 'SAT_W', 'SAT_HW', 'MC_HW')): return 3
    return 2
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
