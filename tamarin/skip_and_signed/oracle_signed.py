#!/usr/bin/env python3
# Tamarin oracle for the exists-trace lemmas of signed_root.spthy (DRAFT, not yet run):
# protocol state facts first, attacker knowledge after (same idea as oracle_exec.py).
import sys, re
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
def rank(g):
    if any(f in g for f in ('SAT_W', 'SatState', 'MC_W', 'MC_RW', 'MCState', 'Cert', 'RootCtr')): return 0
    if '!KU( ~' in g: return 3
    if '!KU(' in g: return 1
    return 2
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
