#!/usr/bin/env python3
# Oracle for the exists-trace lemma: protocol state facts first, attacker knowledge after.
import sys, re
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
def rank(g):
    if any(f in g for f in ('SAT_W', 'SAT_JW', 'SatState', 'MC_W', 'MC_JW', 'MCState', 'Chain', 'Succ', 'Opens', 'PtrOK')): return 0
    if '!KU( ~' in g: return 3
    if '!KU(' in g: return 1
    return 2
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
