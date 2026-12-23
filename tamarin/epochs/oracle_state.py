#!/usr/bin/env python3
# Oracle for the epoch-jump model (same order as skip_and_signed/oracle_state.py, with the jump facts):
#   1. induction hypothesis and negated conclusion; 2. the satellite's state facts;
#   3. attacker knowledge and the rest; 4. chain generation goals last (they unfold the chain).
import sys, re
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
def rank(g):
    if 'last(' in g or '∥' in g: return 0
    if any(f in g for f in ('SatState', 'SAT_W', 'SAT_JW')): return 1
    if any(f in g for f in ('CommitGen', 'Chain(', 'MCGen', 'Opens', 'PtrOK')): return 3
    return 2
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
