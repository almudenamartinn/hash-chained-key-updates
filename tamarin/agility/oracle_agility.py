#!/usr/bin/env python3
# Oracle for the agility model. Goal order:
#   0. induction hypothesis (last(...)) and the negated conclusion (... ⇒ ⊥)
#   1. MCGenA / MCGenB goals: their only sources are the Gen rules, which also emit MCGen, so solving
#      them closes the conclusion at once
#   2. the satellite's state facts (walk back one step)
#   3. attacker knowledge and everything else
#   4. timing disjunctions from commit_open, CommitGen and Chain goals (they unfold the chain)
import sys, re
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
def rank(g):
    if 'last(' in g or '⇒ ⊥' in g: return 0
    if 'MCGenA' in g or 'MCGenB' in g: return 1
    if any(f in g for f in ('SatState', 'SAT_W')): return 2
    if '∥' in g or 'CommitGen' in g or 'Chain(' in g or 'MCGen' in g: return 4
    return 3
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
