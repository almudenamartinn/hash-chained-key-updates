#!/usr/bin/env python3
# Tamarin oracle for accept_honest. Goal order:
#   1. the induction hypothesis / CommitGen goals (they close each case against the launch chain)
#   2. the satellite's state facts (SatState, SAT_W), to walk back one step
#   3. everything else in Tamarin's default order (attacker knowledge, etc.)
import sys, re
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
ih    = [g for g in goals if 'CommitGen' in g or 'last(' in g]
state = [g for g in goals if g not in ih and ('SatState' in g or 'SAT_W' in g or 'Chain' in g)]
rest  = [g for g in goals if g not in ih and g not in state]
for g in ih + state + rest:
    print(g.split(':')[0])
