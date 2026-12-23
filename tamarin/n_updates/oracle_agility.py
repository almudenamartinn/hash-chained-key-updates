#!/usr/bin/env python3
# Oracle for sat_state_honest / accept_honest in the skip model. Goal order:
#   1. disjunctions: the induction hypothesis (last(...)) and the negated conclusion
#   2. the satellite's state facts (SatState, SAT_W, SAT_SW): walk back one step
#   3. attacker knowledge and everything else
#   4. CommitGen / Chain goals last: solving them unfolds the chain backwards without end
import sys, re
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
def rank(g):
    if 'last(' in g or '∥' in g: return 0      # IH and the negated conclusion: close cases early
    if any(f in g for f in ('SatState', 'SAT_W', 'SAT_SW')): return 1
    if 'CommitGen' in g or 'Chain(' in g or 'MCGen' in g: return 3
    return 2
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
