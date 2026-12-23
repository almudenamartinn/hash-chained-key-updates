#!/usr/bin/env python3
# Oracle for hashchain_lms_root.spthy. Tamarin passes the lemma name as the first argument.
#   reprovision_* / no_replay_*  the root first (signature, root secret, stored digest, counter);
#                                the satellite's and the ground's history last.
#   executable_* / root_theft_*  protocol state first, attacker knowledge after (as oracle_exec.py).
#   everything else              as oracle_evict.py (rank_state): induction hypothesis and negated
#                                conclusion, the satellite's state one step back, chain goals last;
#                                the root's goals before attacker knowledge.
import sys, re
lemma = sys.argv[1] if len(sys.argv) > 1 else ""
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
SAT = ('SatState', 'SAT_W', 'SatRootCtr')
MC = ('MC_W', 'MC_RW', 'MCState')
ROOT = ('RootSigned', 'RootSk', 'sign(', 'RootCtr', 'SatRoot(')
def rank_root(g):
    if '⇒ ⊥' in g or 'last(' in g or '∥' in g: return 0
    if '~r' in g and ('▶' in g or 'KU( ~r' in g): return 1     # where the root secret comes from: clashes with Fr fast
    if 'SatRootCtr' in g or any(f in g for f in ROOT): return 1
    if any(f in g for f in SAT + MC + ('Chain', 'Succ', 'CommitGen')): return 4
    return 2
def rank_exec(g):
    if any(f in g for f in SAT + MC + ROOT + ('Chain', 'Succ')): return 0
    if '!KU( ~' in g: return 3
    if '!KU(' in g: return 1
    return 2
def rank_state(g):
    if 'last(' in g or '∥' in g: return 0
    if '~r' in g and ('▶' in g or 'KU( ~r' in g): return 1
    if 'SatRootCtr' in g: return 5                   # the counter's history is not needed here
    if any(f in g for f in SAT): return 1
    if 'Chain(' in g and '▶' in g: return 2       # a chain premise closes the case in one step (Gen labels CommitGen, MCGen)
    if any(f in g for f in ('RootSigned', 'RootSk')): return 2
    if 'sign(' in g or 'SatRoot(' in g or 'RootCtr' in g or 'KU( s(' in g: return 5   # reprovision_signed covers these
    if 'CommitGen' in g or 'MCGen' in g: return 4
    return 3
rank = (rank_root if lemma.startswith(('reprovision', 'no_replay')) else
        rank_exec if lemma.startswith(('executable', 'root_theft')) else rank_state)
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
