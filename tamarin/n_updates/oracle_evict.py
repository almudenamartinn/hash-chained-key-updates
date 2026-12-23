#!/usr/bin/env python3
# Tamarin oracle for hashchain_evict.spthy (DRAFT, not yet run). Tamarin passes the lemma name as the
# first argument; the ranking depends on it:
#   executable_* / thief_*  as oracle_exec.py: protocol state facts first, attacker knowledge after
#   session_*               the handshake state first, then the key's origin and the attacker's
#                           knowledge of secrets; the satellite's state LAST (solving it walks the
#                           satellite's history backwards without end)
#   everything else         as oracle_state.py: induction hypothesis and negated conclusion, then the
#                           satellite's state one step back, chain goals last
import sys, re
lemma = sys.argv[1] if len(sys.argv) > 1 else ""
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
SAT = ('SatState', 'SAT_W', 'SAT_HW')
MC = ('MC_W', 'MC_RW', 'MC_HW', 'MCState')


def rank_exec(g):
    if any(f in g for f in SAT + MC + ('Chain', 'Succ')): return 0
    if '!KU( ~' in g: return 3
    if '!KU(' in g: return 1
    return 2


def rank_session(g):
    if 'SAT_HW' in g or 'MC_HW' in g: return 0
    if 'MCGen' in g: return 1
    if '!KU( mac' in g or '!KU( kdf' in g or '!KU( ~' in g: return 2
    if any(f in g for f in ('SatState', 'SAT_W', 'Chain(', 'CommitGen')): return 5
    return 3


def rank_state(g):
    if 'last(' in g or '∥' in g: return 0
    if any(f in g for f in SAT): return 1
    if 'CommitGen' in g or 'Chain(' in g or 'MCGen' in g: return 3
    return 2


rank = rank_exec if lemma.startswith(('executable', 'thief')) else rank_session if lemma.startswith('session') else rank_state
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
