#!/usr/bin/env python3
# Tamarin oracle for kemtls_pdk_chain.spthy and ../n_updates/hashchain_devkey.spthy (DRAFTS, not yet run).
# Same idea as oracle_evict.py, with the fact names of these two models. The party that STORES a key
# and a commitment has facts StoreState / STORE_W*; the party that owns the chain has Srv* / Dev*.
#   executable_* / recovery_*   protocol state first, attacker knowledge after, fresh names last
#   everything else             induction hypothesis and negated conclusion, then the stored state one
#                               step back, chain goals (CommitGen, Chain, KeyGen) last
import sys, re
lemma = sys.argv[1] if len(sys.argv) > 1 else ""
goals = [l for l in sys.stdin.read().splitlines() if re.match(r'^\d+:', l)]
STORE = ('StoreState', 'STORE_W')
OWNER = ('SrvState', 'SRV_W', 'SRV_RW', 'DevOwn', 'DEV_W')


def rank_exec(g):
    if any(f in g for f in STORE + OWNER + ('Chain', 'Succ', 'Prev')): return 0
    if '!KU( ~' in g: return 3
    if '!KU(' in g: return 1
    return 2


def rank_state(g):
    if 'last(' in g or '∥' in g: return 0
    if any(f in g for f in STORE): return 1
    if 'CommitGen' in g or 'Chain(' in g or 'KeyGen' in g: return 3
    return 2


rank = rank_exec if lemma.startswith(('executable', 'recovery')) else rank_state
for g in sorted(goals, key=rank):
    print(g.split(':')[0])
