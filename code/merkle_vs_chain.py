"""Merkle tree of future keys vs hash chain, run for real in pq_satlink (category 3, ML-KEM-768 + X25519).

Tree: leaves L_j = H(0x00 || pk_j), parents H(0x01 || left || right), SHA-384 (48 B); the two prefixes
keep a leaf from ever being read as a parent. The satellite stores the root, the DEPTH of the tree
and the index of its current key; it accepts pk_j only if index < j < 2^depth and the authentication
path has exactly `depth` hashes, then stores j. Skipping k keys costs nothing extra.
  The range check matters: the path only uses the low `depth` bits of j, so without it an old key j
  replayed as index j + 2^depth opens the root AND passes "j > index" (a rollback to a stolen key).
Chain (n_updates/cost/chained.py): sends pk_{i+1} || C_{i+2}; skipping k keys sends k extra public
keys (the skip of skip_and_signed generalised to k: all skipped pks + target pk + next link).
Digest chain: the same chain committing to the HASH of each key, D_i = H(H(pk_i) || D_{i+1}). A routine
update is byte-for-byte the same size (pk_i || D_{i+1}); a skipped key is sent as its 48-byte digest
instead of the whole key, so skipping k keys costs 48 B each. It needs no counter on board: an old
link can never be opened again because the satellite no longer stores it.
Run with: PQ_SATLINK_LEVEL=3 ~/opt/anaconda3/bin/python merkle_vs_chain.py
"""
import os, sys, time, json
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "skip_and_signed", "cost"))
import variants as V
P, CH, H = V.P, V.CH, V.H
import mission_analysis as ma

HL = 48                                         # bytes of one SHA-384 digest
leaf = lambda pk: H(b"\x00" + pk)
node = lambda left, right: H(b"\x01" + left + right)


def build_tree(seed, n):
    t0 = time.perf_counter()
    pks = [CH.derive_key(seed, j)[0] for j in range(n)]
    levels = [[leaf(pk) for pk in pks]]
    while len(levels[-1]) > 1:
        lv = levels[-1]; levels.append([node(lv[i], lv[i + 1]) for i in range(0, len(lv), 2)])
    return pks, levels, time.perf_counter() - t0


def path(levels, j):
    out = []
    for lv in levels[:-1]:
        out.append(lv[j ^ 1]); j //= 2
    return b"".join(out)


def root_from(pk, j, proof):
    x = leaf(pk)
    for k in range(0, len(proof), HL):
        s = proof[k:k + HL]
        x = node(s, x) if j & 1 else node(x, s)
        j //= 2
    return x


def build_chain_d(seed, n):
    """digest chain: public keys pk_1..pk_n and D_1..D_{n+1}, D_i = H(H(pk_i) || D_{i+1})"""
    pks = [None] + [CH.derive_key(seed, i)[0] for i in range(1, n + 1)]
    D = [None] * (n + 2)
    D[n + 1] = CH.END
    for i in range(n, 0, -1):
        D[i] = H(H(pks[i]) + D[i + 1])
    return pks, D


STATE = {}
orig_payload, orig_check = V.mc_payload, V.sat_check


def mc_payload(mode, arg=None):
    if mode == "tree":
        j = arg
        pk, dk = CH.derive_key(STATE["seed"], j)
        return pk + j.to_bytes(4, "big") + path(STATE["levels"], j), dk
    if mode == "chain_skipk":                  # skip k keys: k skipped pks + target pk + next link
        k = arg
        pks, C = STATE["cpk"], STATE["cC"]
        return b"".join(pks[1:k + 2]) + C[k + 2], CH.derive_key(STATE["cseed"], k + 1)[1]
    if mode == "chain_skipd":                  # skip k keys: k DIGESTS of skipped pks + target pk + next link
        k = arg
        pks, D = STATE["dpk"], STATE["dD"]
        return b"".join(H(pk) for pk in pks[1:k + 1]) + pks[k + 1] + D[k + 2], CH.derive_key(STATE["cseed"], k + 1)[1]
    return orig_payload(mode, arg)


def sat_check(mode, body):
    L = len(P.SRV_KEM_EK)
    if mode == "tree":
        pk, j, proof = body[:L], int.from_bytes(body[L:L + 4], "big"), body[L + 4:]
        assert len(proof) == HL * STATE["depth"], "path has the wrong length"
        assert j < 2 ** STATE["depth"], "index is outside the tree"
        assert j > STATE["index"], "index must increase"
        assert root_from(pk, j, proof) == STATE["root"], "path does not reach the root"
        return pk
    if mode == "chain_skipk":
        m = (len(body) - HL) // L
        pks = [body[i * L:(i + 1) * L] for i in range(m)]
        c = body[m * L:]
        for pk in reversed(pks):
            c = H(pk + c)
        assert c == STATE["cC"][1], "links do not open"
        return pks[-1]
    if mode == "chain_skipd":
        k, extra = divmod(len(body) - L - HL, HL)
        assert extra == 0 and 0 <= k <= STATE["max_skip"], "malformed skip"
        digests = [body[i * HL:(i + 1) * HL] for i in range(k)]
        pk, c = body[k * HL:k * HL + L], body[k * HL + L:]
        c = H(H(pk) + c)                        # the link of the key being installed
        for d in reversed(digests):             # then one hash per skipped key
            c = H(d + c)
        assert c == STATE["dD"][1], "links do not open"
        return pk
    return orig_check(mode, body)


V.mc_payload, V.sat_check = mc_payload, sat_check


def refused(mode, body):
    try:
        sat_check(mode, body); return False
    except AssertionError:
        return True


if __name__ == "__main__":
    rng = np.random.default_rng(1)
    _, dur = ma.reference_passes()
    uhf = P.LINKS["UHF AX.25"]; slow = P.variant(uhf, up=P.at_rate(uhf["up"], 1200), down=P.at_rate(uhf["down"], 1200))

    def stats(lg):
        tot = sum(n for _, n, _, _ in lg); t = float(np.median(P.setup_times(lg, slow, rng, 400)))
        return tot, t, float(100 * np.mean(dur >= t))

    STATE["cseed"] = b"\x05" * 32
    STATE["cpk"], STATE["cC"] = CH.build_chain(STATE["cseed"], 40)
    STATE["dpk"], STATE["dD"] = build_chain_d(STATE["cseed"], 40)
    STATE["max_skip"] = 32                     # the satellite bounds the work one packet can ask of it
    print("== bytes per update, handshake included; time and pass fit at UHF 1.2 kbit/s ==")
    rows = []
    for logn in (10, 16):
        n = 2 ** logn
        pks, levels, tb = build_tree(b"\x06" * 32, n)
        STATE.update(seed=b"\x06" * 32, levels=levels, root=levels[-1][0], depth=logn, index=0)
        print(f"tree n=2^{logn}: built in {tb:.0f} s on the ground (pure Python), satellite stores 48 B root + 1 B depth + 4 B index")
        for k in (0, 1, 4, 16):
            tot, t, fit = stats(V.run("tree", 1 + k))
            rows.append(("tree", logn, k, tot, t, fit)); print(f"  tree 2^{logn}, skip {k:2d} keys: {tot:6d} B  {t:5.0f} s  fits {fit:5.1f}%")
        # a replayed old index, an old key replayed under an index outside the tree, a truncated path
        # and a forged path are all refused
        STATE["index"] = 5
        old = CH.derive_key(STATE["seed"], 3)[0]
        good = CH.derive_key(STATE["seed"], 9)[0]
        checks = [("old index", old + (3).to_bytes(4, "big") + path(levels, 3)),
                  ("old key replayed as index 3 + 2^depth (rollback)", old + (3 + n).to_bytes(4, "big") + path(levels, 3)),
                  ("truncated path", good + (9).to_bytes(4, "big") + path(levels, 9)[:-HL]),
                  ("forged path", good + (9).to_bytes(4, "big") + os.urandom(HL * logn))]
        for what, body in checks:
            print(f"  {what}: {'refused' if refused('tree', body) else 'ACCEPTED (BAD)'}")
        assert all(refused("tree", body) for _, body in checks)
        assert not refused("tree", good + (9).to_bytes(4, "big") + path(levels, 9)), "honest key refused"
        STATE["index"] = 0
    for k in (0, 1, 4, 16):
        tot, t, fit = stats(V.run("chain") if k == 0 else V.run("chain_skipk", k))
        rows.append(("chain", 0, k, tot, t, fit)); print(f"  chain, skip {k:2d} keys:         {tot:6d} B  {t:5.0f} s  fits {fit:5.1f}%")
    for k in (0, 1, 4, 16):
        tot, t, fit = stats(V.run("chain_skipd", k))
        rows.append(("digest chain", 0, k, tot, t, fit)); print(f"  digest chain, skip {k:2d} keys:  {tot:6d} B  {t:5.0f} s  fits {fit:5.1f}%")
    # digest chain: a wrong digest, a thief's key and a replay of an already-installed link are refused
    L = len(P.SRV_KEM_EK)
    dpk, dD = STATE["dpk"], STATE["dD"]
    honest = H(dpk[1]) + dpk[2] + dD[3]
    checks = [("skip with a wrong digest", os.urandom(HL) + dpk[2] + dD[3]),
              ("skip to a thief's key", H(dpk[1]) + P.hk_keygen()[0] + dD[3]),
              ("skip with a planted next link", H(dpk[1]) + dpk[2] + H(b"attacker's commitment"))]
    assert not refused("chain_skipd", honest), "honest digest skip refused"
    for what, body in checks:
        print(f"  digest chain, {what}: {'refused' if refused('chain_skipd', body) else 'ACCEPTED (BAD)'}")
    assert all(refused("chain_skipd", body) for _, body in checks)
    keep = dD[1]; dD[1] = dD[3]                 # the satellite has installed pk_2 and now stores D_3 ...
    print(f"  digest chain, old link replayed after the install: {'refused' if refused('chain_skipd', honest) else 'ACCEPTED (BAD)'}")
    assert refused("chain_skipd", honest)       # ... so the links of pk_1 and pk_2 no longer open (no counter needed)
    dD[1] = keep
    json.dump([dict(design=d, logn=a, skipped=k, bytes=b, seconds=t, fit=f) for d, a, k, b, t, f in rows],
              open(os.path.join(HERE, "merkle_rows.json"), "w"), indent=1)
    print("saved merkle_rows.json (figure_merkle.py reads it)")
