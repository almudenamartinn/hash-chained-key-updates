"""Combination: hash chain for routine updates + offline signing root kept only for re-provisioning.
Routine update = chained update (variants.run("chain")). Re-provisioning = one handshake in which
mission control sends a new key pk_1' AND the head of a NEW chain C_2', signed by the offline root
over (counter || pk_1' || C_2'); the satellite verifies the signature, installs pk_1' and stores C_2'.

Two ways to hold the root on board:
  reprov     the satellite stores the root PUBLIC KEY (897 to 5,554 B, depending on the scheme)
  reprov_c   the satellite stores only the 48-byte DIGEST of the root public key, next to the chain
             commitment; the root public key travels with the re-provisioning message and is accepted
             only if it hashes to the stored digest. Storage is 96 B + counter for every scheme, and
             the scheme itself is committed by the digest, so nothing about it is chosen in orbit.

ML-DSA-65 is signed and verified for real; Falcon and MAYO by size only (random bytes of the
published key and signature lengths, not verified and no verification time charged: no library
installed here).
Sizes: Falcon (falcon-sign.info spec): Falcon-512 pk 897 / sig 666 (level 1), Falcon-1024 pk 1793 /
sig 1280 (level 5); there is no level-3 Falcon. MAYO round 3 (pqmayo.org/params-times):
MAYO_three pk 2986 / sig 681 (level 3), MAYO_five pk 5554 / sig 964 (level 5).
Run with: PQ_SATLINK_LEVEL=3 ~/opt/anaconda3/bin/python combined.py
"""
import os, sys, json
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import variants as V
P, CH = V.P, V.CH
import mission_analysis as ma

NEW_C = V.H(b"head of a new chain")            # C_2' of the new chain (48 B)
SIGS = {"ML-DSA-65 (level 3, run)": (1952, None), "Falcon-512 (level 1, size only)": (897, 666),
        "Falcon-1024 (level 5, size only)": (1793, 1280), "MAYO_three (level 3, size only)": (2986, 681),
        "MAYO_five (level 5, size only)": (5554, 964)}
L = len(P.SRV_KEM_EK)
ROOT = {}                                      # the root key of the run in hand: its public key and what the satellite stores of it

orig_payload, orig_check = V.mc_payload, V.sat_check


def mc_payload(mode, sig_len=None):
    if mode in ("reprov", "reprov_c"):
        msg = V.COUNTER + CH.MC_PK[V.I] + NEW_C
        sig = P.DSA.sign(V.ROOT_SK, msg) if sig_len is None else os.urandom(sig_len)
        carried = ROOT["pk"] if mode == "reprov_c" else b""          # the root public key travels only if it is not on board
        return CH.MC_PK[V.I] + NEW_C + carried + sig, CH.MC_NEW_DK
    return orig_payload(mode, sig_len)


def sat_check(mode, body):
    if mode in ("reprov", "reprov_c"):
        new, c, rest = body[:L], body[L:L + 48], body[L + 48:]
        if mode == "reprov_c":
            root_pk, sig = rest[:len(ROOT["pk"])], rest[len(ROOT["pk"]):]
            assert V.H(root_pk) == ROOT["digest"], "root public key does not open the stored digest"
        else:
            root_pk, sig = ROOT["pk"], rest
        if not V.REPROV_SIZE_ONLY:             # the signature is checked whenever there is a real one
            assert P.DSA.verify(root_pk, V.COUNTER + new + c, sig), "root signature does not verify"
        return new
    return orig_check(mode, body)


V.mc_payload, V.sat_check = mc_payload, sat_check


def refused(fn):
    try:
        fn(); return False
    except Exception:
        return True


if __name__ == "__main__":
    rng = np.random.default_rng(1)
    _, dur = ma.reference_passes()
    uhf = P.LINKS["UHF AX.25"]; slow = P.variant(uhf, up=P.at_rate(uhf["up"], 1200), down=P.at_rate(uhf["down"], 1200))
    tc = P.LINKS["CCSDS TC/TM"]; slow_tc = P.variant(tc, up=P.at_rate(tc["up"], 1000 * 7 / 8))

    def root_for(pk_len, sig_len):
        ROOT["pk"] = V.ROOT_PK if sig_len is None else os.urandom(pk_len)
        ROOT["digest"] = V.H(ROOT["pk"])
        V.REPROV_SIZE_ONLY = sig_len is not None

    rows = [("routine update (hash chain)", "48 B", V.run("chain"))]
    for name, (pk, sig) in SIGS.items():       # same order as before, so the published numbers do not move
        root_for(pk, sig)
        rows.append((f"re-provisioning, {name}", f"48 B + {pk:,} B", V.run("reprov", sig)))
    for name, (pk, sig) in SIGS.items():
        root_for(pk, sig)
        rows.append((f"re-provisioning, root committed, {name}", "48 B + 48 B", V.run("reprov_c", sig)))

    # checks, with the real signature: a thief's root key and a signature over another key are refused
    root_for(*SIGS["ML-DSA-65 (level 3, run)"])
    thief_pk, thief_sk = P._DSA.keygen()
    stolen = CH.MC_PK[V.I] + NEW_C + thief_pk + P._DSA.sign(thief_sk, V.COUNTER + CH.MC_PK[V.I] + NEW_C)
    other = P.hk_keygen()[0] + NEW_C + V.ROOT_PK + P._DSA.sign(V.ROOT_SK, V.COUNTER + CH.MC_PK[V.I] + NEW_C)
    planted = CH.MC_PK[V.I] + V.H(b"attacker's chain") + V.ROOT_PK + P._DSA.sign(V.ROOT_SK, V.COUNTER + CH.MC_PK[V.I] + NEW_C)
    print("committed root: thief's root key refused / other key refused / planted chain head refused:",
          refused(lambda: sat_check("reprov_c", stolen)), refused(lambda: sat_check("reprov_c", other)),
          refused(lambda: sat_check("reprov_c", planted)))
    assert all(refused(lambda b=b: sat_check("reprov_c", b)) for b in (stolen, other, planted))

    print(f"{'':66s}{'on board':>16s}{'bytes':>8s}{'UHF 1.2k':>10s}{'fit':>7s}{'TC 1k':>8s}{'fit':>7s}")
    out = []
    for name, board, lg in rows:
        tot = sum(n for _, n, _, _ in lg)
        a = float(np.median(P.setup_times(lg, slow, rng, 600))); b = float(np.median(P.setup_times(lg, slow_tc, rng, 600)))
        fa, fb = float(100 * np.mean(dur >= a)), float(100 * np.mean(dur >= b))
        print(f"{name:66s}{board:>16s}{tot:8d}{a:9.0f}s{fa:6.1f}%{b:7.0f}s{fb:6.1f}%")
        out.append(dict(name=name, on_board=board, bytes=tot, uhf_s=a, uhf_fit=fa, tc_s=b, tc_fit=fb))
    json.dump(out, open(os.path.join(HERE, "combined_rows.json"), "w"), indent=1)
