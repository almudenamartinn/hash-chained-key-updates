"""Cost on the link of three ways to authorise a new long-term key in Triple-KEM (all run for real):

  chain          hash-chained pre-rotation (n_updates/cost/chained.py): MC sends pk_i || C_{i+1}
  chain + skip   MC jumps over a compromised pk_a: sends pk_a (public) || pk_b || C_{b+1};
                 the satellite checks two links, installs pk_b and never installs pk_a
  signed root    no chain: MC sends pk_i || sig, where sig is an ML-DSA signature by an OFFLINE root
                 key over (counter || pk_i); the satellite stores the root public key and the counter

In all three the satellite's own key update is the chained one (identical in every variant), so the
differences come only from how mission control's new key is authorised on board.
Signed-root variants with SLH-DSA are reported by size only (no SLH-DSA library installed here):
the signature is replaced by random bytes of the FIPS 205 length and is not verified.

Run with: PQ_SATLINK_LEVEL=3 ~/opt/anaconda3/bin/python variants.py
"""
import os, sys, socket, threading
import json
import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "n_updates", "cost"))
import pq_satlink as P
import chained as CH

H = CH.H
I = CH.I
MC_SEED = CH.MC_SEED

# ---- skip: from pk_0 jump over pk_1 (compromised) straight to pk_2
SKIP_A = CH.MC_PK[1]
SKIP_B_EK, SKIP_B_DK = CH.derive_key(MC_SEED, 2)
ON_BOARD_C = CH.MC_C[1]                   # what the satellite stores before the skip

# ---- signed root: offline ML-DSA root key; satellite stores its public key and a counter
ROOT_PK, ROOT_SK = P._DSA.keygen()
COUNTER = (1).to_bytes(4, "big")
SLH = {"SLH-DSA-192s": 16224, "SLH-DSA-192f": 35664}   # FIPS 205, category-3 signature sizes (bytes)


def mc_payload(mode, sig_len=None):
    """(bytes MC sends after pk_e, its new key's decapsulation key, what the satellite must check)"""
    if mode == "chain":
        return CH.MC_PK[I] + CH.MC_C[I + 1], CH.MC_NEW_DK
    if mode == "skip":
        return SKIP_A + SKIP_B_EK + CH.MC_C[3], SKIP_B_DK
    if mode == "signed":
        sig = P.DSA.sign(ROOT_SK, COUNTER + CH.MC_PK[I])
        return CH.MC_PK[I] + sig, CH.MC_NEW_DK
    if mode == "signed_size":
        return CH.MC_PK[I] + os.urandom(sig_len), CH.MC_NEW_DK
    raise ValueError(mode)


def sat_check(mode, body):
    """the satellite's check of MC's new key; returns the key to encapsulate to"""
    L = len(P.SRV_KEM_EK)
    if mode == "chain":
        new, c_next = body[:L], body[L:]
        assert H(new + c_next) == ON_BOARD_C, "chain link does not open"
        return new
    if mode == "skip":
        a, b, c_next = body[:L], body[L:2 * L], body[2 * L:]
        assert H(a + H(b + c_next)) == ON_BOARD_C, "two links do not open"
        return b
    if mode == "signed":
        new, sig = body[:L], body[L:]
        assert P.DSA.verify(ROOT_PK, COUNTER + new, sig), "root signature does not verify"
        return new
    if mode == "signed_size":
        return body[:L]


def run(mode, sig_len=None):
    payload, new_dk = mc_payload(mode, sig_len)

    def client(w):
        peer = P.SRV_KEM_EK
        st = P.Noise(P.NOISE_NAME, b""); st.mix_hash(peer); st.mix_key(P.NO_PSK)
        pk_e, sk_e = P.hk_keygen()
        ss_sat, c_sat = P.hk_encaps(peer)
        p1 = st.enc(c_sat); st.mix_key(ss_sat)
        p1 += st.enc(P.KEY_ID + pk_e + payload)
        st.mix_hash(payload)
        w.send([p1], {"key exchange": len(pk_e), "authentication": len(c_sat) + 32 + len(P.KEY_ID),
                      "long-term key update": len(payload)})
        (p2,) = w.recv()
        n = P.HK_CT + 16
        st.mix_key(P.hk_decaps(sk_e, st.dec(p2[:n])))
        st.mix_key(P.hk_decaps(new_dk, st.dec(p2[n:2 * n])))
        box = st.dec(p2[2 * n:])
        pk_s, c_next = box[:len(CH.SAT_PK[1])], box[len(CH.SAT_PK[1]):]
        assert H(pk_s + c_next) == CH.ON_GROUND_C
        w.send([st.enc(b"")], {"authentication": 16})
        return st.split()

    def server(w):
        (p1,) = w.recv()
        st = P.Noise(P.NOISE_NAME, b""); st.mix_hash(P.SRV_KEM_EK); st.mix_key(P.NO_PSK)
        n = P.HK_CT + 16
        st.mix_key(P.hk_decaps(P.SRV_KEM_DK, st.dec(p1[:n])))
        body = st.dec(p1[n:])[2:]
        L = len(P.SRV_KEM_EK)
        pk_e, rest = body[:L], body[L:]
        new_mc = sat_check(mode, rest)
        st.mix_hash(rest)
        ss_e, c_e = P.hk_encaps(pk_e)
        p2 = st.enc(c_e); st.mix_key(ss_e)
        ss_mc, c_mc = P.hk_encaps(new_mc)
        p2 += st.enc(c_mc); st.mix_key(ss_mc)
        p2 += st.enc(CH.SAT_PK[I] + CH.SAT_C[I + 1])
        w.send([p2], {"key exchange": len(c_e), "authentication": len(c_mc) + 32,
                      "long-term key update": len(CH.SAT_PK[I]) + 48 + 16})
        (confirm,) = w.recv()
        st.dec(confirm)
        return st.split()

    lst = socket.socket(); lst.bind(("127.0.0.1", 0)); lst.listen(1)
    log, res = P.Log(), {}

    def srv():
        P._role.flight, P._role.ms = True, 0.0
        conn, _ = lst.accept()
        try:
            res["server"] = server(P.Wire(conn, log, "server"))
        except Exception as e:
            res["server"] = e
        log.tail = P.take()
        conn.close()

    th = threading.Thread(target=srv); th.start()
    c = socket.create_connection(lst.getsockname())
    err = None
    try:
        res["client"] = client(P.Wire(c, log, "client"))
    except Exception as e:
        err = e
        c.close()                                 # the ground side refused: hang up, so the satellite side stops waiting
    th.join(); c.close(); lst.close()
    if isinstance(res.get("server"), Exception):
        raise res["server"]
    if err is not None:
        raise err
    assert res["client"] == res["server"], "keys do not match"
    return log


def refused(fn):
    try:
        fn(); return False
    except Exception:
        return True


if __name__ == "__main__":
    # checks
    print("skip accepted:                        ", not refused(lambda: run("skip")))
    good = CH.MC_PK[I] + P.DSA.sign(ROOT_SK, COUNTER + CH.MC_PK[I])
    bad = P.hk_keygen()[0] + P.DSA.sign(ROOT_SK, COUNTER + CH.MC_PK[I])
    print("signed: honest accepted / thief refused:",
          P.DSA.verify(ROOT_PK, COUNTER + good[:len(CH.MC_PK[I])], good[len(CH.MC_PK[I]):]),
          not P.DSA.verify(ROOT_PK, COUNTER + bad[:len(CH.MC_PK[I])], bad[len(CH.MC_PK[I]):]))

    rows = [("Triple-KEM + chained update", run("chain")),
            ("Triple-KEM + chained update with skip", run("skip")),
            (f"Triple-KEM + update signed by offline root ({P.SUITE['dsa_name']})", run("signed"))]
    for name, L in SLH.items():
        rows.append((f"Triple-KEM + update signed by offline root ({name}) [size only]",
                     run("signed_size", L)))
    rng = np.random.default_rng(P.SEED)
    uhf, ccsds = P.LINKS["UHF AX.25"], P.LINKS["CCSDS TC/TM"]
    print(f"\non-board storage to authorise MC keys: chain 48 B (C_i) | root {len(ROOT_PK)} B public key + 4 B counter")
    print(f"{'':72s}{'bytes':>8s}{'uplink':>8s}{'UHF s':>8s}{'CCSDS s':>9s}")
    out = []
    for name, lg in rows:
        tot = sum(n for _, n, _, _ in lg)
        up = sum(n for s, n, _, _ in lg if s == "client")
        u = np.median(P.setup_times(lg, uhf, rng, 3000)); cc = np.median(P.setup_times(lg, ccsds, rng, 3000))
        print(f"{name:72s}{tot:8d}{up:8d}{u:8.2f}{cc:9.2f}")
        out.append((name, tot, up, u, cc))
    rows_out = [{"name": n, "bytes": int(t), "uplink": int(up_), "uhf_s": float(us), "ccsds_s": float(cs)}
                for n, t, up_, us, cs in out]
    with open(os.path.join(os.path.dirname(__file__), "variants_rows.json"), "w") as fh:
        json.dump(rows_out, fh, indent=1)
