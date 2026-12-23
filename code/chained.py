"""Hash-chained pre-rotation for Triple-KEM: what it costs on the link, and what the ground pays.

Same handshake as JUSTIFICACION/4_coste/prerotation.py (one-step pre-rotation), with one change:
each new long-term key travels with the NEXT LINK of a chain fixed at launch, C_{i+1}, and the
receiver checks H(pk_i || C_{i+1}) == C_i (the commitment it stored), then stores C_{i+1}.
  C_i = SHA-384(pk_i || C_{i+1}),  C_{n+1} = SHA-384("end")
Every key of the chain is derived from one offline seed: ML-KEM key_derive(64-byte seed) and an
X25519 key from the same seed (HKDF-like split with SHA-384), so the ground stores only the seed.
Mission control's chain is checked on board; the satellite's chain is checked on the ground.
"""
import hashlib, socket, threading, time
import numpy as np
import pq_satlink as P
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization

H = lambda b: hashlib.sha384(b).digest()
END = H(b"end")


def derive_key(seed, i):
    """hybrid key pair number i of a chain, from the chain's seed"""
    s = hashlib.sha512(seed + i.to_bytes(4, "big")).digest()            # 64-byte ML-KEM seed (d || z)
    ek, dk = P._KEM.key_derive(s)                                    # FIPS 203 seed-based key generation
    x = X25519PrivateKey.from_private_bytes(H(b"x25519" + s)[:32])
    xpk = x.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return ek + xpk, (dk, x)


def build_chain(seed, n):
    """public keys pk_1..pk_n and commitments C_1..C_{n+1} (index 0 unused)"""
    pks = [None] + [derive_key(seed, i)[0] for i in range(1, n + 1)]
    C = [None] * (n + 2)
    C[n + 1] = END
    for i in range(n, 0, -1):
        C[i] = H(pks[i] + C[i + 1])
    return pks, C


N = 4
MC_SEED, SAT_SEED = b"\x01" * 32, b"\x02" * 32
MC_PK, MC_C = build_chain(MC_SEED, N)
SAT_PK, SAT_C = build_chain(SAT_SEED, N)
I = 1                                          # this update installs key number 1 of each chain
MC_NEW_EK, MC_NEW_DK = derive_key(MC_SEED, I)
ON_BOARD_C = MC_C[I]                           # stored on the satellite at launch
ON_GROUND_C = SAT_C[I]                         # stored on the ground
SEND_MC = [MC_NEW_EK, MC_C[I + 1]]             # what mission control presents (tests change it)


def client(w):
    peer = P.SRV_KEM_EK
    new = SEND_MC[0] + SEND_MC[1]                          # new key + next link of the chain
    st = P.Noise(P.NOISE_NAME, b"")
    st.mix_hash(peer)
    st.mix_key(P.NO_PSK)
    pk_e, sk_e = P.hk_keygen()
    ss_sat, c_sat = P.hk_encaps(peer)
    p1 = st.enc(c_sat)
    st.mix_key(ss_sat)
    p1 += st.enc(P.KEY_ID + pk_e + new)
    st.mix_hash(SEND_MC[0])
    w.send([p1], {"key exchange": len(pk_e), "authentication": len(c_sat) + 32 + len(P.KEY_ID),
                  "long-term key update": len(new)})
    (p2,) = w.recv()
    n = P.HK_CT + 16
    st.mix_key(P.hk_decaps(sk_e, st.dec(p2[:n])))
    st.mix_key(P.hk_decaps(MC_NEW_DK, st.dec(p2[n:2 * n])))
    box = st.dec(p2[2 * n:])
    pk_s, c_next = box[:len(SAT_PK[1])], box[len(SAT_PK[1]):]
    assert H(pk_s + c_next) == ON_GROUND_C, "satellite's new key does not open the next link"
    w.send([st.enc(b"")], {"authentication": 16})
    return st.split()


def server(w):
    (p1,) = w.recv()
    st = P.Noise(P.NOISE_NAME, b"")
    st.mix_hash(P.SRV_KEM_EK)
    st.mix_key(P.NO_PSK)
    n = P.HK_CT + 16
    st.mix_key(P.hk_decaps(P.SRV_KEM_DK, st.dec(p1[:n])))
    body = st.dec(p1[n:])[2:]                               # drop the key id
    L = len(P.SRV_KEM_EK)
    pk_e, new_mc, c_next = body[:L], body[L:2 * L], body[2 * L:]
    assert H(new_mc + c_next) == ON_BOARD_C, "mission control's new key does not open the next link"
    st.mix_hash(new_mc)
    ss_e, c_e = P.hk_encaps(pk_e)
    p2 = st.enc(c_e)
    st.mix_key(ss_e)
    ss_mc, c_mc = P.hk_encaps(new_mc)
    p2 += st.enc(c_mc)
    st.mix_key(ss_mc)
    p2 += st.enc(SAT_PK[I] + SAT_C[I + 1])
    w.send([p2], {"key exchange": len(c_e), "authentication": len(c_mc) + 32,
                  "long-term key update": len(SAT_PK[I]) + 48 + 16})
    (confirm,) = w.recv()
    st.dec(confirm)
    return st.split()


def handshake():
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
    try:
        res["client"] = client(P.Wire(c, log, "client"))
    except Exception:
        c.close(); th.join(); lst.close()
        if isinstance(res.get("server"), Exception):
            raise res["server"]
        raise
    th.join(); c.close(); lst.close()
    if isinstance(res["server"], Exception):
        raise res["server"]
    assert res["client"] == res["server"], "keys do not match"
    return log


def refused(present):
    """True if the satellite refuses mission control presenting (key, next link) = present"""
    global SEND_MC
    keep = SEND_MC
    SEND_MC = present
    try:
        handshake()
        return False
    except Exception:
        return True
    finally:
        SEND_MC = keep


if __name__ == "__main__":
    runs = 3000
    rng = np.random.default_rng(P.SEED)
    thief_ek = P.hk_keygen()[0]
    print("honest update accepted:          ", not refused(SEND_MC))
    print("thief's key refused:             ", refused([thief_ek, MC_C[I + 1]]))
    print("honest key + poisoned link refused:", refused([MC_NEW_EK, H(b"attacker's commitment")]))
    logs = {"Triple-KEM": P.handshake("kem_pre"), "Triple-KEM + key update": P.handshake("kem_pre_update"),
            "Triple-KEM + chained pre-rotated update": handshake()}
    uhf, ccsds = P.LINKS["UHF AX.25"], P.LINKS["CCSDS TC/TM"]
    print(f"{'':42s}{'bytes':>8s}{'uplink':>8s}{'UHF s':>8s}{'CCSDS s':>9s}")
    for name, lg in logs.items():
        tot = sum(n for _, n, _, _ in lg)
        up = sum(n for s, n, _, _ in lg if s == "client")
        print(f"{name:42s}{tot:8d}{up:8d}{np.median(P.setup_times(lg, uhf, rng, runs)):8.2f}"
              f"{np.median(P.setup_times(lg, ccsds, rng, runs)):9.2f}")
    # ground cost of building a chain from the seed (pure Python kyber_py: an upper bound)
    for n in (16, 64):
        t0 = time.perf_counter(); build_chain(b"\x07" * 32, n); dt = time.perf_counter() - t0
        print(f"build chain n={n}: {dt:.2f} s  ({dt / n * 1e3:.1f} ms per link)")
