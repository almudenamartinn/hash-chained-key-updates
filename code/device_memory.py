"""device_memory.py -- memory of the DEVICE during one chained update: the satellite (Triple-KEM, Section 5
of the paper) and the RTU (KEMTLS-PDK, kemtls_pdk_demo.py).

Two numbers per device:
  1. Python heap peak (tracemalloc) of the device's own steps, replayed alone in this process with the
     same functions as the handshake (so nothing of the other side is counted). Pure-Python ML-KEM:
     an upper indication, not a device figure.
  2. A RAM figure for a Cortex-M4 device in C: the SUM OF THE LISTED ITEMS, not a bound.
       - persistent state: exact sizes of what the device stores;
       - secrets and keys it holds during the handshake (exact sizes);
       - the message buffers that are needed at the same time (measured sizes);
       - one ML-KEM-768 operation, from pqm4's benchmarks.md "Memory Evaluation" table (bytes; read on
         20 Dec 2026). pqm4's README says it benchmarks stack usage and that its stack measurement does
         not include keys, ciphertexts and other memory allocated outside the procedures; we count those
         separately above.
     Not counted: X25519, SHA-384 and AES-GCM, the rest of the firmware, and the Python heap figure says
     little about a device (tracemalloc does not see allocations inside the cryptography library's C
     code, and pure-Python ML-KEM is mostly object overhead).
"""
import os, sys, tracemalloc

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "section4"))
sys.path.insert(0, os.path.join(HERE, "..", "n_updates", "cost"))
os.environ.setdefault("PQ_SATLINK_LEVEL", "3")
os.environ.setdefault("MPLBACKEND", "Agg")

# pqm4 benchmarks.md, "Memory Evaluation" / "Key Encapsulation Schemes", bytes (read 20 Dec 2026)
PQM4_MEM = {  # implementation: (key generation, encapsulation, decapsulation)
    "ml-kem-768 clean":    (10_248, 13_384, 14_480),
    "ml-kem-768 m4fspeed": (5_396, 6_468, 6_452),
    "ml-kem-768 m4fstack": (2_820, 2_860, 2_844),
}
MLKEM768_DK, MLKEM768_EK = 2400, 1184          # FIPS 203 sizes
X25519_SK = 32


def peak(fn):
    tracemalloc.start(); tracemalloc.reset_peak()
    base = tracemalloc.get_traced_memory()[0]
    fn()
    p = tracemalloc.get_traced_memory()[1] - base
    tracemalloc.stop()
    return p


def satellite():
    import extensions as E, keychain as K, chained as CH
    m = E.Mission()
    log = m.update()                                            # one real chained update (both sides, TCP)
    sizes = [(side, n) for side, n, *_ in log]
    # the satellite is the 'server' side of extensions.run: it receives the update and checks it
    m2 = E.Mission()
    up = m2.mc.opening(0, 1, 0)
    pk_e, _ = E.MLKEM.keygen()
    sat_pk, sat_dk = m2.launch[1]
    _, c_sat = E.MLKEM.encaps(sat_pk)
    seed = os.urandom(32)

    def steps():
        E.MLKEM.decaps(sat_dk, c_sat)                           # its own long-term key
        fam, pk, _ = m2.sat.check(up)                           # the chain check (hash calls only)
        E.MLKEM.encaps(pk_e)                                    # ephemeral
        E.MLKEM.encaps(pk)                                      # to the NEW ground key
        m2.sat.install()
        CH.derive_key(seed, 1)                                  # its own next key, from its seed

    return sizes, peak(steps), peak(lambda: m2.sat.check(m2.mc.opening(1, 2, 0)) and m2.sat.install())


def rtu():
    import kemtls_pdk_demo as D
    kem = D.HybridKEM
    cc = D.ControlCentre(kem, [os.urandom(32) for _ in range(2)])
    r = D.RTU(kem, cc.pk(0), cc.chain.head())
    body = cc.chain.opening(0, 1)
    _, ct_e = kem.encaps(kem.keygen()[0])

    def steps():
        pk_e, sk_e = kem.keygen()                               # ephemeral
        kem.encaps(r.pk)                                        # to the stored server key
        kem.decaps(sk_e, ct_e)
        _, pk_n, _ = r.v.check(body)                            # the chain check
        kem.encaps(pk_n)                                        # to the NEXT server key
        r.v.install()
    return peak(steps), r.persistent_bytes()


def show(title, items, ops):
    print(title)
    for name, b in items:
        print(f"    {name:58s} {b:7,d} B")
    base = sum(b for _, b in items)
    for impl in ("m4fstack", "m4fspeed"):
        o = max(PQM4_MEM["ml-kem-768 " + impl])
        print(f"    + one ML-KEM-768 operation, pqm4 {impl:8s}{'':20s} {o:7,d} B   -> sum {base + o:,} B ({(base + o)/1024:.1f} KiB)")


if __name__ == "__main__":
    sizes, sat_py, sat_chain_py = satellite()
    rtu_py, rtu_state = rtu()
    p1 = sizes[0][1]; p2 = sizes[1][1]
    print("Satellite, Triple-KEM with chained update (NIST category 3, hybrid ML-KEM-768 + X25519)")
    print("  messages (side, bytes):", sizes)
    show("  RAM, sum of the listed items:", [
        ("stored: ground key", 1216), ("stored: commitment (the chain)", 48),
        ("stored: own secret key", MLKEM768_DK + X25519_SK),
        ("held until install: own NEXT secret key", MLKEM768_DK + X25519_SK),
        ("held until install: own NEXT public key", MLKEM768_EK + 32),
        ("buffer: packet 1 (received, needed while building packet 2)", p1),
        ("buffer: packet 2 (sent)", p2)], None)
    print(f"  Python heap peak, satellite steps alone: {sat_py/1e3:.1f} kB; chain check + install: {sat_chain_py/1e3:.2f} kB"
          " (indicative only, see docstring)")
    print("\nRTU, KEMTLS-PDK-style handshake with chained update (hybrid ML-KEM-768 + X25519)")
    show("  RAM, sum of the listed items:", [
        ("stored: key id + server key + commitment", rtu_state),
        ("held from F1 to F2: ephemeral secret key", MLKEM768_DK + X25519_SK),
        ("buffer: F2 (received, holds the next key; needed while building F3)", 2401),
        ("buffer: F3 (sent)", 1120)], None)
    print(f"  Python heap peak, RTU steps alone: {rtu_py/1e3:.1f} kB (indicative only)")
    print("\npqm4 ML-KEM-768 memory table (bytes, keygen/encaps/decaps):", PQM4_MEM)
    print("Not counted: X25519, SHA-384, AES-GCM, the rest of the firmware; code size (flash).")
