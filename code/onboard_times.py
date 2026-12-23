"""onboard_times.py -- processing time on the satellite, per case, on a Cortex-M4 and on STF-1's computer.

1. Counts the satellite's operations in each case of extensions.py (the same handshakes, run for real):
   ML-KEM and X25519 operations are counted where pq_satlink.py charges them; HQC operations of the
   size-only stand-in are counted here, since extensions.py charges no HQC time.
2. Times per operation on an ARM Cortex-M4:
   - ML-KEM-768 and X25519: pq_satlink.FLIGHT_MS (wolfSSL benchmarks, STM32 at 168 MHz), as in the paper.
   - HQC-192 and the signatures of the signing-root variants: pqm4 cycle counts
     (github.com/mupq/pqm4: cycle counts in benchmarks.md, read on 20 Dec 2026), converted at 168 MHz.
     pqm4's README states the counts were obtained at 24 MHz "to avoid wait cycles"; at 168 MHz flash wait states add cycles, so these times are
     LOWER bounds for a 168 MHz part. HQC-192 is pqm4's only HQC-192 row ("clean", portable C).
3. A ROUGH sensitivity: Cortex-M4 times scaled by Dhrystone to an Atmel AT32UC3C (the NanoMind A3200
   of 19_dec/triple_kem_us_stf1/stf1_triple_kem.py): 210 DMIPS for the STM32F407 at 168 MHz; 91 DMIPS
   at 66 MHz and 49 DMIPS at 33 MHz for the AT32UC3C. STF-1's computer IS a NanoMind A3200 (Morris et al.,
   AIAA SciTech 2016, NTRS 20160000365, Sec. III.A), but its clock is not published and these DMIPS
   figures are NOT VERIFIED (20 Dec 2026); the paper therefore uses only the Cortex-M4 times. Dhrystone says
   little about lattice or code-based arithmetic. Not charged here or in the link model: the
   derivation of the satellite's own next key in an update (one ML-KEM and one X25519 key generation,
   12 ms on the Cortex-M4).

Run:  PQ_SATLINK_LEVEL=3 python onboard_times.py     (writes onboard_times.json)
"""
import os, sys, json, threading
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "n_updates", "cost"))
import pq_satlink as P
import extensions as E

M4_MHZ = 168.0
PQM4_CYCLES = {   # pqm4 benchmarks.md, AVG cycles (implementation in brackets)
    "hqc192_keygen": 161_458_617, "hqc192_encaps": 323_146_261, "hqc192_decaps": 486_156_251,    # hqc-192 [clean]
    "mlkem768_encaps_pqm4": 658_754, "mlkem768_decaps_pqm4": 707_827,                            # ml-kem-768 [m4fspeed]
    "verify_ml-dsa-65": 2_415_944,                    # ml-dsa-65 [m4f]
    "verify_fn-dsa-512 (Falcon-512, level 1)": 396_949,   # fndsa_provisional-512 [m4f]
    "verify_fn-dsa-1024 (Falcon-1024, level 5)": 793_856, # fndsa_provisional-1024 [m4f]
    "verify_mayo-2": 6_028_386, "verify_mayo-3": 28_446_810,   # [m4f]
    "verify_slh-dsa-sha2-192s": 13_494_855,           # sphincs-sha2-192s-simple [clean]
}
ms_m4 = lambda cycles: cycles / (M4_MHZ * 1e3)
M4_DMIPS = 210.0
A3200 = {"A3200 at 64 MHz": M4_DMIPS / (91.0 * 64 / 66),
         "A3200 at 32 MHz": M4_DMIPS / (49.0 * 32 / 33),
         "A3200 at 8 MHz": M4_DMIPS / (49.0 * 8 / 33)}

# ---- count the satellite's operations (only on the satellite's thread, where P._role.flight is set)
counts = {}
_spend = P.spend
def spend(op):
    if getattr(P._role, "flight", False):
        counts[op] = counts.get(op, 0) + 1
    _spend(op)
P.spend = spend
for name in ("keygen", "encaps", "decaps"):
    f = getattr(E.HQC, name)
    def wrap(*a, _f=f, _n=name):
        if getattr(P._role, "flight", False):
            counts["hqc_" + _n] = counts.get("hqc_" + _n, 0) + 1
        return _f(*a)
    setattr(E.HQC, name, staticmethod(wrap))

by_log = {}
orig_run = E.run
def run(*a, **k):
    counts.clear()
    log = orig_run(*a, **k)
    by_log[id(log)] = dict(counts)
    return log
E.run = run
rows = E.scenarios()
per_case = [by_log[id(log)] for _, _, log in rows]

HQC_MS = {"hqc_keygen": ms_m4(PQM4_CYCLES["hqc192_keygen"]), "hqc_encaps": ms_m4(PQM4_CYCLES["hqc192_encaps"]),
          "hqc_decaps": ms_m4(PQM4_CYCLES["hqc192_decaps"])}
out = []
print(f"Satellite processing per case. Cortex-M4 at {M4_MHZ:g} MHz: ML-KEM/X25519 from pq_satlink (wolfSSL), "
      f"HQC-192 from pqm4 (lower bound). A3200: Dhrystone scaling x{A3200['A3200 at 64 MHz']:.2f} / "
      f"x{A3200['A3200 at 32 MHz']:.2f} / x{A3200['A3200 at 8 MHz']:.2f}.")
print(f"{'case':55s} {'operations on the satellite':52s} {'M4 ms':>8s} {'64MHz s':>8s} {'32MHz s':>8s} {'8MHz s':>8s}")
for (group, name, log), c in zip(rows, per_case):
    ms = sum(n * P.FLIGHT_MS[op] for op, n in c.items() if op in P.FLIGHT_MS) + \
         sum(n * HQC_MS[op] for op, n in c.items() if op in HQC_MS)
    ops = ", ".join(f"{n}x {op}" for op, n in sorted(c.items()))
    row = dict(group=group, name=name, ops=c, m4_ms=ms, **{k: ms * f / 1e3 for k, f in A3200.items()})
    out.append(row)
    print(f"{name:55s} {ops:52s} {ms:8.0f} {row['A3200 at 64 MHz']:8.2f} {row['A3200 at 32 MHz']:8.2f} {row['A3200 at 8 MHz']:8.2f}")

print("\nOne signature verification on the satellite (signing-root variants), pqm4 cycles:")
sig = []
for k, cyc in PQM4_CYCLES.items():
    if k.startswith("verify_"):
        ms = ms_m4(cyc)
        sig.append(dict(scheme=k[7:], cycles=cyc, m4_ms=ms, **{a: ms * f for a, f in A3200.items()}))
        print(f"  {k[7:]:40s} {cyc:>12,d} cycles  {ms:8.1f} ms on the M4  {ms * A3200['A3200 at 32 MHz']:8.1f} ms on the A3200 at 32 MHz")
print(f"\nCheck: ML-KEM-768 encaps/decaps, wolfSSL {P.FLIGHT_MS['kem_encaps']:.1f}/{P.FLIGHT_MS['kem_decaps']:.1f} ms vs pqm4 m4fspeed "
      f"{ms_m4(PQM4_CYCLES['mlkem768_encaps_pqm4']):.1f}/{ms_m4(PQM4_CYCLES['mlkem768_decaps_pqm4']):.1f} ms at 168 MHz.")
json.dump(dict(cases=out, signatures=sig, a3200_factor=A3200, pqm4_cycles=PQM4_CYCLES),
          open(os.path.join(HERE, "onboard_times.json"), "w"), indent=1)
