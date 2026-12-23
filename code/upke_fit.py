"""Pass fit of ONE updatable-encryption (UPKE) ciphertext sent alone on the uplink, by size only.
Sizes: Table 5 of the survey ePrint 2026/583, smaller bounded lattice scheme, for 2^5, 2^10 and 2^20
updates. No handshake is counted and no processing time. Same link model and passes as the other
scripts (pq_satlink.setup_times, mission_analysis.reference_passes); a case fits a pass that lasts at
least its median time. figure_theft_and_fit.py reads the file this writes (upke_fit.json).
Run with: PQ_SATLINK_LEVEL=3 python upke_fit.py
"""
import json, os
import numpy as np
import pq_satlink as P
import mission_analysis as ma

HERE = os.path.dirname(os.path.abspath(__file__))
SIZES = {"2^5": 44900, "2^10": 60100, "2^20": 86900}
RATES = [1200, 2400]

if __name__ == "__main__":
    rng = np.random.default_rng(1)
    _, dur = ma.reference_passes()
    uhf = P.LINKS["UHF AX.25"]
    out = {}
    for name, n in SIZES.items():
        log = P.Log([("client", n, {}, 0.0)])
        for r in RATES:
            link = P.variant(uhf, up=P.at_rate(uhf["up"], r), down=P.at_rate(uhf["down"], r))
            t = P.setup_times(log, link, rng, 600)
            med = float(np.median(t)); fit = float(100 * np.mean(dur >= med))
            out[f"{name} @ {r}"] = dict(bytes=n, rate=r, seconds=med, fit=fit, completed=float(100 * np.isfinite(t).mean()))
            print(f"UPKE {name:5s} updates {n:6d} B  UHF {r / 1000:.1f} kbit/s  {med:7.1f} s  fits {fit:5.1f}% of {len(dur)} passes")
    json.dump(out, open(os.path.join(HERE, "upke_fit.json"), "w"), indent=1)
