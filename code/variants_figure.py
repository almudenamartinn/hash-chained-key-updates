"""Pass fit of the three ways to authorise a new key (variants.py), at the slow link rates used in
figures_proposal.py, and a figure. Same passes: mission_analysis.reference_passes().
Run with: PQ_SATLINK_LEVEL=3 ~/opt/anaconda3/bin/python variants_figure.py
"""
import os, sys, json
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import variants as V
P = V.P
import mission_analysis as ma

rng = np.random.default_rng(1)
_, dur = ma.reference_passes()
logs = {
    "chained update": V.run("chain"),
    "chained, with skip": V.run("skip"),
    "signed by offline root\n(ML-DSA-65)": V.run("signed"),
    "signed by offline root\n(SLH-DSA-192s, size only)": V.run("signed_size", V.SLH["SLH-DSA-192s"]),
}
uhf, tc = P.LINKS["UHF AX.25"], P.LINKS["CCSDS TC/TM"]
cases = {
    "UHF AX.25": [(f"{r/1000:.1f} kbit/s", P.variant(uhf, up=P.at_rate(uhf["up"], r), down=P.at_rate(uhf["down"], r)))
                  for r in [1200, 2400, 4800, 9600]],
    "CCSDS TC/TM (uplink rate)": [(f"{s/1000:.0f} ksym/s", P.variant(tc, up=P.at_rate(tc["up"], s * 7 / 8)))
                                  for s in [1000, 2000, 4000, 8000]],
}
res = {}
for name, lg in logs.items():
    tot = sum(n for _, n, _, _ in lg)
    for link, rates in cases.items():
        for lab, l in rates:
            t = P.setup_times(lg, l, rng, 600)
            med = np.median(t)
            res[(name, link, lab)] = (med, 100 * np.mean(dur >= med))
            print(f"{name.replace(chr(10),' '):48s} {tot:6d} B  {link:26s} {lab:11s} {med:7.1f} s  fits {res[(name, link, lab)][1]:5.1f}% of passes")

json.dump([dict(name=n.replace(chr(10), " "), bytes=sum(b for _, b, _, _ in logs[n]), link=l, rate=lab, seconds=float(v[0]), fit=float(v[1]))
           for (n, l, lab), v in res.items()], open(os.path.join(HERE, "variants_fit.json"), "w"), indent=1)
COL = ["#1f5fbf", "#5fa8e8", "#d9822b", "#a33b20"]
fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.6), dpi=200, sharey=True)
w = 0.2
for ax, (link, rates) in zip(axes, cases.items()):
    x = np.arange(len(rates))
    for k, name in enumerate(logs):
        med = [res[(name, link, lab)][0] for lab, _ in rates]
        ax.bar(x + (k - 1.5) * w, med, w, color=COL[k], label=name if ax is axes[0] else None)
    ax.axhline(np.median(dur), color="0.3", lw=1.1, ls="--")
    ax.axhline(dur.min(), color="#c0392b", lw=1.1, ls=":")
    ax.text(len(rates) - 0.45, np.median(dur) * 1.08, f"median pass {np.median(dur):.0f} s", ha="right", fontsize=8, color="0.3")
    ax.text(len(rates) - 0.45, dur.min() * 0.82, f"shortest pass {dur.min():.0f} s", ha="right", va="top", fontsize=8, color="#c0392b")
    ax.set_xticks(x, [lab for lab, _ in rates], fontsize=9)
    ax.set_yscale("log"); ax.set_ylim(2, 5000)
    ax.set_title(link, loc="left", fontsize=11)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
axes[0].set_ylabel("time for handshake + key update (s, median, log)")
axes[0].legend(fontsize=7.8, frameon=False, loc="upper left", ncol=2)
fig.suptitle("Authorising a new key: hash chain (with or without skip) vs a signature from an offline root key",
             x=0.01, ha="left", fontsize=12)
fig.text(0.01, -0.05,
         "Measured with pq_satlink.py at NIST category 3 (ML-KEM-768 + X25519), median of 600 simulated runs, all packets, both directions. "
         "ML-DSA-65 signature produced and verified for real; SLH-DSA-192s by size only (16,224 B, FIPS 205).\n"
         f"Passes: {ma.MISSION_LABEL}, {len(dur)} passes in {ma.DAYS} days (GMAT). "
         "On board: the chain stores one 48-byte commitment; the signed variant stores a 1,952-byte ML-DSA-65 public key and a counter.",
         fontsize=6.4, color="0.35")
fig.tight_layout()
for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"variants_links.{e}"), bbox_inches="tight")
