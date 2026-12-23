"""Figure: hash chain vs Merkle tree when keys must be skipped. Values are read from merkle_rows.json,
which merkle_vs_chain.py writes: run that first."""
import json, os
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
rows = json.load(open(os.path.join(HERE, "merkle_rows.json")))
import mission_analysis as ma
_, dur = ma.reference_passes()
SHORTEST_PASS_S = float(ma.long_passes(dur).min())      # shortest pass of at least 2 min


def series(design, logn=0):
    r = sorted((x for x in rows if x["design"] == design and x["logn"] == logn), key=lambda x: x["skipped"])
    return (np.array([x["skipped"] for x in r]), np.array([x["bytes"] for x in r]) / 1000,
            np.array([x["seconds"] for x in r]), np.array([x["fit"] for x in r]))


BLUE, NAVY, ORANGE, LIGHT, RED = "#8fb8ea", "#1f5fbf", "#d9822b", "#f0b27a", "#c0392b"
LINES = [("chain", 0, "--o", BLUE, 1.6, "hash chain, skipped keys sent whole"),
         ("digest chain", 0, "-o", NAVY, 2.2, "hash chain of key digests"),
         ("tree", 16, "-s", ORANGE, 2.0, "Merkle tree, 2¹⁶ keys"),
         ("tree", 10, "--^", LIGHT, 1.6, "Merkle tree, 2¹⁰ keys")]

fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4.3), dpi=200)
for design, logn, fmt, col, lw, lab in LINES:
    k, kb, sec, fit = series(design, logn)
    a.plot(k, kb, fmt, color=col, lw=lw, label=lab)
    b.plot(k, sec, fmt, color=col, lw=lw)
for ax, lab in ((a, "handshake + update (kB)"), (b, "time at UHF 1.2 kbit/s (s, median)")):
    ax.set_xticks(series("chain")[0]); ax.set_xlabel("keys skipped in one update"); ax.set_ylabel(lab)
    for s in ("top", "right"): ax.spines[s].set_visible(False)

k, whole_kb, whole_s, whole_fit = series("chain")
_, dig_kb, dig_s, _ = series("digest chain")
_, t16_kb, _, _ = series("tree", 16)
a.set_ylim(0, 30); b.set_ylim(0, 260)
a.annotate(f"routine update:\nboth chains {dig_kb[0]:.1f} kB < tree {t16_kb[0]:.1f} kB", xy=(0, dig_kb[0]), xytext=(3.5, 2.0),
           fontsize=8.5, arrowprops=dict(arrowstyle="->", color="0.4"))
a.text(k[-1], whole_kb[-1] + 0.8, f"+{(whole_kb[1] - whole_kb[0]):.1f} kB per\nskipped key", ha="right", fontsize=8.5, color="#5b8fd0")
a.text(k[-1], dig_kb[-1] + 1.6, f"+{(dig_kb[1] - dig_kb[0]) * 1000:.0f} B per skipped key;\ntree: constant", ha="right", fontsize=8.5, color=NAVY)
b.axhline(SHORTEST_PASS_S, color=RED, ls=":", lw=1.2)
b.text(k[-1], SHORTEST_PASS_S - 14, f"shortest pass over 2 min, {SHORTEST_PASS_S:.0f} s", color=RED, fontsize=8.5, ha="right")
if whole_fit[-1] < whole_fit[0]:
    b.text(k[-1] - 3.4, whole_s[-1] - 4, f"fits only {whole_fit[-1]:.1f}%\nof passes", ha="right", va="top", fontsize=8.5, color="#5b8fd0")
a.set_title("(a) Bytes on the link", loc="left", fontsize=11)
b.set_title("(b) Does it fit in a pass?", loc="left", fontsize=11)
a.legend(frameon=False, fontsize=8.5, loc="upper left")
fig.suptitle("Skipping compromised keys: a chain of key digests pays 48 B per key, the Merkle tree a fixed proof",
             x=0.01, ha="left", fontsize=12)
fig.text(0.01, -0.07,
         "Measured with pq_satlink.py at NIST category 3 (ML-KEM-768 + X25519), handshake + key update, both directions, 8 B local framing per message. "
         "Tree: SHA-384, proof of log2(n) hashes, satellite stores root + depth + index.\n"
         "Chain of key digests: D_i = H(H(pk_i) || D_{i+1}); a skipped key travels as its 48-byte digest; satellite stores one commitment and no index.\n"
         f"Times: median of 400 simulated runs, UHF AX.25 at 1.2 kbit/s (256-byte frames, 5% frame loss). Passes: {ma.MISSION_LABEL}, {len(dur)} passes in {ma.DAYS} days (GMAT).",
         fontsize=6.4, color="0.35")
fig.tight_layout()
for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"merkle_vs_chain.{e}"), bbox_inches="tight")
