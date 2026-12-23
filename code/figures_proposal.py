"""Three figures for the hash-chained pre-rotation proposal.
 1. proposal_mechanism: how it works (chain at launch, one update, what the attacker cannot do)
 2. proposal_links:     handshake + chained update on constrained links vs real pass durations
 3. proposal_bound:     how a longer chain makes the bound irrelevant (and what it costs)
Numbers: chained.py (this folder; measured with pq_satlink.py, cat. 3, ML-KEM-768 + X25519),
mission_analysis.py (the reference mission and its passes).
"""
import time
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import pq_satlink as P
import mission_analysis as ma
import chained as CH

OUT = "./"
BLUE, RED, ORANGE, GREY, GREEN = "#1240e0", "#c4231a", "#a45d00", "0.45", "#1a7f37"

# ---------------------------------------------------------------- 1. mechanism
fig, ax = plt.subplots(figsize=(11, 6.2), dpi=200)
ax.set_xlim(0, 1); ax.set_ylim(0, 1); ax.axis("off")

def rbox(x, y, w, h, text, ec="black", fc="white", fs=9, weight="normal", color="black"):
    ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0.008", ec=ec, fc=fc, lw=1.2))
    ax.text(x, y, text, ha="center", va="center", fontsize=fs, weight=weight, color=color)

def arr(x0, y0, x1, y1, c="black", ls="-", text=None, dy=0.02, fs=8.5):
    ax.annotate("", xy=(x1, y1), xytext=(x0, y0), arrowprops=dict(arrowstyle="-|>", color=c, lw=1.3, ls=ls, mutation_scale=11))
    if text:
        ax.text((x0 + x1) / 2, (y0 + y1) / 2 + dy, text, ha="center", fontsize=fs, color=c)

ax.text(0.0, 0.97, "(a) Before launch, on the ground (offline)", fontsize=11, weight="bold")
rbox(0.07, 0.83, 0.11, 0.07, "one secret\nseed", ec=BLUE, fc="#eef2ff")
xs = [0.24, 0.42, 0.60, 0.80]
labs = ["pk₁", "pk₂", "…", "pkₙ"]
for x, l in zip(xs, labs):
    rbox(x, 0.88, 0.1, 0.05, l, ec=BLUE) if l != "…" else ax.text(x, 0.88, "…", ha="center", va="center", fontsize=12)
    arr(0.125, 0.85, x - 0.05, 0.88, c=BLUE) if l == "pk₁" else None
ax.text(0.40, 0.93, "keys derived from the seed (ML-KEM key generation is deterministic)", fontsize=8, color=BLUE, ha="center")
cl = ["C₁", "C₂", "…", "Cₙ"]
for x, l in zip(xs, cl):
    if l == "…":
        ax.text(x, 0.75, "…", ha="center", va="center", fontsize=12); continue
    rbox(x, 0.75, 0.1, 0.05, l, ec="black", fc="#f4f4f4", weight="bold")
    arr(x, 0.855, x, 0.778)
rbox(0.95, 0.75, 0.07, 0.05, "end", ec=GREY, color=GREY)
for a, b in [(0.42, 0.24), (0.60, 0.42), (0.80, 0.60), (0.95, 0.80)]:
    arr(a - 0.05 if a != 0.95 else a - 0.035, 0.75, b + 0.05, 0.75)
ax.text(0.52, 0.69, "Cᵢ = H(pkᵢ ‖ Cᵢ₊₁): each commitment binds a key AND all the keys after it",
        ha="center", fontsize=9.5)
rbox(0.24, 0.60, 0.25, 0.06, "satellite stores pk₀ and only C₁ (48 B)", ec="black", fc="#fff8e6", weight="bold")
arr(0.24, 0.722, 0.24, 0.632)

ax.text(0.0, 0.50, "(b) Update i, over the link", fontsize=11, weight="bold")
ax.text(0.10, 0.44, "Ground station", fontsize=10, weight="bold", color=BLUE, ha="center")
ax.text(0.86, 0.44, "Satellite", fontsize=10, weight="bold", ha="center")
arr(0.17, 0.38, 0.75, 0.38, c=BLUE, text="new key pkᵢ  ‖  next link Cᵢ₊₁   (inside the Triple-KEM handshake)")
rbox(0.86, 0.30, 0.24, 0.10, "H(pkᵢ ‖ Cᵢ₊₁) = stored Cᵢ ?\nyes → install pkᵢ, store Cᵢ₊₁", ec=GREEN, fc="#eaf6ec")
ax.text(0.0, 0.20, "(c) An attacker who stole the current key and the psk", fontsize=11, weight="bold", color=RED)
arr(0.17, 0.13, 0.75, 0.13, c=RED, text="its own key pk_A  ‖  its own link x", dy=0.02)
rbox(0.86, 0.13, 0.24, 0.07, "H(pk_A ‖ x) ≠ Cᵢ → refused", ec=RED, fc="#fdecea", color=RED)
arr(0.17, 0.045, 0.75, 0.045, c=RED, ls="--", text="honest pkᵢ  ‖  its own link x  (the one-step attack)", dy=0.018)
ax.text(0.86, 0.045, "H(pkᵢ ‖ x) ≠ Cᵢ → also refused", ha="center", va="center", fontsize=9, color=RED)
fig.suptitle("Hash-chained pre-rotation: every commitment is fixed at launch, so none can be planted online",
             x=0.01, ha="left", fontsize=12.5, y=1.01)
fig.tight_layout()
for e in ("png", "pdf"):
    fig.savefig(OUT + f"proposal_mechanism.{e}", bbox_inches="tight")
plt.close(fig)

# ---------------------------------------------------------------- 2. constrained links
rng = np.random.default_rng(1)
_, dur = ma.reference_passes()
log = CH.handshake()
uhf, tc = P.LINKS["UHF AX.25"], P.LINKS["CCSDS TC/TM"]
cases = {
    "UHF AX.25": [(f"{r/1000:.1f}\nkbit/s", P.variant(uhf, up=P.at_rate(uhf["up"], r), down=P.at_rate(uhf["down"], r)))
                  for r in [1200, 2400, 4800, 9600]],
    "CCSDS TC/TM (uplink rate)": [(f"{s/1000:.0f} ksym/s", P.variant(tc, up=P.at_rate(tc["up"], s * 7 / 8)))
                                  for s in [1000, 2000, 4000, 8000]],
}
fig, axes = plt.subplots(1, 2, figsize=(11, 4.5), dpi=200, sharey=True)
for ax, (name, rates) in zip(axes, cases.items()):
    med, fits = [], []
    for lab, link in rates:
        t = P.setup_times(log, link, rng, 600)
        med.append(np.median(t)); fits.append(100 * np.mean(dur >= med[-1]))
        print(f"{name:28s} {lab.replace(chr(10),' '):12s} {med[-1]:7.1f} s  fits {100*np.mean(dur >= med[-1]):5.1f}% of passes")
    x = np.arange(len(rates))
    ax.bar(x, med, color=ORANGE, width=0.55)
    for xi, m, f in zip(x, med, fits):
        ax.text(xi, m * 1.15, f"{m:.0f} s\nfits {f:.1f}%", ha="center", fontsize=8.5)
    ax.axhline(np.median(dur), color=BLUE, lw=1.3, ls="--")
    ax.axhline(dur.min(), color=RED, lw=1.3, ls=":")
    ax.text(len(rates) - 0.5, np.median(dur) * 1.08, f"median pass {np.median(dur):.0f} s", ha="right", fontsize=8.5, color=BLUE)
    ax.text(len(rates) - 0.5, dur.min() * 0.8, f"shortest pass {dur.min():.0f} s", ha="right", fontsize=8.5, color=RED, va="top")
    ax.set_xticks(x, [r for r, _ in rates], fontsize=9)
    ax.set_yscale("log"); ax.set_ylim(1, 1500)
    ax.set_title(name, fontsize=11, loc="left")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
axes[0].set_ylabel("time for handshake + key update (s, log)")
fig.suptitle(f"Handshake + chained key update ({sum(n for _, n, _, _ in log):,} B): time and share of passes it fits, by rate",
             x=0.01, ha="left", fontsize=12)
fig.text(0.01, -0.04,
         f"Measured with pq_satlink.py (ML-KEM-768 + X25519, cat. 3): median of 600 simulated runs, all packets, both directions. "
         f"Passes: {ma.MISSION_LABEL}, {len(dur)} passes in {ma.DAYS} days (GMAT).\n"
         "UHF AX.25: 256-byte frames, 5% frame loss, go-back-N, half-duplex. CCSDS: TC uplink BCH 7/8, 1017-byte frames, 0.15% frame loss; TM downlink 2 Msym/s.",
         fontsize=6.4, color="0.35")
fig.tight_layout()
for e in ("png", "pdf"):
    fig.savefig(OUT + f"proposal_links.{e}", bbox_inches="tight")
plt.close(fig)

# ---------------------------------------------------------------- 3. the bound
t0 = time.perf_counter(); CH.build_chain(b"\x09" * 32, 128); per_link = (time.perf_counter() - t0) / 128
print(f"ground: {per_link*1e3:.2f} ms per link (pure Python)")
ns = 2 ** np.arange(4, 21)
fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.4), dpi=200)
for per_year, lab, c in [(365.25, "one update per day", "#0b2a9e"), (52.18, "one per week", "#4a6ef0"), (12, "one per month", "#8fa6f5")]:
    a1.plot(ns, ns / per_year, color=c, lw=2, label=lab)
a1.axhline(15, color=GREY, ls="--", lw=1)
a1.text(ns[0] * 1.1, 15 * 1.25, "example: 15-year mission", fontsize=8.5, color=GREY)
a1.set_xscale("log", base=2); a1.set_yscale("log")
a1.set_xlabel("chain length n"); a1.set_ylabel("years of updates covered")
a1.set_title("(a) A chain of 2¹⁶ covers ~180 years of daily updates", fontsize=10.5, loc="left")
a1.legend(fontsize=8.5, frameon=False, loc="upper left")
a2.plot(ns, ns * per_link / 60, color=ORANGE, lw=2, label="ground: build the chain once, before launch")
a2.plot(ns, np.full(len(ns), 48 / 60), color=BLUE, lw=0)            # placeholder for scale
a2.set_xscale("log", base=2); a2.set_yscale("log")
a2.set_xlabel("chain length n"); a2.set_ylabel("minutes on the ground (pure Python)", color=ORANGE)
a2.tick_params(axis="y", colors=ORANGE)
a3 = a2.twinx()
a3.plot(ns, np.full(len(ns), 48), color=BLUE, lw=2.5)
a3.set_ylim(0, 100); a3.set_ylabel("bytes stored on board", color=BLUE); a3.tick_params(axis="y", colors=BLUE)
a3.text(ns[1], 52, "on board: one commitment, 48 B, for any n", color=BLUE, fontsize=8.5)
a2.text(ns[-4], ns[-1] * per_link / 60, f"{ns[-1]*per_link/60:.0f} min for n = $2^{{20}}$", color=ORANGE, fontsize=8.5, ha="right", va="center")
a2.set_title("(b) What a longer chain costs", fontsize=10.5, loc="left")
for ax in (a1, a2):
    for s in ("top",):
        ax.spines[s].set_visible(False)
a1.spines["right"].set_visible(False)
fig.suptitle("Raising n makes the bound irrelevant: the satellite's cost does not grow, the ground's is one-off",
             x=0.01, ha="left", fontsize=12)
fig.text(0.01, -0.03,
         f"Ground time measured: {per_link*1e3:.1f} ms per link (ML-KEM-768 key_derive + X25519 + SHA-384 in pure Python, kyber_py), scaled linearly; "
         "a C implementation would be faster.\nThe link cost per update does not depend on n (7,226 B for handshake + update). Each key can be re-derived from the seed when needed.",
         fontsize=6.4, color="0.35")
fig.tight_layout()
for e in ("png", "pdf"):
    fig.savefig(OUT + f"proposal_bound.{e}", bbox_inches="tight")
