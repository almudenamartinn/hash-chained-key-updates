"""Figure of section 5: the cost of each extension on the slowest link, and the bit rate at which the
second algorithm fits. Values are read from extensions_rows.json (run extensions.py first).
The full detail (all cases, three links) stays in figure_extensions.py."""
import json, os
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
data = json.load(open(os.path.join(HERE, "extensions_rows.json")))
meta, by_name = data["meta"], {r["name"]: r for r in data["rows"]}
SHORT = meta["shortest_long_pass_s"]              # shortest pass of at least 2 min
INK, INK2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
GREY, BLUE, ORANGE, AQUA, PURPLE = "#9a9a9a", "#257de0", "#f47230", "#00b894", "#7b4fa0"   # reference + palette slots
GROUPS = [("Triple-KEM as it is", GREY), ("Revocation (skip)", BLUE), ("Second algorithm (HQC)", ORANGE), ("Emergency root", AQUA),
          ("Epoch jump", PURPLE)]

# (label on the figure, name in the json, colour)
CASES = [("Handshake", "Triple-KEM handshake, no update", GREY),
         ("Key update", "routine update (hash chain)", GREY),
         ("Key update, skipping 16 keys", "update skipping 16 keys", BLUE),
         ("Key update, HQC committed but not used", "update, HQC alternative committed", ORANGE),
         ("Key update that switches the ground key to HQC", "update that switches the ground key to HQC", ORANGE),
         ("Handshake, all keys on HQC", "handshake, all three keys on HQC", ORANGE),
         ("Key update, all keys on HQC", "update, all three keys on HQC", ORANGE),
         ("Re-provisioning signed by the root (LMS)", "re-provisioning, root LMS, 32 signatures", AQUA),
         ("Re-provisioning signed by the root (ML-DSA-65)", "re-provisioning, root ML-DSA-65", AQUA),
         ("Jump to the next epoch (stolen seed)", "jump to the next epoch (seed of this epoch stolen)", PURPLE)]
SLOW = "UHF 1.2 kbit/s"


def clean(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(AXIS)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.xaxis.label.set_color(INK2); ax.yaxis.label.set_color(INK2)


fig, (a, b) = plt.subplots(1, 2, figsize=(14.6, 5.2), dpi=200, gridspec_kw=dict(width_ratios=[1.15, 1], wspace=0.58))

# (a) one bar per case: time on the slowest link; bytes and pass fit as two text columns
y = np.arange(len(CASES))[::-1]
sec = np.array([by_name[n]["links"][SLOW]["seconds"] for _, n, _ in CASES])
fit = [by_name[n]["links"][SLOW]["fit"] for _, n, _ in CASES]
size = [by_name[n]["bytes"] for _, n, _ in CASES]
fit_long = [by_name[n]["links"][SLOW]["fit_long"] for _, n, _ in CASES]      # share of the passes of at least 2 min
xmax = sec.max() * 1.12
a.barh(y, sec, 0.5, color=[c for _, _, c in CASES], zorder=3)
a.axvline(SHORT, color=INK2, lw=1.0, ls=(0, (4, 3)), zorder=2)
a.text(SHORT + 4, len(CASES) - 0.42, f"shortest pass over 2 min, {SHORT:.0f} s", color=INK2, fontsize=8.5, ha="left", va="bottom")
for yy, v in zip(y, sec):
    a.text(v + xmax * 0.012, yy, f"{v:.0f} s", va="center", fontsize=9, color=INK, zorder=5,
           bbox=dict(boxstyle="square,pad=0.12", facecolor="white", edgecolor="none"))
tr = a.get_yaxis_transform()
a.text(1.10, len(CASES) - 0.42, "bytes", transform=tr, ha="right", va="bottom", fontsize=8.5, color=INK2)
a.text(1.30, len(CASES) - 0.42, "of all passes", transform=tr, ha="right", va="bottom", fontsize=8.5, color=INK2)
for yy, s, f, fl in zip(y, size, fit, fit_long):
    a.text(1.10, yy, f"{s:,}", transform=tr, ha="right", va="center", fontsize=9, color=INK)
    a.text(1.30, yy, "all" if f >= 99.95 else f"{f:.1f}%", transform=tr, ha="right", va="center", fontsize=9, color=INK,
           weight="normal" if fl >= 99.95 else "bold")
a.set_yticks(y, [lab for lab, _, _ in CASES], fontsize=9.5)
a.tick_params(axis="y", length=0)
a.set_xlim(0, xmax); a.set_ylim(-0.6, len(CASES) + 0.1)
a.set_xlabel("median time at UHF 1.2 kbit/s (s)")
a.xaxis.grid(True, color=GRID, lw=0.8, zorder=0); a.set_axisbelow(True)
n_ok = sum(f >= 99.95 for f in fit_long)
a.set_title(f"(a) On the slowest link, {n_ok} of {len(fit)} cases fit every pass of 2 min or more", loc="left", fontsize=11, color=INK, pad=14)
print(f"at UHF 1.2 kbit/s, {n_ok} of {len(fit)} cases of the figure fit every pass of at least 2 min")
clean(a); a.spines["left"].set_visible(False)
for lab in a.get_yticklabels():
    lab.set_color(INK)
a.legend([plt.Rectangle((0, 0), 1, 1, color=c) for _, c in GROUPS], [g for g, _ in GROUPS], frameon=False, fontsize=8.5,
         loc="lower right", bbox_to_anchor=(1.0, 0.02), labelcolor=INK2, handlelength=1.2)

# (b) time against bit rate for the cases that matter
LINES = [("Key update, all keys on HQC", "update, all three keys on HQC", ORANGE, "-", "o"),
         ("Handshake, all keys on HQC", "handshake, all three keys on HQC", ORANGE, (0, (5, 2)), "s"),
         ("Re-provisioning (LMS)", "re-provisioning, root LMS, 32 signatures", AQUA, "-", "o"),
         ("Key update", "routine update (hash chain)", GREY, "-", "o")]
rates = sorted(float(k) for k in by_name[LINES[0][1]]["uhf_sweep"])
for lab, n, col, ls, mk in LINES:
    ys = [by_name[n]["uhf_sweep"][f"{r:g}"]["seconds"] for r in rates]
    b.plot(rates, ys, color=col, lw=2, ls=ls, marker=mk, ms=6, mec="white", mew=1.2, label=lab, zorder=3)
    for r, v in zip(rates, ys):
        if "HQC" in lab and "update" in lab:                # direct labels on the one series the text is about
            b.annotate(f"{v:.0f} s", (r, v), textcoords="offset points", xytext=(6, 6), fontsize=8.5, color=INK)
b.axhline(SHORT, color=INK2, lw=1.0, ls=(0, (4, 3)), zorder=2)
b.text(rates[-1], SHORT * 1.07, f"shortest pass over 2 min, {SHORT:.0f} s", color=INK2, fontsize=8.5, ha="right")
b.set_xscale("log"); b.set_yscale("log")
b.set_xticks(rates, [f"{r:g}" for r in rates]); b.minorticks_off()
b.set_yticks([5, 10, 20, 50, 100, 200, 400], ["5", "10", "20", "50", "100", "200", "400"])
b.set_xlim(rates[0] * 0.88, rates[-1] * 1.25); b.set_ylim(5, 560)
b.set_xlabel("UHF bit rate (kbit/s)"); b.set_ylabel("median time (s)")
b.grid(True, which="major", color=GRID, lw=0.8); b.set_axisbelow(True)
worst = LINES[0][1]
# criterion: every case fits every pass of at least 2 min (short grazing passes are not planned for)
first_ok = next((r for r in rates if all(x["uhf_sweep"][f"{r:g}"]["fit_long"] >= 99.95 for x in data["rows"])), None)
b.set_title(f"(b) From {first_ok:g} kbit/s, every case fits every pass of 2 min or more" if first_ok
            else "(b) At no rate tried does every case fit every pass of 2 min or more", loc="left", fontsize=11, color=INK, pad=14)
print("first UHF rate at which every case fits every pass of at least 2 min:", first_ok, "kbit/s")
b.legend(frameon=False, fontsize=8.5, loc="lower left", labelcolor=INK2)
clean(b)

fig.text(0.01, -0.03,
         f"NIST category {meta['level']} ({meta['kem']}). Each case is a complete handshake; times are the median of 600 simulated runs in (a) and 400 in (b), "
         "UHF AX.25, half-duplex, 5% frame loss.\n"
         f"Passes: {meta['mission']}, {meta['passes']} passes in 60 days (GMAT), {meta['passes'] - meta['long_passes']} of them shorter than 2 min. A case fits a pass that lasts at least its median time. "
         "HQC: key and ciphertext lengths of HQC-3; its processing time on the device is not included in the times or the fits.",
         fontsize=7, color=INK2)
for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"section5_results.{e}"), bbox_inches="tight")
