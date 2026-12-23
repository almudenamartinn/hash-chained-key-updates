#!/usr/bin/env python3
"""Figure "theft and fit" of the paper, as a vector file.
(a) What a thief of the current key and the pre-shared key can do, per design (Tamarin results).
(b) Share of passes in which one key update fits on a slow UHF link.

The percentages of panel (b) are read from variants_fit.json (variants_figure.py) and upke_fit.json
(upke_fit.py): run those two first. UHF AX.25, 256-byte frames, 5% frame loss.
Writes theft_and_fit.pdf and theft_and_fit.png next to this file.
"""
from pathlib import Path
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

HERE = Path(__file__).resolve().parent

VERDICTS = [  # design, verdict word, detail, holds?
    ("Triple-KEM key update", "FAILS", "thief installs its own key (12 steps)", False),
    ("One-step pre-rotation", "FAILS", "thief plants its own commitment when\nan update is interrupted (18 steps)", False),
    ("Chain without the\nhash check (control)", "FAILS", "13 steps, pre-shared key alone", False),
    ("Hash chain (this work)", "HOLDS", "any chain length, lost packets,\nevery key leaked", True),
    ("Offline signing root\n(ML-DSA-65)", "HOLDS", "unless the root key itself leaks", True),
]
_V = {(r["name"], r["rate"]): r for r in json.load(open(HERE / "variants_fit.json")) if r["link"] == "UHF AX.25"}
_U = json.load(open(HERE / "upke_fit.json"))


def _row(label, name):
    a, b = _V[(name, "1.2 kbit/s")], _V[(name, "2.4 kbit/s")]
    return (label, "%.1f kB" % (a["bytes"] / 1000), round(a["fit"], 1), round(b["fit"], 1))


def _upke(label, key):
    a, b = _U[key + " @ 1200"], _U[key + " @ 2400"]
    return (label, "%.1f kB" % (a["bytes"] / 1000), round(a["fit"], 1), round(b["fit"], 1))


FIT = [  # mechanism, size, % of passes at 1.2 kbit/s, at 2.4 kbit/s
    _row("Hash chain (this work)", "chained update"),
    _row("Root, ML-DSA-65", "signed by offline root (ML-DSA-65)"),
    _row("Root, SLH-DSA-192s", "signed by offline root (SLH-DSA-192s, size only)"),
    _upke("UPKE, 2$^{5}$ updates", "2^5"),
    _upke("UPKE, 2$^{10}$ updates", "2^10"),
    _upke("UPKE, 2$^{20}$ updates", "2^20"),
]
BAD, GOOD = "#B5500C", "#1F5FA8"          # orange-brown / blue: distinct without red-green
SLOW, FAST = "#2B2B2B", "#9A9A9A"
GREY = "#6B6B6B"


def build():
    plt.rcParams.update({"font.size": 9, "axes.titlesize": 9, "axes.labelsize": 9, "legend.fontsize": 8,
                         "xtick.labelsize": 7, "ytick.labelsize": 8, "pdf.fonttype": 42,
                         "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False,
                         "axes.titlelocation": "left", "axes.titleweight": "regular"})
    fig = plt.figure(figsize=(7.2, 3.7))
    a = fig.add_axes([0.0, 0.03, 0.50, 0.82]); a.set_axis_off(); a.set_xlim(0, 1); a.set_ylim(0, 1)
    a.set_title("A thief of the current key and the pre-shared key:\nonly the chain and a signing root keep it out",
                loc="left")
    n = len(VERDICTS); h = 1.0 / n
    for i, (name, word, detail, ok) in enumerate(VERDICTS):
        y = 1 - (i + 1) * h
        col = GOOD if ok else BAD
        a.text(0.0, y + h / 2, name, va="center", ha="left", fontsize=8,
               fontweight="bold" if "this work" in name else "normal")
        a.add_patch(FancyBboxPatch((0.34, y + 0.025), 0.65, h - 0.05, boxstyle="round,pad=0.0,rounding_size=0.015",
                                   fc="white", ec=col, lw=1.2))
        two = "\n" in detail
        a.text(0.36, y + h / 2 + (0.050 if two else 0.032), word, va="center", ha="left", fontsize=8, color=col, fontweight="bold")
        a.text(0.36, y + h / 2 - (0.028 if two else 0.032), detail, va="center", ha="left", fontsize=7, color="black", linespacing=1.15)
    b = fig.add_axes([0.735, 0.23, 0.25, 0.62])
    b.set_title("Chain and ML-DSA root fit %g%% of passes" % FIT[0][2] if FIT[0][2] == FIT[1][2] == FIT[0][3] == FIT[1][3]
                else "Passes in which one key update fits", loc="left", x=-0.80)
    ys = range(len(FIT)); bh = 0.36
    for k, (name, size, p12, p24) in enumerate(FIT):
        for off, p, c, hatch in ((-bh / 2, p12, SLOW, None), (bh / 2, p24, FAST, "////")):
            b.barh(k + off, max(p, 0.8), bh, color=c, hatch=hatch, edgecolor="white" if hatch else c, lw=0)
            b.text(max(p, 0.8) + 2, k + off, "%g%%" % p, va="center", ha="left", fontsize=7)
    b.set_yticks(list(ys)); b.set_yticklabels(["%s\n%s" % (m, s) for m, s, _, _ in FIT])
    b.get_yticklabels()[0].set_fontweight("bold")
    b.invert_yaxis(); b.set_xlim(0, 122); b.set_xticks([0, 50, 100]); b.set_ylim(len(FIT) - 0.45, -0.75)
    b.set_xlabel("passes in which one\nkey update fits (%)")
    b.tick_params(axis="y", length=0)
    from matplotlib.patches import Patch
    fig.legend(handles=[Patch(fc=SLOW, label="UHF at 1.2 kbit/s"), Patch(fc=FAST, hatch="////", ec="white", label="UHF at 2.4 kbit/s")],
               loc="lower left", bbox_to_anchor=(0.53, 0.0), ncol=1, handlelength=1.4)
    return fig


if __name__ == "__main__":
    f = build()
    f.savefig(HERE / "theft_and_fit.pdf")
    f.savefig(HERE / "theft_and_fit.png", dpi=300)
    for row in FIT:
        print("%-26s %8s  fits %5.1f%% at 1.2 kbit/s, %5.1f%% at 2.4 kbit/s" % tuple(x.replace("$", "") if isinstance(x, str) else x for x in row))
    print("wrote theft_and_fit.pdf and theft_and_fit.png")
