"""Table of section 4 as a picture: each limit of the basic chain, its remedy, what the remedy costs
and how far it was checked. Byte counts are read from extensions_rows.json (run extensions.py first)."""
import json, os, textwrap
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Rectangle

HERE = os.path.dirname(os.path.abspath(__file__))
rows_ = {r["name"]: r for r in json.load(open(os.path.join(HERE, "extensions_rows.json")))["rows"]}
routine = rows_["routine update (hash chain)"]["bytes"]
skip = rows_["update skipping 1 key"]["bytes"] - routine
carry = rows_["update, HQC alternative committed"]["bytes"] - routine
hqc = rows_["handshake, all three keys on HQC"]["bytes"]
root = rows_["re-provisioning, root LMS, 32 signatures"]["bytes"]

HEAD = ["", "Limit of the basic chain", "Remedy", "Cost", "Checked"]
ROWS = [
 ("No revocation", "Keys must be used in order, so a future key known to have leaked would still be installed.",
  "Skip it: the skipped key travels as its hash.", f"{skip} B per skipped key",
  "Verified in Tamarin for one skipped key (sent whole, or as its hash)."),
 ("A single algorithm", "Every key is ML-KEM, so the chain cannot react if ML-KEM is broken.",
  "Each link commits to a second key of another family (HQC).",
  f"{carry} B per update to carry it. {hqc:,} B per handshake once all keys use HQC.",
  "Verified in Tamarin. HQC measured by size only."),
 ("Nothing new after launch", "The number of updates is fixed and no new ground station can be added.",
  "Emergency signing root (LMS), stored on board as a hash: it can authorise a new chain or a new party.",
  f"96 B on board. {root:,} B per re-provisioning.", "Implemented and tested."),
 ("One secret behind every key", "Whoever steals the seed can impersonate the ground with each future key.",
  "Independent seeds per epoch, stored separately: a theft exposes one epoch.", "None.", "Implemented and tested."),
 ("The chain can be used up", "An attacker with several future keys can push the satellite to the end of the chain.",
  "Keep future keys offline; limit the links advanced per pass.", "None.", "Implemented and tested."),
 ("A chain is not tied to one satellite", "If the ground reuses the same keys for several satellites, an update made for one is accepted by the others.",
  "Put a mission identifier in every link.", "None: it is not transmitted.", "Implemented and tested."),
 ("The satellite's own key is weaker", "Its seed must be on board, so compromising the satellite exposes all its future keys.",
  "None: this limit remains.", "—", "Measured, not modelled."),
]
W = [0.45, 4.3, 3.5, 2.6, 2.75]                 # column widths, inches
CH = [3, 50, 40, 29, 31]                        # characters per line in each column
LINE, PAD, FS = 0.205, 0.16, 9.6                # line height and cell padding (inches), font size
NAVY, EDGE, INK, INK2 = "#1f3a5f", "#9aa5b1", "#191919", "#666666"

wrapped = []
for k, (title, why, remedy, cost, checked) in enumerate(ROWS, 1):
    cells = [[str(k)], [title] + textwrap.wrap(why, CH[1]), textwrap.wrap(remedy, CH[2]), textwrap.wrap(cost, CH[3]),
             textwrap.wrap(checked, CH[4])]
    wrapped.append(cells)
heights = [max(len(c) for c in cells) * LINE + 2 * PAD for cells in wrapped]
head_h = 0.46
total_w, total_h = sum(W), head_h + sum(heights)
fig = plt.figure(figsize=(total_w, total_h + 0.32), dpi=250)
ax = fig.add_axes([0, 0.32 / (total_h + 0.32), 1, total_h / (total_h + 0.32)])
ax.set_xlim(0, total_w); ax.set_ylim(0, total_h); ax.axis("off")
xs = [sum(W[:i]) for i in range(len(W))]

for x, w, h in zip(xs, W, HEAD):
    ax.add_patch(Rectangle((x, total_h - head_h), w, head_h, fc=NAVY, ec=EDGE, lw=0.6))
    ax.text(x + (w / 2 if not h or h in ("Cost",) else 0.14), total_h - head_h / 2, h, color="white", weight="bold", fontsize=FS + 0.4,
            va="center", ha="center" if h in ("", "Cost") else "left")
y = total_h - head_h
for r, (cells, h) in enumerate(zip(wrapped, heights)):
    y -= h
    for c, (x, w, lines) in enumerate(zip(xs, W, cells)):
        ax.add_patch(Rectangle((x, y), w, h, fc="#eef2f7" if c <= 1 else ("white" if r % 2 == 0 else "#f8fafc"), ec=EDGE, lw=0.6))
        if c == 0:
            ax.text(x + w / 2, y + h / 2, lines[0], fontsize=FS + 0.4, weight="bold", color=INK, ha="center", va="center")
            continue
        top = y + h - PAD - LINE / 2
        if c > 1:                                           # centre short cells vertically
            top = y + h / 2 + (len(lines) - 1) * LINE / 2
        for i, line in enumerate(lines):
            ax.text(x + 0.14, top - i * LINE, line, fontsize=FS, color=INK, va="center", ha="left",
                    weight="bold" if (c == 1 and i == 0) else "normal")
fig.text(0.004, 0.012, f"NIST category 3 (ML-KEM-768 + X25519). A routine key update is {routine:,} B in both directions; bytes from extensions.py. "
         "Tamarin: symbolic models of the ground station's key update.", fontsize=7, color=INK2, va="bottom")
for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"limits_table.{e}"), bbox_inches="tight", pad_inches=0.05)
