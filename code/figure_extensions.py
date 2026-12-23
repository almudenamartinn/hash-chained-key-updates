"""Figure and table of section 4: what each extension of the chain costs on the link.
Values are read from extensions_rows.json, which extensions.py writes: run that first."""
import json, os
import numpy as np
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
data = json.load(open(os.path.join(HERE, "extensions_rows.json")))
meta, rows = data["meta"], data["rows"]
SLOW, TC = "UHF 1.2 kbit/s", "CCSDS 1 ksym/s"
COL = {"reference": "#8a8f98", "a. revocation": "#1f5fbf", "b. algorithm": "#d9822b", "c. emergency root": "#2e8b6f", "d. epoch seed": "#7b4fa0"}
GROUP = {"reference": "Reference", "a. revocation": "a. Revocation (skip)", "b. algorithm": "b. Algorithm (second family)",
         "c. emergency root": "c. Emergency root",
         "d. epoch seed": "d. Epoch jump (stolen seed)"}
RED = "#c0392b"

names = [r["name"] for r in rows]
y = np.arange(len(rows))[::-1]
cols = [COL[r["group"]] for r in rows]
fig, (a, b, c) = plt.subplots(1, 3, figsize=(14.5, 6.0), dpi=200, sharey=True, gridspec_kw=dict(width_ratios=[1, 1.15, 1.15]))

kb = np.array([r["bytes"] for r in rows]) / 1000
a.barh(y, kb, 0.66, color=cols)
for yy, v, r in zip(y, kb, rows):
    a.text(v + kb.max() * 0.015, yy, f"{r['bytes']:,} B", va="center", fontsize=8)
a.set_xlim(0, kb.max() * 1.28); a.set_xlabel("handshake + update, both directions (kB)")
a.set_title("(a) Bytes on the link", loc="left", fontsize=11)
a.set_yticks(y, names, fontsize=8.5)

for ax, link, title in ((b, SLOW, f"(b) Time at {SLOW}"), (c, TC, f"(c) Time at {TC} uplink")):
    sec = np.array([r["links"][link]["seconds"] for r in rows])
    fit = [r["links"][link]["fit"] for r in rows]
    ax.barh(y, sec, 0.66, color=cols, zorder=3)
    top = max(sec.max(), meta["median_pass_s"]) * 1.32
    for yy, v, f in zip(y, sec, fit):
        ax.text(v + top * 0.012, yy, f"{v:.0f} s" + ("" if f >= 99.95 else f", fits {f:.0f}% of passes"), va="center", fontsize=8,
                color="black" if f >= 99.95 else RED, zorder=10, bbox=dict(boxstyle="square,pad=0.15", facecolor="white", edgecolor="none"))
    ax.axvline(meta["shortest_pass_s"], color=RED, ls=":", lw=1.2, zorder=1)
    ax.axvline(meta["median_pass_s"], color="0.35", ls="--", lw=1.0, zorder=1)
    ax.text(meta["shortest_pass_s"], len(rows) - 0.35, f" shortest pass {meta['shortest_pass_s']:.0f} s", color=RED, fontsize=7.5, va="bottom")
    ax.text(meta["median_pass_s"], len(rows) - 0.35, f" median {meta['median_pass_s']:.0f} s", color="0.35", fontsize=7.5, va="bottom")
    ax.set_xlim(0, top); ax.set_ylim(-0.7, len(rows) + 0.25); ax.set_xlabel("median time (s)")
    ax.set_title(title, loc="left", fontsize=11)
for ax in (a, b, c):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
handles = [plt.Rectangle((0, 0), 1, 1, color=COL[g]) for g in COL]
fig.legend(handles, [GROUP[g] for g in COL], frameon=False, fontsize=8.5, ncol=4, loc="upper left", bbox_to_anchor=(0.005, 0.945))
fig.suptitle("What each extension of the chain costs: only moving to the second algorithm strains the slowest link",
             x=0.01, ha="left", fontsize=12.5)
fig.text(0.01, -0.06,
         f"Measured with extensions.py at NIST category {meta['level']} ({meta['kem']}); every update also rotates the satellite's key; "
         "8 B local framing per message.\n"
         f"Second family: {meta['second_family']}: a stand-in with the key and ciphertext lengths of HQC-3 (4,514 / 8,978 B), no HQC processing time charged. "
         "LMS: RFC 8554, SHA-256, w = 8, signed and verified; verification time not charged.\n"
         f"Times: median of 600 simulated runs. Passes: 500 km SSO over Madrid, {meta['passes']} passes in 60 days; a case \"fits\" a pass that lasts at least its median time.",
         fontsize=6.6, color="0.35")
fig.tight_layout(rect=(0, 0, 1, 0.93))
for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"extensions_links.{e}"), bbox_inches="tight")
plt.close(fig)

# the same numbers as a table
cell = lambda r, l: f"{r['links'][l]['seconds']:.0f} s ({r['links'][l]['fit']:.0f}%)"
body = [[r["name"], f"{r['bytes']:,} B", f"{r['uplink']:,} B", cell(r, SLOW), cell(r, "UHF 9.6 kbit/s"), cell(r, TC)] for r in rows]
head = ["", "Handshake +\nupdate", "of which\nuplink", f"{SLOW}\n(passes)", "UHF 9.6 kbit/s\n(passes)", f"{TC}\n(passes)"]
widths = [4.3, 1.4, 1.3, 1.7, 1.7, 1.7]
fig, ax = plt.subplots(figsize=(sum(widths), 0.42 * (len(body) + 1.4)), dpi=250)
ax.axis("off")
t = ax.table(cellText=body, colLabels=head, cellLoc="center", colLoc="center", bbox=[0, 0, 1, 1],
             colWidths=[w / sum(widths) for w in widths])
t.auto_set_font_size(False); t.set_fontsize(9)
for (r, k), cl in t.get_celld().items():
    cl.set_edgecolor("#9aa5b1"); cl.set_linewidth(0.6)
    if r == 0:
        cl.set_facecolor("#1f3a5f"); cl.get_text().set_color("white"); cl.get_text().set_weight("bold")
    elif k == 0:
        cl.set_facecolor("#eef2f7"); cl.get_text().set_ha("left"); cl._loc = "left"
        cl.get_text().set_color(COL[rows[r - 1]["group"]]); cl.get_text().set_weight("bold")
    else:
        cl.set_facecolor("white" if r % 2 else "#f8fafc")
        if k >= 3 and "(100%)" not in cl.get_text().get_text():
            cl.get_text().set_color(RED)
ax.text(0, -0.03, f"NIST category {meta['level']} ({meta['kem']}). HQC by size only (HQC-3 lengths); LMS signed and verified (RFC 8554). "
        f"Passes: {meta['passes']} in 60 days, shortest {meta['shortest_pass_s']:.0f} s; median of 600 simulated runs.",
        transform=ax.transAxes, fontsize=6.8, color="0.35", va="top")
for e in ("png", "pdf"):
    fig.savefig(os.path.join(HERE, f"extensions_table.{e}"), bbox_inches="tight")
