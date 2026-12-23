"""Tables for section 4 (values from skip_and_signed/RESULTS.md and skip_and_signed/cost/combined_output.txt)."""
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

def table(rows, cols, out, widths, title=None, note=None, h=0.42):
    fig, ax = plt.subplots(figsize=(sum(widths), h * (len(rows) + 1.4)), dpi=250)
    ax.axis("off")
    t = ax.table(cellText=rows, colLabels=cols, cellLoc="center", colLoc="center", bbox=[0, 0, 1, 1],
                 colWidths=[w / sum(widths) for w in widths])
    t.auto_set_font_size(False); t.set_fontsize(9)
    for (r, c), cell in t.get_celld().items():
        cell.set_edgecolor("#9aa5b1"); cell.set_linewidth(0.6)
        if r == 0:
            cell.set_facecolor("#1f3a5f"); cell.get_text().set_color("white"); cell.get_text().set_weight("bold")
        elif c == 0:
            cell.set_facecolor("#eef2f7"); cell.get_text().set_ha("left"); cell._loc = "left"
        else:
            cell.set_facecolor("white" if r % 2 else "#f8fafc")
    if title: ax.set_title(title, fontsize=11, loc="left", pad=6)
    if note: ax.text(0, -0.04, note, transform=ax.transAxes, fontsize=6.8, color="0.35", va="top")
    fig.savefig(out + ".png", bbox_inches="tight"); fig.savefig(out + ".pdf", bbox_inches="tight")
    plt.close(fig)

# Values: skip_and_signed/cost/variants.py, merkle/merkle_vs_chain.py (digest chain, one key skipped).
cols = ["", "Hash chain", "Hash chain + skip\n(key sent whole)", "Hash chain of key\ndigests + skip", "Offline signing root\n(ML-DSA-65)"]
rows = [["Handshake + update", "7,226 B", "8,442 B", "7,274 B", "10,487 B"],
        ["Each further key skipped", "—", "+1,216 B", "+48 B", "—"],
        ["Stored on board", "48 B", "48 B", "48 B", "1,952 B + counter"],
        ["Number of updates", "fixed at launch", "fixed at launch", "fixed at launch", "unlimited"],
        ["Change of algorithm in orbit", "no", "no", "no", "yes"],
        ["Revoke a compromised future key", "no", "yes (next key)", "yes (any later key)", "yes (any key)"],
        ["Primitives on board", "KEM + hash", "KEM + hash", "KEM + hash", "KEM + hash + signature"],
        ["Verified in Tamarin (this work)", "yes", "yes", "yes (one key)", "yes"]]
table(rows, cols, "comparison_table", [3.2, 1.5, 1.8, 1.9, 2.3],
      note="NIST category 3 (ML-KEM-768 + X25519). Bytes measured with pq_satlink.py, including 8 B of local framing per message.\n"
           "Chain of key digests: C_i = H(H(pk_i) || C_{i+1}); a routine update is the same 7,226 B; a skipped key travels as its 48-byte digest.")

# Values: skip_and_signed/cost/combined.py (combined_rows.json).
cols2 = ["Signed by", "NIST level", "Root key\non board", "Handshake +\nre-provisioning", "UHF 1.2 kbit/s\n(passes)", "CCSDS 1 ksym/s\n(passes)"]
rows2 = [["Routine update (hash chain)", "3", "—", "7,226 B", "63 s (100%)", "34 s (100%)"],
         ["ML-DSA-65", "3", "1,952 B", "10,535 B", "92 s (100%)", "66 s (100%)"],
         ["Falcon-512*", "1", "897 B", "7,892 B", "67 s (100%)", "41 s (100%)"],
         ["Falcon-1024*", "5", "1,793 B", "8,506 B", "73 s (100%)", "46 s (100%)"],
         ["MAYO_three*", "3", "2,986 B", "7,907 B", "69 s (100%)", "41 s (100%)"],
         ["MAYO_five*", "5", "5,554 B", "8,190 B", "71 s (100%)", "43 s (100%)"],
         ["ML-DSA-65, root committed", "3", "48 B digest", "12,487 B", "110 s (100%)", "84 s (100%)"],
         ["Falcon-512*, root committed", "1", "48 B digest", "8,789 B", "75 s (100%)", "49 s (100%)"],
         ["Falcon-1024*, root committed", "5", "48 B digest", "10,299 B", "90 s (100%)", "63 s (100%)"],
         ["MAYO_three*, root committed", "3", "48 B digest", "10,893 B", "94 s (100%)", "69 s (100%)"],
         ["MAYO_five*, root committed", "5", "48 B digest", "13,744 B", "120 s (100%)", "95 s (100%)"]]
table(rows2, cols2, "combination_table", [3.1, 1.0, 1.4, 1.6, 1.6, 1.7],
      note="Hash chain for routine updates + offline signing root used only to re-provision (new key + head of a new chain, signed). KEM: ML-KEM-768 + X25519.\n"
           "Root committed: the satellite stores only the SHA-384 digest of the root public key; the key itself travels with the re-provisioning message.\n"
           "* size only: key and signature replaced by bytes of the published lengths (Falcon spec; MAYO round 3, pqmayo.org), not verified. ML-DSA-65 signed and verified.\n"
           "There is no NIST level-3 Falcon. Passes: 500 km SSO over Madrid, 192 passes in 60 days, shortest 123 s; median of 600 simulated runs.")
