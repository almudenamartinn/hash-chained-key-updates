"""Which mission for the paper? The same measured cases against three sets of passes.
  1. the generic mission of the first draft: 500 km sun-synchronous orbit over Madrid, built-in J2 model
  2. STF-1 over Wallops, built-in J2 model (same model, real orbit and station)
  3. STF-1 over Wallops, GMAT (gravity 10x10, drag), the contact report in this folder
A case fits a pass that lasts at least its median time; the median times are read from the files the
other scripts wrote (variants_fit.json, extensions_rows.json, upke_fit.json), so run those first.
The Madrid mission was also run in GMAT by the author, but that report is not in this folder, so it
is not reproduced here.
Run with: python compare_missions.py   (after run_numbers.sh)
"""
import json, os
import numpy as np
import mission_analysis as ma

HERE = os.path.dirname(os.path.abspath(__file__))
MADRID = (40.4, -3.7)                                   # the first draft's station; orbit: sun-synchronous at 500 km

if __name__ == "__main__":
    lat, lon = ma.STATIONS[ma.REFERENCE[1]]
    sets = {"Madrid, 500 km SSO, built-in": ma.passes(500.0, None, *MADRID)[1],
            "STF-1 / Wallops, built-in": ma.passes(ma.ALT_KM, ma.ORBITS[ma.REFERENCE[0]], lat, lon)[1],
            "STF-1 / Wallops, GMAT": ma.read_gmat_contacts(ma.find_gmat_contacts())[1]}
    print(f"{'':30s}{'passes':>7s}{'<120 s':>8s}{'shortest':>10s}{'shortest>=120':>15s}{'median':>8s}{'longest':>9s}")
    for name, d in sets.items():
        print(f"{name:30s}{len(d):7d}{int((d < ma.MIN_PASS_S).sum()):8d}{d.min():9.1f}s{ma.long_passes(d).min():14.1f}s{np.median(d):7.0f}s{d.max():8.0f}s")

    cases = []
    for r in json.load(open(os.path.join(HERE, "variants_fit.json"))):
        if r["link"] == "UHF AX.25" and r["rate"] in ("1.2 kbit/s", "2.4 kbit/s") and "skip" not in r["name"]:
            cases.append((f"{r['name']}, UHF {r['rate']}", r["seconds"]))
    ext = {r["name"]: r for r in json.load(open(os.path.join(HERE, "extensions_rows.json")))["rows"]}
    for n in ("update skipping 16 keys", "re-provisioning, root LMS, 32 signatures", "handshake, all three keys on HQC",
              "update, all three keys on HQC"):
        for rate in ("1.2", "4.8"):
            cases.append((f"{n}, UHF {rate} kbit/s", ext[n]["uhf_sweep"][rate]["seconds"]))
    for k, r in json.load(open(os.path.join(HERE, "upke_fit.json"))).items():
        cases.append((f"UPKE ciphertext, {k.split(' @')[0]} updates, UHF {r['rate'] / 1000:.1f} kbit/s", r["seconds"]))
    print(f"\n{'share of passes each case fits (%)':76s}{'median s':>9s}" + "".join(f"{n.split(',')[0][:8] + ' ' + n.split(', ')[-1]:>20s}" for n in sets))
    for name, sec in cases:
        print(f"{name:76s}{sec:9.1f}" + "".join(f"{100 * np.mean(d >= sec):20.1f}" for d in sets.values()))
