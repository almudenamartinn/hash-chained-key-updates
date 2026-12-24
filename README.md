# Hash-chained key updates for KEM-authenticated links

Code, Tamarin models and paper for the preprint *Hash-chained key updates for KEM-authenticated links*.
Mission: NASA's STF-1 CubeSat over the Wallops ground station (TLE of 27 Feb 2019; passes from GMAT R2026a,
10x10 gravity, Jacchia-Roberts drag, 10 deg minimum elevation, 60 days, 180 passes).

## Layout
| Folder | Contents |
|---|---|
| `code/` | Every script that produces a number or a figure of the paper, plus the GMAT contact report (`STF1_Wallops_contacts.txt`) and script. |
| `tamarin/` | The Tamarin models (`.spthy`), their oracle scripts and outputs; `tamarin_results/` has one summary per model. |
| `results/` | Outputs of the last full run: `out_<script>.txt`, figures and JSON, plus `appendix_benchmark.tex`, benchmark tables generated from those JSON files. |

## Run
    pip install -r requirements.txt          # Python 3.12
    sh run_all.sh python3                    # every number and figure -> results/ (a few minutes)
    sh tamarin/run_tamarin.sh                # every Tamarin model (tamarin-prover 1.12.0, Maude 3.5.1)

`run_all.sh` stops at the first script that fails. Byte counts are deterministic; wall-clock times
(e.g. of the KEMTLS-PDK-style demo) vary from run to run.

## Where each result comes from
| Paper | Script (in `code/`) |
|---|---|
| Passes (Sec. Evaluation) | `mission_analysis.py` (reads the GMAT report) |
| Triple-KEM vs E2EQSS, link model, figs. two_designs / recovery | `pq_satlink.py` |
| Chained update cost, chain length figure | `chained.py`, `figures_proposal.py` |
| Signing roots, combinations, tables | `variants.py`, `variants_figure.py`, `combined.py`, `comparison_tables.py` |
| Chain vs Merkle tree | `merkle_vs_chain.py`, `figure_merkle.py` |
| Extensions (skip, HQC, LMS root, epochs and epoch jump, limit) and their tests | `keychain.py`, `lms.py`, `extensions.py`, `test_keychain.py`, `figure_section5.py`, `figure_extensions.py` |
| Processing on board | `onboard_times.py` |
| Memory on the device | `device_memory.py` |
| Other domains (LoRaWAN) | `other_domains.py` |
| UPKE fit, theft-and-fit figure | `upke_fit.py`, `figure_theft_and_fit.py` |
| One-step pre-rotation attack figure | `poisoning_trace.py` |
| Appendix: KEMTLS-PDK-style client/server over TCP | `kemtls_pdk_demo.py` |
| Built-in orbit model vs GMAT passes | `compare_missions.py` |

## Tamarin models
Seventeen models, run by `sh tamarin/run_tamarin.sh`; `tamarin/tamarin_results/` has one summary per model.

## License

- **Code and Tamarin models** (`code/`, `tamarin/`): Apache License 2.0, see `LICENSE`.
- **Figures, tables and result summaries** (`results/`): Creative Commons Attribution 4.0
  International (CC BY 4.0), see `LICENSE-FIGURES`.
- The pass times are computed from a public NASA STF-1 two-line element set.

## Citing this work

If you use this code or these models, please cite the repository. GitHub's *Cite this repository*
button reads `CITATION.cff` and gives the entry in BibTeX or APA. In BibTeX:

    @software{martingomez_hashchained,
      author  = {Mart\'in G\'omez, Mar\'ia de la Almudena},
      title   = {Hash-chained key updates for KEM-authenticated links},
      year    = {2026},
      url     = {https://github.com/almudenamartinn/hash-chained-key-updates}
    }

A preprint is in preparation; this section will point to it once it is available.
