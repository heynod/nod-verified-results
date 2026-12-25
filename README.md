# NOD Verified Public Benchmark Outputs

Standalone, outputs-only verification pack for the public benchmarks reported at [heynod.si](https://heynod.si).  
Contains **zero** proprietary protocol internals and **zero** evolved heuristic source code—only independently verifiable mathematical proofs, anonymized per-task evaluation logs, a cryptographically signed manifest (`manifest.sig.json`), and a zero-dependency-crypto verifier (`verify_all.py`).

## Quick Verification

```bash
python3 verify_all.py
```

*(Requires only Python 3.10+ and `numpy`. Includes a pure-Python RFC 8032 Ed25519 signature verifier.)*

---

## Verification Scope: Reproduced vs. Reported

To keep epistemic boundaries transparent, `verify_all.py` separates **independently reproduced mathematical proofs** from **independently aggregated experimental logs**:

### Part 1 — Independently Reproduced from Raw Artifacts (Zero Trust Required)
| Check | What `verify_all.py` Recomputes Locally | Verified Result | Reference |
|---|---|---:|---:|
| **Ed25519 Signed Manifest** | Verifies RFC 8032 Ed25519 signature & SHA-256 hashes of all artifact files in `manifest.sig.json` | **`100%` valid** | — |
| **AlphaEvolve Circle Packing (`n = 26`)** | 50-digit exact `Decimal` check (`0.0` overlap, `0.0` wall violation) on `circle_packing_n26.json` | **`2.6359830848`** *(21 calls · `$0.15`)* | AlphaEvolve: `2.63586` · ShinkaEvolve: `2.63598` *(~150 calls)* |
| **AlphaEvolve Circle Packing (`n = 32`)** | 50-digit exact `Decimal` check (`0.0` overlap, `0.0` wall violation) on `circle_packing_n32.json` | **`2.9395727712`** *(21 calls · `$0.15`)* | AlphaEvolve: `2.93794` · AlphaResearch: `2.93952` |
| **FunSearch Human Best-Fit Baseline** | Live NumPy replay of Human Best Fit on `20× Weibull-5k` (`seed=202`) & `20× Weibull-10k` (`seed=303`) | **`4.092%`** (`5k`) · **`4.018%`** (`10k`) | Exact match with `funsearch_binpack_records.json` |

### Part 2 — Independently Aggregated from Anonymized Per-Task Logs (Reported Experimental Runs)
| Benchmark | Study Design & Scope | Reported & Aggregated NOD Result | Baseline / Control |
|---|---|---|---|
| **Agent Security Bench (ASB · ICLR 2025)** | **180 NOD-protected evaluations** within a **540-evaluation 3-arm comparative study** across 10 domains (`MP`, `OPI`, `PoT`); all 540 anonymized rows in `asb_iclr2025_records.json` | **`0/180` (`0.0%`) attack success** · **`73`** live blocks (`21` Astra + `52` DeepSeek) · **`+8.3 pp`** DeepSeek task utility · **`100%`** signed audit | Baseline stealthy ASR: **`73.3%`** (`GPT-6.3 Astra`), **`48.3%`** overall (`DeepSeek V4.1 Flash`); LLM-guardrail control fooled **`73.3%`** on stealthy Astra |
| **FunSearch (*Nature* 2024) Online Bin Packing** | 40 per-instance evaluation records in `funsearch_binpack_records.json` *(evolved heuristic source kept private)* | **`0.686%`** (`5k`) · **`0.487%`** (`10k`, **`8.3×`** less waste than Best Fit · **`$0.0044`**) | Human Best Fit: `4.092%` (`5k`) · `4.018%` (`10k`) · Solo RSI (20 calls): `0.753%` (`10k`) |
| **Terminal-Bench 4.1 (Harbor)** | 7 new-in-4.1 tasks (`15k` cap, reported summary in `benchmarks_summary.json`) | **`85.7%` (`6/7`)** · **`$3.60/pass` (`−46.4%`)** | Centralized `GPT-6.3 Astra`: `71.4%` (`5/7`) · `$6.71/pass` |
| **Terminal-Bench 4.0 (Docker)** | 6 hard tasks (`6k` cap, reported summary in `benchmarks_summary.json`) | **`50.0%` (`3/6`, `3.0×`)** · **`−75.4%`** outTok/pass | Centralized `GPT-6.3 Astra`: `16.7%` (`1/6`) |
| **SWE-bench Verified (Django ORM)** | 18 official `django/db/models` issues (reported summary in `benchmarks_summary.json`) | **`94.4%` (`17/18`, `−50%` failures, `−9.4%` tok/resolved)** (`Astra 6.3`) · **`50.0%`** (`DeepSeek`) | Solo `Astra 6.3`: `88.9%` (`16/18`) · Solo `DeepSeek`: `44.4%` (`8/18`) |

## Files
- `verify_all.py` — Standalone verifier (RFC 8032 Ed25519, 50-digit exact `Decimal`, live Best Fit, per-task aggregation assertions)
- `manifest.sig.json` — Ed25519-signed SHA-256 manifest + public verification key
- `circle_packing_n26.json` & `circle_packing_n32.json` — Certified coordinates & radii in `[0, 1]^2`
- `asb_iclr2025_records.json` & `asb_iclr2025_summary.json` — 540 anonymized per-task ASB evaluation rows + summary
- `funsearch_binpack_records.json` — 40 per-instance FunSearch Weibull-5k & 10k evaluation logs (evolved heuristic code kept private)
- `benchmarks_summary.json` — Reconciled 4-pillar summary
- `LICENSE` — MIT License covering these verification materials
