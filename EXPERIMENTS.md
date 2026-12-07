# Experiments — how to reproduce the paper

## Setup
```bash
pip install -r requirements.txt          # PyYAML, pytest, Flask, cryptography (signing)
pip install checkov==3.3.19              # optional, only for the Checkov comparison (E7 timing, E9)
```
Python 3.10+ is required (results in the paper: Python 3.13.18, PyYAML 6.0.3, Linux, 2 vCPU). No cloud account and
no Terraform installation are needed; all plans are JSON files. Checkov is run offline (`unshare -rn`) when available.

## Data
| Corpus | Folder | Content |
|---|---|---|
| C1 authored scenarios | `examples/scenarios/` (T1) and `examples/scenarios_canonical/` (T2) | 22 plans + expected-result manifest |
| C2 edge cases | `examples/edge_cases/` | 72 small plans (48 development, 24 held-out), `edge_manifest.json`, `edge_categories.json` (reporting categories, Table V) |
| C3 third-party test fixtures | `examples/external_plans/` | 15 `terraform show -json` files from the Checkov test suite (Apache-2.0), `labels.json` (145 units with rationales), `SHA256SUMS`, `NOTICE.md` |
| Constructed gate example | `examples/constructed/` | compliant baseline whose only open question is a local-value link (E12, tests only) |
| Blind labelling kit | `experiments/labelling_kit/` | shuffled sheet without labels for an independent second rater, plus `agreement.py` (Cohen's kappa) |

## Experiments
| ID | What it measures | Paper |
|---|---|---|
| E1 | Detection on authored scenarios (330 decision units) | Table IV |
| E2 | Detection on edge cases, by batch and category | Table V |
| E3 | Detection on third-party fixture plans: abstention, forced decision, specificity, BAcc, MCC, Wilson CIs, all-positive baseline | Table IV |
| E4 | Structural link completeness (8 checks x 15 requirements) | IV-B, Table VI |
| E5 | Evidence completeness, determinism, SHA-256 binding | IV-B, Table VI |
| E6 | Scan latency | Table VI |
| E7 | CLI / CI overhead (and Checkov time) | Table VI |
| E8 | Plan-size scaling up to 10,000 resources (slope over the 4 largest sizes) | Fig. 3 |
| E9 | Agreement of Checkov with TCaC's control definitions (TCaC abstentions excluded) | Table VII |
| E10 | Ablation, incl. the INDETERMINATE verdict | Table VIII |
| E11 | Catalogue scaling 15 -> 15,000 requirements | IV-C, Table VI |
| E12 | CI gate decisions with/without INDETERMINATE | IV-C |
| E13 | Count reconciliation (330 units vs 437 findings; 145/144 and 114/113 units) | III |

## Commands
```bash
python -m pytest -q                                  # 122 tests pass
python scripts/run_experiments.py                    # E1-E9 (results/*.json); --no-checkov to skip Checkov
python experiments/checkov_per_rule.py               # Table VII (results/e9_per_rule.json)
python experiments/ablation.py                       # E10, Table VIII (results/e10_ablation.json)
python experiments/additional_analyses.py            # E11-E13 (results/e11_*.json, e12_gate.json, e13_counts.json)
python scripts/run_experiments.py --summarize        # rebuild results/summary.json
python scripts/make_figures.py                       # figures in docs/figures/
(cd examples/external_plans && sha256sum -c SHA256SUMS)

# CLI: scan, sign, verify
python main.py scan -i plan.json -r config/requirements.yaml -o evidence.json \
       [--on-indeterminate review|fail|pass] [--sign-key ed25519_private.pem --key-id ci-key-1]
python main.py verify -e evidence.json [--public-key ed25519_public.pem] [--plan plan.json]
python scripts/catalogue_diff.py OLD.yaml NEW.yaml   # catalogue maintenance
python scripts/catalogue_diff.py config/requirements.yaml --source "SC-28"
```
Exit status of `scan`: 0 = no FAILED/INDETERMINATE, 1 = any FAILED, 2 = only INDETERMINATE (review).
`evidence/table1_example_evidence.json` is the evidence file whose digests appear in Table I.

## Expected key results
| Result | Value |
|---|---|
| C1 authored (330 decisions) | TP 42, FP 0, FN 0, TN 288 |
| C2 edge cases | 71 correct, 1 abstained (h24), 0 wrong |
| C3 (144 scored units) | 140 decided, 4 INDETERMINATE; decided P = R = 1.000; forced P 0.964, R 1.000, F1 0.982 |
| C3 held-out (31 units, 3 negatives) | 31/31; specificity Wilson 95% CI 0.44-1.00; all-positive baseline F1 0.949 |
| Link completeness (structural) | 119/120 |
| Evidence completeness | 437/437 findings (373 PASS, 42 FAIL, 22 NOT_APPLICABLE) |
| Agreement with Checkov 3.3.19 | 276/286 (kappa 0.82); 90/139 decided units (kappa 0.35), 4 TCaC abstentions excluded |
| Timings (host-dependent) | median 0.28 ms (10 resources); CLI 54.1 ms above start-up; 0.27 s at 10,000 resources; slope 1.08 |

Detection, traceability and evidence results are deterministic; timings vary by machine. Every number in the paper
was copied from the result files above.
