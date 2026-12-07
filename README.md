# TCaC — Traceable Compliance-as-Code for Terraform

Code, data and results for the paper *TCaC: Traceable Compliance-as-Code for Terraform Governance*
(M. J. Obeidat and Q. Abu Al-Haija).

## Quick start
```bash
pip install -r requirements.txt
python -m pytest -q                       # 122 tests
python scripts/run_experiments.py --no-checkov
```
See EXPERIMENTS.md for every experiment, command and expected result.

---

## Overview

EXPERIMENTS.md explains how to reproduce every number, table and figure in the paper.

Main features: PASS / FAIL / NOT_APPLICABLE / INDETERMINATE verdicts (exit status 2 for review), optional Ed25519
signing and a `verify` command, many-to-many requirement-rule mapping, `scripts/catalogue_diff.py`, and the
analyses E11-E13.

Scope note: a PASS means the declared Terraform configuration satisfies a technical control. It is not a
determination of legal or regulatory compliance.



A working local prototype that accompanies the research paper
**"TCaC: Traceable Compliance-as-Code for Terraform Governance."**

It demonstrates an end-to-end chain from a written governance requirement
to a machine-checkable Policy-as-Code rule and a machine-readable audit
record:

```
Legal / compliance requirement
        ↓
Technical control
        ↓
Policy-as-Code rule (Python)
        ↓
Infrastructure-as-Code (Terraform plan JSON) validation
        ↓
CI/CD gate: exit 0 / 1 (FAIL) / 2 (INDETERMINATE)
        ↓
Machine-readable audit evidence + Markdown report
```

---

## 1. Research Context

Cloud governance suffers from a translation gap: policies live as English
prose in PDFs while the infrastructure they govern lives as code. This
prototype models the **Traceable Compliance-as-Code Framework** proposed in
the paper, where every audit finding is linked back to the originating
clause and framework it enforces. The output is intended to be usable as
*audit evidence*, not just a developer-facing lint report.

## 2. Framework Architecture

| Layer | Artifact | File |
|-------|----------|------|
| Requirement | YAML repository of compliance clauses | [config/requirements.yaml](config/requirements.yaml) |
| Policy-as-Code | Python policy modules | [policies/](policies/) |
| Engine | Mapping + evaluator | [policies/policy_engine.py](policies/policy_engine.py) |
| Infrastructure | Sample Terraform + plan JSON | [examples/](examples/) |
| Evidence | JSON output + Markdown report | [evidence/](evidence/) |
| Tests | Unit tests for the engine | [tests/test_policy_engine.py](tests/test_policy_engine.py) |

## 3. Installation

Python 3.10+ is required.

```bash
cd compliance-as-code-prototype
python -m venv .venv
# Windows:        .venv\Scripts\activate
# macOS / Linux:  source .venv/bin/activate
pip install -r requirements.txt
```

No AWS credentials are needed — the prototype is fully offline and operates
on Terraform plan JSON files.

## 4. Running Scans

Scan the deliberately broken plan and produce both JSON evidence and a
Markdown report:

```bash
python main.py scan \
  --input examples/non_compliant_plan.json \
  --requirements config/requirements.yaml \
  --output evidence/evidence.json \
  --report evidence/report.md
```

Scan the compliant plan (should exit 0):

```bash
python main.py scan \
  --input examples/compliant_plan.json \
  --requirements config/requirements.yaml \
  --output evidence/compliant_evidence.json
```

Re-render an existing evidence file:

```bash
python main.py report --evidence evidence/evidence.json --format markdown
```

The `scan` command exits non-zero on any FAILED finding, so it drops
straight into a CI/CD pipeline as a quality gate.

## 5. Example Terminal Output (non-compliant plan)

```
Scan ID: SCAN-20260517-A1B2C3
Overall Result: FAILED  (1 passed / 6 failed out of 7)

Findings:
----------------------------------------------------------------------------------------------------
  [FAILED] High      REQ-001 / POL-001  -> aws_s3_bucket.customer_data
           reason     : S3 bucket encryption is not enabled.
           remediation: Enable server-side encryption (AES256 or aws:kms)...
  [FAILED] Critical  REQ-002 / POL-002  -> aws_s3_bucket.customer_data
           reason     : S3 bucket has public ACL 'public-read'.
  [FAILED] Medium    REQ-003 / POL-003  -> aws_s3_bucket.customer_data
           reason     : Missing required tags: ['Owner', 'DataClassification'].
  [FAILED] Critical  REQ-004 / POL-004  -> aws_iam_policy.full_admin
           reason     : IAM policy grants wildcard administrator access...
  [FAILED] High      REQ-005 / POL-005  -> plan
           reason     : No aws_cloudtrail resource is defined in the plan.
...
```

## 6. How Traceability Works

Every record in `evidence.json` carries the full chain back to the source
clause. Example failed finding:

```json
{
  "requirement_id": "REQ-001",
  "policy_id": "POL-001",
  "source_framework": "Internal Policy / CIS AWS Foundations 2.1.1",
  "legal_or_policy_clause": "Sensitive data storage must be encrypted at rest.",
  "technical_control": "All cloud storage buckets must enable server-side encryption.",
  "resource": "aws_s3_bucket.customer_data",
  "result": "FAILED",
  "severity": "High",
  "reason": "S3 bucket encryption is not enabled.",
  "remediation": "Enable server-side encryption (AES256 or aws:kms) on the S3 bucket...",
  "evidence": { "encryption_enabled": false }
}
```

The mapping `requirement_id → policy_id` is declared in
`config/requirements.yaml`. The mapping `policy_id → check function` is
declared in `policies/policy_engine.py::PolicyEngine.POLICY_REGISTRY`. An
auditor can read either file and follow the link in either direction.

## 7. Policy Catalogue

| Policy | Requirement | Severity | Rule |
|--------|-------------|----------|------|
| POL-001 | REQ-001 | High | S3 buckets must enable server-side encryption |
| POL-002 | REQ-002 | Critical | S3 buckets must block public access |
| POL-003 | REQ-003 | Medium | Resources must carry Owner / Environment / DataClassification tags |
| POL-004 | REQ-004 | Critical | IAM policies must not allow `Action="*"` on `Resource="*"` |
| POL-005 | REQ-005 | High | At least one enabled multi-region CloudTrail must exist |

## 8. Methodology Alignment

| Step | Where it lives |
|------|---------------|
| 1. Define compliance requirements | [config/requirements.yaml](config/requirements.yaml) |
| 2. Translate requirements into technical controls | `technical_control` field in each requirement |
| 3. Map controls to Policy-as-Code rules | `mapped_policy_id` + `POLICY_REGISTRY` |
| 4. Validate IaC before deployment | `python main.py scan ...` against `terraform show -json` |
| 5. Generate audit evidence | `evidence.json` (machine-readable) |
| 6. Produce compliance report | `report.md` (auditor-readable) |

## 9. Running the Tests

```bash
pytest -v
```

## 10. Extending the Prototype

Adding a new rule is a three-file change:

1. Append a requirement entry to `config/requirements.yaml`.
2. Write a check function in an appropriate `policies/*.py` module
   (signature: `check(resource, ctx) -> [(passed, reason, evidence)]`).
3. Register it in `PolicyEngine.POLICY_REGISTRY` under the policy id you
   referenced from the requirement.

The traceability fields are populated automatically — you do not need to
duplicate the clause text in code.

## 11. Limitations / Scope

This is a research prototype, not a production tool. It does not call
AWS APIs, does not run `terraform plan` for you, and the policy set is
deliberately small enough to read in a single sitting. The `.tf` files in
`examples/terraform/` are illustrative and were not planned with Terraform;
`examples/compliant_plan.json` is a copy of scenario 00 (the compliant
baseline for the 15-policy catalogue). References through Terraform `local` values cannot be resolved
from plan JSON (see EXPERIMENTS.md). It is intended to
illustrate the *framework*, not to compete with OPA, Checkov, or tfsec.

## 12. Project Structure

```
compliance-as-code-prototype/
├── README.md
├── requirements.txt
├── main.py
├── config/
│   └── requirements.yaml
├── policies/
│   ├── policy_engine.py
│   ├── s3_policies.py
│   ├── iam_policies.py
│   ├── logging_policies.py
│   └── report.py
├── examples/
│   ├── compliant_plan.json
│   ├── non_compliant_plan.json
│   └── terraform/
│       ├── compliant/main.tf
│       └── non_compliant/main.tf
├── evidence/
│   ├── sample_evidence.json
│   └── sample_report.md
└── tests/
    └── test_policy_engine.py
```
