"""Reformat config/requirements.yaml + the Checkov mapping into results/catalogue_table.json (paper Table II)."""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from run_experiments import CKV_MAP  # noqa: E402

SHORT = {
    "POL-001": "S3 SSE declared", "POL-002": "No public ACL; full public-access block",
    "POL-003": "Owner/Environment/DataClassification tags", "POL-004": "No Action * on Resource * (IAM)",
    "POL-005": "Enabled multi-region CloudTrail exists", "POL-006": "S3 versioning enabled",
    "POL-007": "S3 access logging", "POL-008": "No SSH/RDP from 0.0.0.0/0 or ::/0",
    "POL-009": "No all-port/all-protocol public ingress", "POL-010": "No aws_iam_access_key in code",
    "POL-011": "No escalation actions on Resource *", "POL-012": "EBS encrypted = true",
    "POL-013": "RDS storage_encrypted = true", "POL-014": "CloudTrail log-file validation",
    "POL-015": "Bucket policy denies non-TLS",
}


def main() -> None:
    req = yaml.safe_load((ROOT / "config" / "requirements.yaml").read_text(encoding="utf-8"))["requirements"]
    rows = []
    for rid, r in req.items():
        pid, s0 = r["mapped_policy_id"], r["sources"][0]
        ref = (s0["ref"].replace("CIS AWS Foundations Benchmark v5.0.0", "CIS v5").replace("NIST SP 800-53 Rev.5", "NIST")
               .replace(" (account default EBS encryption)", "").replace(" (central/federated identity)", "")
               .replace(" (0.0.0.0/0) and 5.4 (::/0)", "/5.4").replace(" deny by default", ""))
        rows.append({"rule": pid, "domain": r["domain"], "control": SHORT[pid],
                     "source": f"{ref} ({s0['type'].replace('internal_policy', 'internal')}, {s0['mapping']})",
                     "checkov": ", ".join(c.replace("CKV_AWS_", "").replace("CKV2_AWS_", "2-") for c in CKV_MAP.get(pid, [])) or "—",
                     "severity": r["severity"]})
    (ROOT / "results" / "catalogue_table.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    print(len(rows), "rows")


if __name__ == "__main__":
    main()
