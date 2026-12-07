# Coverage Matrix

- **Scenarios:** 22
- **Matched expectations:** 22 / 22
- **Active policies:** 15

## Per-scenario results

| Scenario | Overall | Expected failures | Actual failures | Match |
|----------|---------|-------------------|-----------------|-------|
| `00_baseline_compliant.json` — Baseline — fully compliant | **PASSED** | _(none)_ | _(none)_ | ✅ |
| `01_baseline_all_broken.json` — Baseline — fully broken | **FAILED** | POL-001, POL-002, POL-003, POL-004, POL-005, POL-006, POL-007, POL-008, POL-009, POL-010, POL-011, POL-012, POL-013, POL-015 | POL-001, POL-002, POL-003, POL-004, POL-005, POL-006, POL-007, POL-008, POL-009, POL-010, POL-011, POL-012, POL-013, POL-015 | ✅ |
| `02_pol001_s3_unencrypted.json` — POL-001 — S3 bucket without server-side encryption | **FAILED** | POL-001 | POL-001 | ✅ |
| `03_pol002_s3_public_acl.json` — POL-002 — S3 bucket with public ACL | **FAILED** | POL-002 | POL-002 | ✅ |
| `04_pol003_missing_tags.json` — POL-003 — Resource missing required tags | **FAILED** | POL-003 | POL-003 | ✅ |
| `05_pol004_wildcard_admin.json` — POL-004 — IAM policy grants wildcard admin | **FAILED** | POL-004, POL-011 | POL-004, POL-011 | ✅ |
| `06_pol005_no_cloudtrail.json` — POL-005 — No CloudTrail defined | **FAILED** | POL-005 | POL-005 | ✅ |
| `07_pol006_no_versioning.json` — POL-006 — S3 versioning not enabled | **FAILED** | POL-006 | POL-006 | ✅ |
| `08_pol007_no_access_logging.json` — POL-007 — S3 access logging not enabled | **FAILED** | POL-007 | POL-007 | ✅ |
| `09_pol008_ssh_open_world.json` — POL-008 — SSH open to 0.0.0.0/0 | **FAILED** | POL-008 | POL-008 | ✅ |
| `10_pol008_rdp_open_world.json` — POL-008 — RDP open to 0.0.0.0/0 | **FAILED** | POL-008 | POL-008 | ✅ |
| `11_pol009_wide_open_ingress.json` — POL-009 — Wide-open ingress (all ports, all protocols) | **FAILED** | POL-008, POL-009 | POL-008, POL-009 | ✅ |
| `12_pol010_static_access_key.json` — POL-010 — Long-lived IAM access key in code | **FAILED** | POL-010 | POL-010 | ✅ |
| `13_pol011_priv_escalation.json` — POL-011 — Privilege-escalation IAM policy | **FAILED** | POL-011 | POL-011 | ✅ |
| `14_pol012_ebs_unencrypted.json` — POL-012 — EBS volume not encrypted | **FAILED** | POL-012 | POL-012 | ✅ |
| `15_pol013_rds_unencrypted.json` — POL-013 — RDS storage not encrypted | **FAILED** | POL-013 | POL-013 | ✅ |
| `16_pol014_no_log_validation.json` — POL-014 — CloudTrail without log-file validation | **FAILED** | POL-014 | POL-014 | ✅ |
| `17_pol015_no_tls_policy.json` — POL-015 — Bucket policy does not enforce TLS | **FAILED** | POL-015 | POL-015 | ✅ |
| `18_combo_public_unencrypted_bucket.json` — Combo — Public, unencrypted, untagged bucket | **FAILED** | POL-001, POL-002, POL-003 | POL-001, POL-002, POL-003 | ✅ |
| `19_combo_network_exposure.json` — Combo — Network exposure (SSH + wide-open) | **FAILED** | POL-008, POL-009 | POL-008, POL-009 | ✅ |
| `20_combo_audit_gaps.json` — Combo — Audit gaps (no trail + static keys) | **FAILED** | POL-005, POL-010 | POL-005, POL-010 | ✅ |
| `21_combo_data_protection_gaps.json` — Combo — Data protection gaps | **FAILED** | POL-012, POL-013, POL-015 | POL-012, POL-013, POL-015 | ✅ |

## Policy × Scenario matrix

| Scenario | POL-001 | POL-002 | POL-003 | POL-004 | POL-005 | POL-006 | POL-007 | POL-008 | POL-009 | POL-010 | POL-011 | POL-012 | POL-013 | POL-014 | POL-015 |
|----------|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `00_baseline_compliant.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `01_baseline_all_broken.json` | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ | ❌ |
| `02_pol001_s3_unencrypted.json` | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `03_pol002_s3_public_acl.json` | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `04_pol003_missing_tags.json` | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `05_pol004_wildcard_admin.json` | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ |
| `06_pol005_no_cloudtrail.json` | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `07_pol006_no_versioning.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `08_pol007_no_access_logging.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `09_pol008_ssh_open_world.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `10_pol008_rdp_open_world.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `11_pol009_wide_open_ingress.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `12_pol010_static_access_key.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `13_pol011_priv_escalation.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ |
| `14_pol012_ebs_unencrypted.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ |
| `15_pol013_rds_unencrypted.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ |
| `16_pol014_no_log_validation.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| `17_pol015_no_tls_policy.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ |
| `18_combo_public_unencrypted_bucket.json` | ❌ | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `19_combo_network_exposure.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `20_combo_audit_gaps.json` | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ |
| `21_combo_data_protection_gaps.json` | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ❌ |