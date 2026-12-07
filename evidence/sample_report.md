# Compliance Audit Report — SCAN-20260922-81FB3B

- **Timestamp:** 2026-09-22T08:30:03Z
- **Overall Result:** **FAILED**
- **Checks:** 17 total — 6 passed, 11 failed

## Summary Table

| Result | Severity | Requirement | Policy | Resource | Reason |
|--------|----------|-------------|--------|----------|--------|
| FAILED | Critical | REQ-002 | POL-002 | `aws_s3_bucket.customer_data` | S3 bucket has public ACL 'public-read'. |
| FAILED | Critical | REQ-004 | POL-004 | `aws_iam_policy.full_admin` | IAM policy grants wildcard administrator access (Action='*' on Resource='*'). |
| FAILED | Critical | REQ-011 | POL-011 | `aws_iam_policy.full_admin` | IAM policy allows privilege-escalation actions on Resource='*'. |
| FAILED | High | REQ-001 | POL-001 | `aws_s3_bucket.customer_data` | S3 bucket encryption is not declared. |
| FAILED | High | REQ-005 | POL-005 | `plan` | No aws_cloudtrail resource is defined in the plan. |
| FAILED | High | REQ-015 | POL-015 | `aws_s3_bucket.customer_data` | No bucket policy denies non-TLS requests (aws:SecureTransport=false). |
| FAILED | Medium | REQ-003 | POL-003 | `aws_s3_bucket.customer_data` | Missing required tags: ['Owner', 'DataClassification']. |
| FAILED | Medium | REQ-003 | POL-003 | `aws_iam_policy.full_admin` | Missing required tags: ['Environment', 'DataClassification']. |
| FAILED | Medium | REQ-003 | POL-003 | `aws_security_group.web` | Missing required tags: ['Owner', 'Environment', 'DataClassification']. |
| FAILED | Medium | REQ-006 | POL-006 | `aws_s3_bucket.customer_data` | S3 versioning is not enabled. |
| FAILED | Medium | REQ-007 | POL-007 | `aws_s3_bucket.customer_data` | S3 access logging is not enabled. |
| PASSED | Critical | REQ-008 | POL-008 | `aws_security_group.web` | No admin ports (SSH/RDP) exposed to 0.0.0.0/0 or ::/0. |
| PASSED | Critical | REQ-013 | POL-013 | `n/a` | No applicable resources of type ['aws_db_instance'] found in plan. |
| PASSED | High | REQ-009 | POL-009 | `aws_security_group.web` | No wide-open public ingress. |
| PASSED | High | REQ-010 | POL-010 | `n/a` | No applicable resources of type ['aws_iam_access_key'] found in plan. |
| PASSED | High | REQ-012 | POL-012 | `n/a` | No applicable resources of type ['aws_ebs_volume'] found in plan. |
| PASSED | High | REQ-014 | POL-014 | `plan` | No CloudTrail present (POL-005 covers this). |

## Detailed Findings (with full traceability)

### FAILED — REQ-002 / POL-002 — `aws_s3_bucket.customer_data`

- **Severity:** Critical
- **Source Framework:** CIS AWS Foundations v5.0.0 2.1.4; NIST SP 800-53 AC-3
- **Legal / Policy Clause:** Public access to sensitive data must be prevented.
- **Technical Control:** S3 buckets must not carry a public ACL and must have a complete public-access block.
- **Reason:** S3 bucket has public ACL 'public-read'.
- **Remediation:** Attach aws_s3_bucket_public_access_block with block_public_acls, block_public_policy, ignore_public_acls, and restrict_public_buckets set to true.
- **Evidence:**

```json
{
  "acl": "public-read",
  "declared_by": [
    "aws_s3_bucket.customer_data"
  ]
}
```

### FAILED — REQ-004 / POL-004 — `aws_iam_policy.full_admin`

- **Severity:** Critical
- **Source Framework:** CIS AWS Foundations v5.0.0 1.15; NIST SP 800-53 AC-6
- **Legal / Policy Clause:** Principle of least privilege must be enforced for identities.
- **Technical Control:** IAM policy documents (managed or inline) must not allow Action='*' on Resource='*'.
- **Reason:** IAM policy grants wildcard administrator access (Action='*' on Resource='*').
- **Remediation:** Scope the IAM policy to specific actions and resources required by the workload.
- **Evidence:**

```json
{
  "violations": [
    {
      "statement_index": 0,
      "sid": "FullAdmin",
      "actions": [
        "*"
      ],
      "resources": [
        "*"
      ]
    }
  ]
}
```

### FAILED — REQ-011 / POL-011 — `aws_iam_policy.full_admin`

- **Severity:** Critical
- **Source Framework:** NIST SP 800-53 AC-6
- **Legal / Policy Clause:** IAM policies must not grant privilege-escalation primitives.
- **Technical Control:** IAM policy documents must not allow privilege-escalation actions (e.g. iam:PassRole, iam:CreatePolicyVersion, iam:Attach*Policy, iam:Put*Policy), including via wildcards, on Resource='*'.
- **Reason:** IAM policy allows privilege-escalation actions on Resource='*'.
- **Remediation:** Restrict privilege-escalation actions to specific role ARNs; never combine them with Resource='*'.
- **Evidence:**

```json
{
  "violations": [
    {
      "statement_index": 0,
      "sid": "FullAdmin",
      "action_patterns": [
        "*"
      ],
      "escalation_actions": [
        "iam:attachgrouppolicy",
        "iam:attachrolepolicy",
        "iam:attachuserpolicy",
        "iam:createaccesskey",
        "iam:createpolicyversion",
        "iam:passrole",
        "iam:putgrouppolicy",
        "iam:putrolepolicy",
        "iam:putuserpolicy",
        "iam:setdefaultpolicyversion",
        "iam:updateassumerolepolicy",
        "sts:assumerole"
      ]
    }
  ]
}
```

### FAILED — REQ-001 / POL-001 — `aws_s3_bucket.customer_data`

- **Severity:** High
- **Source Framework:** Internal policy; NIST SP 800-53 SC-28; ISO/IEC 27001:2022 A.8.24
- **Legal / Policy Clause:** Sensitive data storage must be encrypted at rest.
- **Technical Control:** All S3 buckets must declare server-side encryption (inline or via aws_s3_bucket_server_side_encryption_configuration).
- **Reason:** S3 bucket encryption is not declared.
- **Remediation:** Enable server-side encryption (AES256 or aws:kms) on the S3 bucket via aws_s3_bucket_server_side_encryption_configuration.
- **Evidence:**

```json
{
  "encryption_enabled": false
}
```

### FAILED — REQ-005 / POL-005 — `plan`

- **Severity:** High
- **Source Framework:** CIS AWS Foundations v5.0.0 3.1; NIST SP 800-53 AU-2, AU-12; SOC 2 CC7.2
- **Legal / Policy Clause:** Audit logs of management activity must be captured for accountability.
- **Technical Control:** At least one enabled, multi-region CloudTrail must be defined.
- **Reason:** No aws_cloudtrail resource is defined in the plan.
- **Remediation:** Provision an aws_cloudtrail resource with enable_logging=true and is_multi_region_trail=true.
- **Evidence:**

```json
{
  "cloudtrail_count": 0
}
```

### FAILED — REQ-015 / POL-015 — `aws_s3_bucket.customer_data`

- **Severity:** High
- **Source Framework:** CIS AWS Foundations v5.0.0 2.1.1; NIST SP 800-53 SC-8; PCI DSS v4.0.1 Req. 4.2.1
- **Legal / Policy Clause:** Data in transit to/from object storage must use TLS.
- **Technical Control:** S3 bucket policies must deny requests with aws:SecureTransport=false.
- **Reason:** No bucket policy denies non-TLS requests (aws:SecureTransport=false).
- **Remediation:** Attach an aws_s3_bucket_policy with a Deny statement for aws:SecureTransport=false.
- **Evidence:**

```json
{
  "policy": null
}
```

### FAILED — REQ-003 / POL-003 — `aws_s3_bucket.customer_data`

- **Severity:** Medium
- **Source Framework:** Internal tagging policy; NIST SP 800-53 CM-8
- **Legal / Policy Clause:** All resources must be attributable to an owner and environment for governance.
- **Technical Control:** All taggable resources must carry the required tags: Owner, Environment, DataClassification.
- **Reason:** Missing required tags: ['Owner', 'DataClassification'].
- **Remediation:** Add the required tags (Owner, Environment, DataClassification) to the resource definition.
- **Evidence:**

```json
{
  "tags": {
    "Environment": "dev"
  },
  "missing_tags": [
    "Owner",
    "DataClassification"
  ],
  "required_tags": [
    "Owner",
    "Environment",
    "DataClassification"
  ]
}
```

### FAILED — REQ-003 / POL-003 — `aws_iam_policy.full_admin`

- **Severity:** Medium
- **Source Framework:** Internal tagging policy; NIST SP 800-53 CM-8
- **Legal / Policy Clause:** All resources must be attributable to an owner and environment for governance.
- **Technical Control:** All taggable resources must carry the required tags: Owner, Environment, DataClassification.
- **Reason:** Missing required tags: ['Environment', 'DataClassification'].
- **Remediation:** Add the required tags (Owner, Environment, DataClassification) to the resource definition.
- **Evidence:**

```json
{
  "tags": {
    "Owner": "dev-team@acme.com"
  },
  "missing_tags": [
    "Environment",
    "DataClassification"
  ],
  "required_tags": [
    "Owner",
    "Environment",
    "DataClassification"
  ]
}
```

### FAILED — REQ-003 / POL-003 — `aws_security_group.web`

- **Severity:** Medium
- **Source Framework:** Internal tagging policy; NIST SP 800-53 CM-8
- **Legal / Policy Clause:** All resources must be attributable to an owner and environment for governance.
- **Technical Control:** All taggable resources must carry the required tags: Owner, Environment, DataClassification.
- **Reason:** Missing required tags: ['Owner', 'Environment', 'DataClassification'].
- **Remediation:** Add the required tags (Owner, Environment, DataClassification) to the resource definition.
- **Evidence:**

```json
{
  "tags": {},
  "missing_tags": [
    "Owner",
    "Environment",
    "DataClassification"
  ],
  "required_tags": [
    "Owner",
    "Environment",
    "DataClassification"
  ]
}
```

### FAILED — REQ-006 / POL-006 — `aws_s3_bucket.customer_data`

- **Severity:** Medium
- **Source Framework:** Internal policy; NIST SP 800-53 CP-9
- **Legal / Policy Clause:** Critical data must be protected against accidental or malicious overwrite.
- **Technical Control:** S3 buckets must have versioning enabled.
- **Reason:** S3 versioning is not enabled.
- **Remediation:** Attach aws_s3_bucket_versioning with versioning_configuration.status = 'Enabled'.
- **Evidence:**

```json
{
  "versioning": null
}
```

### FAILED — REQ-007 / POL-007 — `aws_s3_bucket.customer_data`

- **Severity:** Medium
- **Source Framework:** Internal policy; NIST SP 800-53 AU-2
- **Legal / Policy Clause:** Access to storage resources must be logged for forensic review.
- **Technical Control:** S3 buckets must have server-access logging enabled.
- **Reason:** S3 access logging is not enabled.
- **Remediation:** Attach aws_s3_bucket_logging pointing at a dedicated log bucket.
- **Evidence:**

```json
{
  "logging": null
}
```

### PASSED — REQ-008 / POL-008 — `aws_security_group.web`

- **Severity:** Critical
- **Source Framework:** CIS AWS Foundations v5.0.0 5.3, 5.4; NIST SP 800-53 SC-7
- **Legal / Policy Clause:** Administrative ports must not be exposed to the public internet.
- **Technical Control:** Security-group ingress (inline or standalone rules) must not allow SSH (22) or RDP (3389) from 0.0.0.0/0 or ::/0.
- **Reason:** No admin ports (SSH/RDP) exposed to 0.0.0.0/0 or ::/0.
- **Remediation:** Restrict the ingress rule to a known corporate CIDR or VPN range; do not use 0.0.0.0/0 or ::/0.
- **Evidence:**

```json
{
  "rules_checked": 0
}
```

### PASSED — REQ-013 / POL-013 — `n/a`

- **Severity:** Critical
- **Source Framework:** CIS AWS Foundations v5.0.0 2.2.1; NIST SP 800-53 SC-28; GDPR Art. 32(1)(a)
- **Legal / Policy Clause:** Production databases storing personal data must be encrypted at rest.
- **Technical Control:** All aws_db_instance resources must declare storage_encrypted = true.
- **Reason:** No applicable resources of type ['aws_db_instance'] found in plan.
- **Remediation:** Enable storage_encrypted = true on RDS instances and supply a CMK via kms_key_id.
- **Evidence:**

```json
{
  "applicable_resources": 0
}
```

### PASSED — REQ-009 / POL-009 — `aws_security_group.web`

- **Severity:** High
- **Source Framework:** Internal network policy; NIST SP 800-53 SC-7(5)
- **Legal / Policy Clause:** Default-allow-all ingress on security groups is prohibited.
- **Technical Control:** Security-group ingress must not allow all protocols or the full port range from 0.0.0.0/0 or ::/0.
- **Reason:** No wide-open public ingress.
- **Remediation:** Replace the wide-open rule with explicit per-port rules scoped to a known source.
- **Evidence:**

```json
{
  "rules_checked": 0
}
```

### PASSED — REQ-010 / POL-010 — `n/a`

- **Severity:** High
- **Source Framework:** CIS AWS Foundations v5.0.0 1.20; NIST SP 800-53 IA-5
- **Legal / Policy Clause:** Identities must not be authenticated with long-lived static credentials where avoidable.
- **Technical Control:** aws_iam_access_key resources must not be defined in infrastructure code.
- **Reason:** No applicable resources of type ['aws_iam_access_key'] found in plan.
- **Remediation:** Use IAM roles + temporary STS credentials, SSO, or federated identity instead of static access keys.
- **Evidence:**

```json
{
  "applicable_resources": 0
}
```

### PASSED — REQ-012 / POL-012 — `n/a`

- **Severity:** High
- **Source Framework:** CIS AWS Foundations v5.0.0 5.1.1; NIST SP 800-53 SC-28
- **Legal / Policy Clause:** Block storage volumes must be encrypted at rest.
- **Technical Control:** All aws_ebs_volume resources must declare encrypted = true.
- **Reason:** No applicable resources of type ['aws_ebs_volume'] found in plan.
- **Remediation:** Set encrypted = true on the aws_ebs_volume; supply a kms_key_id for customer-managed keys.
- **Evidence:**

```json
{
  "applicable_resources": 0
}
```

### PASSED — REQ-014 / POL-014 — `plan`

- **Severity:** High
- **Source Framework:** CIS AWS Foundations v5.0.0 3.2; NIST SP 800-53 AU-9
- **Legal / Policy Clause:** Audit log integrity must be tamper-evident.
- **Technical Control:** aws_cloudtrail resources must enable log-file validation.
- **Reason:** No CloudTrail present (POL-005 covers this).
- **Remediation:** Set enable_log_file_validation = true on the aws_cloudtrail resource.
- **Evidence:**

```json
{
  "cloudtrail_count": 0
}
```
