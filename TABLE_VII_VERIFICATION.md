# Verification of the functional comparison table (paper Table VII)

Checked on 2026-09-24 against the official documentation pages listed below. The legend is
**Y** = native, **P** = partial, or possible only with custom metadata or configuration, **–** = not provided
or out of scope. Checkov cells marked (obs.) were also observed by running Checkov 3.3.19 in this study.

| Capability | OPA / Conftest | Sentinel (HCP Terraform) | AWS Config | Azure Policy | Checkov | TCaC |
|---|---|---|---|---|---|---|
| Blocking enforcement | **Y** — Conftest: "Exit code of 2: At least one failure" (with `--fail-on-warn`; 1 by default) [C1]; OPA "decouples policy decision-making from policy enforcement" [O1], so blocking comes from the integration (Conftest or HCP Terraform mandatory policy sets [H1]) | **Y** — "Hard mandatory: Failed policies stop the run" [H1] | **–** — "Proactive rules do not remediate resources that are flagged as NON_COMPLIANT or prevent them from being deployed" [A1]; remediation (SSM Automation) acts after the fact [A3] | **Y** — "The deny effect is used to prevent a resource request that doesn't match defined standards … and fails the request" [Z2] | **Y** — non-zero exit on failed checks unless `--soft-fail` ("Runs checks but always returns a 0 exit code") [K1] (obs.) | **Y** — CLI exits 1 on any FAILED finding (E7) |
| Assessment of deployed resources | **P** — "OPA accepts arbitrary structured data as input" [O1]; possible if the caller supplies state, not built in | **P** — `tfstate/v2` "provides access to a Terraform state", but HCP Terraform "only supports policy checks at plan time" [H3] | **Y** — "detective evaluation … of resources that have already been deployed" [A1] | **Y** — the standard evaluation cycle re-evaluates assignments "once every 24 hours", including existing resources [Z3] | **–** — scans IaC files and plans only [K1] | **–** |
| Terraform plan-time check | **Y** — "OPA makes it possible to write policies that check the changes Terraform is about to make before it makes them", using `terraform show -json` [O2]; Conftest tests Terraform/HCL/JSON [C1] | **Y** — policies access "the created plan, the state at the time of the plan, and the configuration" [H2] | **P** — proactive evaluation of resource definitions in CloudFormation resource schema through the `StartResourceEvaluation` API [A2]; not Terraform plans, limited resource types and non-blocking [A1] | **–** — evaluates Azure Resource Manager requests and deployed resources only [Z2], [Z3] | **Y** — `--framework terraform_plan` [K1] (obs.) | **Y** |
| Rule → requirement/control map | **P** — Rego METADATA annotations (`related_resources`, `custom`: "arbitrary data") [O3]; user-defined | **P** — policy outcomes carry a free-text `description` [H4]; no control field | **P** — conformance-pack sample templates give "a sample mapping between CIS … controls and AWS managed Config rules" and "are not designed to fully ensure compliance" [A4] | **Y** — regulatory-compliance initiatives group policies by control and compliance domain (preview feature) [Z1] | **P** — findings have a `benchmarks` field that is filled from Prisma Cloud metadata; it was empty in our offline runs (obs.); filtering by platform metadata via `--policy-metadata-filter` [K1] | **Y** |
| Native mapping-strength grade | **–** (not in the annotation schema [O3]) | **–** (outcome fields: policy name, enforcement level, status, description [H4]) | **–** (sample mapping only relates rules to controls [A4]) | **–** (the mapping records control, domain and responsibility Customer/Microsoft/Shared, not coverage strength [Z1]) | **–** | **Y** (`direct` / `partial` / `informative`) |
| Machine-readable results | **Y** — Conftest outputs JSON, JUnit, SARIF, etc. [C1]; decision logs record the policy, input and bundle revision [O4] | **Y** — the Policy Evaluations API returns JSON:API outcomes [H4] (was P in the previous draft: **corrected**) | **Y** — `GetComplianceDetailsByConfigRule` "returns the evaluation results" (ComplianceType, ResultRecordedTime, …) [A5] | **Y** — compliance states through the REST API, CLI, PowerShell and Resource Graph [Z3] | **Y** — "CLI, JSON, JUnit XML, SARIF, or Markdown" [K2] (obs.) (was P in the previous draft: **corrected**) | **Y** |
| Requirement text and remedy in each finding | **P** — custom messages or metadata [O3] | **P** — description only [H4] | **P** — rule description; remediation actions through SSM Automation [A3] | **P** — control metadata [Z1]; remediation tasks only for `deployIfNotExists`/`modify` [Z4] | **P** — check name; guideline URL only when platform metadata is available (obs.) | **Y** |
| Breadth (clouds / rules) | **Y** — any structured data; Kubernetes, CI/CD, Terraform and more [O1] | **Y** — any Terraform provider [H2] | **P** — AWS only (was – : **corrected**) | **P** — Azure only (was – : **corrected**) | **Y** — 1,144 Terraform checks in 3.3.19 (obs.) | **–** — 15 AWS rules |

Removed from consideration: a proposed row "result bound to evaluated input and rule version". OPA decision
logs record the input and bundle revision [O4], and the vendor documentation for the other tools could not be
verified cell by cell, so the paper does not claim this as a TCaC-only capability. Instead, the text says
that OPA decision logs provide comparable binding when they are enabled.

## Sources
- [O1] https://www.openpolicyagent.org/docs — "OPA decouples policy decision-making from policy enforcement"; "OPA accepts arbitrary structured data as input".
- [O2] https://www.openpolicyagent.org/docs/terraform
- [O3] https://www.openpolicyagent.org/docs/policy-language (METADATA annotations)
- [O4] https://www.openpolicyagent.org/docs/management-decision-logs
- [C1] https://www.conftest.dev/ and https://www.conftest.dev/options/
- [H1] https://developer.hashicorp.com/terraform/cloud-docs/policy-enforcement/manage-policy-sets
- [H2] https://developer.hashicorp.com/sentinel/docs/terraform
- [H3] https://developer.hashicorp.com/terraform/cloud-docs/policy-enforcement/import-reference/tfstate-v2
- [H4] https://developer.hashicorp.com/terraform/cloud-docs/api-docs/policy-evaluations
- [A1] https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config-rules.html
- [A2] https://docs.aws.amazon.com/config/latest/developerguide/evaluate-config_turn-on-proactive-rules.html
- [A3] https://docs.aws.amazon.com/config/latest/developerguide/remediation.html
- [A4] https://docs.aws.amazon.com/config/latest/developerguide/operational-best-practices-for-cis_aws_benchmark_level_1.html
- [A5] https://docs.aws.amazon.com/config/latest/APIReference/API_GetComplianceDetailsByConfigRule.html
- [Z1] https://learn.microsoft.com/en-us/azure/governance/policy/concepts/regulatory-compliance
- [Z2] https://learn.microsoft.com/en-us/azure/governance/policy/concepts/effect-deny
- [Z3] https://learn.microsoft.com/en-us/azure/governance/policy/how-to/get-compliance-data
- [Z4] https://learn.microsoft.com/en-us/azure/governance/policy/how-to/remediate-resources
- [K1] https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html
- [K2] https://www.checkov.io/2.Basics/Reviewing%20Scan%20Results.html
