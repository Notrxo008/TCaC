# Third-party Terraform plan fixtures

The `*.json` plan files in this folder are unmodified copies of test fixtures from the Checkov project
(https://github.com/bridgecrewio/checkov), licensed under the Apache License 2.0. They were downloaded on
2026-09-22 from `tests/terraform/runner/resources/`, `tests/terraform/parser/resources/` and
`tests/terraform/graph/resources/` (file names encode the original directory, `__` = `/`).
Integrity: `sha256sum -c SHA256SUMS`. Ground-truth labels (`labels.json`) are our own work,
produced by `experiments/build_external_labels.py`.
