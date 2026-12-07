# Constructed example

`compliant_except_local_pab_link.json` is the compliant authored baseline (scenario 00, native format) with one change: the public-access block reaches its bucket through a module local value (`local.data_bucket_id`), which Terraform does not export in plan JSON. It shows the gate behaviour when an unresolvable link is the only open question: overall INDETERMINATE, exit status 2 (review), 1 with `--on-indeterminate fail`, 0 with `--on-indeterminate pass`. It is used only in E12 and the tests, not in any accuracy figure.
