# Blind labelling kit (independent second rater)

`blind_labelling_sheet.csv` lists the 145 C3 units (plan file, resource, rule) in a shuffled order, with the
requirement clause and the technical control text. It contains **no** expected label, no rationale from the first
rater and no tool output.

Instructions for the second rater:
1. Open the plan file in `examples/external_plans/` (JSON produced by `terraform show -json`).
2. Judge each unit against the *technical control text only*, using the declared configuration
   (`planned_values` and the `configuration` block, including references). A value that is unknown at plan time but
   declared by reference counts as declared.
3. Write PASS, FAIL or INDET (the plan alone cannot decide) and a one-line rationale.
4. Do not run TCaC or Checkov and do not read `labels.json` before finishing.

Agreement with the first rater: `python experiments/labelling_kit/agreement.py <completed_sheet.csv>` reports Cohen's
kappa and the list of disagreements.
