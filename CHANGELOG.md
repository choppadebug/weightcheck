# Changelog

## Unreleased — experimental source preview

- Revised agent instructions for scoped verdicts, scanner state, trusted interpreter paths and stopping after a decision.
- Recorded the [RC1 treatment-only regression](docs/EVALUATION.md#rc1-treatment-only-behavioral-regression). All six sessions matched expected automated patterns. Reporting errors remain in T06, T07 and T14.
- Isolated distribution test profiles from installed skills across platforms.
- Self-contained WeightCheck skill and Python 3.11+ helper for one GGUF, runtime-specific inspection and template comparison.
- Explicit enrollment, fingerprint checks and revocation for independently installed Guard, Radar and Canary.
- Public Hub inventory and bounded preview, pinned staging, conditional placement and linked verification with unsigned receipts.
- Report schema and policy 2.0. Older 1.0 records need fresh assessment.
- Offline synthetic demonstration, regression tests, [preliminary evaluation](docs/EVALUATION.md), [manual qualification](docs/QUALIFICATION.md) and reproducible packaging tools.

The proposed `v0.1.0-alpha.1` archive has not been released. The helper's internal software identifier remains `0.1.0`. See the [outstanding gates](release/CHECKLIST.md).
