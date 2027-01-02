# Contributing to WeightCheck

Start with the [architecture](docs/architecture.md) and [threat model](docs/threat-model.md). Keep the skill self-contained and runtime dependencies in the Python standard library. Discuss changes to trust, policy, digests and schema compatibility before implementation.

Run from a reviewed repository root with Python 3.11 or later. Clear `WEIGHTCHECK_LIVE`, `WEIGHTCHECK_SYNTHETIC_REPO` and `WEIGHTCHECK_SYNTHETIC_REVISION` first. The default tests generate inert fixtures and use doubles.

```sh
python -S -B -m unittest discover -v
python -I -S -B examples/demo.py
ruff check .
ruff format --check .
```

Offline CI runs without site packages. For the separate development validation environment install `jsonschema==4.25.1` and `ruff==0.15.1`. CI requires the validator, checks the schema, and runs structural and semantic tests, adapter contracts, lint and formatting in separate jobs. Run these checks from the root as well.

```sh
python -B -m unittest discover -v
python -B -c "from tests.support import schema_validator; schema_validator()"
python -B -m unittest tests.test_contracts -v
python -B -m unittest tests.test_reports.Structure -v
python -B -m unittest tests.test_reports.Semantics -v
python -B -m unittest tests.test_distribution -v
python -I -S -B release/package_skill.py
python -I -S -B release/package_skill.py --check
```

Build commands write local output to ignored `dist/`. For a temporary build pass `--output-dir DIR` to both packaging commands with the same private directory outside the checkout. Never attach a test build. CI verifies the tracked paths against the explicit public list in `tests/test_materials.py` and the skill manifest. Review changes to both lists and the frozen instruction and full skill inventory hash assertions before introducing a new candidate.

Follow the [scanner integrity review](docs/scanner-integrity.md) before changing any wheel pins. Run `python -I -S -B release/generate_scanner_integrity.py check` for an offline structure check.

Update `release/manifest.txt` only after auditing each included file. The second packaging command verifies existing output without rewriting it. Never commit model weights, user trust stores, payloads, secrets, third-party scanner code or raw scanner reports.

**Manual release gates run separately.** Follow the [owner guide](docs/QUALIFICATION.md). `python -I -S -B release/qualify.py` requires all approved scanners and exercises every combination. `WEIGHTCHECK_LIVE=1` runs only the enabled subset in tests.test_live. The `WEIGHTCHECK_SYNTHETIC_REPO` and `WEIGHTCHECK_SYNTHETIC_REVISION` opt-in in tests.test_acquisition.Network checks only metadata for the current `tests.support.fixture()` (1,088 bytes). Leave these unset for offline runs. The separate authorized Hub command uses the larger pinned fixture. Check the [current fixture hashes](docs/QUALIFICATION.md#fixture-identities) before selecting either revision. Ordinary CI never qualifies a release.

New adapters need a pinned source audit, license and manual install instructions, a registry entry, explicit trust scope, fixed arguments, offline execution, validated exit and output pairs, omission handling, adverse contract tests and opt-in live tests. Keep scanner diagnostics out of agent output. Report vulnerabilities via [SECURITY.md](SECURITY.md).
