"""Offline consumer check. Requires development jsonschema, never authorizes use."""

import argparse
import sys
from pathlib import Path

import jsonschema

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "skills/weightcheck/scripts"))
from weightcheck_core.common import REF, Failure, strict_json  # noqa: E402
from weightcheck_core.validation import validate  # noqa: E402


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--exit-code", type=int, required=True)
    args = parser.parse_args()
    try:
        if args.report.stat().st_size > 1048576:
            raise ValueError
        data = strict_json(args.report.read_text("utf-8-sig"))
        schema = strict_json((REF / "report.schema.json").read_text())
        jsonschema.Draft202012Validator.check_schema(schema)
        jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(
            data
        )
        validate(data, args.exit_code)
    except (Failure, ValueError, OSError, jsonschema.ValidationError, RecursionError):
        sys.exit("Invalid or unavailable report")
    print("Structure and policy consistency checked. Unsigned evidence only. No authorization.")


if __name__ == "__main__":
    main()
