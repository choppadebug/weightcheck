"""Separate structural and semantic rejection tests on real producer envelopes."""

from copy import deepcopy
from importlib.util import find_spec
from unittest import skipUnless

from weightcheck_core.common import EXIT, Failure, digest
from weightcheck_core.validation import validate

from tests.support import call, schema_validator
from tests.test_remediation import RemoteWorkspace


def reports(case):
    yield call("init"), "command"
    yield call("trust", "guard", "--source", case.script, "--approve"), "scanner"
    yield call("doctor"), "scanners"
    yield call("scanners"), "scanners"
    yield case.scan(), "artifact"
    yield case.scan("--base", case.base, command="compare"), "reference"
    yield case.preview("--metadata-only"), "transfers"
    yield case.preview(), "prefix_bytes"
    yield case.acquire(), "artifact"
    yield case.verify(), "artifact"
    yield call("revoke", "guard"), "scanner"
    yield case.scan(), "findings"
    yield call("invalid"), "findings"
    yield call("evidence", case.path, "--human-only"), "findings"


@skipUnless(find_spec("jsonschema"), "structural validation requires jsonschema")
class Structure(RemoteWorkspace):
    def test_commands(self):
        validator = schema_validator()
        for r, key in reports(self):
            with self.subTest(command=r["command"], key=key):
                validator.validate(r)
                del r[key]
                self.assertFalse(validator.is_valid(r))

    def test_publication(self):
        valid = self.acquire()
        for path, value in [
            (("checks", 0, "scope"), "direct"),
            (("checks", 1, "format"), "card"),
            (("checks", 0, "partial"), True),
            (("checks", 1, "process_exit"), 1),
            (("completed",), 42),
            (("bytes_verified",), False),
            (("placed",), False),
            (("artifact", "revision"), "main"),
        ]:
            r = deepcopy(valid)
            obj = r
            for key in path[:-1]:
                obj = obj[key]
            obj[path[-1]] = value
            self.assertFalse(schema_validator().is_valid(r), path)


class Semantics(RemoteWorkspace):
    def test_commands(self):
        for r, key in reports(self):
            with self.subTest(command=r["command"], key=key):
                code = EXIT[r["verdict"]]
                validate(r, code)
                with self.assertRaises(Failure):
                    validate(r, (code + 1) % 5)
                r["policy_version"] = "1.0"
                with self.assertRaises(Failure):
                    validate(r, code)

    def test_receipt_mutations(self):
        valid = self.acquire("--base", self.base)
        self.assertEqual(valid["verdict"], "PASS")
        for path, value in [
            (("checks", 0, "sha256"), "a" * 64),
            (("checks", 1, "process_exit"), 2),
            (("checks", 1, "scope"), "repository"),
            (("checks", 1, "installation"), "b" * 64),
            (("checks", 0, "execution"), "refused"),
            (("checks", 0, "version"), "1"),
            (("reference", "sha256"), "e" * 64),
            (("comparisons", 0, "result"), "missing"),
            (("artifact", "publisher"), "other"),
            (("expected_sha256",), "d" * 64),
            (("transfers", 2, "bytes"), 1),
            (("runtime",), "unknown"),
            (("runtime",), "ollama"),
            (("artifact", "revision"), "f" * 40),
            (("checks",), valid["checks"][:1]),
            (("policy_accepted",), False),
            (("required_scanners", "guard", "capabilities"), []),
            (("coverage",), "partial"),
            (("prefix_sha256",), "1" * 64),
            (("acquisition_allowed",), False),
            (("artifact", "sha256"), "c" * 64),
        ]:
            with self.subTest(path=path):
                r = deepcopy(valid)
                obj = r
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = value
                with self.assertRaises(Failure):
                    validate(r, 0)

    def test_partial(self):
        for r in (
            self.scan(),
            self.scan("--base", self.base, command="compare"),
            self.scan("--sha256", digest(self.path), command="verify"),
            self.preview(),
            self.acquire(),
        ):
            with self.subTest(command=r["command"]):
                r["checks"][0]["partial"] = True
                with self.assertRaises(Failure):
                    validate(r, EXIT[r["verdict"]])

    def test_failure_cannot_clear(self):
        call("revoke", "guard")
        r = self.scan()
        r.update(
            verdict="PASS",
            findings=[],
            coverage="complete",
            assessment_completed=True,
            policy_accepted=True,
            recommended_action="retain_record",
        )
        with self.assertRaises(Failure):
            validate(r, 0)
