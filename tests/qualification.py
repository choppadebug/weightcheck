"""Fail-closed live gates. Only transport is simulated in the controlled workflow."""

import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from weightcheck_core import adapters, hub, trust, validation
from weightcheck_core.common import SCANNERS, digest
from weightcheck_core.metadata import HEADER

from tests.support import TEMPLATE, TOOL_TEMPLATE, architecture_incomplete_fixture, call, fixture
from tests.test_acquisition import Hub


def expect(condition, detail):
    if not condition:
        raise AssertionError(detail)


def positive(r, names, scope="direct"):
    expect(r["verdict"] == "PASS" and r["coverage"] == "complete" and not r["findings"], r)
    expect(r["assessment_completed"] and r["policy_accepted"], r)
    checked = [c for c in r["checks"] if c["scope"] == scope]
    expect(sorted(c["scanner"] for c in checked) == sorted(names), r)
    expect(
        all(
            c["execution"] == "completed"
            and c["process_exit"] == 0
            and not c["partial"]
            and c["verdict"] == "PASS"
            for c in r["checks"]
        ),
        r,
    )
    validation.validate(r, 0)


def approved(names):
    records = trust.read()
    for name in names:
        rec = records.get(name)
        expect(
            trust.status(name, rec) == "verified" and rec.get("trust") == "user_approved",
            f"Missing or changed approved installation: {name}",
        )
    return {name: records[name] for name in names}


def canary_met005_contract(root, rec):
    """Require the original VM warning, separately from every positive contract."""
    path = root / "architecture-incomplete.gguf"
    path.write_bytes(architecture_incomplete_fixture())
    state = {}
    parser = adapters.PARSERS["canary"]
    warnings = []

    def observe(code, output, target, sha):
        # Delegate unchanged. Only the raw JSON carries the rule identifier.
        result = parser(code, output, target, sha)
        warnings.extend(
            "MET005" in item.values()
            for item in json.loads(output)["findings"]
            if item["severity"] == "WARN"
        )
        return result

    with patch.dict(adapters.PARSERS, canary=observe):
        outcome = adapters.invoke("canary", rec, path, digest(path), state)
    expect(
        warnings == [True]
        and outcome == ("REVIEW", False)
        and state == dict(execution="completed", process_exit=1),
        ("Expected one MET005 warning on original fixture", state, outcome),
    )
    print("NEGATIVE CONTRACT", "canary", "MET005", digest(path), state, outcome)


def contracts(root, records):
    model = root / "fixture.gguf"
    model.write_bytes(fixture(qualification=True))
    for name, rec in records.items():
        paths = [model]
        if name == "radar":
            text = root / "chat_template.jinja"
            text.write_bytes(TEMPLATE.encode())
            paths.append(text)
        if name == "guard":
            mod = root / "Modelfile"
            mod.write_bytes(b"FROM ./fixture.gguf\n")
            paths.append(mod)
        for path in paths:
            state = {}
            outcome = adapters.invoke(name, rec, path, digest(path), state)
            expect(
                outcome == ("PASS", False) and state == dict(execution="completed", process_exit=0),
                (name, path.name, state, outcome),
            )
            print(
                "REAL CONTRACT",
                name,
                SCANNERS[name]["version"],
                rec["fingerprint"],
                path.name,
                digest(path),
                state,
                outcome,
            )
        if name == "canary":
            canary_met005_contract(root, rec)


def end_to_end(root, selection, sha, revision, body, records, network=False):
    names = set(records)
    preview = call("scan", *selection, "--sha256", sha)
    expect(
        preview["artifact"]["revision"] == revision and preview["artifact"]["sha256"] == sha,
        preview,
    )
    pins = root / "preview.json"
    pins.write_text(json.dumps(preview), encoding="utf8")
    eligible = names & {"radar", "guard"}
    ids = [f["id"] for f in preview["findings"]]
    expect(preview["verdict"] == "INCOMPLETE" and not preview["placed"], preview)
    if not eligible:
        expect(
            ids == ["PREVIEW_SCANNER_REQUIRED", "LOCAL_VERIFICATION_REQUIRED"]
            and len(preview["transfers"]) == 1,
            preview,
        )
        return
    expect(ids == ["LOCAL_VERIFICATION_REQUIRED"] and preview["coverage"] == "partial", preview)
    expect(
        {c["scanner"] for c in preview["checks"] if c["scope"] == "preview"} == eligible, preview
    )
    expect(
        preview["prefix_bytes"] == min(HEADER, len(body))
        and preview["prefix_sha256"] == hashlib.sha256(body[:HEADER]).hexdigest(),
        preview,
    )
    receipt = call(
        "acquire", *selection, "--sha256", sha, "--destination", root, "--preview-report", pins
    )
    positive(receipt, names)
    expect(receipt["required_scanners"] == validation.identities(records), receipt)
    expect(
        receipt["bytes_verified"]
        and receipt["placed"]
        and receipt["acquisition_allowed"]
        and receipt["stage"] == "placed",
        receipt,
    )
    model = root / Path(receipt["artifact"]["file"]).name
    saved = model.with_name(model.name + ".receipt.json")
    expect(json.loads(saved.read_text()) == receipt and model.read_bytes() == body, receipt)
    local = call(
        "verify",
        model,
        "--runtime",
        "llama.cpp",
        "--sha256",
        sha,
        "--receipt",
        saved,
        "--preview-report",
        pins,
    )
    positive(local, names)
    expect(local["continuity"]["revision"] == revision, local)
    if network:
        expect(
            preview["transfers"][1]["ranged"] and receipt["transfers"][-1]["bytes"] == len(body),
            receipt,
        )
    print(
        "LIVE HUB" if network else "CONTROLLED TRANSPORT",
        json.dumps(dict(preview=preview, receipt=receipt, verify=local)),
    )


def qualify(names, contract_only=False):
    records = approved(names)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        # Isolate a subset of already approved records. Never register or edit the owner's store.
        with patch.object(trust, "home", return_value=root / "state"):
            trust.save(records)
            contracts(root, records)
            if contract_only:
                return
            model = root / "fixture.gguf"
            runtime = ["--runtime", "llama.cpp"]
            for template in (TEMPLATE, TOOL_TEMPLATE):
                model.write_bytes(fixture(template, qualification=True))
                r = call("scan", model, *runtime)
                positive(r, names)
                expect(
                    r["required_scanners"] == validation.identities(records)
                    and r["artifact"]["sha256"] == digest(model),
                    r,
                )
                print("REAL LOCAL", json.dumps(r))
            mod = root / "Modelfile"
            mod.write_bytes(b"FROM ./fixture.gguf\n")
            r = call("scan", mod, "--runtime", "ollama")
            if "guard" in names:
                positive(r, {"guard"})
                expect(r["configuration_only"], r)
            else:
                expect(
                    r["verdict"] == "INCOMPLETE"
                    and [f["id"] for f in r["findings"]] == ["MISSING_SCANNER"],
                    r,
                )
            model.write_bytes(fixture(qualification=True))
            base = root / "chat_template.jinja"
            base.write_bytes((TEMPLATE + "\nHello").encode())
            r = call("compare", model, *runtime, "--base", base)
            expect(
                r["verdict"] == "REVIEW"
                and r["coverage"] == "complete"
                and r["comparisons"][0]["result"] == "different"
                and [f["id"] for f in r["findings"]] == ["TEMPLATE_DIFFERENCE"],
                r,
            )
            r = call("scan", model, "--runtime", "unknown")
            expect(
                r["verdict"] == "INCOMPLETE"
                and r["coverage"] == "partial"
                and [f["id"] for f in r["findings"]] == ["RUNTIME_OR_FORMAT_UNSUPPORTED"],
                r,
            )
            fake = Hub(model.read_bytes())
            with patch.object(hub.http, "build_opener", return_value=fake):
                end_to_end(root, fake.args(root)[:8], fake.sha, fake.commit, fake.body, records)
                expect(
                    len(fake.requests) == (5 if set(names) & {"guard", "radar"} else 1),
                    fake.requests,
                )
                fake.meta["sha"] = "d" * 40
                denied = call("acquire", *fake.args(root))
                expect(
                    denied["verdict"] == "BLOCK"
                    and denied["findings"][0]["id"] == "REVISION_MISMATCH"
                    and not denied["placed"],
                    denied,
                )
    print("QUALIFIED", sorted(names), "contracts only" if contract_only else "controlled suite")


def public_fixture(repo, revision):
    records = {n: r for n, r in trust.read().items() if r["enabled"]}
    expect({"guard", "radar"} & records.keys(), "An approved preview scanner is mandatory")
    approved(records)
    body = fixture(qualification=True, large=True)
    sha = hashlib.sha256(body).hexdigest()
    selection = [
        "--repo",
        repo,
        "--file",
        "fixture.gguf",
        "--runtime",
        "llama.cpp",
        "--revision",
        revision,
    ]
    inventory = call("scan", *selection, "--metadata-only", "--sha256", sha)
    expect(
        [f["id"] for f in inventory["findings"]] == ["METADATA_ONLY"]
        and inventory["artifact"]["size"] == len(body)
        and inventory["artifact"]["revision"] == revision
        and len(inventory["transfers"]) == 1,
        inventory,
    )
    print("LIVE METADATA", json.dumps(inventory))
    with tempfile.TemporaryDirectory() as tmp:
        end_to_end(Path(tmp).resolve(), selection, sha, revision, body, records, True)
