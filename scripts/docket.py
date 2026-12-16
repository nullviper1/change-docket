"""Operator CLI. Use separate keys and individually approved trust pins."""

from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import sys
import time
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from jsonschema.exceptions import ValidationError as SchemaError

from app.client import SignedAgent
from engine.imports import load_sources, read_limited
from engine.models import Draft, Mandate, Order, Package, Review, Submission, fingerprint_of
from engine.seal import Trust, authenticate, verify, verify_draft
from engine.wire import decode


def load(path, model):
    size = 16 * 1024 * 1024
    return model.model_validate(decode(read_limited(Path(path), size), size))


def save(path, data):
    with Path(path).open("x", encoding="utf8", newline="\n") as stream:
        stream.write(data + "\n")


def transmit(args, role, value, docket=None):
    key = load_pem_private_key(read_limited(Path(args.key)), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Ed25519 key required")
    pin = getattr(load(args.trust, Trust), role)
    if pin.actor != args.actor:
        raise ValueError("wrong actor")
    from engine.signatures import raw_key

    if raw_key(pin.public_key) != key.public_key().public_bytes_raw():
        raise ValueError("wrong signing key")
    url = httpx.URL(args.url)
    if url.scheme != "https" and not (url.scheme == "http" and url.host == "127.0.0.1"):
        raise ValueError("require HTTPS or loopback")
    with httpx.Client(base_url=url, timeout=60, trust_env=False) as client:
        agent = SignedAgent(client, args.actor, key)
        agent.open_session()
        agent.request_capability([role + ":docket"]).raise_for_status()
        return agent.stage(role, value, docket).raise_for_status().json()


def run(args):
    if args.cmd == "commitment":
        evidence = load_sources(Path(args.tickets), Path(args.statements))
        print(
            json.dumps({"population": evidence.commitment(), "expected": len(evidence.statements)})
        )
        return
    if args.cmd == "backup":
        from app.store import Store

        if not Path(args.database).is_file():
            raise ValueError("database required")
        store = Store(args.database, readonly=True)
        try:
            if not store.verify_audit_chain().valid:
                raise ValueError("audit verification failed")
            store.backup(args.out)
        finally:
            store.close()
        return
    trust = load(args.trust, Trust)
    if args.cmd == "verify":
        pkg = load(args.package, Package)
        verify(pkg, trust)
        print(
            json.dumps(
                {
                    "verified": True,
                    "docket": pkg.draft.order.mandate.docket,
                    "disposition": pkg.review.disposition,
                    "reviewer": pkg.reviewer.actor,
                }
            )
        )
        return
    if Path(args.out).exists():
        raise ValueError("refusing to overwrite")
    if args.cmd == "authorize":
        mandate = load(args.mandate, Mandate)
        result = Order.model_validate(transmit(args, "owner", mandate))
        authenticate("owner", result.owner, result.mandate, trust.owner)
        if result.mandate != mandate:
            raise ValueError("unexpected mandate")
    elif args.cmd == "freeze":
        order = load(args.order, Order)
        authenticate("owner", order.owner, order.mandate, trust.owner)
        evidence = load_sources(Path(args.tickets), Path(args.statements))
        body = Submission(mandate_digest=fingerprint_of(order.mandate), evidence=evidence)
        result = Draft.model_validate(transmit(args, "preparer", body, order.mandate.docket))
        verify_draft(result, trust.owner, trust.preparer)
        if result.order != order or result.submission != body:
            raise ValueError("unexpected evidence")
    elif args.cmd in {"inspect", "sign"}:
        draft = load(args.draft, Draft)
        verify_draft(draft, trust.owner, trust.preparer)
        if args.cmd == "inspect":
            from engine.view import render

            save(args.out, render(draft))
            print(fingerprint_of(draft))
            return
        if args.digest != fingerprint_of(draft):
            raise ValueError("reviewed digest differs")
        inspected = args.inspected
        if args.inspected_file:
            inspected = read_limited(Path(args.inspected_file)).decode("utf8").strip()
        review = Review(
            draft_digest=args.digest,
            inspected=inspected.split(","),
            disposition=args.disposition,
            reviewed_at=int(time.time()),
            reference=args.reference,
        )
        result = Package.model_validate(
            transmit(args, "reviewer", review, draft.order.mandate.docket)
        )
        verify(result, trust)
        if result.review != review:
            raise ValueError("unexpected review")
    elif args.cmd == "export":
        package = load(args.package, Package)
        verify(package, trust)
        folder = Path(args.out)
        folder.mkdir(exist_ok=False)
        save(folder / "assessment-results.json", json.dumps(package.assessment_results, indent=2))
        save(folder / "findings.sarif", json.dumps(package.sarif, indent=2))
        from engine.view import render

        save(folder / "review.html", render(package.draft, package.review, package.reviewer.actor))
        return
    save(args.out, result.model_dump_json(by_alias=True))


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(required=True, dest="cmd")
    for name, fields in {
        "commitment": "tickets statements",
        "authorize": "mandate out",
        "freeze": "order tickets statements out",
        "inspect": "draft out",
        "sign": "draft digest disposition reference out",
        "verify": "package",
        "export": "package out",
        "backup": "database out",
    }.items():
        cmd = commands.add_parser(name)
        for field in fields.split():
            cmd.add_argument("--" + field, required=True)
        if name == "sign":
            group = cmd.add_mutually_exclusive_group(required=True)
            group.add_argument(
                "--inspected", help="comma-separated deployment IDs in signing order"
            )
            group.add_argument(
                "--inspected-file", help="UTF-8 file with the same comma-separated IDs"
            )
        if name not in {"commitment", "backup"}:
            cmd.add_argument("--trust", required=True)
        if name in {"authorize", "freeze", "sign"}:
            cmd.add_argument("--actor", required=True)
            cmd.add_argument("--key", required=True)
            cmd.add_argument("--url", default="http://127.0.0.1:8000")
    return cli


def main():
    try:
        run(parser().parse_args())
    except httpx.HTTPStatusError as exc:
        print("Request refused, HTTP", exc.response.status_code, file=sys.stderr)
        return 1
    except (
        OSError,
        sqlite3.Error,
        RuntimeError,
        ValueError,
        TypeError,
        SchemaError,
        csv.Error,
        RecursionError,
        httpx.RequestError,
    ):
        print(
            "Review failed. Check inputs, independent trust pins, network and output path.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
