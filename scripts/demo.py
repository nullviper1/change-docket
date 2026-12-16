"""End-to-end exercise for disposable local deployments only."""

import argparse
import json
import os
import time
from pathlib import Path

import httpx

from app.client import SignedAgent
from app.config import Settings
from app.crypto import generate_keypair, new_secret
from app.main import create_app
from engine.imports import load_sources
from engine.models import Draft, Mandate, Order, Package, Review, Submission, fingerprint_of
from engine.seal import Pin, Trust, verify, verify_draft

ROOT = Path(__file__).resolve().parents[1]


def enroll(client, headers, role, actor, keypair=None):
    private, public = keypair or generate_keypair()
    scope = role + ":docket"
    client.post(
        "/admin/agents",
        headers=headers,
        json={"agent_id": actor, "public_key": public, "allowed_scopes": [scope]},
    ).raise_for_status()
    agent = SignedAgent(client, actor, private)
    agent.open_session()
    agent.request_capability([scope]).raise_for_status()
    return agent, Pin(actor=actor, public_key=public)


def prepare(m, e):
    return Submission(mandate_digest=fingerprint_of(m), evidence=e.normalized())


def selection(draft):
    return [r.deployment for r in draft.result.rows if r.selected]


def review_for(draft, disposition, now, reference="AUD-2026"):
    return Review(
        draft_digest=fingerprint_of(draft),
        inspected=selection(draft),
        reviewed_at=now,
        disposition=disposition,
        reference=reference,
    )


def register(client, key):
    admin = {"Authorization": "Bearer " + key}
    agents = {}
    pins = {}
    for role, actor in [
        ("owner", "change-owner"),
        ("preparer", "ci-export"),
        ("reviewer", "audit-lead"),
    ]:
        agents[role], pins[role] = enroll(client, admin, role, actor)
    return agents, Trust(**pins)


def exercise(client, key, source):
    agents, trust = register(client, key)
    mandate = Mandate.model_validate_json((source / "mandate.json").read_bytes())
    evidence = load_sources(source / "tickets.csv", source / "deployments.jsonl")
    order = agents["owner"].stage("owner", mandate).raise_for_status()
    if Order.model_validate(order.json()).mandate != mandate:
        raise RuntimeError("Mandate mismatch")
    request = prepare(mandate, evidence)
    response = agents["preparer"].stage("preparer", request, mandate.docket)
    draft = Draft.model_validate(response.raise_for_status().json())
    verify_draft(draft, trust.owner, trust.preparer)
    # Synthetic walkthrough only. Human reviewers use the separate CLI.
    if (
        draft.result.rules != ["R3", "R4", "R5"]
        or len(draft.result.rows) != 24
        or len(selection(draft)) != 9
        or sum(bool(row.rules) for row in draft.result.rows) != 3
    ):
        raise RuntimeError("Expected the three example exceptions")
    bad = review_for(draft, "accept", int(time.time()))
    if agents["reviewer"].stage("reviewer", bad, mandate.docket).status_code != 403:
        raise RuntimeError("A clean sign-off should have been refused")
    review = review_for(draft, "exceptions", int(time.time()))
    signed = agents["reviewer"].stage("reviewer", review, mandate.docket)
    package = Package.model_validate(signed.raise_for_status().json())
    verify(package, trust)
    headers = {"Authorization": "Bearer " + key}
    if (
        client.get("/admin/audit/verify", headers=headers).raise_for_status().json()["valid"]
        is not True
    ):
        raise RuntimeError("Invalid audit trail")
    return package, trust


def write_bundle(path, package, trust):
    from engine.view import render

    path.mkdir(exist_ok=False, parents=True)
    for name, data in [
        ("package.json", package.model_dump(by_alias=True)),
        ("demo-trust.json", trust.model_dump()),
        ("assessment-results.json", package.assessment_results),
        ("findings.sarif", package.sarif),
    ]:
        (path / name).write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")
    (path / "review.html").write_text(
        render(package.draft, package.review, package.reviewer.actor), encoding="utf8"
    )


def run_local():
    from fastapi.testclient import TestClient

    key = new_secret()
    with TestClient(create_app(Settings(db_path=":memory:", bootstrap_admin_key=key))) as client:
        return exercise(client, key, ROOT / "examples")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("reports/demo"))
    parser.add_argument(
        "--compose", action="store_true", help="Only for a new disposable Compose stack on loopback"
    )
    args = parser.parse_args()
    if args.out.exists():
        parser.error("choose an unused output directory")
    if args.compose:
        with httpx.Client(base_url="http://127.0.0.1:8000", timeout=30, trust_env=False) as client:
            for _ in range(80):
                try:
                    if client.get("/healthz").status_code == 200:
                        break
                except httpx.TransportError:
                    pass
                time.sleep(0.5)
            else:
                raise RuntimeError("Service is not ready")
            package, trust = exercise(
                client, os.environ["DOCKET_BOOTSTRAP_ADMIN_KEY"], ROOT / "examples"
            )
    else:
        package, trust = run_local()
    write_bundle(args.out, package, trust)
    print(
        json.dumps(
            {
                "records": len(package.draft.result.rows),
                "selected": len(package.review.inspected),
                "exceptions": sum(bool(row.rules) for row in package.draft.result.rows),
                "disposition": package.review.disposition,
                "verified": True,
            }
        )
    )


if __name__ == "__main__":
    main()
