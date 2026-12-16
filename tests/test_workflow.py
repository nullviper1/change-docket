import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import jsonschema_rs
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.crypto import generate_keypair, new_secret
from app.main import create_app
from app.store import Store
from engine.models import Draft, Package
from engine.report import validator
from engine.seal import verify
from scripts.demo import ROOT, enroll, prepare, register, review_for, run_local
from scripts.sample import example, population


@pytest.fixture
def live(tmp_path):
    key = new_secret()
    settings = Settings(db_path=str(tmp_path / "ledger.db"), bootstrap_admin_key=key)
    now = [int(time.time())]
    with TestClient(create_app(settings, clock=lambda: now[0])) as client:
        agents, pins = register(client, key)
        yield client, agents, pins, {"Authorization": "Bearer " + key}, now


def freeze(live, clean=False):
    _, agents, _, _, _ = live
    m, e = population() if clean else example()
    agents["owner"].stage("owner", m).raise_for_status()
    response = agents["preparer"].stage("preparer", prepare(m, e), m.docket)
    return Draft.model_validate(response.raise_for_status().json())


def test_parallel_freeze_and_retry(live):
    client, agents, _, admin, _ = live
    m, e = example()
    owner = agents["owner"]
    owner.stage("owner", m).raise_for_status()
    assert owner.stage("owner", m.model_copy(update={"expected": 30})).status_code == 409

    def submit(_):
        return (
            agents["preparer"].stage("preparer", prepare(m, e), m.docket).raise_for_status().json()
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        drafts = list(pool.map(submit, range(8)))
    assert all(d == drafts[0] for d in drafts)
    a = client.get("/admin/audit", params={"action": "docket.preparer"}, headers=admin).json()
    assert sum(row["outcome"] == "committed" for row in a) == 1
    assert sum(row["outcome"] == "retry" for row in a) == 7
    assert client.get("/v1/metrics", headers=admin).json()["pending_review"] == 1
    e.tickets.pop()
    assert agents["preparer"].stage("preparer", prepare(m, e), m.docket).status_code == 409


@pytest.mark.parametrize(
    ("clean", "outcome"),
    [(True, "accept"), (False, "exceptions"), (True, "return"), (False, "return")],
)
def test_finality(live, clean, outcome):
    client, agents, trust, admin, now = live
    draft = freeze(live, clean)
    review = review_for(draft, outcome, now[0])

    def send(value):
        return agents["reviewer"].stage("reviewer", value, draft.order.mandate.docket)

    assert send(review.model_copy(update={"inspected": review.inspected[:-1]})).status_code == 403
    bad = "exceptions" if clean else "accept"
    assert send(review.model_copy(update={"disposition": bad})).status_code == 403
    result = send(review).raise_for_status().json()
    assert send(review).json() == result
    assert send(review.model_copy(update={"reference": "replacement"})).status_code == 409
    verify(Package.model_validate(result), trust)
    assert client.get("/v1/dockets/Q1-billing", headers=admin).json() == result
    assert client.get("/admin/audit/verify", headers=admin).json()["valid"]


@pytest.mark.parametrize(
    "kind", ["owner", "preparer", "session", "expired", "wrong-role", "retired-reviewer"]
)
def test_live_checks(live, kind):
    client, agents, _, admin, now = live
    d = freeze(live)
    reviewer = agents["reviewer"]
    r = review_for(d, "exceptions", now[0])
    if kind in {"owner", "preparer"}:
        client.post(
            f"/admin/agents/{agents[kind].agent_id}/revoke", headers=admin
        ).raise_for_status()
    elif kind == "expired":
        now[0] += 120
    elif kind == "session":
        client.post(
            f"/admin/sessions/{reviewer.session_id}/revoke", headers=admin
        ).raise_for_status()
    elif kind == "wrong-role":
        reviewer = agents["owner"]
    elif kind == "retired-reviewer":
        client.post(f"/admin/agents/{reviewer.agent_id}/revoke", headers=admin).raise_for_status()
        assert client.post("/v1/nonces", json={"agent_id": reviewer.agent_id}).status_code == 401
        return
    assert reviewer.stage("reviewer", r, "Q1-billing").status_code == 403
    assert client.get("/v1/metrics", headers=admin).json()["finalized"] == 0


def test_one_key_cannot_sign_two_roles(live):
    client, _, _, admin, _ = live
    pair = generate_keypair()
    a, _ = enroll(client, admin, "owner", "another-owner", pair)
    b, _ = enroll(client, admin, "preparer", "another-builder", pair)
    m, e = example()
    a.stage("owner", m).raise_for_status()
    assert b.stage("preparer", prepare(m, e), m.docket).status_code == 403


def test_restore_and_read_old_package(live, tmp_path):
    client, agents, trust, admin, now = live
    d = freeze(live)
    agents["reviewer"].stage(
        "reviewer", review_for(d, "exceptions", now[0]), "Q1-billing"
    ).raise_for_status()
    restored = str(tmp_path / "restore.db")
    store = client.app.state.docket.store
    store.backup(restored)
    with pytest.raises(FileExistsError):
        store.backup(restored)
    with TestClient(create_app(Settings(db_path=restored))) as app:
        pkg = app.get("/v1/dockets/Q1-billing", headers=admin).raise_for_status()
        verify(Package.model_validate(pkg.json()), trust)
        assert app.get("/admin/audit/verify", headers=admin).json()["valid"]


def test_transaction_rollback(live, monkeypatch):
    client, agents, _, admin, _ = live
    store = client.app.state.docket.store
    original = store.audit

    def fail(**kwargs):
        if kwargs["action"] == "docket.owner":
            raise RuntimeError("synthetic audit failure")
        return original(**kwargs)

    monkeypatch.setattr(store, "audit", fail)
    with pytest.raises(RuntimeError):
        agents["owner"].stage("owner", example()[0])
    assert client.get("/v1/dockets/Q1-billing", headers=admin).status_code == 404


def test_upgrade_and_refuse_newer_revision(tmp_path):
    path = str(tmp_path / "old.db")
    db = Store(path)
    db.audit(actor="test", action="migration", outcome="ok", detail={}, now=42)
    db.close()
    with sqlite3.connect(path) as c:
        c.execute("DROP INDEX docket_created")
        c.execute("PRAGMA user_version=1")
    snapshot = Store(path, readonly=True)
    snapshot.backup(str(tmp_path / "before.db"))
    snapshot.close()
    with sqlite3.connect(tmp_path / "before.db") as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 1
    db = Store(path)
    assert db.verify_audit_chain().valid and db.verify_audit_chain().entries_checked == 1
    db.close()
    with sqlite3.connect(path) as c:
        assert c.execute("PRAGMA user_version").fetchone()[0] == 2
        assert c.execute("SELECT 1 FROM sqlite_master WHERE name='docket_created'").fetchone()
        c.execute("PRAGMA user_version=9")
    with pytest.raises(RuntimeError):
        Store(path)


def test_offline_rust_and_python():
    pkg, pins = run_local()
    schema = json.loads((ROOT / "schemas/oscal_assessment-results_schema.json").read_bytes())
    checker = jsonschema_rs.Draft7Validator(schema, validate_formats=True)
    checker.validate(pkg.assessment_results)
    bad = {"assessment-results": {}}
    assert not checker.is_valid(bad) and not validator().is_valid(bad)
    assert len(pkg.assessment_results["assessment-results"]["results"][0]["observations"]) == 9
    assert len(pkg.sarif["runs"][0]["results"]) == 3
    verify(pkg, pins)
    for attr in ["sarif", "assessment_results"]:
        with pytest.raises(ValueError):
            verify(pkg.model_copy(update={attr: {}}), pins)
    for replaced in [
        pkg.draft.model_copy(update={"seed": "c" * 64}),
        pkg.draft.model_copy(update={"frozen_at": pkg.draft.frozen_at - 1}),
    ]:
        with pytest.raises(ValueError):
            verify(pkg.model_copy(update={"draft": replaced}), pins)
    with pytest.raises(ValueError):
        verify(pkg, pins.model_copy(update={"reviewer": pins.owner}))


def test_limits_and_schema(live):
    client, _, _, _, _ = live
    assert client.post("/v1/freezes", content=b"x" * (4 * 1024 * 1024 + 1)).status_code == 413
    assert client.get("/v1/metrics").status_code == 401
    spec = client.get("/openapi.json").json()
    for endpoint in ["mandates", "freezes", "reviews"]:
        assert "requestBody" in spec["paths"]["/v1/" + endpoint]["post"]

    assert spec["paths"]["/v1/metrics"]["get"]["security"] == [{"PrincipalKey": []}]
    assert spec["paths"]["/v1/reviews"]["post"]["security"] == [{"Capability": []}]
    assert "409" in spec["paths"]["/v1/freezes"]["post"]["responses"]


def test_all_exceptions_at_capacity(live, tmp_path):
    from scripts.docket import load

    _, agents, trust, _, now = live
    m, e = population(2000)
    e = e.model_copy(update={"tickets": []})
    agents["owner"].stage("owner", m).raise_for_status()
    frozen = agents["preparer"].stage("preparer", prepare(m, e), m.docket)
    draft = Draft.model_validate(frozen.raise_for_status().json())
    assert len(draft.result.rows) == 2000
    assert all(row.rules == ["R2"] and row.selected for row in draft.result.rows)
    review = review_for(draft, "exceptions", now[0])
    response = agents["reviewer"].stage("reviewer", review, m.docket).raise_for_status()
    output = tmp_path / "maximum.json"
    output.write_bytes(response.content)
    pkg = load(output, Package)
    verify(pkg, trust)
    assert len(pkg.assessment_results["assessment-results"]["results"][0]["observations"]) == 2000
    assert len(pkg.sarif["runs"][0]["results"]) == 2000


def test_audit_change_visible(live):
    client, _, _, admin, _ = live
    freeze(live)
    store = client.app.state.docket.store
    with store.decision_transaction() as cur:
        cur.execute("UPDATE audit_log SET outcome=? WHERE seq=1", ("synthetic-edit",))
    result = client.get("/admin/audit/verify", headers=admin).raise_for_status().json()
    assert result["valid"] is False and result["first_invalid_seq"] == 1
