"""Use real loopback HTTP, separate key files, a human review step and a restart."""

import json
import socket
import threading
import time
from contextlib import contextmanager

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from app.config import Settings
from app.crypto import generate_keypair, new_secret
from app.main import create_app
from engine.models import Draft, Package, fingerprint_of
from engine.seal import verify
from scripts.check_recovery import confirm
from scripts.demo import ROOT, exercise, selection, write_bundle
from scripts.docket import load, parser, run


@contextmanager
def gateway(path, admin):
    settings = Settings(db_path=str(path), bootstrap_admin_key=admin)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        url = "http://127.0.0.1:" + str(listener.getsockname()[1])
        server = uvicorn.Server(
            uvicorn.Config(create_app(settings), access_log=False, log_level="error")
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            headers = {"Authorization": "Bearer " + admin}
            with httpx.Client(base_url=url, timeout=20, trust_env=False, headers=headers) as client:
                yield client, url
        finally:
            server.should_exit = True
            thread.join(10)
        assert not thread.is_alive()


def invoke(command, **options):
    args = [command]
    for name, value in options.items():
        args.extend(["--" + name, str(value)])
    return run(parser().parse_args(args))


def test_review_and_export(tmp_path, capsys):
    key = new_secret()
    source = ROOT / "examples"
    files = {"tickets": source / "tickets.csv", "statements": source / "deployments.jsonl"}
    invoke("commitment", **files)
    m = json.loads((source / "mandate.json").read_bytes())
    assert json.loads(capsys.readouterr().out) == {"expected": 24, "population": m["population"]}
    db = tmp_path / "service.db"
    trust = tmp_path / "approved.json"
    order, draft, package = [tmp_path / (name + ".json") for name in ("order", "draft", "package")]
    with gateway(db, key) as (client, url):
        pins = {}
        options = {}
        for role in ("owner", "preparer", "reviewer"):
            private, public = generate_keypair()
            actor = "test-" + role
            key_path = tmp_path / (actor + ".pem")
            with key_path.open("xb") as f:
                f.write(private.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
            pins[role] = {"actor": actor, "public_key": public}
            client.post(
                "/admin/agents",
                json={
                    "agent_id": actor,
                    "public_key": public,
                    "allowed_scopes": [role + ":docket"],
                },
            ).raise_for_status()
            options[role] = {"trust": trust, "url": url, "actor": actor, "key": key_path}
        trust.write_text(json.dumps(pins), encoding="utf8")
        invoke("authorize", **options["owner"], mandate=source / "mandate.json", out=order)
        invoke("freeze", **options["preparer"], **files, order=order, out=draft)
        invoke("inspect", trust=trust, draft=draft, out=tmp_path / "check.html")
        reviewed = load(draft, Draft)
        reviewed_hash = capsys.readouterr().out.strip()
        assert reviewed_hash == fingerprint_of(reviewed)
        args = dict(
            options["reviewer"],
            draft=draft,
            inspected=",".join(selection(reviewed)),
            reference="case-456",
            disposition="exceptions",
            out=package,
        )
        with pytest.raises(ValueError, match="digest"):
            invoke("sign", **args, digest="0" * 64)
        assert not package.exists()
        inspected = tmp_path / "selection.txt"
        inspected.write_text(args.pop("inspected") + "\n", encoding="utf8")
        args["inspected-file"] = inspected
        invoke("sign", **args, digest=reviewed_hash)
        with pytest.raises(ValueError, match="overwrite"):
            invoke("sign", **args, digest=reviewed_hash)
    invoke("backup", database=db, out=tmp_path / "copy.db")
    invoke("verify", trust=trust, package=package)
    assert json.loads(capsys.readouterr().out)["verified"]
    out = tmp_path / "export"
    invoke("export", trust=trust, package=package, out=out)
    value = load(package, Package)
    assert json.loads((out / "assessment-results.json").read_bytes()) == value.assessment_results
    assert json.loads((out / "findings.sarif").read_bytes()) == value.sarif
    assert "case-456" in (out / "review.html").read_text(encoding="utf8")


def test_disposable_restart(tmp_path):
    key = new_secret()
    path = tmp_path / "service.db"
    bundle = tmp_path / "artifacts"
    with gateway(path, key) as (client, _):
        package, trust = exercise(client, key, ROOT / "examples")
        verify(package, trust)
        write_bundle(bundle, package, trust)
    with gateway(path, key) as (client, _):
        confirm(client, bundle)
