"""Verify that a disposable Compose walkthrough is intact after a restart."""

import argparse
import os
import time
from pathlib import Path

import httpx

from engine.models import Package, fingerprint_of
from engine.seal import Trust, verify
from scripts.docket import load


def confirm(client, path):
    saved = load(path / "package.json", Package)
    trust = load(path / "demo-trust.json", Trust)
    verify(saved, trust)
    for _ in range(80):
        try:
            if client.get("/healthz").status_code == 200:
                break
        except httpx.TransportError:
            pass
        time.sleep(0.5)
    else:
        raise RuntimeError("Gateway failed to return")
    reply = client.get("/v1/dockets/" + saved.draft.order.mandate.docket)
    loaded = Package.model_validate(reply.raise_for_status().json())
    verify(loaded, trust)
    if fingerprint_of(saved) != fingerprint_of(loaded):
        raise RuntimeError("Restored package mismatch")
    chain = client.get("/admin/audit/verify").raise_for_status().json()
    metrics = client.get("/v1/metrics").raise_for_status().json()
    if not chain["valid"] or metrics["finalized"] != 1 or metrics["events"].get("refused") != 1:
        raise RuntimeError("Review or refusal history did not survive restart")
    print("Verified original package, refusal and audit chain after restart")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    headers = {"Authorization": "Bearer " + os.environ["DOCKET_BOOTSTRAP_ADMIN_KEY"]}
    with httpx.Client(
        base_url="http://127.0.0.1:8000", trust_env=False, headers=headers, timeout=30
    ) as client:
        confirm(client, args.directory)


if __name__ == "__main__":
    main()
