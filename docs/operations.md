# Operator runbook

Use one database and one set of trusted administrators per engagement. Keep the service on loopback or a restricted private network. Any registered owner can start a docket and any preparer or reviewer with the matching role can work on that engagement. Require independently approved public keys at verification time.

## Deployment

Use the [quickstart](../README.md#run-the-container-and-check-persistence) for a disposable environment. For persistent work, provision a unique, high-entropy bootstrap key through an approved secret store and protect the data volume. Keep backups, PEM files, enrollment records, exports and raw inputs outside the repository. Docker Compose binds port 8000 to loopback and runs UID 10001 with a read-only root filesystem. Only the named volume is writable by the service. Never use a demo database for real work.

For a local installation, use the hashed runtime lock, set the variables below and launch one worker.

```bash
python -m pip install --require-hashes -r requirements.lock
uvicorn app.main:build_default_app --factory --host 127.0.0.1 --port 8000 --no-access-log
```

| Setting | Default | Operational guidance |
| --- | --- | --- |
| `DOCKET_DB_PATH` | `change-docket.db` or `/data/service.db` in Docker | Local SQLite filesystem with WAL support, restricted to the service. Create its parent first. |
| `DOCKET_BOOTSTRAP_ADMIN_KEY` | Unset | Provision before first launch. Generate at least 32 random bytes. The minimum accepted string length is 32 characters. |
| `DOCKET_TOKEN_TTL_SECONDS` | 120 | 1–300 seconds, enforced at every transition |
| `DOCKET_NONCE_TTL_SECONDS` | 60 | 1–600 seconds, fresh proof per signed request |
| `DOCKET_MAX_OUTSTANDING_NONCES` | 32 | 1–1,024 per agent |

Synchronize clocks. Terminate TLS at a trusted proxy for remote clients. Preserve the original paths and request bytes. Apply body, request rate and connection limits there, including on nonce and administration routes. Restrict access to the API reference and disable request body logging. The CLI disables proxy environment inheritance and only allows HTTPS or HTTP on 127.0.0.1.

The bootstrap principal is installed or rotated at startup when its environment variable is supplied. Removing the variable alone leaves the stored key hash active. Rotate by supplying a fresh value and restarting. Compose requires the value on each invocation. Treat Docker administrator access as privileged. Do not print the expanded Compose configuration in logs.

## Three-person review

### 1. Enroll and verify keys

The owner, preparer and reviewer must each have a distinct Ed25519 signing key and actor ID. Use an approved provisioning workflow. The bundled CLI reads a local unencrypted PKCS#8 PEM. Restrict the file to the signer on encrypted storage. Use a dedicated signing client for hardware-backed or encrypted keys. Never send private keys to the gateway.

In a disposable development installation, each signer can create a private file locally with this example. Run it separately under each signer's own account in a protected directory. On Windows restrict the directory ACL before creation.

```python
import base64
import os
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

key = Ed25519PrivateKey.generate()
fd = os.open("signer.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
with os.fdopen(fd, "wb") as stream:
    stream.write(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
print(base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii"))
```

Only the public value goes to the administrator. Verify the actor and public key using a separate authenticated channel. Save the three verified public strings as `owner.pub`, `preparer.pub` and `reviewer.pub` in an access-controlled directory. From the project virtual environment, run this one-time administrator procedure against a fresh loopback deployment with those files in the working directory.

```python
import json
import os
from pathlib import Path
import httpx

roles = {"owner": "change-owner", "preparer": "ci-export", "reviewer": "audit-lead"}
pins = {
    role: {"actor": actor, "public_key": Path(role + ".pub").read_text().strip()}
    for role, actor in roles.items()
}
headers = {"Authorization": "Bearer " + os.environ["DOCKET_BOOTSTRAP_ADMIN_KEY"]}
with httpx.Client(base_url="http://127.0.0.1:8000", headers=headers, trust_env=False) as client:
    for role, pin in pins.items():
        client.post(
            "/admin/agents",
            json={
                "agent_id": pin["actor"],
                "public_key": pin["public_key"],
                "allowed_scopes": [role + ":docket"],
            },
        ).raise_for_status()
with open("approved.json", "x", encoding="utf8") as output:
    json.dump(pins, output, indent=2)
```

Enrollment is one actor per call. Reconcile partial enrollment before retrying. Duplicate actor IDs return 409. Preserve an authenticated, versioned copy of `approved.json` separately from the evidence. Each signer should verify the pins before processing a docket. The remaining commands assume the trusted file and each role's own `signer.pem` are available via private working paths. Run the CLI from the repository root and adjust paths to the approved locations. Never collect the three private keys together.

### 2. Owner commits the population

The source of record supplies UTF-8 in-toto v1 statements, one per line. A statement has one SHA-256 subject. Its project-specific predicate records deployment ID, ticket link, operator, integer UTC epoch, environment, tier and completeness. The CSV header must exactly match [the example](../examples/tickets.csv). Empty approver or authorization times are treated as missing. Blank ticket links in JSON use `null`. Inputs are limited to 2,000 statements and 2,000 tickets. The combined source files and the signed HTTP request each have a 4 MiB limit, including their respective framing.

```bash
python -m scripts.docket commitment --tickets examples/tickets.csv --statements examples/deployments.jsonl
python -m scripts.docket authorize --mandate examples/mandate.json --actor change-owner --key signer.pem --trust approved.json --out order.json
```

The first command validates both inputs and hashes only the normalized statements. For the example, compare the count and digest to [the mandate](../examples/mandate.json). For real reviews, derive these values independently from the authoritative export, confirm the external assessment-plan UUID, unique docket ID, sample floor and closed half-open period. The example plan UUID is synthetic. Send the signed order to the preparer.

### 3. Preparer freezes the evidence

```bash
python -m scripts.docket freeze --order order.json --tickets examples/tickets.csv --statements examples/deployments.jsonl --actor ci-export --key signer.pem --trust approved.json --out draft.json
```

Verify the request against the mandate before sending. The server chooses the sample once, after receiving the signed submission. If a response is lost, repeat the same signed business operation with a fresh nonce or retrieve the current artifact. Changing the evidence requires a new docket.

### 4. Reviewer inspects and signs

```bash
python -m scripts.docket inspect --draft draft.json --trust approved.json --out review.html
```

Open the generated page locally. Inspect every selected record and its linked source. Check that the displayed digest equals the digest printed by the command. Copy the approved ordered, comma-separated IDs from **Verification inputs** to a UTF-8 file named `inspected.txt`. Set `REVIEWED_DIGEST` to the digest you verified. For the example the only appropriate closing dispositions are `exceptions` and `return`.

```bash
python -m scripts.docket sign --draft draft.json --trust approved.json --actor audit-lead --key signer.pem --digest "$REVIEWED_DIGEST" --inspected-file inspected.txt --disposition exceptions --reference AUD-2026 --out package.json
```

The reviewer time may differ from the server by at most 300 seconds and cannot precede the freeze. `accept` requires zero exceptions. `exceptions` requires at least one. `return` also finalizes the docket. Link any corrected submission under a fresh ID through the external review record. If a sign response is lost, have an auditor retrieve the stored package before signing again. A new timestamp changes the business operation.

### 5. Auditor verifies offline

```bash
python -m scripts.docket verify --package package.json --trust approved.json
python -m scripts.docket export --package package.json --trust approved.json --out verified
```

Check the disposition and match the docket, plan UUID and authority roster against the engagement. A verified exception package is still an exception package. Compare the exported observations to the source records. Only accept exports regenerated from a verified package. Verification is offline, and pins must reflect the approved historical signers. The CLI refuses existing output paths.

## API and response handling

Open `/openapi.json` for the Pydantic request and response schemas. The [reference client](../app/client.py) signs the method, path, agent, nonce, body digest and capability digest with a domain separator. A separate [business signature](../engine/seal.py) survives transport and service shutdown.

| Route | Required authority | Response |
| --- | --- | --- |
| `GET /healthz` | None | Process liveness and policy version |
| `POST /v1/nonces` | Enrolled actor ID | Short-lived server nonce |
| `POST /v1/sessions`, `POST /v1/capabilities` | Signed actor request | Session ID, then expiring role grant |
| `POST /v1/mandates`, `/v1/freezes`, `/v1/reviews` | Signed role request and scoped bearer grant | Order, draft or final package |
| `GET /v1/dockets/{docket}` | Auditor or admin | Latest committed artifact |
| `GET /v1/metrics` | Auditor or admin | Authorized, pending, finalized and event counts |
| `GET /admin/audit`, `/admin/audit/verify` | Auditor or admin | Up to 1,000 recent entries or full local chain check |
| `POST /admin/agents`, `/admin/principals` | Admin | One assigned role or a one-time admin/auditor API key |
| `POST /admin/agents/{agent_id}/revoke`, `/admin/sessions/{session_id}/revoke`, `/admin/principals/{name}/revoke` | Admin | Revocation status |

Use a separate administrator for principal revocation. Rotate the bootstrap key through the environment. Revoking an owner or preparer also prevents advancing a pending review with that signer. Re-enroll a replacement under a new ID and restart the affected docket. Historical packages remain available to auditors.

- **401 or 403**. Check enrollment, scope, nonce, grant expiry, signer separation and proposed disposition. Obtain a fresh transport proof. Never interpret an authentication failure as a completed review.
- **409**. Check prior state, clock, period and stored digest. Retrieve the committed artifact before retrying.
- **413 or 422**. Validate shape, IDs, timestamps, encoding and byte limits. Split oversized engagements into independently authorized full windows before signing.
- **429**. Wait for outstanding nonce expiry. Investigate unexpected demand. Avoid tight retry loops.
- **5xx, lock failure or disk exhaustion**. Stop new submissions, verify free space and audit integrity and reconcile the latest committed artifact. A partial or absent response cannot establish a decision.

## Storage and recovery

The schema lives in [app/store.py](../app/store.py). `dockets` holds immutable stages. `principals`, `agents`, `sessions`, `nonces` and `capability_tokens` hold authorization state. `audit_log` chains canonical records using SHA-256. A transition and its decision event commit together. Records, backups and exports may contain personal identifiers and deployment details. Restrict access, encrypt the filesystem and backups and use pseudonymous IDs. This release does not automatically prune history. Use a separate database per retention cohort. Archive only for the approved retention period and dispose of the complete cohort subject to legal holds.

Monitor liveness, refused transitions, outstanding reviews, free space and SQLite lock errors. Use a scheduled auditor to verify the chain and retain its latest sequence and hash in a separate controlled log. A broken chain or mismatch with an externally stored checkpoint warrants suspending review. Comparing against an external checkpoint also helps detect truncation.

Back up the mounted database using SQLite's online backup interface from a trusted maintenance environment with filesystem access. Do not copy a live main file alone. For a host installation use the next command from the repository root, substituting the real source and a fresh protected destination.

```bash
python -m scripts.docket backup --database change-docket.db --out private/snapshot.db
```

Create the private directory first. The CLI opens the source read-only and verifies its audit chain. Test the backup on an isolated host before accepting it. For upgrades, retain the previous image digest, locks and pre-migration snapshot. Revision 2 adds the docket index. The service rejects newer schema revisions.

1. Stop traffic and preserve the current database and incident evidence. Restore into an empty isolated directory with no old WAL files.
2. Start the matching version on loopback with a newly rotated bootstrap key. Verify the audit chain, compare external checkpoints and verify representative historical packages against trusted pins.
3. Reconcile all later approvals and revocations. A restored snapshot can revive old credentials. Revoke stale principals, sessions and actors, re-enroll where necessary and issue fresh grants before resuming. Keep the service isolated if reconciliation is incomplete.
4. If an upgrade fails, restore the pre-upgrade snapshot with the previous image and repeat those checks. Resolve any post-snapshot activity from signed evidence and the external register. Do not downgrade a live schema in place.

## Schema and dependency provenance

- `requirements.txt` and `requirements-dev.txt` pin direct dependencies. The corresponding `.lock` files include hashes for transitive packages. Regenerate with `uv pip compile requirements.txt --python-version 3.12 --universal --generate-hashes --no-header --no-annotate -o requirements.lock` and repeat with the development files. Review the changes, install in a clean environment and rerun the suite. The example base image tracks `python:3.12-slim`. Pin an approved image digest for a controlled deployment.
- [NIST OSCAL 1.2.0](https://github.com/usnistgov/OSCAL/releases/tag/v1.2.0) supplied the unmodified `oscal_assessment-results_schema.json`. Its SHA-256 is `a587b1580651f435a376d04dde78aaba6783c58ceb6f93f482d0b61d0c8afa59`. See the [NIST notice](../schemas/NIST-LICENSE.md). No endorsement is implied. The Python validator supports the schema’s Unicode property patterns. Tests also check the generated document and a negative control with a separate Rust implementation. The plan reference is a URN and needs external resolution by the engagement team.
- The [OASIS SARIF 2.1.0 schema](https://raw.githubusercontent.com/oasis-tcs/sarif-spec/d428b42f8d4770c02cad2978d55b17252462eb2b/sarif-2.1/schema/sarif-schema-2.1.0.json) is downloaded only for the independent release check. The checker verifies its SHA-256 before parsing. Run these commands after the demo and benchmark.

```bash
curl -fsSL 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/d428b42f8d4770c02cad2978d55b17252462eb2b/sarif-2.1/schema/sarif-schema-2.1.0.json' -o reports/sarif-schema.json
python -m scripts.check_sarif reports/sarif-schema.json reports/benchmark.sarif reports/demo/findings.sarif
```
