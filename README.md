# Change Docket

[![CI](https://github.com/nullviper1/change-docket/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/change-docket/actions/workflows/ci.yml)

**Reproduce a deployment audit from the original evidence, down to the last sampled change.**

A control owner commits to a closed deployment window. A preparer reconciles release statements with approved change tickets. A reviewer inspects every exception and a stratified sample of the remaining changes. An auditor can verify all three Ed25519 signatures and regenerate the reports offline.

[Run the demo](#run-the-demo) · [Design and state machine](docs/design.md) · [Operate the service](docs/operations.md) · [Wire contracts](engine/models.py) · [CI](https://github.com/nullviper1/change-docket/actions/workflows/ci.yml)

![Change Docket reviewer view showing a 24-deployment population, nine selected records, three deviations and an expanded ticket comparison](docs/review.png)

## A billing release review

An audit team receives 24 deployment records for one day. The owner requests a minimum of six checks on clean records across environments and criticality levels. Can the reviewer close the docket with a clean sign-off?

| Deployment | Evidence in the example | Decision |
| --- | --- | --- |
| DEP-0001 | The person approving the ticket also deployed the build | R4, independent approval failed |
| DEP-0008 | The artifact digest differs from the approved digest | R5, artifact mismatch |
| DEP-0017 | The ticket has no approval timestamp | R3, prior approval unproven |

The service selects **all three exceptions plus six other deployments**. A request to accept the docket as clean receives HTTP 403. The reviewer can acknowledge the exceptions or return the docket. The example records the acknowledgement and delivers nine OSCAL observations and three SARIF findings. Acknowledgement does not fix the underlying changes.

The example is synthetic. The problem is common. In [Iru’s November 2026 survey of 860 US practitioners](https://www.iru.com/newsroom/state-of-compliance-automation-report), 67% reported collecting a meaningful portion of evidence manually. [YC’s Requests for Startups](https://www.ycombinator.com/rfs) also highlight disconnected environments. Here, the verifier needs only a signed package, previously approved public keys and the installed software. A spreadsheet can record a reviewer’s selection. This workflow also gives another person the inputs to reproduce it.

## Run the demo

Use Python 3.12 from the repository root. These commands use a fresh virtual environment and write only synthetic output under `reports/`.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.lock
python -m scripts.demo --out reports/demo
python -m scripts.docket verify --package reports/demo/package.json --trust reports/demo/demo-trust.json
```

On Windows, create the environment with `py -3.12 -m venv .venv` and activate it with `.\.venv\Scripts\Activate.ps1`. Run the same install, demo and verify commands. Choose a fresh output folder for repeat runs.

Open `reports/demo/review.html` locally. Switch between the nine selected records, the three exceptions and the full register. Expand any record to compare approval time, people, deployment target and artifact. The demo creates ephemeral keys for three roles and automates review of this fixed example. **Only the demo trusts a file generated alongside the package.** Obtain real trust pins through an independent channel. See the [manual signing procedure](docs/operations.md#three-person-review) for human review.

| File in the output directory | Use |
| --- | --- |
| `package.json` | Signed source material, sample, disposition and both reports. Preserve this for verification. |
| `assessment-results.json` | OSCAL 1.2.0 observations for selected changes, linked to an external assessment plan by UUID |
| `findings.sarif` | SARIF 2.1.0 result per deployment and triggered rule, without invented source-code locations |
| `review.html` | Self-contained review copy with no JavaScript or remote resources |
| `demo-trust.json` | Public keys for this disposable demonstration |

### Run the container and check persistence

Use a new Compose project name with an empty volume and an unused local port 8000. Install the development dependencies above for the client. Keep the same shell through the restart.

```bash
export COMPOSE_PROJECT_NAME=change-docket-demo
export DOCKET_BOOTSTRAP_ADMIN_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
docker compose up --build -d
python -m scripts.demo --compose --out reports/live
docker compose restart gateway
python -m scripts.check_recovery reports/live
docker compose down
```

In PowerShell set `$env:COMPOSE_PROJECT_NAME="change-docket-demo"` and `$env:DOCKET_BOOTSTRAP_ADMIN_KEY=(python -c 'import secrets; print(secrets.token_urlsafe(32))')` before the Docker commands. The named volume survives `down`. Keep the bootstrap value private. Reusing the demo with a populated database should fail at enrollment. Use a fresh disposable project for a new demonstration.

## Architecture

```mermaid
flowchart LR
    Source[Deployment ledger] -->|population digest| Owner[Control owner]
    Source -->|in-toto JSONL| Prep[Preparer]
    Tickets[Change ticket CSV] --> Prep
    Owner -->|signed mandate| API[FastAPI gateway]
    Prep -->|signed evidence| API
    API <--> DB[(SQLite dockets and audit chain)]
    API --> Rules[Reconcile all changes]
    Rules --> Sample[Keep all deviations and sample clean strata]
    Sample -->|frozen draft| Review[Reviewer CLI and HTML]
    Review -->|signed digest and selected IDs| API
    API --> Package[JSON package with OSCAL and SARIF]
    Package --> Offline[Independent offline verification]
    Trust[Approved public keys] --> Offline
```

The owner’s digest covers sorted deployment statements. The preparer signs both normalized evidence sources and the mandate digest. A server-generated 256-bit seed fixes the sample at freeze time. The reviewer signs the entire draft digest, ordered list of inspected IDs, disposition, reference and review time. Re-submitting an identical stage with a new transport proof returns the stored result. A different submission under the same docket ID conflicts.

### Five explainable rules

| Rule | Weight | Exception |
| --- | ---: | --- |
| R1 | 25 | Count or population digest mismatch, incomplete or unknown telemetry, or deployment outside the signed period |
| R2 | 25 | No ticket link or no matching ticket |
| R3 | 20 | Missing approval information or failure of `approved_at < deployed_at < expires_at` |
| R4 | 15 | Approver equals requester or operator |
| R5 | 15 | Approved environment or artifact SHA-256 differs from the deployment |

The row score adds its triggered weights. The docket score adds each distinct triggered rule once, giving a 0–100 priority scale. The example scores **50**. One exception is sufficient to prohibit clean acceptance. With no ticket, R2 records the gap and dependent ticket checks remain unevaluated. Failed population reconciliation marks every submitted row with R1. Duplicate IDs and malformed inputs are rejected before scoring.

Every clean, occupied environment/tier stratum gets one position. Integer largest remainders allocate any additional positions against the remaining capacity. Within each stratum, a SHA-256 ranking over the seed and deployment ID determines the sample. The minimum applies to clean rows up to availability. Mandatory exceptions are added separately. The design supports reproducible review and makes no statistical claim about the true exception rate.

## Verification and measurements

```bash
python -m pytest -q
ruff check .
ruff format --check .
bandit -q -r app engine scripts
python scripts/evaluate.py
python -m scripts.scale
```

Measured locally on Windows with CPython 3.12.16 and the hashed development lock. The positive class is a docket with exceptions. [Twenty labeled synthetic cases](fixtures/benchmark_data.json) cover eight clean and twelve exceptional inputs. The evaluation repeats the already parsed cases 100 times for timing. The classification count remains 20.

```json
{"cases": 20, "tp": 12, "fp": 0, "tn": 8, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "samples": 2000, "p95_us": 404.5}
```

| Clean deployments | Median ms | p95 ms | Peak traced Python allocations, MiB |
| ---: | ---: | ---: | ---: |
| 24 | 0.872 | 1.520 | 0.034 |
| 250 | 10.427 | 14.725 | 0.397 |
| 1,000 | 32.824 | 46.853 | 1.640 |
| 2,000 | 99.950 | 179.615 | 3.296 |

Each size uses one warm-up, 30 measured calls, nearest-rank p95 and a separate `tracemalloc` pass. Timings include normalization, commitment hashing, rule evaluation, sample selection and result creation. Parsing, HTTP, cryptography, database I/O and export are excluded. Peak allocation excludes input construction and native memory. These are local regression measurements. Real error rates and service latency require representative customer workloads.

All 44 tests passed on the clean installation. The suite compares allocation against exact rational arithmetic for **10,000** population and floor combinations. Eight concurrent freeze requests must converge on one commit and seven identical retries. At the 2,000-row boundary the all-exception test requires 2,000 observations and 2,000 SARIF results, followed by independent verification. Other tests cover revocation, replay, backup, migration, audit failure rollback and a real loopback HTTP restart. CI also checks the container restart and validates SARIF against a pinned OASIS schema.

## Threat model and limits

| Concern | Control | Remaining trust or limitation |
| --- | --- | --- |
| Selective evidence | Owner commits the population before preparation. All mismatches force exceptions. | Reconcile the source ledger and all issued docket IDs independently. Omitted real-world events can remain invisible. |
| Sample manipulation | Freeze once per docket and recompute from the recorded seed. | The server generates the seed. A trusted engagement roster limits selective resubmission under fresh IDs. |
| Conflicted approval | Distinct roles, actors and Ed25519 keys. R4 tests separation on each ticket. | Administrators validate who holds each key. Identity aliases need upstream reconciliation. |
| Stale authority | Single-use signed nonces, expiring scoped grants and live status checks on workflow changes | Offline packages establish historical signatures against supplied pins. They cannot query current revocation. |
| Modified exports | Regenerate both reports, verify three signatures and compare the complete package digest. | Protect the independent trust directory. Derived HTML alone has no evidentiary signature. |
| Storage loss or tampering | SQLite transactions, chained audit entries, checked backups and restart tests | A database administrator could rewrite or truncate a local chain. Anchor checkpoints externally and encrypt storage. |

The gateway targets a **single trusted engagement** on one host. A role applies across that database. It has no tenant isolation, built-in TLS, hosted key vault, high-availability cluster or real ticketing connector. The input profile is deliberately strict. The verifier does not validate an external plan, verify DSSE envelopes or certify compliance with a framework.

## Standards and implementation

- [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) informs the CM-3 and CM-5 evidence mapping. These checks cover a subset of the controls.
- The [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md) profile uses a project-specific deployment predicate. [Example statements](examples/deployments.jsonl) and [ticket rows](examples/tickets.csv) show the exact shape.
- The [OSCAL assessment-results reference](https://pages.nist.gov/OSCAL-Reference/models/v1.2.0/assessment-results/json-reference/) describes the exported document. [Schema provenance and validation](docs/operations.md#schema-and-dependency-provenance) cover both output formats.
- [API and deployment runbook](docs/operations.md) · [Schema and transitions](docs/design.md) · [Request SDK](app/client.py) · [Signing and verification](engine/seal.py)
