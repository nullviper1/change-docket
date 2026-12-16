# Design and acceptance plan

## Decision

Can an independent reviewer sign an evidence package for a closed deployment window, and can someone reproduce the sample without access to the service? The unit of review is one deployment. This is a local evidence review system for configuration change control (CM-3) and restrictions on change (CM-5). It neither deploys software nor certifies compliance.

| Role | Authority | Evidence |
| --- | --- | --- |
| Control owner | Commits to the complete statement population and sampling floor | Signed mandate |
| Preparer | Supplies deployment statements and change tickets | Signed normalized inputs bound to the mandate |
| Reviewer | Confirms the selected set and records a disposition | Signature over a digest of the complete draft and the review |
| Auditor | Downloads and independently verifies | Separately pinned public keys and a portable JSON package |

The administrator authenticates these roles out of band. Separation requires three distinct public keys. An operator with control over the issuer directory is trusted. Signatures authenticate declarations. They cannot establish that a source recorded every real deployment or that three keys represent three people.

## State and trust boundaries

```mermaid
stateDiagram-v2
  [*] --> Authorized: owner signs population commitment
  Authorized --> Frozen: preparer seals one immutable input
  Frozen --> Signed: clean review
  Frozen --> Exceptions: acknowledge deviations
  Frozen --> Returned: reviewer rejects
  Signed --> [*]
  Exceptions --> [*]
  Returned --> [*]
```

Each transition consumes a fresh signed request and checks current grant and actor state. A single SQLite write transaction records the change and the audit event. A unique docket ID freezes one population and seed. Exact retries against an already accepted stage retrieve the stored receipt. Corrections use a new docket ID and remain independently visible. Fetches return historical evidence. Revoking a key blocks further actions and does not rewrite historical signatures.

The control owner derives a population digest from the system of record before preparation. The API generates the random seed at freeze time, after the preparer signs the evidence. The server is trusted for randomness. Freeze cannot be repeated under the same ID. Independent auditors should reconcile all issued IDs against the engagement roster to detect selective submission.

## Algorithm

Evaluate all deployments, retaining every exception. Partition the remaining population by tier and environment. Allocate at least one position to each nonempty stratum, then apportion the residual target in proportion to residual capacity by integer largest remainders. Resolve ties lexicographically. Rank IDs by a domain-separated SHA-256 digest of the seed and identifier. This is a reproducible judgmental design with complete exception coverage. It does not estimate a statistical error rate.

## Acceptance scenarios

1. Independently import a CSV ticket export and in-toto v1 JSON Lines with a local deployment predicate. Reordering inputs yields the same commitment and sample for a given seed.
2. A missing ticket, late approval, shared approver, digest change or inaccurate population prevents a clean sign-off. Exceptions cannot be dropped by a small sample target.
3. Compare quota allocation against an independent exact reference. Check concurrency and idempotence through SQLite. Reject reused transport proofs, revoked actors, missing review items and signature substitutions.
4. Parse the generated SARIF and validate the OSCAL assessment results with the pinned NIST schema. Reproduce the assessment and verify all three signatures from an independently provisioned trust file. Reject changed content even after export.
5. Run a signed multi-role demonstration, container deployment, backup and restore, schema migration and synthetic scale tests. Document measurements and limits.
