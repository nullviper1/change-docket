"""Synthetic change population with fixed timestamps and independent expected labels."""

from pathlib import Path

from engine.imports import write_sources
from engine.models import PREDICATE, Case, Dataset, Evidence, Mandate, Statement, Ticket, digest

BASE = 1767225600
CASES = [
    ("clean", "All changes have independent approval and matching digests.", "clear"),
    ("single", "One routine deployment in the audit window.", "clear"),
    ("early", "Authorization issued one second before deployment.", "clear"),
    ("expiry", "Deployment precedes expiry by one second.", "clear"),
    ("edge", "Final second of the reporting period.", "clear"),
    ("start", "First second of the reporting period.", "clear"),
    ("surplus", "Unused approved ticket does not represent a deployment.", "clear"),
    ("shared", "An approved release is deployed twice within its window.", "clear"),
    ("coverage", "One of the committed deployment statements is missing.", "exceptions"),
    ("population", "The observed count matches but a committed subject changed.", "exceptions"),
    ("metadata", "A deployment reporter did not attest to completeness.", "exceptions"),
    ("outside", "Deployment is at the exclusive period end.", "exceptions"),
    ("unlinked", "Deployment carries no ticket ID.", "exceptions"),
    ("missing", "Ticket ID points to a missing export row.", "exceptions"),
    ("late", "Ticket was approved after deployment.", "exceptions"),
    ("expired", "Deployment exactly at expiry.", "exceptions"),
    ("requester", "Requester approved their own change.", "exceptions"),
    ("operator", "Operator also approved the deployment.", "exceptions"),
    ("drift", "Artifact digest changed after approval.", "exceptions"),
    ("environment", "Staging authorization presented for production.", "exceptions"),
]


def population(n=24, kind="clean"):
    tickets = []
    statements = []
    for i in range(n):
        t = BASE + 3600 + i * 30
        env = "prod" if i % 3 else "stage"
        h = digest(["artifact", i])
        ticket = Ticket(
            id=f"CHG-{i:04}",
            requester="team-alpha",
            approver="controls",
            approved_at=t - 600,
            expires_at=t + 900,
            environment=env,
            artifact=h,
        )
        tickets.append(ticket)
        statements.append(
            Statement.model_validate(
                {
                    "_type": "https://in-toto.io/Statement/v1",
                    "predicateType": PREDICATE,
                    "subject": [{"name": "billing", "digest": {"sha256": h}}],
                    "predicate": {
                        "id": f"DEP-{i:04}",
                        "ticket": ticket.id,
                        "deployed_at": t,
                        "environment": env,
                        "operator": "releaser",
                        "tier": "critical" if i % 4 == 0 else "routine",
                        "complete": True,
                    },
                }
            )
        )
    original = Evidence(tickets=tickets, statements=statements).commitment()
    p = statements[0].predicate
    t = p.deployed_at
    if kind in {"edge", "start", "outside"}:
        t = BASE + {"edge": 86399, "start": 0, "outside": 86400}[kind]
        p = p.model_copy(update={"deployed_at": t})
        tickets[0] = tickets[0].model_copy(update={"approved_at": t - 300, "expires_at": t + 199})
    if kind == "metadata":
        p = p.model_copy(update={"complete": None})
    if kind == "unlinked":
        p = p.model_copy(update={"ticket": None})
    if kind == "shared":
        statements[3] = statements[3].model_copy(
            update={
                "subject": statements[0].subject,
                "predicate": statements[3].predicate.model_copy(update={"ticket": tickets[0].id}),
            }
        )
    statements[0] = statements[0].model_copy(update={"predicate": p})
    if kind == "surplus":
        tickets.append(tickets[0].model_copy(update={"id": "CHG-extra"}))
    if kind == "missing":
        tickets.pop(0)
    if kind == "coverage":
        statements.pop()
    if kind == "population":
        statements[0] = statements[0].model_copy(
            update={"subject": [statements[0].subject[0].model_copy(update={"name": "ledger"})]}
        )
    updates = {
        "early": {"approved_at": t - 1},
        "expiry": {"expires_at": t + 1},
        "late": {"approved_at": t + 10},
        "expired": {"expires_at": t},
        "requester": {"approver": "team-alpha"},
        "operator": {"approver": "releaser"},
        "drift": {"artifact": "0" * 64},
        "environment": {"environment": "prod"},
    }
    if kind in updates:
        tickets[0] = tickets[0].model_copy(update=updates[kind])
    evidence = Evidence(tickets=tickets, statements=statements).normalized()
    mandate = Mandate(
        docket="Q1-billing",
        control_version="cm-review-1",
        plan_uuid="3fa85f64-5717-4562-b3fc-2c963f66afa6",
        start=BASE,
        end=BASE + 86400,
        population=original if kind in {"population", "coverage"} else evidence.commitment(),
        expected=n,
        sample_floor=min(6, n),
    )
    return mandate, evidence


def example():
    m, e = population()
    tickets = list(e.tickets)
    for i, change in [
        (1, {"approver": "releaser"}),
        (8, {"artifact": "0" * 64}),
        (17, {"approved_at": None}),
    ]:
        tickets[i] = tickets[i].model_copy(update=change)
    return m, e.model_copy(update={"tickets": tickets})


def generate():
    root = Path(__file__).resolve().parents[1]
    cases = []
    for name, description, label in CASES:
        mandate, evidence = population(1 if name == "single" else 6, name)
        cases.append(
            Case(
                id=name,
                description=description,
                label=label,
                mandate=mandate,
                evidence=evidence,
                seed=digest(name),
            )
        )
    (root / "fixtures/benchmark_data.json").write_text(
        Dataset(cases=cases).model_dump_json(by_alias=True, indent=2) + "\n", encoding="utf8"
    )
    mandate, evidence = example()
    write_sources(evidence, root / "examples")
    (root / "examples/mandate.json").write_text(
        mandate.model_dump_json(indent=2) + "\n", encoding="utf8"
    )


if __name__ == "__main__":
    generate()
