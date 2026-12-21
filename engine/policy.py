"""Population-wide CM checks and deterministic stratified sampling."""

from collections import defaultdict

from engine.models import Evidence, Mandate, Result, Row, Rule, digest

RULES = {
    "R1": (
        25,
        "Population integrity",
        "Reconcile the signed count, population commitment, completeness and review period.",
    ),
    "R2": (25, "Change linkage", "Supply a uniquely identified change ticket for this deployment."),
    "R3": (
        20,
        "Prior approval",
        "Require recorded approval before deployment and an open authorization window.",
    ),
    "R4": (
        15,
        "Independent approval",
        "Use an approver distinct from the requester and deployment operator.",
    ),
    "R5": (
        15,
        "Deployment binding",
        "Reconcile the deployed SHA-256 and environment with the approved change.",
    ),
}


def allocate(sizes: dict[str, int], floor: int) -> dict[str, int]:
    """One per occupied stratum, then largest remainders over residual capacities."""
    sizes = {k: v for k, v in sorted(sizes.items()) if v > 0}
    remaining = sum(sizes.values()) - len(sizes)
    extra = min(remaining, max(0, floor - len(sizes)))
    quota = dict.fromkeys(sizes, 1)
    if extra:
        order = []
        for key, size in sizes.items():
            count, rem = divmod((size - 1) * extra, remaining)
            quota[key] += count
            order.append((-rem, key))
        missing = len(sizes) + extra - sum(quota.values())
        for _, key in sorted(order)[:missing]:
            quota[key] += 1
    return quota


def score(rules):
    return sum(RULES[r][0] for r in rules)


class PolicyEngine:
    version = "cm-review-1"

    def evaluate(self, mandate: Mandate, evidence: Evidence, seed: str) -> Result:
        evidence = evidence.normalized()
        tickets = {t.id: t for t in evidence.tickets}
        gap = (
            len(evidence.statements) != mandate.expected
            or evidence.commitment() != mandate.population
        )
        rows = []
        clean = defaultdict(list)
        observed: set[Rule] = set()
        for statement in evidence.statements:
            event = statement.predicate
            tier = event.environment + "/" + event.tier
            hits: list[Rule] = []
            if (
                gap
                or event.complete is not True
                or not mandate.start <= event.deployed_at < mandate.end
            ):
                hits.append("R1")
            ticket = tickets.get(event.ticket or "")
            if ticket is None:
                hits.append("R2")
            else:
                if (
                    not ticket.approver
                    or not ticket.approved_at
                    or not ticket.expires_at
                    or not ticket.approved_at < event.deployed_at < ticket.expires_at
                ):
                    hits.append("R3")
                if ticket.approver in {event.operator, ticket.requester}:
                    hits.append("R4")
                if (
                    ticket.artifact != statement.subject[0].digest.sha256
                    or ticket.environment != event.environment
                ):
                    hits.append("R5")
            if not hits:
                clean[tier].append(event.id)
            observed.update(hits)
            rows.append(
                Row(
                    deployment=event.id,
                    ticket=event.ticket,
                    stratum=tier,
                    rules=hits,
                    risk=score(hits),
                    selected=bool(hits),
                )
            )
        quotas = allocate({k: len(v) for k, v in clean.items()}, mandate.sample_floor)
        sample = set()
        for tier, ids in clean.items():
            ranked = sorted(
                ids, key=lambda name: (digest(["change-docket/sample/v1", seed, name]), name)
            )
            sample.update(ranked[: quotas[tier]])
        rows = [
            r.model_copy(update={"selected": True}) if r.deployment in sample else r for r in rows
        ]
        return Result(
            decision="exceptions" if observed else "clear",
            risk_score=score(observed),
            rules=sorted(observed),
            quotas=quotas,
            rows=rows,
        )
