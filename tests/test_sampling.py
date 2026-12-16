from fractions import Fraction
from itertools import product

import pytest

from engine.imports import load_sources, parse_sources
from engine.models import Evidence
from engine.policy import PolicyEngine, allocate
from engine.wire import decode
from scripts.demo import ROOT
from scripts.sample import example, population


def test_quota_oracle():
    # Independent exact rational quotas with explicit capacity checks.
    tested = 0
    for cells in product(range(5), repeat=4):
        sizes = {str(i): v for i, v in enumerate(cells) if v}
        for floor in range(1, 17):
            q = allocate(sizes, floor)
            target = min(sum(cells), max(floor, len(sizes)))
            assert sum(q.values()) == target
            assert all(1 <= q[k] <= v for k, v in sizes.items())
            total = sum(cells) - len(sizes)
            if total:
                ideal = {
                    k: 1 + Fraction((target - len(sizes)) * (v - 1), total)
                    for k, v in sizes.items()
                }
                expected = {k: int(v) for k, v in ideal.items()}
                ranking = sorted(ideal, key=lambda k: (-(ideal[k] % 1), k))
                for k in ranking[: target - sum(expected.values())]:
                    expected[k] += 1
                assert q == expected
            tested += 1
    assert tested == 10000


def test_permutation_invariance():
    mandate, ev = example()
    other = Evidence(statements=ev.statements[::-1], tickets=ev.tickets[::-1])
    assert ev.commitment() == other.commitment()
    engine = PolicyEngine()
    first = engine.evaluate(mandate, ev, "a" * 64)
    assert first == engine.evaluate(mandate, other, "a" * 64)
    assert sum(r.selected for r in first.rows) == 9
    assert sum(bool(r.rules) for r in first.rows) == 3
    assert all(r.selected for r in first.rows if r.rules)
    assert first != engine.evaluate(mandate, ev, "b" * 64)
    assert first.risk_score == 50


@pytest.mark.parametrize(
    ("name", "rule"),
    [
        ("coverage", "R1"),
        ("population", "R1"),
        ("outside", "R1"),
        ("metadata", "R1"),
        ("unlinked", "R2"),
        ("missing", "R2"),
        ("expired", "R3"),
        ("late", "R3"),
        ("requester", "R4"),
        ("operator", "R4"),
        ("drift", "R5"),
        ("environment", "R5"),
    ],
)
def test_control(name, rule):
    m, e = population(12, name)
    result = PolicyEngine().evaluate(m, e, "c" * 64)
    assert result.rules == [rule]
    assert result.decision == "exceptions"
    if name in {"population", "coverage"}:
        assert all(r.selected and r.rules for r in result.rows)


def test_exact_approval_time_is_too_late():
    m, e = population(1)
    e.tickets[0] = e.tickets[0].model_copy(
        update={"approved_at": e.statements[0].predicate.deployed_at}
    )
    assert PolicyEngine().evaluate(m, e, "f" * 64).rules == ["R3"]


def test_real_formats_and_duplicate_ids():
    root = ROOT / "examples"
    assert load_sources(root / "tickets.csv", root / "deployments.jsonl") == example()[1]
    table = (root / "tickets.csv").read_bytes()
    lines = (root / "deployments.jsonl").read_bytes()
    for csv, statements in [
        (table, lines * 2),
        (table + table.splitlines()[1], lines),
        (b"wrong,columns", lines),
        (table, lines + b'{"id":1,"id":2}'),
    ]:
        with pytest.raises(ValueError):
            parse_sources(csv, statements)
    with pytest.raises(ValueError):
        decode(b'{"key":1,"key":2}')


def test_missing_changes_cannot_shrink_sample():
    m, e = population(50, "coverage")
    r = PolicyEngine().evaluate(m, e, "a" * 64)
    assert len(r.rows) == 49 and all(x.rules == ["R1"] and x.selected for x in r.rows)
