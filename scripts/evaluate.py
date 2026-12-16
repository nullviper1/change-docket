"""Regression results and engine-only timing over prevalidated synthetic evidence."""

import json
import sys
from dataclasses import asdict
from pathlib import Path
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from engine.metrics import confusion, percentile
from engine.models import Dataset
from engine.policy import PolicyEngine
from engine.report import sarif

ROOT = Path(__file__).resolve().parents[1]


def run():
    items = Dataset.model_validate_json((ROOT / "fixtures/benchmark_data.json").read_bytes()).cases
    engine = PolicyEngine()
    results = [(i.id, engine.evaluate(i.mandate, i.evidence, i.seed)) for i in items]
    cm = confusion(
        [i.label == "exceptions" for i in items], [d.decision == "exceptions" for _, d in results]
    )
    times = []
    for _ in range(100):
        for item in items:
            start = perf_counter_ns()
            engine.evaluate(item.mandate, item.evidence, item.seed)
            times.append((perf_counter_ns() - start) / 1000)
    return {
        "cases": cm.total,
        **asdict(cm),
        "precision": cm.precision,
        "recall": cm.recall,
        "f1": cm.f1,
        "samples": len(times),
        "p95_us": round(percentile(times, 95), 3),
    }, results


if __name__ == "__main__":
    scores, results = run()
    out = ROOT / "reports"
    out.mkdir(exist_ok=True)
    for file, data in [
        ("metrics.json", scores),
        ("benchmark.sarif", sarif(results)),
        ("decisions.json", {k: v.model_dump() for k, v in results}),
    ]:
        (out / file).write_text(json.dumps(data, indent=2), encoding="utf8")
    print(json.dumps(scores))
    sys.exit(int(bool(scores["fp"] or scores["fn"] or scores["cases"] != 20)))
