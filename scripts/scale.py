"""Measure one complete policy evaluation on already parsed clean populations."""

import argparse
import json
import platform
import tracemalloc
from pathlib import Path
from statistics import median
from time import perf_counter_ns

from engine.metrics import percentile
from engine.models import digest
from engine.policy import PolicyEngine
from scripts.sample import population


def measure(size, runs):
    mandate, evidence = population(size)
    seed = digest(["scale", size])
    engine = PolicyEngine()
    result = engine.evaluate(mandate, evidence, seed)
    if (
        result.rules
        or len(result.rows) != size
        or sum(result.quotas.values()) != mandate.sample_floor
    ):
        raise RuntimeError("Invalid warm-up result")
    times = []
    for _ in range(runs):
        start = perf_counter_ns()
        current = engine.evaluate(mandate, evidence, seed)
        times.append((perf_counter_ns() - start) / 1_000_000)
        if current != result:
            raise RuntimeError("Non-reproducible evaluation")
    tracemalloc.start()
    try:
        engine.evaluate(mandate, evidence, seed)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return {
        "rows": size,
        "median_ms": round(median(times), 3),
        "p95_ms": round(percentile(times, 95), 3),
        "peak_python_mib": round(peak / 2**20, 3),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=30)
    args = parser.parse_args()
    if not 1 <= args.runs <= 1000:
        parser.error("select 1 to 1000 runs")
    data = {
        "python": platform.python_version(),
        "platform": platform.system(),
        "runs_per_size": args.runs,
        "measurements": [measure(size, args.runs) for size in (24, 250, 1000, 2000)],
    }
    out = Path(__file__).resolve().parents[1] / "reports"
    out.mkdir(exist_ok=True)
    (out / "scale.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf8")
    print(json.dumps(data))


if __name__ == "__main__":
    main()
