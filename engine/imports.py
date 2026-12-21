"""Input adapters for a fixed ticket CSV profile and in-toto v1 statements."""

import csv
import io
import re
from pathlib import Path

from engine.models import Evidence, Statement, Ticket
from engine.wire import MAX_BYTES, decode

COLUMNS = ("id", "requester", "approver", "approved_at", "expires_at", "environment", "artifact")


def read_limited(path: Path, limit=MAX_BYTES) -> bytes:
    with path.open("rb") as source:
        value = source.read(limit + 1)
    if len(value) > limit:
        raise ValueError("input too large")
    return value


def parse_sources(csv_bytes: bytes, jsonl_bytes: bytes) -> Evidence:
    if len(csv_bytes) + len(jsonl_bytes) > MAX_BYTES:
        raise ValueError("input too large")
    table = csv.reader(io.StringIO(csv_bytes.decode("utf-8-sig"), newline=""), strict=True)
    if tuple(next(table, ())) != COLUMNS:
        raise ValueError("ticket CSV requires the exact documented header")
    tickets = []
    for fields in table:
        row: dict[str, str | int | None] = dict(zip(COLUMNS, fields, strict=True))
        row["approver"] = row["approver"] or None
        for column in ("approved_at", "expires_at"):
            raw = row[column]
            if raw and not re.fullmatch("[0-9]{9,10}", str(raw)):
                raise ValueError("invalid timestamp")
            row[column] = int(raw) if raw else None
        tickets.append(Ticket.model_validate(row))
    statements = [
        Statement.model_validate(decode(line)) for line in jsonl_bytes.splitlines() if line.strip()
    ]
    return Evidence(tickets=tickets, statements=statements).normalized()


def load_sources(tickets: Path, statements: Path) -> Evidence:
    return parse_sources(read_limited(tickets), read_limited(statements))


def write_sources(evidence: Evidence, folder: Path):
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / "tickets.csv").open("w", encoding="utf8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        for ticket in evidence.tickets:
            writer.writerow(ticket.model_dump())
    with (folder / "deployments.jsonl").open("w", encoding="utf8", newline="\n") as f:
        for statement in evidence.statements:
            f.write(statement.model_dump_json(by_alias=True) + "\n")
