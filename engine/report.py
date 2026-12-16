"""Reproducible reports. The plan is referenced by its externally assigned UUID."""

import hashlib
import json
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from uuid import UUID, uuid5

import regex
from jsonschema import Draft7Validator, FormatChecker, validators
from jsonschema.exceptions import ValidationError

from engine.models import Draft, Result, Review, fingerprint_of
from engine.policy import RULES


def unicode_pattern(validator, pattern, value, schema):
    # NIST patterns include Unicode properties absent in Python's built-in re.
    if isinstance(value, str) and regex.search(pattern, value, timeout=1) is None:
        yield ValidationError("OSCAL value does not satisfy pattern")


SCHEMA_HASH = "a587b1580651f435a376d04dde78aaba6783c58ceb6f93f482d0b61d0c8afa59"


@cache
def validator():
    path = Path(__file__).resolve().parents[1] / "schemas" / "oscal_assessment-results_schema.json"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SCHEMA_HASH:
        raise RuntimeError("OSCAL schema checksum mismatch")
    schema = json.loads(raw)
    Draft7Validator.check_schema(schema, format_checker=None)
    oscal_validator = validators.extend(Draft7Validator, {"pattern": unicode_pattern})
    return oscal_validator(schema, format_checker=FormatChecker())


def utc(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat().replace("+00:00", "Z")


def oscal(draft: Draft, review: Review, reviewer: str):
    m = draft.order.mandate
    root = UUID(m.plan_uuid)

    def uid(label):
        return str(
            uuid5(
                root,
                review.draft_digest + ":" + fingerprint_of(review) + ":" + reviewer + ":" + label,
            )
        )

    def prop(name, value):
        return {
            "name": name,
            "value": str(value),
            "ns": "https://github.com/nullviper1/change-docket",
        }

    observations = []
    for row in draft.result.rows:
        if not row.selected:
            continue
        finding = ", ".join(row.rules) or "no automated exceptions"
        observations.append(
            {
                "uuid": uid("deployment/" + row.deployment),
                "title": "Deployment " + row.deployment,
                "description": f"Ticket {row.ticket or 'unlinked'}. Review outcome for {row.stratum} was {finding}.",
                "methods": ["EXAMINE"],
                "collected": utc(draft.frozen_at),
                "props": [prop("deployment-id", row.deployment), prop("risk-score", row.risk)],
            }
        )
    result = {
        "uuid": uid("review"),
        "title": "Deployment control evidence",
        "description": f"Reviewed {len(observations)} of {len(draft.result.rows)} submitted changes. Disposition {review.disposition}.",
        "start": utc(draft.frozen_at),
        "end": utc(review.reviewed_at),
        "props": [
            prop("docket", m.docket),
            prop("disposition", review.disposition),
            prop("signed-by", reviewer),
            prop("review-reference", review.reference),
            prop("draft-sha256", review.draft_digest),
        ],
        "reviewed-controls": {
            "control-selections": [
                {"include-controls": [{"control-id": "cm-3"}, {"control-id": "cm-5"}]}
            ]
        },
        "observations": observations,
    }
    doc = {
        "assessment-results": {
            "uuid": uid("document"),
            "metadata": {
                "title": "Change Docket " + m.docket,
                "last-modified": utc(review.reviewed_at),
                "version": "1.0.0",
                "oscal-version": "1.2.0",
            },
            "import-ap": {"href": "urn:uuid:" + m.plan_uuid},
            "results": [result],
        }
    }
    validator().validate(doc)
    return doc


def sarif(reports: list[tuple[str, Result]]):
    items = []
    for case, result in reports:
        for row in result.rows:
            for code in row.rules:
                items.append(
                    {
                        "ruleId": code,
                        "level": "error",
                        "message": {"text": f"{case} / {row.deployment} · {RULES[code][2]}"},
                        "properties": {"risk": row.risk, "stratum": row.stratum},
                    }
                )
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "change-docket",
                        "rules": [
                            {"id": key, "shortDescription": {"text": v[1]}}
                            for key, v in RULES.items()
                        ],
                    }
                },
                "results": items,
            }
        ],
    }
