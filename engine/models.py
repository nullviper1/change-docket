"""Strict wire contracts for reviewer-independent change evidence."""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

NonceStatus = Literal["fresh", "expired", "unknown", "replayed", "unchecked"]
TokenStatus = Literal["valid", "invalid", "expired", "revoked"]
Id = Annotated[str, Field(pattern=r"^[a-zA-Z][a-zA-Z0-9_.-]{1,63}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Stamp = Annotated[int, Field(ge=946684800, le=4102444800)]
Environment = Literal["prod", "stage"]
Rule = Literal["R1", "R2", "R3", "R4", "R5"]
Disposition = Literal["accept", "exceptions", "return"]


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def digest(value: object) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Ticket(Strict):
    id: Id
    requester: Id
    approver: Id | None
    approved_at: Stamp | None
    expires_at: Stamp | None
    environment: Environment
    artifact: Digest


class SubjectHash(Strict):
    sha256: Digest


class Subject(Strict):
    name: Id
    digest: SubjectHash


class Deployment(Strict):
    id: Id
    ticket: Id | None
    operator: Id
    deployed_at: Stamp
    environment: Environment
    tier: Literal["routine", "critical"]
    complete: bool | None = None


PREDICATE = "https://github.com/nullviper1/change-docket/predicate/deployment/v1"


class Statement(Strict):
    type_: Literal["https://in-toto.io/Statement/v1"] = Field(alias="_type")
    subject: list[Subject] = Field(min_length=1, max_length=1)
    predicateType: Literal["https://github.com/nullviper1/change-docket/predicate/deployment/v1"]
    predicate: Deployment


class Evidence(Strict):
    tickets: list[Ticket] = Field(max_length=2000)
    statements: list[Statement] = Field(min_length=1, max_length=2000)

    def normalized(self) -> Evidence:
        return self.model_copy(
            update={
                "tickets": sorted(self.tickets, key=lambda t: t.id),
                "statements": sorted(self.statements, key=lambda s: s.predicate.id),
            }
        )

    def commitment(self) -> str:
        return digest([s.model_dump(by_alias=True) for s in self.normalized().statements])

    @model_validator(mode="after")
    def unique(self):
        if len({x.id for x in self.tickets}) != len(self.tickets) or len(
            {x.predicate.id for x in self.statements}
        ) != len(self.statements):
            raise ValueError("duplicate source ID")
        return self


class Mandate(Strict):
    docket: Id
    control_version: Literal["cm-review-1"]
    plan_uuid: Annotated[
        str, Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    ]
    start: Stamp
    end: Stamp
    population: Digest
    expected: int = Field(ge=1, le=2000)
    sample_floor: int = Field(ge=1, le=2000)

    @model_validator(mode="after")
    def valid_window(self):
        if self.start >= self.end or self.sample_floor > self.expected:
            raise ValueError("invalid audit window or sample floor")
        return self


class Row(Strict):
    deployment: Id
    ticket: Id | None
    stratum: str
    rules: list[Rule]
    risk: int = Field(ge=0, le=100)
    selected: bool


class Result(Strict):
    decision: Literal["clear", "exceptions"]
    risk_score: int = Field(ge=0, le=100)
    rules: list[Rule]
    quotas: dict[str, int]
    rows: list[Row]


class Proof(Strict):
    actor: Id
    signature: str = Field(pattern=r"^[a-zA-Z0-9+/]{86}==$")


class Order(Strict):
    mandate: Mandate
    owner: Proof


class Submission(Strict):
    mandate_digest: Digest
    evidence: Evidence


class Draft(Strict):
    order: Order
    submission: Submission
    preparer: Proof
    seed: Digest
    frozen_at: Stamp
    result: Result


class Review(Strict):
    draft_digest: Digest
    inspected: list[Id] = Field(min_length=1, max_length=2000)
    disposition: Disposition
    reviewed_at: Stamp
    reference: Id


class Package(Strict):
    draft: Draft
    review: Review
    reviewer: Proof
    assessment_results: dict
    sarif: dict


class Case(Strict):
    id: Id
    description: str
    mandate: Mandate
    evidence: Evidence
    seed: Digest
    label: Literal["clear", "exceptions"]


class Dataset(Strict):
    cases: list[Case] = Field(min_length=20, max_length=20)


def fingerprint_of(item: BaseModel) -> str:
    return digest(item.model_dump(by_alias=True))
