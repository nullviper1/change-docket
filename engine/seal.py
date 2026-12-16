"""Three independent signatures and portable verification against external trust pins."""

from typing import Literal

from pydantic import BaseModel

from app.crypto import sign_message
from engine.models import (
    Draft,
    Id,
    Order,
    Package,
    Proof,
    Review,
    Strict,
    Submission,
    canonical_json,
    fingerprint_of,
)
from engine.policy import PolicyEngine
from engine.report import oscal, sarif
from engine.signatures import raw_key, verify_signature

Role = Literal["owner", "preparer", "reviewer"]


class Pin(Strict):
    actor: Id
    public_key: str


class Trust(Strict):
    owner: Pin
    preparer: Pin
    reviewer: Pin


def message(role: Role, actor: str, payload: BaseModel) -> bytes:
    return canonical_json(["change-docket/seal/v1", role, actor, fingerprint_of(payload)])


def sign(role: Role, actor: str, payload: BaseModel, key) -> Proof:
    return Proof(actor=actor, signature=sign_message(key, message(role, actor, payload)))


def authenticate(role: Role, proof: Proof, value: BaseModel, pin: Pin):
    if proof.actor != pin.actor or not verify_signature(
        pin.public_key, message(role, proof.actor, value), proof.signature
    ):
        raise ValueError("signature does not match trusted " + role)


def distinct(*pins: Pin):
    keys = {raw_key(pin.public_key) for pin in pins}
    if None in keys or len(keys) != len(pins) or len({p.actor for p in pins}) != len(pins):
        raise ValueError("separate principals and signing keys required")


def freeze(order: Order, submission: Submission, proof: Proof, seed: str, now: int) -> Draft:
    if submission.mandate_digest != fingerprint_of(order.mandate):
        raise ValueError("mandate digest mismatch")
    if submission.evidence != submission.evidence.normalized():
        raise ValueError("use canonical input order")
    if now < order.mandate.end:
        raise ValueError("window still open")
    result = PolicyEngine().evaluate(order.mandate, submission.evidence, seed)
    return Draft(
        order=order, submission=submission, preparer=proof, seed=seed, frozen_at=now, result=result
    )


def verify_draft(draft: Draft, owner: Pin, preparer: Pin):
    distinct(owner, preparer)
    authenticate("owner", draft.order.owner, draft.order.mandate, owner)
    authenticate("preparer", draft.preparer, draft.submission, preparer)
    expected = freeze(draft.order, draft.submission, draft.preparer, draft.seed, draft.frozen_at)
    if expected != draft:
        raise ValueError("review population or sample mismatch")


def finalize(draft: Draft, review: Review, proof: Proof, trust: Trust) -> Package:
    distinct(trust.owner, trust.preparer, trust.reviewer)
    authenticate("reviewer", proof, review, trust.reviewer)
    if review.draft_digest != fingerprint_of(draft) or review.reviewed_at < draft.frozen_at:
        raise ValueError("incorrect draft or review time")
    verify_draft(draft, trust.owner, trust.preparer)
    if review.inspected != [row.deployment for row in draft.result.rows if row.selected]:
        raise ValueError("review must cover the complete ordered selection")
    permitted = "accept" if draft.result.decision == "clear" else "exceptions"
    if review.disposition not in {permitted, "return"}:
        raise ValueError("disposition conflicts with evidence")
    return Package(
        draft=draft,
        review=review,
        reviewer=proof,
        assessment_results=oscal(draft, review, proof.actor),
        sarif=sarif([(draft.order.mandate.docket, draft.result)]),
    )


def verify(package: Package, trust: Trust):
    expected = finalize(package.draft, package.review, package.reviewer, trust)
    if fingerprint_of(package) != fingerprint_of(expected):
        raise ValueError("report differs from signed source material")
