"""Atomic docket transitions with separately verifiable business signatures."""

import secrets

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from app.routes_admin import ReaderDep
from app.routes_agent import StateDep, _bounded_body, _parse, _require_agent
from app.schemas import FreezeRequest, MandateRequest, ReviewRequest
from app.security import bearer_token, resolve_capability, verify_signed_request
from engine.models import Draft, Id, Order, Package, fingerprint_of
from engine.seal import Pin, Trust, authenticate, distinct, finalize, freeze

router = APIRouter(prefix="/v1", tags=["audit workflow"])


def pin(store, actor, role):
    person = store.get_agent(actor)
    if not person or person.status != "active" or role + ":docket" not in person.allowed_scopes:
        raise ValueError("inactive contributor")
    return Pin(actor=actor, public_key=person.public_key)


def advance(state, agent, token, role, body):
    signer = agent.agent_id
    store = state.store
    key = body.mandate.docket if role == "owner" else body.docket
    with store.decision_transaction() as cur:
        now = int(state.clock())

        def log(outcome, **extra):
            store.audit(
                actor=signer,
                action="docket." + role,
                outcome=outcome,
                detail={"docket": key, **extra},
                now=now,
            )

        def refuse(status, reason):
            log("refused", reason=reason)
            return JSONResponse(status_code=status, content={"detail": reason})

        grant = resolve_capability(state, token, signer, body.session_id)
        if (
            grant.status != "valid"
            or role + ":docket" not in (grant.scopes or [])
            or signer != body.proof.actor
        ):
            return refuse(403, "insufficient grant or mismatched actor")
        row = cur.execute("SELECT mandate,draft,package FROM dockets WHERE id=?", (key,)).fetchone()
        try:
            user = pin(store, signer, role)
            if role == "owner":
                authenticate(role, body.proof, body.mandate, user)
                result = Order(mandate=body.mandate, owner=body.proof)
                if row:
                    if Order.model_validate_json(row["mandate"]) != result:
                        return refuse(409, "mandate already fixed")
                    log("retry")
                    return result
                if now < body.mandate.end:
                    return refuse(409, "window still open")
                cur.execute(
                    "INSERT INTO dockets(id,mandate,created) VALUES(?,?,?)",
                    (key, result.model_dump_json(), now),
                )
            else:
                if not row:
                    return refuse(409, "mandate required")
                order = Order.model_validate_json(row["mandate"])
                owner = pin(store, order.owner.actor, "owner")
                authenticate("owner", order.owner, order.mandate, owner)
                distinct(owner, user)
                if role == "preparer":
                    authenticate(role, body.proof, body.submission, user)
                    if row["draft"]:
                        prior = Draft.model_validate_json(row["draft"])
                        if prior.submission != body.submission or prior.preparer != body.proof:
                            return refuse(409, "sample already frozen")
                        log("retry")
                        return prior
                    result = freeze(order, body.submission, body.proof, secrets.token_hex(32), now)
                    cur.execute(
                        "UPDATE dockets SET draft=? WHERE id=?",
                        (result.model_dump_json(by_alias=True), key),
                    )
                else:
                    if not row["draft"]:
                        return refuse(409, "frozen draft required")
                    draft = Draft.model_validate_json(row["draft"])
                    if draft.order != order:
                        return refuse(409, "inconsistent mandate")
                    preparer = pin(store, draft.preparer.actor, "preparer")
                    if row["package"]:
                        existing = Package.model_validate_json(row["package"])
                        if existing.review != body.review or existing.reviewer != body.proof:
                            return refuse(409, "review is final")
                        log("retry")
                        return existing
                    if abs(now - body.review.reviewed_at) > 300:
                        return refuse(409, "review timestamp outside allowed skew")
                    result = finalize(
                        draft,
                        body.review,
                        body.proof,
                        Trust(owner=owner, preparer=preparer, reviewer=user),
                    )
                    cur.execute(
                        "UPDATE dockets SET package=? WHERE id=?",
                        (result.model_dump_json(by_alias=True), key),
                    )
        except ValueError as exc:
            # Never reflect validation internals or submitted records.
            reason = str(exc) if type(exc) is ValueError else "invalid evidence"
            return refuse(403, reason)
        log("committed", digest=fingerprint_of(result))
        return result


async def act(request, state, model, role):
    raw = await _bounded_body(request)
    token = bearer_token(request)
    agent = _require_agent(state, verify_signed_request(request, raw, state, token), role)
    payload = _parse(model, raw)
    return await run_in_threadpool(advance, state, agent, token, role, payload)


@router.post("/mandates", response_model=Order)
async def mandate(request: Request, state: StateDep):
    return await act(request, state, MandateRequest, "owner")


@router.post("/freezes", response_model=Draft)
async def submit(request: Request, state: StateDep):
    return await act(request, state, FreezeRequest, "preparer")


@router.post("/reviews", response_model=Package)
async def review(request: Request, state: StateDep):
    return await act(request, state, ReviewRequest, "reviewer")


@router.get("/dockets/{docket}", response_model=Package | Draft | Order)
def retrieve(docket: Id, reader: ReaderDep, state: StateDep):
    with state.store.decision_transaction() as cur:
        row = cur.execute(
            "SELECT mandate,draft,package FROM dockets WHERE id=?", (docket,)
        ).fetchone()
        if not row:
            raise HTTPException(404, "unknown docket")
        state.store.audit(
            actor=reader.name,
            action="docket.read",
            outcome="ok",
            detail={"docket": docket},
            now=state.clock(),
        )
        stored: list[tuple[str, type[BaseModel]]] = [
            ("package", Package),
            ("draft", Draft),
            ("mandate", Order),
        ]
        for field, model in stored:
            if row[field]:
                return model.model_validate_json(row[field])
    raise HTTPException(500, "invalid stored state")


@router.get("/metrics")
def metrics(reader: ReaderDep, state: StateDep):
    with state.store.decision_transaction() as cur:
        counts = cur.execute("SELECT count(*),count(draft),count(package) FROM dockets").fetchone()
        events = cur.execute(
            "SELECT outcome,count(*) FROM audit_log WHERE action LIKE 'docket.%' GROUP BY outcome"
        ).fetchall()
        return {
            "authorized": counts[0] - counts[1],
            "pending_review": counts[1] - counts[2],
            "finalized": counts[2],
            "events": {k: v for k, v in events},
        }
