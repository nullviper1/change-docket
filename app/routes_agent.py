"""Agent-facing API: nonces, sessions, capability tokens and docket signatures."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from app.schemas import (
    CapabilityRequest,
    CapabilityResponse,
    CreateSessionRequest,
    NonceRequest,
    NonceResponse,
    SessionResponse,
)
from app.security import (
    SignatureCheck,
    fingerprint,
    verify_signed_request,
)
from app.state import AppState, get_state
from app.store import Agent
from engine.wire import MAX_BYTES, decode

router = APIRouter(prefix="/v1", tags=["agent"])

StateDep = Annotated[AppState, Depends(get_state)]


async def _bounded_body(request: Request) -> bytes:
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "request too large")
        data.extend(chunk)
    return bytes(data)


def _parse[ModelT: BaseModel](model: type[ModelT], body: bytes) -> ModelT:
    try:
        return model.model_validate(decode(body or b"{}"))
    except (ValueError, RecursionError):
        raise HTTPException(422, "invalid request") from None


def _require_agent(state: AppState, check: SignatureCheck, action: str) -> Agent:
    if check.authenticated and check.agent is not None:
        return check.agent
    state.store.audit(
        actor=check.agent_id or "anonymous",
        action=action,
        outcome="denied",
        detail={"reason": check.failure or "unauthenticated"},
        now=state.clock(),
    )
    # Deliberately generic: the audit log carries the precise reason.
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "request authentication failed")


@router.post("/nonces", response_model=NonceResponse)
def issue_nonce(payload: NonceRequest, state: StateDep) -> NonceResponse:
    """Issue a single-use, short-lived freshness nonce for the next signed request."""
    agent = state.store.get_agent(payload.agent_id)
    if agent is None or agent.status != "active":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "agent not eligible")
    issued = state.store.issue_nonce(
        payload.agent_id,
        state.clock(),
        state.settings.nonce_ttl_seconds,
        state.settings.max_outstanding_nonces,
    )
    if issued is None:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many outstanding nonces")
    nonce, expires_at = issued
    return NonceResponse(nonce=nonce, expires_at=expires_at)


@router.post("/sessions", response_model=SessionResponse, status_code=status.HTTP_201_CREATED)
async def create_session(request: Request, state: StateDep) -> SessionResponse:
    body = await _bounded_body(request)
    _parse(CreateSessionRequest, body)
    check = verify_signed_request(request, body, state, bearer=None)
    agent = _require_agent(state, check, "session.create")
    session_id = state.store.create_session(agent.agent_id, state.clock())
    state.store.audit(
        actor=agent.agent_id,
        action="session.create",
        outcome="ok",
        detail={"session": fingerprint(session_id)},
        now=state.clock(),
    )
    return SessionResponse(session_id=session_id, agent_id=agent.agent_id)


@router.post(
    "/capabilities", response_model=CapabilityResponse, status_code=status.HTTP_201_CREATED
)
async def issue_capability(request: Request, state: StateDep) -> CapabilityResponse:
    """Mint a short-lived capability token limited to a subset of the agent's scopes."""
    body = await _bounded_body(request)
    payload = _parse(CapabilityRequest, body)
    check = verify_signed_request(request, body, state, bearer=None)
    agent = _require_agent(state, check, "capability.issue")
    now = state.clock()

    session = state.store.get_session(payload.session_id)
    if session is None or session.agent_id != agent.agent_id or session.revoked_at is not None:
        state.store.audit(
            actor=agent.agent_id,
            action="capability.issue",
            outcome="denied",
            detail={
                "reason": "session invalid or revoked",
                "session": fingerprint(payload.session_id),
            },
            now=now,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, "session invalid or revoked")

    escalated = sorted(set(payload.scopes) - set(agent.allowed_scopes))
    if escalated:
        state.store.audit(
            actor=agent.agent_id,
            action="capability.issue",
            outcome="denied",
            detail={"reason": "scope escalation", "scopes": escalated},
            now=now,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"scopes not permitted: {escalated}")

    ttl = state.settings.token_ttl_seconds
    token, expires_at = state.store.issue_token(
        session.session_id, agent.agent_id, payload.scopes, now, ttl
    )
    state.store.audit(
        actor=agent.agent_id,
        action="capability.issue",
        outcome="ok",
        detail={"token": fingerprint(token), "scopes": sorted(set(payload.scopes)), "ttl": ttl},
        now=now,
    )
    return CapabilityResponse(
        token=token, scopes=sorted(set(payload.scopes)), expires_at=expires_at, ttl_seconds=ttl
    )
