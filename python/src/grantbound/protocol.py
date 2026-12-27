"""Grantbound protocol helpers: action token service, MCP transport profile, and tool/request builders."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
import math
import secrets
from typing import Any, Protocol, runtime_checkable

from .runtime import (
    AuthorizedCapability,
    ExecutionRequest,
    Receipt,
    RequestContext,
    Subject,
    _b64url_encode,
    _utc_now,
    dt_to_epoch_ms,
    parse_timestamp_ms,
)

MAX_MEMORY_ACTION_TOKENS = 4096
MAX_MEMORY_ACTION_TOKENS_PER_SUBJECT = 256
MAX_ACTION_TOKEN_TTL_MS = 24 * 60 * 60 * 1000
MAX_CLOCK_SKEW_MS = 5 * 60 * 1000


@dataclass
class ActionTokenClaims:
    token: str
    capability_id: str
    subject_id: str
    policy_version: str
    issued_at: str
    expires_at: str
    audience: str


@runtime_checkable
class ActionTokenService(Protocol):
    def issue(
        self,
        *,
        capability_id: str,
        subject_id: str,
        policy_version: str,
        issued_at: str,
        expires_at: str,
        audience: str,
    ) -> str: ...

    def verify(
        self,
        token: str,
        *,
        capability_id: str,
        subject_id: str,
        audience: str,
        policy_version: str,
        consume: bool = True,
    ) -> ActionTokenClaims: ...

    def revoke(self, token: str) -> None: ...


class MemoryActionTokenService:
    def __init__(self) -> None:
        self._tokens: OrderedDict[str, ActionTokenClaims] = OrderedDict()

    def _prune(self, now_ms: float) -> None:
        if len(self._tokens) < 512:
            return
        for tok, claims in list(self._tokens.items()):
            exp = parse_timestamp_ms(claims.expires_at)
            if not math.isfinite(exp) or exp <= now_ms:
                del self._tokens[tok]

    def issue(
        self,
        *,
        capability_id: str,
        subject_id: str,
        policy_version: str,
        issued_at: str,
        expires_at: str,
        audience: str,
    ) -> str:
        now_ms = float(dt_to_epoch_ms(_utc_now()))
        self._prune(now_ms)
        subject_tokens = [tok for tok, c in self._tokens.items() if c.subject_id == subject_id]
        while len(subject_tokens) >= MAX_MEMORY_ACTION_TOKENS_PER_SUBJECT:
            oldest = subject_tokens.pop(0)
            self._tokens.pop(oldest, None)
        token = f"gb_at_{_b64url_encode(secrets.token_bytes(24))}"
        if len(self._tokens) >= MAX_MEMORY_ACTION_TOKENS:
            self._tokens.popitem(last=False)
        self._tokens[token] = ActionTokenClaims(
            token=token,
            capability_id=capability_id,
            subject_id=subject_id,
            policy_version=policy_version,
            issued_at=issued_at,
            expires_at=expires_at,
            audience=audience,
        )
        return token

    def verify(
        self,
        token: str,
        *,
        capability_id: str,
        subject_id: str,
        audience: str,
        policy_version: str,
        consume: bool = True,
    ) -> ActionTokenClaims:
        claims = self._tokens.get(token)
        now_ms = float(dt_to_epoch_ms(_utc_now()))
        exp_ms = parse_timestamp_ms(claims.expires_at) if claims is not None else math.nan
        iat_ms = parse_timestamp_ms(claims.issued_at) if claims is not None else math.nan
        if (
            claims is None
            or not math.isfinite(exp_ms)
            or not math.isfinite(iat_ms)
            or exp_ms <= now_ms
            or exp_ms <= iat_ms
            or iat_ms > now_ms + MAX_CLOCK_SKEW_MS
            or (exp_ms - iat_ms) > MAX_ACTION_TOKEN_TTL_MS
        ):
            raise ValueError("INVALID_ACTION_TOKEN")
        if (
            claims.capability_id != capability_id
            or claims.subject_id != subject_id
            or claims.audience != audience
            or claims.policy_version != policy_version
        ):
            raise ValueError("INVALID_ACTION_TOKEN")
        if consume:
            self._tokens.pop(token, None)
        return claims

    def revoke(self, token: str) -> None:
        self._tokens.pop(token, None)


@runtime_checkable
class MCPTransportProfile(Protocol):
    protocol_version: str

    async def initialize(self) -> Any: ...
    async def list_resources(self, subject: Subject) -> Any: ...
    async def read_resource(self, subject: Subject, uri: str) -> Any: ...
    async def list_tools(self, subject: Subject, goal: str | None = None) -> list[AuthorizedCapability]: ...
    async def call_tool(self, subject: Subject, name: str, args: Any) -> Receipt: ...


@dataclass
class RenderResult:
    content: Any
    warnings: list[str] | None = None
    action_tokens: list[str] | None = None


def capability_to_tool(
    capability: AuthorizedCapability,
    *,
    include_action_token: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "name": capability.id,
        "description": capability.description if capability.description is not None else f"{capability.id} ({capability.risk} risk)",
        "inputSchema": capability.input_schema,
        "outputSchema": capability.output_schema,
        "risk": capability.risk,
        "sideEffects": list(capability.side_effects),
        "confirmation": capability.confirmation,
    }
    if capability.provenance_tags:
        out["provenanceTags"] = list(capability.provenance_tags)
    if capability.obligations:
        out["obligations"] = list(capability.obligations)
    if include_action_token and capability.action_token is not None:
        out["actionToken"] = capability.action_token
    return out


def build_execution_request(
    subject: Subject,
    capability: AuthorizedCapability,
    input_value: Any,
    context: RequestContext | Mapping[str, Any] | None = None,
) -> ExecutionRequest:
    return ExecutionRequest(
        subject=subject,
        capability=capability.id,
        action_token=capability.action_token,
        input=input_value,
        context=dict(context or {}),
    )
