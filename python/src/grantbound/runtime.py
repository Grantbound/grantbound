"""Grantbound core runtime: deny-by-default authorization, projection, confirmation, delegation, receipts, and MCP server."""

from __future__ import annotations

import asyncio
import base64
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
import copy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import inspect
import json
import logging
import math
import random
import re
import secrets
from typing import TYPE_CHECKING, Any, Literal, NoReturn, Protocol, TypedDict, Union, runtime_checkable
from urllib.parse import urlsplit
import uuid
import weakref

if TYPE_CHECKING:
    from .persistence import GrantboundPersistence

logger = logging.getLogger("grantbound")

OPERATIONS: tuple[str, ...] = (
    "discover",
    "inspect",
    "read",
    "create",
    "update",
    "delete",
    "move",
    "execute",
    "share",
    "delegate",
)

Operation = Literal[
    "discover",
    "inspect",
    "read",
    "create",
    "update",
    "delete",
    "move",
    "execute",
    "share",
    "delegate",
]
ResourceType = Literal["data", "capability", "workflow", "view", "agent"]
Sensitivity = Literal["public", "personal", "confidential", "restricted"]
Risk = Literal["low", "medium", "high", "critical"]
Effect = Literal["allow", "deny"]
PolicyEffect = Literal["allow", "deny", "escalate"]
Visibility = Literal["hidden", "listed", "inspectable", "readable", "usable"]
ConfirmationMode = Literal["none", "preview", "explicit", "human_review"]
IdempotencyMode = Literal["none", "supported", "required"]
ReversibilityMode = Literal["reversible", "partially_reversible", "irreversible"]
SubjectType = Literal["user", "agent", "service", "group"]
ActorType = Literal["user", "agent", "service", "group", "anonymous"]
ReceiptStatus = Literal["succeeded", "failed", "denied", "pending"]
JsonSchema = dict[str, Any]
Scope = dict[str, Any]
RequestContext = dict[str, Any]
Clock = Callable[[], datetime]
NonceProvider = Callable[[], str]


class _UndefinedType:
    """Sentinel matching JavaScript `undefined` for canonical hashing parity."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNDEFINED"


UNDEFINED = _UndefinedType()


class BigIntValue:
    """Wrapper representing a JS BigInt for cross-language canonical hashing parity."""

    __slots__ = ("value",)

    def __init__(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError("BigIntValue requires an int")
        self.value = value

    def __repr__(self) -> str:
        return f"BigIntValue({self.value})"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, BigIntValue) and self.value == other.value


class AbortSignal:
    """Lightweight AbortSignal equivalent for handler cancellation and WebMCP bridge."""

    def __init__(self) -> None:
        self._aborted = False
        self._reason: Any = None
        self._listeners: list[Callable[[], None]] = []

    @property
    def aborted(self) -> bool:
        return self._aborted

    @property
    def reason(self) -> Any:
        return self._reason

    def add_event_listener(self, event: str, callback: Callable[[], None]) -> None:
        if event != "abort":
            return
        if self._aborted:
            callback()
        else:
            self._listeners.append(callback)

    def remove_event_listener(self, event: str, callback: Callable[[], None]) -> None:
        if event == "abort" and callback in self._listeners:
            self._listeners.remove(callback)

    def _trigger(self, reason: Any = None) -> None:
        if self._aborted:
            return
        self._aborted = True
        self._reason = reason
        listeners = list(self._listeners)
        self._listeners.clear()
        for listener in listeners:
            listener()


class AbortController:
    """Lightweight AbortController matching standard AbortController semantics."""

    def __init__(self) -> None:
        self.signal = AbortSignal()

    def abort(self, reason: Any = None) -> None:
        self.signal._trigger(reason)


class _AwaitableVoid:
    """Allows methods like revoke_grant() to apply memory updates synchronously while remaining awaitable."""

    __slots__ = ("_awaitable",)

    def __init__(self, awaitable: Awaitable[None] | Callable[[], Awaitable[None]] | None = None) -> None:
        self._awaitable = awaitable

    def __await__(self):
        if self._awaitable is not None:
            target = self._awaitable() if callable(self._awaitable) else self._awaitable
            return target.__await__()

        async def _noop() -> None:
            return None

        return _noop().__await__()


async def maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_iso_ms(dt: datetime) -> str:
    """Format a datetime identically to JS `Date.prototype.toISOString()` (`YYYY-MM-DDTHH:MM:SS.sssZ`)."""
    utc = _as_utc(dt)
    ms = utc.microsecond // 1000
    return f"{utc.strftime('%Y-%m-%dT%H:%M:%S')}.{ms:03d}Z"


def dt_to_epoch_ms(dt: datetime) -> int:
    utc = _as_utc(dt)
    return int(utc.timestamp() * 1000)


def epoch_ms_to_dt(ms: int | float) -> datetime:
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)


def parse_timestamp_ms(value: Any) -> float:
    """Parse an ISO-8601 timestamp string or datetime into epoch milliseconds, or NaN if invalid."""
    if isinstance(value, datetime):
        return float(dt_to_epoch_ms(value))
    if not isinstance(value, str) or not value.strip():
        return math.nan
    s = value.strip()
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return math.nan
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return float(dt_to_epoch_ms(dt))


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def _is_int_strict(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value) and value.is_integer()
    return False


def _validate_policy_priority(raw: Any) -> int | float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("GB_INVALID_POLICY_PRIORITY:priority must be a finite number")
    if isinstance(raw, float) and not math.isfinite(raw):
        raise ValueError("GB_INVALID_POLICY_PRIORITY:priority must be a finite number")
    return int(raw) if isinstance(raw, int) or (isinstance(raw, float) and raw.is_integer()) else raw


def _strip_none(mapping: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in mapping.items() if v is not None}


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


# ---------------------------------------------------------------------------
# Core Data Models
# ---------------------------------------------------------------------------

ANONYMOUS_ACTOR: dict[str, str] = {"id": "anonymous", "type": "anonymous"}
VALID_SUBJECT_TYPES: frozenset[str] = frozenset({"user", "agent", "service", "group"})


@dataclass
class ActorRef:
    id: str
    type: ActorType

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "type": self.type}

    @classmethod
    def from_dict(cls, data: ActorRef | Mapping[str, Any]) -> ActorRef:
        if isinstance(data, cls):
            return cls(id=data.id, type=data.type)
        return cls(id=str(data["id"]), type=data["type"])


@dataclass
class ResourceRef:
    id: str
    version: str | None = None
    ids: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id}
        if self.version is not None:
            out["version"] = self.version
        if self.ids is not None:
            out["ids"] = list(self.ids)
        return out

    @classmethod
    def from_dict(cls, data: ResourceRef | Mapping[str, Any]) -> ResourceRef:
        if isinstance(data, cls):
            return cls(id=data.id, version=data.version, ids=list(data.ids) if data.ids is not None else None)
        raw_ids = data.get("ids")
        return cls(
            id=str(data.get("id", "")),
            version=data.get("version"),
            ids=list(raw_ids) if isinstance(raw_ids, list) else None,
        )


@dataclass
class Subject:
    id: str
    type: SubjectType
    authenticated: bool = True
    attributes: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "authenticated": self.authenticated,
            "attributes": copy.deepcopy(self.attributes),
        }

    @classmethod
    def from_dict(cls, data: Subject | Mapping[str, Any]) -> Subject:
        if isinstance(data, cls):
            return cls(
                id=data.id,
                type=data.type,
                authenticated=data.authenticated is True,
                attributes=copy.deepcopy(data.attributes),
            )
        raw_id = data.get("id")
        raw_type = data.get("type")
        if not isinstance(raw_id, str) or not raw_id:
            raise ValueError("GB_INVALID_SUBJECT:missing id")
        if raw_type not in VALID_SUBJECT_TYPES:
            raise ValueError(f"GB_INVALID_SUBJECT:invalid type {raw_type!r}")
        attrs = data.get("attributes")
        return cls(
            id=raw_id,
            type=raw_type,
            authenticated=data.get("authenticated") is True,
            attributes=copy.deepcopy(dict(attrs)) if isinstance(attrs, Mapping) else {},
        )


@dataclass
class TimeWindow:
    starts_at: str | None = None
    ends_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.starts_at is not None:
            out["startsAt"] = self.starts_at
        if self.ends_at is not None:
            out["endsAt"] = self.ends_at
        return out

    @classmethod
    def from_dict(cls, data: TimeWindow | Mapping[str, Any]) -> TimeWindow:
        if isinstance(data, cls):
            return cls(starts_at=data.starts_at, ends_at=data.ends_at)
        return cls(
            starts_at=data.get("startsAt", data.get("starts_at")),
            ends_at=data.get("endsAt", data.get("ends_at")),
        )


@dataclass
class UiHints:
    label: str | None = None
    group: str | None = None
    preview_format: Literal["diff", "command", "markdown", "table", "json"] | None = None
    destructive: bool | None = None
    masked_fields: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "label": self.label,
                "group": self.group,
                "previewFormat": self.preview_format,
                "destructive": self.destructive,
                "maskedFields": list(self.masked_fields) if self.masked_fields is not None else None,
            }
        )

    @classmethod
    def from_dict(cls, data: UiHints | Mapping[str, Any]) -> UiHints:
        if isinstance(data, cls):
            return cls(
                label=data.label,
                group=data.group,
                preview_format=data.preview_format,
                destructive=data.destructive,
                masked_fields=list(data.masked_fields) if data.masked_fields is not None else None,
            )
        masked = data.get("maskedFields", data.get("masked_fields"))
        return cls(
            label=data.get("label"),
            group=data.get("group"),
            preview_format=data.get("previewFormat", data.get("preview_format")),
            destructive=data.get("destructive"),
            masked_fields=list(masked) if isinstance(masked, list) else None,
        )


@dataclass
class ProgressChunk:
    stream: Literal["stdout", "stderr", "status"] | None = None
    text: str | None = None
    percent: float | None = None
    data: Any = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "stream": self.stream,
                "text": self.text,
                "percent": self.percent,
                "data": self.data,
            }
        )


@dataclass
class ViewInvalidationEvent:
    type: Literal["policy_changed", "grant_revoked", "grant_added", "resource_changed"]
    policy_version: str
    at: str
    resource_id: str | None = None
    grant_id: str | None = None
    subject_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "type": self.type,
                "policyVersion": self.policy_version,
                "resourceId": self.resource_id,
                "grantId": self.grant_id,
                "subjectId": self.subject_id,
                "at": self.at,
            }
        )


DeclarativeCondition = dict[str, Any]
Condition = Union[Callable[["AuthorizationRequest"], bool], DeclarativeCondition]
PrincipalSelector = dict[str, Any]
Obligation = dict[str, Any]


@dataclass
class Resource:
    id: str
    type: ResourceType = "data"
    version: str = "1.0"
    sensitivity: Sensitivity = "confidential"
    schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    description: str | None = None
    owner: str | None = None
    metadata: dict[str, Any] | None = None
    provenance_tags: list[str] | None = None
    read: Callable[[dict[str, Any]], Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "id": self.id,
                "type": self.type,
                "version": self.version,
                "sensitivity": self.sensitivity,
                "description": self.description,
                "schema": self.schema,
                "owner": self.owner,
                "metadata": self.metadata,
                "provenanceTags": self.provenance_tags,
            }
        )


@dataclass
class Capability(Resource):
    operation: Operation = "execute"
    input_schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    output_schema: JsonSchema = field(default_factory=lambda: {"type": "object"})
    side_effects: list[str] = field(default_factory=list)
    risk: Risk = None  # type: ignore[assignment]
    confirmation: ConfirmationMode = None  # type: ignore[assignment]
    idempotency: IdempotencyMode = "none"
    reversibility: ReversibilityMode = "irreversible"
    reverse_capability: str | None = None
    ui_hints: UiHints | None = None
    handler: Callable[[Any, "ExecutionContext"], Any] | None = None

    def __post_init__(self) -> None:
        is_delete = self.operation == "delete"
        if self.risk is None:
            self.risk = "high" if is_delete else "medium"
        if self.confirmation is None:
            self.confirmation = "explicit" if is_delete else "none"


def _clone_conditions(raw: Sequence[Condition] | None) -> list[Condition] | None:
    if raw is None:
        return None
    return [c if callable(c) else copy.deepcopy(c) for c in raw]


@dataclass
class Policy:
    id: str
    effect: PolicyEffect
    principal: PrincipalSelector
    operation: Operation | list[Operation]
    resource: ResourceRef
    priority: int | float
    scope: Scope | None = None
    conditions: list[Condition] | None = None
    obligations: list[Obligation] | None = None
    expires_at: str | None = None
    valid_during: TimeWindow | None = None
    version: str | None = None
    system: bool | None = None

    @classmethod
    def from_input(cls, data: Policy | Mapping[str, Any], *, effect: PolicyEffect | None = None) -> Policy:
        if isinstance(data, cls):
            return cls(
                id=data.id,
                effect=effect if effect is not None else data.effect,
                principal=copy.deepcopy(dict(data.principal)),
                operation=list(data.operation) if isinstance(data.operation, list) else data.operation,
                resource=ResourceRef.from_dict(data.resource),
                priority=_validate_policy_priority(data.priority),
                scope=copy.deepcopy(data.scope) if data.scope is not None else None,
                conditions=_clone_conditions(data.conditions),
                obligations=copy.deepcopy(data.obligations) if data.obligations is not None else None,
                expires_at=data.expires_at,
                valid_during=TimeWindow.from_dict(data.valid_during) if data.valid_during is not None else None,
                version=data.version,
                system=data.system,
            )
        raw_res = data["resource"]
        res_ref = ResourceRef.from_dict(raw_res) if not isinstance(raw_res, Resource) else ResourceRef(id=raw_res.id, version=raw_res.version)
        raw_vd = data.get("validDuring", data.get("valid_during"))
        vd = TimeWindow.from_dict(raw_vd) if raw_vd is not None else None
        raw_ops = data["operation"]
        ops = list(raw_ops) if isinstance(raw_ops, (list, tuple)) else raw_ops
        return cls(
            id=str(data["id"]),
            effect=effect if effect is not None else data["effect"],
            principal=copy.deepcopy(dict(data["principal"])),
            operation=ops,
            resource=res_ref,
            priority=_validate_policy_priority(data["priority"]),
            scope=copy.deepcopy(data["scope"]) if data.get("scope") is not None else None,
            conditions=_clone_conditions(data["conditions"]) if data.get("conditions") is not None else None,
            obligations=copy.deepcopy(data["obligations"]) if data.get("obligations") is not None else None,
            expires_at=data.get("expiresAt", data.get("expires_at")),
            valid_during=vd,
            version=data.get("version"),
            system=data.get("system"),
        )


@dataclass
class AuthorizationRequest:
    subject: Subject
    operation: Operation
    resource: ResourceRef
    context: RequestContext = field(default_factory=dict)
    request_id: str | None = None
    scope: Scope | None = None
    proposed_input: Any = None
    purpose: str | None = None

    @classmethod
    def from_input(cls, data: AuthorizationRequest | Mapping[str, Any]) -> AuthorizationRequest:
        if isinstance(data, cls):
            return data
        raw_res = data["resource"]
        res_ref = ResourceRef(id=raw_res.id, version=raw_res.version) if isinstance(raw_res, Resource) else ResourceRef.from_dict(raw_res)
        return cls(
            request_id=data.get("requestId", data.get("request_id")),
            subject=Subject.from_dict(data["subject"]),
            operation=data["operation"],
            resource=res_ref,
            scope=data.get("scope"),
            proposed_input=data.get("proposedInput", data.get("proposed_input")),
            purpose=data.get("purpose"),
            context=dict(data.get("context") or {}),
        )


@dataclass
class FieldPermission:
    path: str
    readable: bool
    writable: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none({"path": self.path, "readable": self.readable, "writable": self.writable})

    @classmethod
    def from_dict(cls, data: FieldPermission | Mapping[str, Any]) -> FieldPermission:
        if isinstance(data, cls):
            return cls(path=data.path, readable=data.readable, writable=data.writable)
        return cls(path=str(data["path"]), readable=bool(data["readable"]), writable=data.get("writable"))


@dataclass
class Decision:
    request_id: str
    effect: Effect
    reason_code: str
    matched_policies: list[str]
    obligations: list[Obligation]
    policy_version: str
    expires_at: str | None = None
    field_filter: list[FieldPermission] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "requestId": self.request_id,
            "effect": self.effect,
            "reasonCode": self.reason_code,
            "matchedPolicies": list(self.matched_policies),
            "obligations": copy.deepcopy(self.obligations),
            "policyVersion": self.policy_version,
        }
        if self.expires_at is not None:
            out["expiresAt"] = self.expires_at
        if self.field_filter is not None:
            out["fieldFilter"] = [f.to_dict() for f in self.field_filter]
        return out

    @classmethod
    def from_dict(cls, data: Decision | Mapping[str, Any]) -> Decision:
        if isinstance(data, cls):
            return cls(
                request_id=data.request_id,
                effect=data.effect,
                reason_code=data.reason_code,
                matched_policies=list(data.matched_policies),
                obligations=copy.deepcopy(data.obligations),
                policy_version=data.policy_version,
                expires_at=data.expires_at,
                field_filter=list(data.field_filter) if data.field_filter is not None else None,
            )
        ff_raw = data.get("fieldFilter", data.get("field_filter"))
        ff = [FieldPermission.from_dict(x) for x in ff_raw] if isinstance(ff_raw, list) else None
        return cls(
            request_id=str(data.get("requestId", data.get("request_id", ""))),
            effect=data["effect"],
            reason_code=str(data.get("reasonCode", data.get("reason_code", ""))),
            matched_policies=list(data.get("matchedPolicies", data.get("matched_policies", []))),
            obligations=copy.deepcopy(list(data.get("obligations", []))),
            policy_version=str(data.get("policyVersion", data.get("policy_version", ""))),
            expires_at=data.get("expiresAt", data.get("expires_at")),
            field_filter=ff,
        )


@dataclass
class AuthorizedCapability:
    id: str
    operation: Operation
    input_schema: JsonSchema
    output_schema: JsonSchema
    risk: Risk
    side_effects: list[str]
    confirmation: ConfirmationMode
    obligations: list[Obligation]
    description: str | None = None
    reversibility: ReversibilityMode | None = None
    ui_hints: UiHints | None = None
    action_token: str | None = None
    provenance_tags: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "id": self.id,
                "operation": self.operation,
                "description": self.description,
                "inputSchema": self.input_schema,
                "outputSchema": self.output_schema,
                "risk": self.risk,
                "sideEffects": list(self.side_effects),
                "confirmation": self.confirmation,
                "reversibility": self.reversibility,
                "uiHints": self.ui_hints.to_dict() if self.ui_hints is not None else None,
                "obligations": copy.deepcopy(self.obligations),
                "actionToken": self.action_token,
                "provenanceTags": list(self.provenance_tags) if self.provenance_tags is not None else None,
            }
        )


@dataclass
class AuthorizedResource:
    ref: ResourceRef
    visibility: Visibility
    capabilities: list[AuthorizedCapability] = field(default_factory=list)
    type: ResourceType | None = None
    sensitivity: Sensitivity | None = None
    description: str | None = None
    schema: JsonSchema | None = None
    data: Any = None
    metadata: dict[str, Any] | None = None
    fields: list[FieldPermission] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "ref": self.ref.to_dict(),
                "type": self.type,
                "visibility": self.visibility,
                "sensitivity": self.sensitivity,
                "description": self.description,
                "schema": self.schema,
                "data": self.data,
                "metadata": self.metadata,
                "fields": [f.to_dict() for f in self.fields] if self.fields is not None else None,
                "capabilities": [c.to_dict() for c in self.capabilities],
            }
        )


@dataclass
class AuthorizedView:
    view_id: str
    subject_id: str
    generated_at: str
    policy_version: str
    resources: list[AuthorizedResource]
    capabilities: list[AuthorizedCapability]
    global_obligations: list[Obligation] = field(default_factory=list)
    goal: str | None = None
    purpose: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "viewId": self.view_id,
                "subjectId": self.subject_id,
                "goal": self.goal,
                "purpose": self.purpose,
                "generatedAt": self.generated_at,
                "policyVersion": self.policy_version,
                "resources": [r.to_dict() for r in self.resources],
                "capabilities": [c.to_dict() for c in self.capabilities],
                "globalObligations": copy.deepcopy(self.global_obligations),
            }
        )


@dataclass
class Confirmation:
    input_hash: str
    confirmed_by: str
    approver_subject: Subject | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "inputHash": self.input_hash,
            "confirmedBy": self.confirmed_by,
        }
        if self.approver_subject is not None:
            out["approverSubject"] = self.approver_subject.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: Confirmation | Mapping[str, Any]) -> Confirmation:
        if isinstance(data, cls):
            return data
        raw_approver = data.get("approverSubject", data.get("approver_subject"))
        return cls(
            input_hash=str(data.get("inputHash", data.get("input_hash", ""))),
            confirmed_by=str(data.get("confirmedBy", data.get("confirmed_by", ""))),
            approver_subject=Subject.from_dict(raw_approver) if raw_approver is not None else None,
        )


class ExecutionContext(dict):
    """Dict-compatible execution context with attribute access for request_id, idempotency_key, actor_id, signal, on_progress."""

    def __init__(
        self,
        base: Mapping[str, Any] | None = None,
        *,
        request_id: str,
        idempotency_key: str | None = None,
        actor_id: str | None = None,
        signal: AbortSignal | None = None,
        on_progress: Callable[[ProgressChunk], None] | None = None,
    ) -> None:
        super().__init__(base or {})
        self.request_id = request_id
        self.idempotency_key = idempotency_key
        self.actor_id = actor_id
        self.signal = signal
        self.on_progress = on_progress
        self["requestId"] = request_id
        if idempotency_key is not None:
            self["idempotencyKey"] = idempotency_key
        if actor_id is not None:
            self["actorId"] = actor_id

    @property
    def purpose(self) -> str | None:
        v = self.get("purpose")
        return v if isinstance(v, str) else None

    @property
    def channel(self) -> str | None:
        v = self.get("channel")
        return v if isinstance(v, str) else None


@dataclass
class DelegationGrant:
    id: str
    from_subject: Subject
    to_subject: Subject
    capability: str
    operations: list[Operation]
    expires_at: str
    scope: Scope | None = None
    purpose: str | None = None
    obligations: list[Obligation] | None = None
    provenance: list[str] | None = None
    parent_grant_id: str | None = None
    max_depth: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "id": self.id,
                "from": self.from_subject.to_dict(),
                "to": self.to_subject.to_dict(),
                "capability": self.capability,
                "operations": list(self.operations),
                "scope": copy.deepcopy(self.scope) if self.scope is not None else None,
                "purpose": self.purpose,
                "obligations": copy.deepcopy(self.obligations) if self.obligations is not None else None,
                "provenance": list(self.provenance) if self.provenance else None,
                "expiresAt": self.expires_at,
                "parentGrantId": self.parent_grant_id,
                "maxDepth": self.max_depth,
            }
        )

    @classmethod
    def from_dict(cls, data: DelegationGrant | Mapping[str, Any]) -> DelegationGrant:
        if isinstance(data, cls):
            return data
        raw_from = data.get("from", data.get("from_subject"))
        raw_to = data.get("to", data.get("to_subject"))
        raw_ops = data.get("operations", [])
        raw_scope = data.get("scope")
        raw_obs = data.get("obligations")
        raw_prov = data.get("provenance")
        raw_md = data.get("maxDepth", data.get("max_depth"))
        return cls(
            id=str(data["id"]),
            from_subject=Subject.from_dict(raw_from),
            to_subject=Subject.from_dict(raw_to),
            capability=str(data["capability"]),
            operations=list(raw_ops) if isinstance(raw_ops, list) else [],
            scope=copy.deepcopy(raw_scope) if raw_scope is not None else None,
            purpose=data.get("purpose"),
            obligations=copy.deepcopy(raw_obs) if raw_obs is not None else None,
            provenance=[str(t) for t in raw_prov if isinstance(t, str)] if isinstance(raw_prov, list) else None,
            expires_at=str(data.get("expiresAt", data.get("expires_at", ""))),
            parent_grant_id=data.get("parentGrantId", data.get("parent_grant_id")),
            max_depth=int(raw_md) if (raw_md is not None and not isinstance(raw_md, bool)) else None,
        )


@dataclass
class ExecutionRequest:
    subject: Subject
    capability: str
    input: Any
    context: RequestContext = field(default_factory=dict)
    request_id: str | None = None
    operation: Operation | None = None
    resource: ResourceRef | None = None
    scope: Scope | None = None
    purpose: str | None = None
    action_token: str | None = None
    confirmation: Confirmation | None = None
    idempotency_key: str | None = None
    delegation: DelegationGrant | None = None
    signal: AbortSignal | None = None
    on_progress: Callable[[ProgressChunk], None] | None = None
    on_behalf_of: ActorRef | None = None


@dataclass
class Receipt:
    id: str
    status: ReceiptStatus
    actor: ActorRef
    capability: str
    decision: Decision
    created_at: str
    on_behalf_of: ActorRef | None = None
    delegation_chain: list[str] | None = None
    approved_by: str | None = None
    provenance: list[str] | None = None
    operation: Operation | None = None
    resource_refs: list[ResourceRef] | None = None
    input_hash: str | None = None
    confirmation: Confirmation | None = None
    result_summary: Any = None
    reversible_by: str | None = None
    reversed_at: str | None = None
    scrubbed: bool | None = None
    seq: int | None = None
    prev_hash: str | None = None
    content_hash: str | None = None
    event_hash: str | None = None
    signature: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "id": self.id,
                "status": self.status,
                "actor": self.actor.to_dict(),
                "onBehalfOf": self.on_behalf_of.to_dict() if self.on_behalf_of is not None else None,
                "delegationChain": list(self.delegation_chain) if self.delegation_chain is not None else None,
                "approvedBy": self.approved_by,
                "provenance": list(self.provenance) if self.provenance is not None else None,
                "capability": self.capability,
                "operation": self.operation,
                "resourceRefs": [r.to_dict() for r in self.resource_refs] if self.resource_refs is not None else None,
                "inputHash": self.input_hash,
                "decision": self.decision.to_dict(),
                "confirmation": self.confirmation.to_dict() if self.confirmation is not None else None,
                "resultSummary": self.result_summary,
                "reversibleBy": self.reversible_by,
                "reversedAt": self.reversed_at,
                "scrubbed": True if self.scrubbed else None,
                "seq": self.seq,
                "prevHash": self.prev_hash,
                "contentHash": self.content_hash,
                "eventHash": self.event_hash,
                "signature": self.signature,
                "createdAt": self.created_at,
            }
        )

    @classmethod
    def from_dict(cls, data: Receipt | Mapping[str, Any]) -> Receipt:
        if isinstance(data, cls):
            return data
        raw_obo = data.get("onBehalfOf", data.get("on_behalf_of"))
        raw_refs = data.get("resourceRefs", data.get("resource_refs"))
        raw_conf = data.get("confirmation")
        raw_seq = data.get("seq")
        if isinstance(raw_seq, bool):
            raise ValueError("GB_INVALID_RECEIPT:seq cannot be a boolean")
        return cls(
            id=str(data["id"]),
            status=data["status"],
            actor=ActorRef.from_dict(data["actor"]),
            on_behalf_of=ActorRef.from_dict(raw_obo) if raw_obo is not None else None,
            delegation_chain=list(data["delegationChain"]) if data.get("delegationChain") is not None else (list(data["delegation_chain"]) if data.get("delegation_chain") is not None else None),
            approved_by=data.get("approvedBy", data.get("approved_by")),
            provenance=list(data["provenance"]) if data.get("provenance") is not None else None,
            capability=str(data["capability"]),
            operation=data.get("operation"),
            resource_refs=[ResourceRef.from_dict(r) for r in raw_refs] if isinstance(raw_refs, list) else None,
            input_hash=data.get("inputHash", data.get("input_hash")),
            decision=Decision.from_dict(data["decision"]),
            confirmation=Confirmation.from_dict(raw_conf) if raw_conf is not None else None,
            result_summary=data.get("resultSummary", data.get("result_summary")),
            reversible_by=data.get("reversibleBy", data.get("reversible_by")),
            reversed_at=data.get("reversedAt", data.get("reversed_at")),
            scrubbed=True if data.get("scrubbed") else None,
            seq=int(raw_seq) if raw_seq is not None else None,
            prev_hash=data.get("prevHash", data.get("prev_hash")),
            content_hash=data.get("contentHash", data.get("content_hash")),
            event_hash=data.get("eventHash", data.get("event_hash")),
            signature=data.get("signature"),
            created_at=str(data.get("createdAt", data.get("created_at", ""))),
        )


@dataclass
class ReceiptQuery:
    request_id: str | None = None
    actor_id: str | None = None
    capability: str | None = None
    status: ReceiptStatus | None = None
    limit: int | None = None
    offset: int | None = None

    @classmethod
    def from_input(cls, data: ReceiptQuery | Mapping[str, Any] | None) -> ReceiptQuery:
        if data is None:
            return cls()
        if isinstance(data, cls):
            return data
        return cls(
            request_id=data.get("requestId", data.get("request_id")),
            actor_id=data.get("actorId", data.get("actor_id")),
            capability=data.get("capability"),
            status=data.get("status"),
            limit=data.get("limit"),
            offset=data.get("offset"),
        )


@dataclass
class ReceiptChainVerification:
    valid: bool
    checked: int
    broken_at_seq: int | None = None
    broken_receipt_id: str | None = None


@dataclass
class DeniedReceiptContext:
    operation: Operation
    capability: str
    actor: ActorRef
    reason_code: str
    subject: Subject | None = None


@dataclass
class ResultSummaryContext:
    operation: Operation
    capability: str
    status: ReceiptStatus
    result: Any


@dataclass
class ApproverContext:
    subject: Subject
    approver: Subject
    capability: Capability
    input: Any


@dataclass
class PreparedPreview:
    capability: str
    input: Any
    side_effects: list[str]
    risk: Risk
    ui_hints: UiHints | None = None

    def to_dict(self) -> dict[str, Any]:
        return _strip_none(
            {
                "capability": self.capability,
                "input": self.input,
                "sideEffects": list(self.side_effects),
                "risk": self.risk,
                "uiHints": self.ui_hints.to_dict() if self.ui_hints is not None else None,
            }
        )


@dataclass
class PreparedActionResult:
    request: ExecutionRequest
    input_hash: str
    preview: PreparedPreview
    obligations: list[Obligation]
    requires_confirmation: bool


@dataclass
class PreparedReadRequest:
    request_id: str
    subject: Subject
    resource: str
    context: RequestContext = field(default_factory=dict)
    query: dict[str, Any] | None = None
    fields: list[str] | None = None
    scope: Scope | None = None
    purpose: str | None = None


@dataclass
class PreparedReadResult:
    request: PreparedReadRequest
    input_hash: str
    obligations: list[Obligation]
    requires_confirmation: bool


@dataclass
class ExecuteWithResult:
    receipt: Receipt
    result: Any = None
    provenance_tags: list[str] = field(default_factory=list)


@dataclass
class ReadResult:
    items: list[Any]
    receipt_id: str
    provenance_tags: list[str]


@dataclass
class SimulateResult:
    decision: Decision
    matched_policies: list[Policy]
    matching_delegations: list[DelegationGrant]


@dataclass
class ApprovalTokenVerification:
    valid: bool
    approver_id: str | None = None
    reason: str | None = None


@dataclass
class ResourceEvent:
    resource: ResourceRef
    type: str
    data: Any = None
    provenance_tags: list[str] | None = None


@dataclass
class Subscription:
    on: Callable[[Literal["event", "access_removed"], Callable[[ResourceEvent], None]], None]
    close: Callable[[], None]


@runtime_checkable
class ReceiptSink(Protocol):
    async def append(self, receipt: Receipt) -> None: ...
    def all(self) -> list[Receipt]: ...


@runtime_checkable
class ExecutionAdapter(Protocol):
    capability_id: str

    async def invoke(self, input_value: Any, context: ExecutionContext) -> Any: ...


@runtime_checkable
class ResourceAdapter(Protocol):
    resource_id: str

    async def read(self, request: dict[str, Any]) -> list[Any]: ...


WriteDeniedReceipts = Union[bool, Callable[[DeniedReceiptContext], bool]]
ApproverPolicy = Callable[[ApproverContext], Union[bool, Awaitable[bool]]]


# ---------------------------------------------------------------------------
# Constants & Canonicalization / Hashing
# ---------------------------------------------------------------------------

GENESIS_RECEIPT_HASH = "0" * 64
DEFAULT_MAX_MEMORY_RECEIPTS = 10_000
FORBIDDEN_PATH_KEYS = frozenset({"__proto__", "constructor", "prototype"})
MAX_SCHEMA_DEPTH = 32
MAX_SUBSET_STATES = 4096
GB_TAG_KEY = "__gb_tag__"

SENSITIVITY_RANK: dict[Sensitivity, int] = {
    "public": 0,
    "personal": 1,
    "confidential": 2,
    "restricted": 3,
}

MAX_SAFE_REGEX_LENGTH = 256
MAX_REGEX_INPUT_LENGTH = 4096
MAX_PREPARED_ENTRIES = 2048
MAX_CONSUMED_PREPARED = 4096
MAX_IDEMPOTENCY_ENTRIES = 4096
MAX_RATE_LIMIT_KEYS = 4096
MAX_BUDGET_KEYS = 4096
DEFAULT_PREPARED_TTL_MS = 15 * 60_000
MAX_APPROVAL_TOKEN_TTL_MS = 24 * 60 * 60_000
MAX_ACTION_TOKENS = 4096
MAX_ACTION_TOKENS_PER_SUBJECT = 1024
MAX_MCP_SUBSCRIPTIONS = 1024
MAX_MCP_SUBSCRIPTIONS_PER_SUBJECT = 64
MAX_REVERSED_RECEIPTS = 16_384

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_BIDI_CONTROL_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")
_ZERO_WIDTH_SPOOF_RE = re.compile(r"[\u200b-\u200d\ufeff\u2060-\u2064\u00ad\u034f\u180e\U000e0000-\U000e007f]")
_DANGEROUS_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_SAFE_TAG_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{0,47}\Z")
_SAFE_NONCE_RE = re.compile(r"^[a-zA-Z0-9_-]{6,64}\Z")


def _has_control_chars(value: str) -> bool:
    return bool(_CONTROL_CHAR_RE.search(value))


def sanitize_tool_text(text: str, max_length: int = 2048) -> str:
    """Strip ANSI escape sequences, Unicode BiDi overrides, zero-width spoofing characters,
    and dangerous control characters from untrusted tool descriptions/schemas/output text."""
    if not isinstance(text, str):
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _BIDI_CONTROL_RE.sub("", cleaned)
    cleaned = _ZERO_WIDTH_SPOOF_RE.sub("", cleaned)
    cleaned = _DANGEROUS_CONTROL_RE.sub("", cleaned)
    if _is_finite_number(max_length) and max_length > 0 and len(cleaned) > int(max_length):
        return cleaned[: int(max_length)]
    return cleaned


def wrap_untrusted_data(
    text: str,
    *,
    source: str | None = None,
    tag: str | None = None,
    nonce: str | None = None,
    max_length: int | None = None,
) -> str:
    """Wrap untrusted external content inside randomized nonce-delimited tags so downstream LLM prompts
    maintain a hard structural boundary and colliding closing tags cannot break out."""
    raw_tag = tag if (isinstance(tag, str) and _SAFE_TAG_NAME_RE.fullmatch(tag)) else "untrusted_data"
    raw_nonce = nonce if (isinstance(nonce, str) and _SAFE_NONCE_RE.fullmatch(nonce)) else secrets.token_hex(12)
    if isinstance(text, str):
        cleaned = _ANSI_ESCAPE_RE.sub("", text)
        cleaned = _BIDI_CONTROL_RE.sub("", cleaned)
        cleaned = _ZERO_WIDTH_SPOOF_RE.sub("", cleaned)
        cleaned = _DANGEROUS_CONTROL_RE.sub("", cleaned)
    else:
        cleaned = ""
    if max_length is not None and _is_finite_number(max_length) and max_length > 0 and len(cleaned) > int(max_length):
        cleaned = cleaned[: int(max_length)]
    boundary_re = re.compile(rf"<(/?{re.escape(raw_tag)})(?=[\s>/]|\Z)", re.IGNORECASE)
    escaped = boundary_re.sub(r"&lt;\1", cleaned)
    source_attr = ""
    if isinstance(source, str) and len(source) > 0:
        safe_source = sanitize_tool_text(source, 256)
        safe_source = (
            safe_source.replace("&", "&amp;")
            .replace('"', "&quot;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        if safe_source:
            source_attr = f' source="{safe_source}"'
    return f'<{raw_tag} nonce="{raw_nonce}"{source_attr}>{escaped}</{raw_tag}>'


def _is_untrusted_tag_name(tag: str) -> bool:
    return (
        tag in ("untrusted_external", "external_input", "untrusted")
        or tag.startswith("untrusted_")
        or tag.startswith("external_")
    )


def _merge_provenance(*lists: Sequence[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for lst in lists:
        if not isinstance(lst, (list, tuple)):
            continue
        for tag in lst:
            if isinstance(tag, str) and len(tag) > 0 and tag not in seen:
                seen.add(tag)
                out.append(tag)
    return out


class TaintTracker:
    """Monotonic provenance/taint accumulator for a run or session.
    Tags can ONLY be added and can NEVER be removed or cleared."""

    def __init__(self, initial_tags: Sequence[str] | None = None) -> None:
        self._accumulated: list[str] = []
        self._seen: set[str] = set()
        if initial_tags is not None:
            self.add(initial_tags)

    def add(self, tags: str | Sequence[str]) -> TaintTracker:
        items = [tags] if isinstance(tags, str) else tags
        for tag in items:
            if isinstance(tag, str) and len(tag) > 0 and tag not in self._seen:
                self._seen.add(tag)
                self._accumulated.append(tag)
        return self

    def tags(self) -> list[str]:
        return list(self._accumulated)

    def has(self, tag: str) -> bool:
        return tag in self._seen

    def is_untrusted(self) -> bool:
        return any(_is_untrusted_tag_name(tag) for tag in self._accumulated)

    def merge_into_context(self, ctx: RequestContext) -> RequestContext:
        merged = _merge_provenance(ctx.get("provenance"), self._accumulated)
        out = dict(ctx)
        if merged:
            out["provenance"] = merged
        return out


def _snapshot_plain_data(value: Any, _seen: set[int] | None = None, *, _preserve_tuple: bool = False) -> Any:
    """Deeply snapshot untrusted caller data into plain Python values once at boundary entry
    so custom Mapping/property/subclass TOCTOU mutations cannot change values between validation/hashing and execution."""
    if value is None or value is UNDEFINED:
        return value
    if isinstance(value, bool):
        return bool(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    if isinstance(value, str):
        return str(value)
    if isinstance(value, BigIntValue):
        return BigIntValue(int(value.value))
    if isinstance(value, datetime):
        return datetime(
            value.year,
            value.month,
            value.day,
            value.hour,
            value.minute,
            value.second,
            value.microsecond,
            tzinfo=value.tzinfo,
            fold=value.fold,
        )
    if isinstance(value, re.Pattern):
        return re.compile(value.pattern, value.flags)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)

    seen = _seen if _seen is not None else set()
    obj_id = id(value)
    if obj_id in seen:
        raise ValueError("GB_CIRCULAR_INPUT")

    if isinstance(value, (list, tuple)):
        seen.add(obj_id)
        try:
            items = [_snapshot_plain_data(item, seen, _preserve_tuple=_preserve_tuple) for item in value]
            return tuple(items) if (_preserve_tuple and isinstance(value, tuple)) else items
        finally:
            seen.discard(obj_id)
    if isinstance(value, (set, frozenset)):
        seen.add(obj_id)
        try:
            return {_snapshot_plain_data(item, seen, _preserve_tuple=True) for item in value}
        finally:
            seen.discard(obj_id)
    if isinstance(value, Mapping):
        seen.add(obj_id)
        try:
            out: dict[Any, Any] = {}
            for key, item in value.items():
                snapped_key = str(key) if isinstance(key, str) else _snapshot_plain_data(key, seen, _preserve_tuple=True)
                if isinstance(snapped_key, str) and snapped_key in FORBIDDEN_PATH_KEYS:
                    continue
                out[snapped_key] = _snapshot_plain_data(item, seen)
            return out
        finally:
            seen.discard(obj_id)
    if hasattr(value, "to_dict") and callable(value.to_dict):
        seen.add(obj_id)
        try:
            return _snapshot_plain_data(value.to_dict(), seen)
        finally:
            seen.discard(obj_id)
    return value


def _regex_flags_to_js(flags: int) -> str:
    out = ""
    if flags & re.IGNORECASE:
        out += "i"
    if flags & re.MULTILINE:
        out += "m"
    if flags & re.DOTALL:
        out += "s"
    if flags & re.UNICODE:
        out += "u"
    return out


def canonicalize(value: Any, _seen: set[int] | None = None) -> Any:
    if value is None:
        return None
    if value is UNDEFINED:
        return {GB_TAG_KEY: "Undefined"}
    if isinstance(value, BigIntValue):
        return {GB_TAG_KEY: "BigInt", "v": str(value.value)}
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            if math.isnan(value):
                tag_v = "NaN"
            elif value > 0:
                tag_v = "Infinity"
            else:
                tag_v = "-Infinity"
            return {GB_TAG_KEY: "Number", "v": tag_v}
        if value == 0.0:
            return 0
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, str):
        return value

    seen = _seen if _seen is not None else set()
    obj_id = id(value)
    if obj_id in seen:
        raise ValueError("GB_CIRCULAR_INPUT")
    seen.add(obj_id)
    try:
        if isinstance(value, datetime):
            return {GB_TAG_KEY: "Date", "v": to_iso_ms(value)}
        if isinstance(value, re.Pattern):
            return {GB_TAG_KEY: "RegExp", "s": value.pattern, "f": _regex_flags_to_js(value.flags)}
        if isinstance(value, (bytes, bytearray, memoryview)):
            return {GB_TAG_KEY: "Uint8Array", "v": base64.b64encode(bytes(value)).decode("ascii")}
        if isinstance(value, (set, frozenset)):
            items = [canonicalize(item, seen) for item in value]
            items.sort(key=lambda item: json.dumps(item, separators=(",", ":"), ensure_ascii=False))
            return {GB_TAG_KEY: "Set", "v": items}
        if isinstance(value, (list, tuple)):
            return [canonicalize(item, seen) for item in value]
        if isinstance(value, Mapping):
            keys = sorted(value.keys())
            entries = [[k, canonicalize(value[k], seen)] for k in keys]
            if GB_TAG_KEY in value:
                return {GB_TAG_KEY: "Object", "v": entries}
            return {k: v for k, v in entries}
        if hasattr(value, "to_dict") and callable(value.to_dict):
            return canonicalize(value.to_dict(), seen)
        return value
    finally:
        seen.discard(obj_id)


def canonical_json(value: Any) -> str:
    return json.dumps(canonicalize(value), separators=(",", ":"), ensure_ascii=False)


def _digest(payload: str, confirmation_key: str | None = None) -> str:
    encoded = payload.encode("utf-8")
    if confirmation_key:
        return hmac.new(confirmation_key.encode("utf-8"), encoded, hashlib.sha256).hexdigest()
    return hashlib.sha256(encoded).hexdigest()


def _hash_value(value: Any, confirmation_key: str | None = None) -> str:
    return _digest(canonical_json(value), confirmation_key)


def hashes_match(left: str, right: str) -> bool:
    a = left.encode("utf-8")
    b = right.encode("utf-8")
    if len(a) != len(b):
        return False
    return hmac.compare_digest(a, b)


def canonical_input_hash(input_value: Any, confirmation_key: str | None = None) -> str:
    return _hash_value(input_value, confirmation_key)


def canonical_confirmation_hash(
    binding: Mapping[str, Any],
    confirmation_key: str | None = None,
) -> str:
    """Compute canonical confirmation hash over capability/operation/input/policyVersion/subjectId/scope/purpose/requestId."""
    wire: dict[str, Any] = {
        "capability": binding["capability"],
        "operation": binding["operation"],
        "input": binding["input"],
    }
    pv = binding.get("policyVersion", binding.get("policy_version"))
    if pv is not None:
        wire["policyVersion"] = pv
    sid = binding.get("subjectId", binding.get("subject_id"))
    if sid is not None:
        wire["subjectId"] = sid
    if "scope" in binding and binding["scope"] is not None:
        wire["scope"] = binding["scope"]
    if "purpose" in binding and binding["purpose"] is not None:
        wire["purpose"] = binding["purpose"]
    rid = binding.get("requestId", binding.get("request_id"))
    if rid is not None:
        wire["requestId"] = rid
    return _hash_value(wire, confirmation_key)


def operation_from_capability_id(capability_id: str) -> Operation:
    suffix = capability_id.split(".")[-1] if capability_id else ""
    return suffix if is_known_operation(suffix) else "read"  # type: ignore[return-value]


def is_known_operation(value: Any) -> bool:
    return isinstance(value, str) and value in OPERATIONS


# ---------------------------------------------------------------------------
# Receipt Hashing, Verification, Scrubbing & Sinks
# ---------------------------------------------------------------------------

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.IGNORECASE)
_SEQ_CONFLICT_OR_BUSY_RE = re.compile(
    r"UNIQUE constraint failed:.*gb_receipts\.seq|gb_receipts_seq_unique|SQLITE_BUSY|database is locked|serialization failure",
    re.IGNORECASE,
)


def _json_js_normalize(value: Any) -> Any:
    """Normalize floats (NaN/Infinity -> None) to match JS JSON.stringify behavior before hashing."""
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, list):
        return [_json_js_normalize(v) for v in value]
    if isinstance(value, tuple):
        return [_json_js_normalize(v) for v in value]
    if isinstance(value, dict):
        return {k: _json_js_normalize(v) for k, v in value.items()}
    return value


def _clone_receipt(receipt: Receipt) -> Receipt:
    return copy.deepcopy(receipt)


def compute_receipt_content_hash(receipt: Receipt) -> str:
    scrubbable_payload = {
        "onBehalfOf": receipt.on_behalf_of.to_dict() if receipt.on_behalf_of is not None else None,
        "delegationChain": list(receipt.delegation_chain) if receipt.delegation_chain is not None else None,
        "approvedBy": receipt.approved_by,
        "provenance": list(receipt.provenance) if receipt.provenance is not None else None,
        "inputHash": receipt.input_hash,
        "resultSummary": receipt.result_summary,
        "reversibleBy": receipt.reversible_by,
        "confirmation": receipt.confirmation.to_dict() if receipt.confirmation is not None else None,
    }
    normalized = json.loads(json.dumps(_json_js_normalize(scrubbable_payload), separators=(",", ":"), ensure_ascii=False, allow_nan=False))
    return hashlib.sha256(canonical_json(normalized).encode("utf-8")).hexdigest()


def _compute_legacy_v05_receipt_hash(receipt: Receipt, prev_hash: str) -> str:
    payload = {
        "id": receipt.id,
        "seq": receipt.seq if receipt.seq is not None else 0,
        "status": receipt.status,
        "actor": receipt.actor.to_dict(),
        "onBehalfOf": receipt.on_behalf_of.to_dict() if receipt.on_behalf_of is not None else None,
        "delegationChain": list(receipt.delegation_chain) if receipt.delegation_chain is not None else None,
        "approvedBy": receipt.approved_by,
        "provenance": list(receipt.provenance) if receipt.provenance is not None else None,
        "capability": receipt.capability,
        "operation": receipt.operation,
        "resourceRefs": [r.to_dict() for r in receipt.resource_refs] if receipt.resource_refs is not None else None,
        "inputHash": receipt.input_hash,
        "decision": {
            "requestId": receipt.decision.request_id,
            "effect": receipt.decision.effect,
            "reasonCode": receipt.decision.reason_code,
            "matchedPolicies": list(receipt.decision.matched_policies),
            "obligations": copy.deepcopy(receipt.decision.obligations),
            "policyVersion": receipt.decision.policy_version,
            "expiresAt": receipt.decision.expires_at,
        },
        "reversibleBy": receipt.reversible_by,
        "createdAt": receipt.created_at,
        "prevHash": prev_hash,
    }
    normalized = json.loads(json.dumps(_json_js_normalize(payload), separators=(",", ":"), ensure_ascii=False, allow_nan=False))
    return hashlib.sha256(canonical_json(normalized).encode("utf-8")).hexdigest()


def compute_receipt_hash(receipt: Receipt, prev_hash: str) -> str:
    if isinstance(receipt.content_hash, str) and len(receipt.content_hash) > 0:
        core_payload = {
            "v": 2,
            "id": receipt.id,
            "seq": receipt.seq if receipt.seq is not None else 0,
            "status": receipt.status,
            "actor": receipt.actor.to_dict(),
            "capability": receipt.capability,
            "operation": receipt.operation,
            "resourceRefs": [r.to_dict() for r in receipt.resource_refs] if receipt.resource_refs is not None else None,
            "decision": {
                "requestId": receipt.decision.request_id,
                "effect": receipt.decision.effect,
                "reasonCode": receipt.decision.reason_code,
                "matchedPolicies": list(receipt.decision.matched_policies),
                "obligations": copy.deepcopy(receipt.decision.obligations),
                "policyVersion": receipt.decision.policy_version,
                "expiresAt": receipt.decision.expires_at,
            },
            "createdAt": receipt.created_at,
            "prevHash": prev_hash,
            "contentHash": receipt.content_hash,
        }
        normalized = json.loads(json.dumps(_json_js_normalize(core_payload), separators=(",", ":"), ensure_ascii=False, allow_nan=False))
        return hashlib.sha256(canonical_json(normalized).encode("utf-8")).hexdigest()
    return _compute_legacy_v05_receipt_hash(receipt, prev_hash)


def _has_any_scrubbable_field(receipt: Receipt) -> bool:
    return (
        receipt.on_behalf_of is not None
        or receipt.delegation_chain is not None
        or receipt.approved_by is not None
        or receipt.provenance is not None
        or receipt.input_hash is not None
        or receipt.result_summary is not None
        or receipt.reversible_by is not None
        or receipt.confirmation is not None
    )


def verify_receipt_chain(
    receipts: Sequence[Receipt],
    *,
    expected_first_prev_hash: str | None = None,
    expected_first_seq: int | None = None,
    allow_unchained: bool | None = None,
    allow_legacy_scrubbed: bool = False,
    verify_signature: Callable[[Receipt], bool] | None = None,
) -> ReceiptChainVerification:
    prev_hash = expected_first_prev_hash if expected_first_prev_hash is not None else GENESIS_RECEIPT_HASH
    checked = 0
    last_seq: int | None = None
    saw_seq: bool | None = None
    has_any_chained = any(bool(r.event_hash) or bool(r.prev_hash) for r in receipts)
    strict = allow_unchained is False or has_any_chained

    if allow_unchained is False and len(receipts) > 0 and not has_any_chained:
        return ReceiptChainVerification(
            valid=False,
            checked=0,
            broken_at_seq=receipts[0].seq,
            broken_receipt_id=receipts[0].id,
        )

    for receipt in receipts:
        if not receipt.event_hash or not receipt.prev_hash:
            if strict:
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )
            continue
        checked += 1
        if not hashes_match(receipt.prev_hash, prev_hash):
            return ReceiptChainVerification(
                valid=False,
                checked=checked,
                broken_at_seq=receipt.seq,
                broken_receipt_id=receipt.id,
            )
        has_seq = isinstance(receipt.seq, int) and not isinstance(receipt.seq, bool)
        if saw_seq is None:
            saw_seq = has_seq
        elif saw_seq != has_seq:
            return ReceiptChainVerification(
                valid=False,
                checked=checked,
                broken_at_seq=receipt.seq,
                broken_receipt_id=receipt.id,
            )
        if has_seq:
            assert receipt.seq is not None
            if receipt.seq < 1:
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )
            if last_seq is None:
                if expected_first_seq is not None and receipt.seq != expected_first_seq:
                    return ReceiptChainVerification(
                        valid=False,
                        checked=checked,
                        broken_at_seq=receipt.seq,
                        broken_receipt_id=receipt.id,
                    )
                if expected_first_seq is None and expected_first_prev_hash is None and receipt.seq != 1:
                    return ReceiptChainVerification(
                        valid=False,
                        checked=checked,
                        broken_at_seq=receipt.seq,
                        broken_receipt_id=receipt.id,
                    )
            elif receipt.seq != last_seq + 1:
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )
            last_seq = receipt.seq

        if receipt.scrubbed:
            if _has_any_scrubbable_field(receipt):
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )
            if isinstance(receipt.content_hash, str) and _HEX_64_RE.fullmatch(receipt.content_hash):
                expected = compute_receipt_hash(receipt, prev_hash)
                if not hashes_match(receipt.event_hash, expected):
                    return ReceiptChainVerification(
                        valid=False,
                        checked=checked,
                        broken_at_seq=receipt.seq,
                        broken_receipt_id=receipt.id,
                    )
            elif allow_legacy_scrubbed and _HEX_64_RE.fullmatch(receipt.event_hash):
                # Explicit opt-in for pre-v0.6 scrubbed receipts without content_hash.
                pass
            else:
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )
        else:
            if isinstance(receipt.content_hash, str):
                if not _HEX_64_RE.fullmatch(receipt.content_hash):
                    return ReceiptChainVerification(
                        valid=False,
                        checked=checked,
                        broken_at_seq=receipt.seq,
                        broken_receipt_id=receipt.id,
                    )
                expected_content_hash = compute_receipt_content_hash(receipt)
                if not hashes_match(receipt.content_hash, expected_content_hash):
                    return ReceiptChainVerification(
                        valid=False,
                        checked=checked,
                        broken_at_seq=receipt.seq,
                        broken_receipt_id=receipt.id,
                    )
            expected = compute_receipt_hash(receipt, prev_hash)
            if not hashes_match(receipt.event_hash, expected):
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )

        if verify_signature is not None:
            if not isinstance(receipt.signature, str) or len(receipt.signature) == 0 or not verify_signature(receipt):
                return ReceiptChainVerification(
                    valid=False,
                    checked=checked,
                    broken_at_seq=receipt.seq,
                    broken_receipt_id=receipt.id,
                )
        prev_hash = receipt.event_hash
    return ReceiptChainVerification(valid=True, checked=checked)


def pick_ids_and_counts(result: Any) -> Any:
    if result is None:
        return None
    if isinstance(result, list):
        ids: list[str | int | float] = []
        for item in result:
            if isinstance(item, str) or _is_finite_number(item):
                ids.append(item)
            elif isinstance(item, Mapping):
                item_id = item.get("id")
                if isinstance(item_id, str) or _is_finite_number(item_id):
                    ids.append(item_id)
        return {"count": len(result), "ids": ids} if ids else {"count": len(result)}
    if not isinstance(result, Mapping):
        return None
    output: dict[str, Any] = {}
    for key, value in result.items():
        if key == "id" or key.endswith("Id"):
            if isinstance(value, str) or _is_finite_number(value):
                output[key] = value
        elif key == "ids" or key.endswith("Ids"):
            if isinstance(value, list):
                ids_list = [item for item in value if isinstance(item, str) or _is_finite_number(item)]
                if ids_list:
                    output[key] = ids_list
        elif key in ("count", "length") or key.endswith("Count"):
            if _is_finite_number(value):
                output[key] = value
    return output if output else None


def default_summarize_result(context: ResultSummaryContext) -> Any:
    if context.operation == "delete":
        return None
    return pick_ids_and_counts(context.result)


def receipt_references_resource(receipt: Receipt, resource_id: str) -> bool:
    if receipt.capability == resource_id:
        return True
    return any(ref.id == resource_id for ref in (receipt.resource_refs or []))


def strip_receipt_content(receipt: Receipt) -> Receipt:
    return Receipt(
        id=receipt.id,
        status=receipt.status,
        actor=copy.deepcopy(receipt.actor),
        capability=receipt.capability,
        operation=receipt.operation,
        resource_refs=copy.deepcopy(receipt.resource_refs),
        decision=copy.deepcopy(receipt.decision),
        scrubbed=True if receipt.event_hash is not None else None,
        seq=receipt.seq,
        prev_hash=receipt.prev_hash,
        content_hash=receipt.content_hash,
        event_hash=receipt.event_hash,
        signature=receipt.signature,
        created_at=receipt.created_at,
    )


def scrub_receipts_for_resource(receipts: Sequence[Receipt], resource_id: str) -> list[Receipt]:
    return [
        strip_receipt_content(receipt) if receipt_references_resource(receipt, resource_id) else _clone_receipt(receipt)
        for receipt in receipts
    ]


class _PerLoopLock:
    """Lazy per-event-loop asyncio.Lock so sinks work safely across multiple asyncio.run() invocations."""

    def __init__(self) -> None:
        self._locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = weakref.WeakKeyDictionary()

    def get(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[loop] = lock
        return lock


class MemoryReceiptSink:
    def __init__(self, *, max_entries: int = DEFAULT_MAX_MEMORY_RECEIPTS, hash_chain: bool = True) -> None:
        self._entries: list[Receipt] = []
        self._max_entries = max_entries
        self._hash_chain = hash_chain
        self._chain_anchor_hash = GENESIS_RECEIPT_HASH
        self._chain_anchor_seq: int | None = 1
        self._last_hash = GENESIS_RECEIPT_HASH
        self._next_seq = 0
        self._append_lock = _PerLoopLock()

    async def append_with_signer(
        self,
        receipt: Receipt,
        signer: Callable[[Receipt], Union[str, Awaitable[str]]] | None = None,
    ) -> None:
        async with self._append_lock.get():
            prev_last_hash = self._last_hash
            prev_next_seq = self._next_seq
            assigned_chain = False
            if self._hash_chain and not receipt.event_hash:
                seq = self._next_seq + 1
                prev_hash = self._last_hash
                receipt.seq = seq
                receipt.prev_hash = prev_hash
                receipt.content_hash = compute_receipt_content_hash(receipt)
                receipt.event_hash = compute_receipt_hash(receipt, prev_hash)
                assigned_chain = True
            try:
                if signer is not None:
                    receipt.signature = await maybe_await(signer(receipt))
                if assigned_chain:
                    assert receipt.seq is not None and receipt.event_hash is not None
                    self._next_seq = receipt.seq
                    self._last_hash = receipt.event_hash
                elif receipt.event_hash:
                    self._last_hash = receipt.event_hash
                    if receipt.seq is not None and receipt.seq > self._next_seq:
                        self._next_seq = receipt.seq
                self._entries.append(_clone_receipt(receipt))
                if self._max_entries > 0 and len(self._entries) > self._max_entries:
                    dropped = self._entries[: len(self._entries) - self._max_entries]
                    del self._entries[: len(self._entries) - self._max_entries]
                    last_dropped = dropped[-1] if dropped else None
                    if last_dropped is not None and last_dropped.event_hash:
                        self._chain_anchor_hash = last_dropped.event_hash
                        self._chain_anchor_seq = (last_dropped.seq + 1) if isinstance(last_dropped.seq, int) else None
            except Exception:
                self._last_hash = prev_last_hash
                self._next_seq = prev_next_seq
                raise

    async def append(self, receipt: Receipt) -> None:
        await self.append_with_signer(receipt)

    def all(self) -> list[Receipt]:
        return [_clone_receipt(r) for r in self._entries]

    def find(self, query: ReceiptQuery | Mapping[str, Any] | None = None, **kwargs: Any) -> list[Receipt]:
        q = ReceiptQuery.from_input(query if query is not None else kwargs)
        filtered = [
            r
            for r in self._entries
            if (q.request_id is None or r.decision.request_id == q.request_id)
            and (q.actor_id is None or r.actor.id == q.actor_id)
            and (q.capability is None or r.capability == q.capability)
            and (q.status is None or r.status == q.status)
        ]
        if q.offset is not None or q.limit is not None:
            start = max(0, q.offset or 0)
            end = start + max(0, q.limit) if q.limit is not None else None
            return [_clone_receipt(r) for r in filtered[start:end]]
        return [_clone_receipt(r) for r in filtered]

    def verify_chain(
        self,
        *,
        verify_signature: Callable[[Receipt], bool] | None = None,
        allow_legacy_scrubbed: bool = False,
    ) -> ReceiptChainVerification:
        return verify_receipt_chain(
            self._entries,
            expected_first_prev_hash=self._chain_anchor_hash,
            expected_first_seq=self._chain_anchor_seq,
            verify_signature=verify_signature,
            allow_legacy_scrubbed=allow_legacy_scrubbed,
        )

    def scrub_for_resource(self, resource_id: str) -> list[Receipt]:
        for i, receipt in enumerate(self._entries):
            if receipt_references_resource(receipt, resource_id):
                self._entries[i] = strip_receipt_content(receipt)
        return self.all()

    def mark_reversed(self, receipt_id: str, reversed_at: str) -> None:
        for receipt in self._entries:
            if receipt.id == receipt_id:
                receipt.reversed_at = reversed_at


def _is_seq_conflict_or_busy(err: BaseException) -> bool:
    code = getattr(err, "code", None) or getattr(err, "pgcode", None) or getattr(err, "sqlstate", None)
    constraint = getattr(err, "constraint_name", None) or getattr(err, "constraint", None)
    msg = str(err)
    if code is not None and str(code) == "40001":
        return True
    if code is not None and str(code) == "23505":
        if isinstance(constraint, str) and constraint:
            return constraint == "gb_receipts_seq_unique"
        return bool(re.search(r"gb_receipts_seq_unique|\bseq\b", msg, re.IGNORECASE)) and not bool(
            re.search(r"gb_receipts_pkey|gb_receipts\.id", msg, re.IGNORECASE)
        )
    if re.search(r"gb_receipts_pkey|UNIQUE constraint failed:\s*gb_receipts\.id\b", msg, re.IGNORECASE):
        return False
    return bool(_SEQ_CONFLICT_OR_BUSY_RE.search(msg))


class PersistentReceiptSink:
    def __init__(
        self,
        persistence: GrantboundPersistence,
        *,
        max_mirror_entries: int = DEFAULT_MAX_MEMORY_RECEIPTS,
        hash_chain: bool = True,
    ) -> None:
        self._persistence = persistence
        self._mirror: list[Receipt] = []
        self._seen: set[str] = set()
        self._max_mirror_entries = max_mirror_entries
        self._hash_chain = hash_chain
        self._chain_anchor_hash = GENESIS_RECEIPT_HASH
        self._chain_anchor_seq: int | None = 1
        self._last_hash = GENESIS_RECEIPT_HASH
        self._next_seq = 0
        self._append_lock = _PerLoopLock()
        self._background_tasks: set[asyncio.Task[Any]] = set()

    async def hydrate(self) -> None:
        async with self._append_lock.get():
            fetch_limit = self._max_mirror_entries + 1 if self._max_mirror_entries > 0 else None
            existing = await self._persistence.receipts(ReceiptQuery(limit=fetch_limit) if fetch_limit is not None else ReceiptQuery())
            chronological = list(reversed(existing))
            chronological.sort(key=lambda r: (0 if r.seq is not None else 1, r.seq if r.seq is not None else 0, r.created_at))
            self._mirror.clear()
            self._seen.clear()
            self._chain_anchor_hash = GENESIS_RECEIPT_HASH
            self._chain_anchor_seq = 1
            self._last_hash = GENESIS_RECEIPT_HASH
            self._next_seq = 0
            for r in chronological:
                if r.id in self._seen:
                    continue
                self._seen.add(r.id)
                self._mirror.append(_clone_receipt(r))
                if r.event_hash:
                    self._last_hash = r.event_hash
                if r.seq is not None and r.seq > self._next_seq:
                    self._next_seq = r.seq
            # Only shift chain_anchor_hash when mirror eviction actually occurred; never hide head truncation!
            if self._max_mirror_entries > 0 and len(self._mirror) > self._max_mirror_entries:
                dropped = self._mirror[: len(self._mirror) - self._max_mirror_entries]
                del self._mirror[: len(self._mirror) - self._max_mirror_entries]
                for r in dropped:
                    self._seen.discard(r.id)
                last_dropped = dropped[-1] if dropped else None
                if last_dropped is not None and last_dropped.event_hash:
                    self._chain_anchor_hash = last_dropped.event_hash
                    self._chain_anchor_seq = (last_dropped.seq + 1) if isinstance(last_dropped.seq, int) else None

    async def _refresh_chain_head(self) -> None:
        if hasattr(self._persistence, "latest_receipt_head") and callable(self._persistence.latest_receipt_head):
            head = await self._persistence.latest_receipt_head()
            if head is not None and int(head["seq"]) >= self._next_seq:
                self._next_seq = int(head["seq"])
                self._last_hash = str(head["eventHash"])
                return
        recent = await self._persistence.receipts(ReceiptQuery(limit=25))
        max_seq = self._next_seq
        head_hash = self._last_hash
        for r in recent:
            if r.seq is not None and r.seq > max_seq:
                max_seq = r.seq
                if r.event_hash:
                    head_hash = r.event_hash
        self._next_seq = max_seq
        self._last_hash = head_hash

    async def append_with_signer(
        self,
        receipt: Receipt,
        signer: Callable[[Receipt], Union[str, Awaitable[str]]] | None = None,
    ) -> None:
        async with self._append_lock.get():
            prev_last_hash = self._last_hash
            prev_next_seq = self._next_seq
            should_assign_chain = self._hash_chain and not receipt.event_hash
            max_attempts = 32 if should_assign_chain else 1
            try:
                for attempt in range(1, max_attempts + 1):
                    if should_assign_chain:
                        seq = self._next_seq + 1
                        prev_hash = self._last_hash
                        receipt.seq = seq
                        receipt.prev_hash = prev_hash
                        receipt.content_hash = compute_receipt_content_hash(receipt)
                        receipt.event_hash = compute_receipt_hash(receipt, prev_hash)
                    if signer is not None:
                        receipt.signature = await maybe_await(signer(receipt))
                    try:
                        await self._persistence.append_receipt(receipt)
                        break
                    except Exception as exc:
                        if should_assign_chain and attempt < max_attempts and _is_seq_conflict_or_busy(exc):
                            await asyncio.sleep(0.005 + random.random() * 0.020)
                            await self._refresh_chain_head()
                            continue
                        raise
                if should_assign_chain:
                    assert receipt.seq is not None and receipt.event_hash is not None
                    self._next_seq = receipt.seq
                    self._last_hash = receipt.event_hash
                elif receipt.event_hash:
                    self._last_hash = receipt.event_hash
                    if receipt.seq is not None and receipt.seq > self._next_seq:
                        self._next_seq = receipt.seq
                if receipt.id not in self._seen:
                    self._seen.add(receipt.id)
                    self._mirror.append(_clone_receipt(receipt))
                    if self._max_mirror_entries > 0 and len(self._mirror) > self._max_mirror_entries:
                        dropped = self._mirror[: len(self._mirror) - self._max_mirror_entries]
                        del self._mirror[: len(self._mirror) - self._max_mirror_entries]
                        for r in dropped:
                            self._seen.discard(r.id)
                        last_dropped = dropped[-1] if dropped else None
                        if last_dropped is not None and last_dropped.event_hash:
                            self._chain_anchor_hash = last_dropped.event_hash
                            self._chain_anchor_seq = (last_dropped.seq + 1) if isinstance(last_dropped.seq, int) else None
            except Exception:
                self._last_hash = prev_last_hash
                self._next_seq = prev_next_seq
                raise

    async def append(self, receipt: Receipt) -> None:
        await self.append_with_signer(receipt)

    def all(self) -> list[Receipt]:
        return [_clone_receipt(r) for r in self._mirror]

    def find(self, query: ReceiptQuery | Mapping[str, Any] | None = None, **kwargs: Any) -> list[Receipt]:
        q = ReceiptQuery.from_input(query if query is not None else kwargs)
        filtered = [
            r
            for r in self._mirror
            if (q.request_id is None or r.decision.request_id == q.request_id)
            and (q.actor_id is None or r.actor.id == q.actor_id)
            and (q.capability is None or r.capability == q.capability)
            and (q.status is None or r.status == q.status)
        ]
        if q.offset is not None or q.limit is not None:
            start = max(0, q.offset or 0)
            end = start + max(0, q.limit) if q.limit is not None else None
            return [_clone_receipt(r) for r in filtered[start:end]]
        return [_clone_receipt(r) for r in filtered]

    def verify_chain(
        self,
        *,
        verify_signature: Callable[[Receipt], bool] | None = None,
        allow_legacy_scrubbed: bool = False,
    ) -> ReceiptChainVerification:
        return verify_receipt_chain(
            self._mirror,
            expected_first_prev_hash=self._chain_anchor_hash,
            expected_first_seq=self._chain_anchor_seq,
            verify_signature=verify_signature,
            allow_legacy_scrubbed=allow_legacy_scrubbed,
        )

    def scrub_for_resource(
        self,
        resource_id: str,
        track: Callable[[Callable[[], Awaitable[Any]], str], None] | None = None,
    ) -> list[Receipt]:
        for i, receipt in enumerate(self._mirror):
            if receipt_references_resource(receipt, resource_id):
                self._mirror[i] = strip_receipt_content(receipt)
        if track is not None:
            track(lambda rid=resource_id: self._persistence.scrub_receipts_for_resource(rid), "scrub_receipts_for_resource")
        else:
            try:
                loop = asyncio.get_running_loop()

                async def _scrub() -> None:
                    try:
                        await self._persistence.scrub_receipts_for_resource(resource_id)
                    except Exception as exc:
                        logger.error("Grantbound persistence scrub_receipts_for_resource failed: %s", exc)

                task = loop.create_task(_scrub())
                self._background_tasks.add(task)
                task.add_done_callback(self._background_tasks.discard)
            except RuntimeError:
                pass
        return self.all()

    def mark_reversed(self, receipt_id: str, reversed_at: str) -> None:
        for receipt in self._mirror:
            if receipt.id == receipt_id:
                receipt.reversed_at = reversed_at


# ---------------------------------------------------------------------------
# Matching, Redaction, Glob NFA Inclusion, Safe Regex, Conditions, Schema
# ---------------------------------------------------------------------------


def _matches_scope(required: Scope | None, actual: Scope | None) -> bool:
    if not required:
        return True
    if not actual:
        return False
    for key, value in required.items():
        if key not in actual:
            return False
        if not _strict_eq(actual[key], value):
            return False
    return True


def _matches_principal(selector: PrincipalSelector, subj: Subject) -> bool:
    if "any" in selector:
        return selector["any"] is True
    if "id" in selector:
        return selector["id"] == subj.id
    if "ids" in selector:
        ids = selector.get("ids")
        return isinstance(ids, list) and subj.id in ids
    if "type" in selector:
        return selector["type"] == subj.type
    if "roles" in selector:
        target_roles = selector.get("roles")
        if not isinstance(target_roles, list) or len(target_roles) == 0:
            return False
        subj_role = subj.attributes.get("role") if isinstance(subj.attributes.get("role"), str) else None
        subj_roles = subj.attributes.get("roles") if isinstance(subj.attributes.get("roles"), list) else []
        return any(isinstance(r, str) and len(r) > 0 and (subj_role == r or r in subj_roles) for r in target_roles)
    role = selector.get("role")
    if not isinstance(role, str) or len(role) == 0:
        return False
    if subj.attributes.get("role") == role:
        return True
    roles = subj.attributes.get("roles")
    return isinstance(roles, list) and role in roles


def _is_plain_data_dict(value: Any) -> bool:
    return isinstance(value, Mapping)


def redact_value(value: Any, paths: Sequence[str], _seen: set[int] | None = None) -> Any:
    if value is None or not paths:
        return value
    seen = _seen if _seen is not None else set()
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in seen:
            return value
        seen.add(obj_id)
        try:
            items = [redact_value(item, paths, seen) for item in value]
            return tuple(items) if isinstance(value, tuple) else items
        finally:
            seen.discard(obj_id)
    if not _is_plain_data_dict(value):
        return value
    obj_id = id(value)
    if obj_id in seen:
        return value
    seen.add(obj_id)
    try:
        output = dict(value)
        for path in paths:
            parts = path.split(".")
            head, tail = parts[0], parts[1:]
            if not head or head in FORBIDDEN_PATH_KEYS:
                continue
            if head not in output:
                continue
            if not tail:
                del output[head]
            else:
                output[head] = _redact_path(output[head], tail, seen)
        return output
    finally:
        seen.discard(obj_id)


def _redact_path(value: Any, path: list[str], seen: set[int]) -> Any:
    if value is None:
        return value
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in seen:
            return value
        seen.add(obj_id)
        try:
            items = [_redact_path(item, path, seen) for item in value]
            return tuple(items) if isinstance(value, tuple) else items
        finally:
            seen.discard(obj_id)
    if not _is_plain_data_dict(value):
        return value
    obj_id = id(value)
    if obj_id in seen:
        return value
    seen.add(obj_id)
    try:
        output = dict(value)
        head, tail = path[0], path[1:]
        if head and head not in FORBIDDEN_PATH_KEYS and head in output:
            if not tail:
                del output[head]
            else:
                output[head] = _redact_path(output[head], tail, seen)
        return output
    finally:
        seen.discard(obj_id)


_GlobToken = tuple[str, str]  # ("dstar", "") | ("star", "") | ("lit", ch)
_glob_token_cache: dict[str, list[_GlobToken]] = {}


def _tokenize_glob(pattern: str) -> list[_GlobToken]:
    cached = _glob_token_cache.get(pattern)
    if cached is not None:
        return cached
    tokens: list[_GlobToken] = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i] == "*":
            stars = 1
            while i + 1 < n and pattern[i + 1] == "*":
                stars += 1
                i += 1
            nxt: _GlobToken = ("dstar", "") if stars >= 2 else ("star", "")
            prev = tokens[-1] if tokens else None
            if prev is not None and prev[0] == "dstar":
                i += 1
                continue
            if prev is not None and prev[0] == "star" and nxt[0] == "dstar":
                tokens[-1] = nxt
                i += 1
                continue
            if prev is not None and prev[0] == "star" and nxt[0] == "star":
                i += 1
                continue
            tokens.append(nxt)
        else:
            tokens.append(("lit", pattern[i]))
        i += 1
    if len(_glob_token_cache) >= 512:
        _glob_token_cache.clear()
    _glob_token_cache[pattern] = tokens
    return tokens


def matches_resource_pattern(pattern: str, resource_id: str) -> bool:
    if pattern == resource_id or pattern == "**":
        return True
    if "*" not in pattern:
        return False
    if pattern == "*":
        return "/" not in resource_id
    tokens = _tokenize_glob(pattern)
    r_len = len(resource_id)
    prev = bytearray(r_len + 1)
    curr = bytearray(r_len + 1)
    prev[0] = 1

    for kind, ch in tokens:
        for idx in range(r_len + 1):
            curr[idx] = 0
        if kind == "dstar":
            seen = 0
            for j in range(r_len + 1):
                if prev[j]:
                    seen = 1
                curr[j] = seen
        elif kind == "star":
            seen = 0
            for j in range(r_len + 1):
                if prev[j]:
                    seen = 1
                curr[j] = seen
                if j < r_len and resource_id[j] == "/":
                    seen = 0
        else:
            for j in range(r_len):
                if prev[j] and resource_id[j] == ch:
                    curr[j + 1] = 1
        prev, curr = curr, prev
    return prev[r_len] == 1


def is_pattern_subset_of(parent_pattern: str, child_pattern: str) -> bool:
    """Exact NFA bitmask inclusion over glob tokens to prevent wildcard escalation (including * -> **)."""
    if parent_pattern == child_pattern or parent_pattern == "**":
        return True
    if child_pattern == "**":
        return False
    if "*" not in parent_pattern:
        return child_pattern == parent_pattern
    if "*" not in child_pattern:
        return matches_resource_pattern(parent_pattern, child_pattern)

    p_tokens = _tokenize_glob(parent_pattern)
    c_tokens = _tokenize_glob(child_pattern)
    p_len = len(p_tokens)
    accept_bit = 1 << p_len

    parent_chars = {ch for kind, ch in p_tokens if kind == "lit"}
    code = 0
    while chr(code) in parent_chars or chr(code) == "/":
        code += 1
    other_char = chr(code)
    non_slash_alphabet = [other_char] + [ch for ch in parent_chars if ch != "/"]
    full_alphabet = non_slash_alphabet + ["/"]

    def eps_closure(mask: int) -> int:
        cur = mask
        for i in range(p_len):
            bit = 1 << i
            if cur & bit:
                if p_tokens[i][0] in ("star", "dstar"):
                    cur |= 1 << (i + 1)
        return cur

    def step_parent(mask: int, ch: str) -> int:
        nxt = 0
        for i in range(p_len):
            bit = 1 << i
            if not (mask & bit):
                continue
            kind, lit = p_tokens[i]
            if kind == "dstar":
                nxt |= bit
            elif kind == "star":
                if ch != "/":
                    nxt |= bit
            elif lit == ch:
                nxt |= 1 << (i + 1)
        return eps_closure(nxt)

    start_mask = eps_closure(1)
    visited: set[tuple[int, int]] = {(0, start_mask)}
    queue: list[tuple[int, int]] = [(0, start_mask)]
    head = 0

    while head < len(queue):
        if len(visited) > MAX_SUBSET_STATES:
            return False
        c_idx, mask = queue[head]
        head += 1
        if c_idx == len(c_tokens):
            if (mask & accept_bit) == 0:
                return False
            continue
        c_kind, c_lit = c_tokens[c_idx]

        def enqueue(next_idx: int, next_mask: int) -> None:
            state = (next_idx, next_mask)
            if state not in visited:
                visited.add(state)
                queue.append(state)

        if c_kind == "lit":
            enqueue(c_idx + 1, step_parent(mask, c_lit))
        elif c_kind == "star":
            enqueue(c_idx + 1, mask)
            for ch in non_slash_alphabet:
                enqueue(c_idx, step_parent(mask, ch))
        else:
            enqueue(c_idx + 1, mask)
            for ch in full_alphabet:
                enqueue(c_idx, step_parent(mask, ch))
    return True


_BACKREF_OR_LOOKBEHIND = re.compile(r"\\[1-9]|\\k<|\(\?<[=!]|\(\?P=")
_BRACE_QUANTIFIER_BODY = re.compile(r"^\d+(?:,\d*)?\Z")
_safe_regex_cache: dict[str, re.Pattern[str] | None] = {}
MAX_BOUNDED_QUANTIFIER = 1000
MAX_SEQUENTIAL_UNBOUNDED_QUANTIFIERS = 3
MAX_TOTAL_UNBOUNDED_QUANTIFIERS = 6
MAX_SEQUENTIAL_OPTIONAL_QUANTIFIERS = 4
MAX_TOTAL_OPTIONAL_QUANTIFIERS = 10

_ALL_ASCII_MASK = (1 << 128) - 1
_EMPTY_DOMAIN: tuple[int, bool] = (0, False)
_DOT_DOMAIN: tuple[int, bool] = (_ALL_ASCII_MASK & ~(1 << 10) & ~(1 << 13), True)


def _ascii_range_mask(start_code: int, end_code: int) -> int:
    mask = 0
    lo = max(0, start_code)
    hi = min(127, end_code)
    for c in range(lo, hi + 1):
        mask |= 1 << c
    return mask


_DIGIT_MASK = _ascii_range_mask(48, 57)
_WORD_MASK = _ascii_range_mask(48, 57) | _ascii_range_mask(65, 90) | _ascii_range_mask(97, 122) | (1 << 95)
_SPACE_MASK = (1 << 32) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13)


def _domain_from_char(ch: str) -> tuple[int, bool]:
    code = ord(ch)
    if code < 128:
        return (1 << code, False)
    return (0, True)


def _domain_from_escape(esc: str) -> tuple[int, bool] | None:
    if esc == "d":
        return (_DIGIT_MASK, False)
    if esc == "D":
        return (_ALL_ASCII_MASK & ~_DIGIT_MASK, True)
    if esc == "w":
        return (_WORD_MASK, False)
    if esc == "W":
        return (_ALL_ASCII_MASK & ~_WORD_MASK, True)
    if esc == "s":
        return (_SPACE_MASK, True)
    if esc == "S":
        return (_ALL_ASCII_MASK & ~_SPACE_MASK, True)
    if esc == "n":
        return (1 << 10, False)
    if esc == "r":
        return (1 << 13, False)
    if esc == "t":
        return (1 << 9, False)
    if esc == "f":
        return (1 << 12, False)
    if esc == "v":
        return (1 << 11, False)
    if esc in ("b", "B", "A", "Z", "z"):
        return None
    if esc:
        return _domain_from_char(esc)
    return (_ALL_ASCII_MASK, True)


def _union_domains(a: tuple[int, bool], b: tuple[int, bool]) -> tuple[int, bool]:
    return (a[0] | b[0], a[1] or b[1])


def _domains_overlap(a: tuple[int, bool], b: tuple[int, bool]) -> bool:
    return (a[0] & b[0]) != 0 or (a[1] and b[1])


def _parse_regex_char_class(pattern: str, start_idx: int) -> tuple[tuple[int, bool], int] | None:
    n = len(pattern)
    i = start_idx + 1
    if i >= n:
        return None
    negated = False
    if pattern[i] == "^":
        negated = True
        i += 1
    ascii_mask = 0
    non_ascii = False
    prev_char_code: int | None = None
    first = True

    while i < n:
        ch = pattern[i]
        if ch == "]" and not first:
            domain = (_ALL_ASCII_MASK & ~ascii_mask, True) if negated else (ascii_mask, non_ascii)
            return domain, i
        first = False
        if ch == "\\":
            esc = pattern[i + 1] if i + 1 < n else ""
            i += 2
            d = _domain_from_escape(esc)
            if d is not None:
                ascii_mask |= d[0]
                non_ascii = non_ascii or d[1]
            prev_char_code = None
            continue
        if ch == "-" and prev_char_code is not None and i + 1 < n and pattern[i + 1] != "]":
            if pattern[i + 1] == "\\" and i + 2 < n:
                end_code = ord(pattern[i + 2])
                i += 3
            else:
                end_code = ord(pattern[i + 1])
                i += 2
            if prev_char_code < 128 and end_code < 128 and prev_char_code <= end_code:
                ascii_mask |= _ascii_range_mask(prev_char_code, end_code)
            else:
                non_ascii = True
            prev_char_code = None
            continue
        code = ord(ch)
        if code < 128:
            ascii_mask |= 1 << code
        else:
            non_ascii = True
        prev_char_code = code
        i += 1
    return None


def is_safe_regex_pattern(pattern: str) -> bool:
    """Stack-based static ReDoS validator rejecting backreferences, lookbehinds, inline flags,
    nested/quantified lookaheads, quantified groups containing inner quantifiers (including `?`) or
    alternations, excessive unbounded/variable/optional quantifiers, huge bounded quantifiers,
    and overlapping adjacent/nullable-separated quantified classes."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_SAFE_REGEX_LENGTH:
        return False
    if _BACKREF_OR_LOOKBEHIND.search(pattern):
        return False

    group_stack: list[dict[str, Any]] = []
    consecutive_quantifier = False
    total_unbounded_quantifiers = 0
    sequential_unbounded_count = 0
    total_optional_quantifiers = 0
    sequential_optional_count = 0
    reachable_quantified: tuple[int, bool] = _EMPTY_DOMAIN
    last_atom_domain: tuple[int, bool] | None = None
    last_popped_entry_reachable: tuple[int, bool] | None = None
    last_popped_entry_seq_count = 0
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            next_ch = pattern[i + 1] if i + 1 < n else ""
            i += 1
            atom_domain = _domain_from_escape(next_ch)
            last_popped_entry_reachable = None
            consecutive_quantifier = False
            if atom_domain is None:
                last_atom_domain = None
                i += 1
                continue
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt not in ("+", "*", "?", "{"):
                reachable_quantified = _EMPTY_DOMAIN
                sequential_unbounded_count = 0
                sequential_optional_count = 0
            if group_stack:
                group_stack[-1]["body_domain"] = _union_domains(group_stack[-1]["body_domain"], atom_domain)
            last_atom_domain = atom_domain
            i += 1
            continue

        if ch == "[":
            parsed = _parse_regex_char_class(pattern, i)
            if parsed is None:
                return False
            domain, end_idx = parsed
            i = end_idx
            last_popped_entry_reachable = None
            consecutive_quantifier = False
            nxt = pattern[i + 1] if i + 1 < n else ""
            if nxt not in ("+", "*", "?", "{"):
                reachable_quantified = _EMPTY_DOMAIN
                sequential_unbounded_count = 0
                sequential_optional_count = 0
            if group_stack:
                group_stack[-1]["body_domain"] = _union_domains(group_stack[-1]["body_domain"], domain)
            last_atom_domain = domain
            i += 1
            continue

        if ch == "(":
            is_lookahead = False
            if i + 1 < n and pattern[i + 1] == "?":
                p2 = pattern[i + 2] if i + 2 < n else ""
                if p2 in ("=", "!"):
                    is_lookahead = True
                    i += 2
                elif p2 == ":":
                    i += 2
                elif p2 == "<":
                    close_angle = pattern.find(">", i + 3)
                    if close_angle == -1:
                        return False
                    i = close_angle
                elif p2 == "P" and i + 3 < n and pattern[i + 3] == "<":
                    close_angle = pattern.find(">", i + 4)
                    if close_angle == -1:
                        return False
                    i = close_angle
                else:
                    return False
            if is_lookahead and any(g["is_lookahead"] for g in group_stack):
                return False
            group_stack.append(
                {
                    "has_quantifier": False,
                    "has_alternation": False,
                    "is_lookahead": is_lookahead,
                    "entry_reachable": reachable_quantified,
                    "exit_reachable": _EMPTY_DOMAIN,
                    "entry_seq_count": sequential_unbounded_count,
                    "max_exit_seq_count": 0,
                    "body_domain": _EMPTY_DOMAIN,
                }
            )
            consecutive_quantifier = False
            last_atom_domain = None
            last_popped_entry_reachable = None
            i += 1
            continue

        if ch == "|":
            if group_stack:
                top = group_stack[-1]
                top["has_alternation"] = True
                top["exit_reachable"] = _union_domains(top["exit_reachable"], reachable_quantified)
                top["max_exit_seq_count"] = max(top["max_exit_seq_count"], sequential_unbounded_count)
                reachable_quantified = top["entry_reachable"]
                sequential_unbounded_count = top["entry_seq_count"]
            else:
                reachable_quantified = _EMPTY_DOMAIN
                sequential_unbounded_count = 0
            sequential_optional_count = 0
            consecutive_quantifier = False
            last_atom_domain = None
            last_popped_entry_reachable = None
            i += 1
            continue

        if ch == ")":
            if not group_stack:
                return False
            popped = group_stack.pop()
            nxt = pattern[i + 1] if i + 1 < n else ""
            quantified = nxt in ("+", "*", "{")
            if quantified and (popped["is_lookahead"] or popped["has_quantifier"] or popped["has_alternation"]):
                return False
            if popped["is_lookahead"]:
                reachable_quantified = popped["entry_reachable"]
                sequential_unbounded_count = popped["entry_seq_count"]
            else:
                reachable_quantified = _union_domains(popped["exit_reachable"], reachable_quantified)
                sequential_unbounded_count = max(popped["max_exit_seq_count"], sequential_unbounded_count)
            if group_stack:
                parent = group_stack[-1]
                if popped["has_quantifier"] or quantified:
                    parent["has_quantifier"] = True
                if popped["has_alternation"]:
                    parent["has_alternation"] = True
                if popped["is_lookahead"]:
                    parent["has_quantifier"] = True
                parent["body_domain"] = _union_domains(parent["body_domain"], popped["body_domain"])
            bd = popped["body_domain"]
            last_atom_domain = bd if (bd[0] != 0 or bd[1]) else _DOT_DOMAIN
            last_popped_entry_reachable = popped["entry_reachable"]
            last_popped_entry_seq_count = popped["entry_seq_count"]
            consecutive_quantifier = False
            i += 1
            continue

        if ch in ("+", "*", "{"):
            if consecutive_quantifier:
                return False
            is_unbounded = ch in ("+", "*")
            is_variable_bounded = False
            is_nullable = ch == "*"
            is_exact_non_empty = False
            if ch == "{":
                close_idx = pattern.find("}", i + 1)
                if close_idx == -1:
                    return False
                body = pattern[i + 1 : close_idx]
                if not _BRACE_QUANTIFIER_BODY.fullmatch(body):
                    return False
                parts = body.split(",", 1)
                min_val = int(parts[0])
                if min_val > MAX_BOUNDED_QUANTIFIER:
                    return False
                if len(parts) == 2:
                    if parts[1] == "":
                        is_unbounded = True
                    else:
                        max_val = int(parts[1])
                        if max_val > MAX_BOUNDED_QUANTIFIER or max_val < min_val:
                            return False
                        if max_val > min_val:
                            is_variable_bounded = True
                        elif min_val >= 1:
                            is_exact_non_empty = True
                else:
                    if min_val >= 1:
                        is_exact_non_empty = True
                if min_val == 0:
                    is_nullable = True
                i = close_idx
            atom = last_atom_domain if last_atom_domain is not None else _DOT_DOMAIN
            if is_unbounded or is_variable_bounded:
                total_unbounded_quantifiers += 1
                if total_unbounded_quantifiers > MAX_TOTAL_UNBOUNDED_QUANTIFIERS:
                    return False
                sequential_unbounded_count += 1
                if sequential_unbounded_count > MAX_SEQUENTIAL_UNBOUNDED_QUANTIFIERS:
                    return False
                if _domains_overlap(reachable_quantified, atom):
                    return False
                if is_nullable:
                    reachable_quantified = _union_domains(reachable_quantified, atom)
                    if last_popped_entry_reachable is not None:
                        reachable_quantified = _union_domains(reachable_quantified, last_popped_entry_reachable)
                        sequential_unbounded_count = max(sequential_unbounded_count, last_popped_entry_seq_count + 1)
                else:
                    reachable_quantified = atom
            elif is_exact_non_empty:
                reachable_quantified = _EMPTY_DOMAIN
                sequential_unbounded_count = 0
                sequential_optional_count = 0
            elif is_nullable and last_popped_entry_reachable is not None:
                reachable_quantified = _union_domains(reachable_quantified, last_popped_entry_reachable)
                sequential_unbounded_count = max(sequential_unbounded_count, last_popped_entry_seq_count)
            if group_stack:
                group_stack[-1]["has_quantifier"] = True
            consecutive_quantifier = True
            last_popped_entry_reachable = None
            i += 1
            continue

        if ch == "?":
            if consecutive_quantifier:
                # Lazy modifier on preceding quantifier (+?, *?, {m,n}?, ??)
                consecutive_quantifier = False
            else:
                total_optional_quantifiers += 1
                if total_optional_quantifiers > MAX_TOTAL_OPTIONAL_QUANTIFIERS:
                    return False
                sequential_optional_count += 1
                if sequential_optional_count > MAX_SEQUENTIAL_OPTIONAL_QUANTIFIERS:
                    return False
                if group_stack:
                    group_stack[-1]["has_quantifier"] = True
                if last_popped_entry_reachable is not None:
                    reachable_quantified = _union_domains(reachable_quantified, last_popped_entry_reachable)
                    sequential_unbounded_count = max(sequential_unbounded_count, last_popped_entry_seq_count)
                consecutive_quantifier = True
            last_popped_entry_reachable = None
            i += 1
            continue

        if ch in ("^", "$"):
            consecutive_quantifier = False
            last_atom_domain = None
            last_popped_entry_reachable = None
            i += 1
            continue

        atom_domain = _DOT_DOMAIN if ch == "." else _domain_from_char(ch)
        nxt = pattern[i + 1] if i + 1 < n else ""
        if nxt not in ("+", "*", "?", "{"):
            reachable_quantified = _EMPTY_DOMAIN
            sequential_unbounded_count = 0
            sequential_optional_count = 0
        if group_stack:
            group_stack[-1]["body_domain"] = _union_domains(group_stack[-1]["body_domain"], atom_domain)
        last_atom_domain = atom_domain
        last_popped_entry_reachable = None
        consecutive_quantifier = False
        i += 1

    if group_stack:
        return False

    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


def compile_safe_regex(pattern: str) -> re.Pattern[str] | None:
    if pattern in _safe_regex_cache:
        return _safe_regex_cache[pattern]
    compiled: re.Pattern[str] | None = None
    if is_safe_regex_pattern(pattern):
        try:
            compiled = re.compile(pattern)
        except re.error:
            compiled = None
    if len(_safe_regex_cache) >= 256:
        _safe_regex_cache.clear()
    _safe_regex_cache[pattern] = compiled
    return compiled


def _get_by_path(root: Any, path: str) -> Any:
    parts = path.split(".")
    current: Any = root
    for part in parts:
        if not part or part in FORBIDDEN_PATH_KEYS:
            return UNDEFINED
        if current is None or current is UNDEFINED:
            return UNDEFINED
        if isinstance(current, Mapping):
            if part not in current:
                return UNDEFINED
            current = current[part]
        elif hasattr(current, "to_dict") and callable(current.to_dict):
            d = current.to_dict()
            if part not in d:
                return UNDEFINED
            current = d[part]
        else:
            return UNDEFINED
    return current


def _strict_eq(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return type(a) is type(b) and len(a) == len(b) and all(_strict_eq(x, y) for x, y in zip(a, b))
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        return len(a) == len(b) and all(k in b and _strict_eq(a[k], b[k]) for k in a)
    return a == b


def _canonical_equals(left: Any, right: Any) -> bool:
    try:
        return canonical_json(left) == canonical_json(right)
    except Exception:
        return _strict_eq(left, right)


def evaluate_declarative_condition(condition: DeclarativeCondition, request: AuthorizationRequest) -> bool:
    root: dict[str, Any] = {
        "input": request.proposed_input,
        "proposedInput": request.proposed_input,
        "context": request.context,
        "scope": request.scope,
        "subject": request.subject.to_dict(),
        "resource": request.resource.to_dict(),
        "purpose": request.purpose,
        "operation": request.operation,
    }
    actual = _get_by_path(root, str(condition.get("field", "")))
    op = condition.get("op")
    expected = condition.get("value", UNDEFINED)

    if op == "eq":
        return actual is not UNDEFINED and _strict_eq(actual, expected)
    if op == "neq":
        return actual is not UNDEFINED and not _strict_eq(actual, expected)
    if op == "prefix":
        return isinstance(actual, str) and isinstance(expected, str) and actual.startswith(expected)
    if op == "in":
        return actual is not UNDEFINED and isinstance(expected, list) and any(_strict_eq(actual, item) for item in expected)
    if op == "not_in":
        return actual is not UNDEFINED and isinstance(expected, list) and not any(_strict_eq(actual, item) for item in expected)
    if op == "regex":
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        if len(actual) > MAX_REGEX_INPUT_LENGTH:
            return False
        compiled = compile_safe_regex(expected)
        return bool(compiled.search(actual)) if compiled is not None else False
    if op == "lte":
        return _is_finite_number(actual) and _is_finite_number(expected) and actual <= expected
    if op == "gte":
        return _is_finite_number(actual) and _is_finite_number(expected) and actual >= expected
    if op == "lt":
        return _is_finite_number(actual) and _is_finite_number(expected) and actual < expected
    if op == "gt":
        return _is_finite_number(actual) and _is_finite_number(expected) and actual > expected
    if op == "contains":
        if isinstance(actual, list):
            return any(_strict_eq(item, expected) for item in actual)
        if isinstance(actual, str) and isinstance(expected, str):
            return expected in actual
        return False
    if op == "absent":
        if expected is not UNDEFINED:
            if actual is UNDEFINED or actual is None:
                return True
            return isinstance(actual, list) and not any(_strict_eq(item, expected) for item in actual)
        return actual is UNDEFINED or actual is None
    if op == "present":
        if expected is not UNDEFINED:
            return isinstance(actual, list) and any(_strict_eq(item, expected) for item in actual)
        return actual is not UNDEFINED and actual is not None
    return False


def _evaluate_condition(condition: Condition, request: AuthorizationRequest) -> bool:
    if callable(condition):
        return bool(condition(request))
    return evaluate_declarative_condition(condition, request)


_FORMAT_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+\Z")
_FORMAT_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z", re.IGNORECASE)
_FORMAT_URI_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*\Z")
_FORMAT_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\Z")
_DISALLOWED_URI_SCHEMES = frozenset({"javascript", "data", "vbscript", "file"})


def _validate_format(fmt: str, value: str) -> bool:
    if fmt == "email":
        return len(value) <= 320 and bool(_FORMAT_EMAIL_RE.fullmatch(value))
    if fmt == "uuid":
        return bool(_FORMAT_UUID_RE.fullmatch(value))
    if fmt == "uri":
        if not value or len(value) > 2048 or _has_control_chars(value) or any(ch.isspace() for ch in value):
            return False
        try:
            parsed = urlsplit(value)
            if not parsed.scheme or not _FORMAT_URI_SCHEME_RE.fullmatch(parsed.scheme):
                return False
            if parsed.scheme.lower() in _DISALLOWED_URI_SCHEMES:
                return False
            if parsed.scheme.lower() in ("http", "https", "ws", "wss", "ftp") and not parsed.netloc:
                return False
            return bool(parsed.netloc or parsed.path)
        except Exception:
            return False
    if fmt == "date-time":
        return bool(_FORMAT_DATETIME_RE.fullmatch(value)) and math.isfinite(parse_timestamp_ms(value))
    return True


def validate_schema(value: Any, schema: JsonSchema, path: str = "$", depth: int = 0) -> list[str]:
    if depth > MAX_SCHEMA_DEPTH:
        return [f"{path}: max schema depth exceeded"]
    errors: list[str] = []
    if isinstance(schema.get("allOf"), list):
        for sub in schema["allOf"]:
            errors.extend(validate_schema(value, sub, path, depth + 1))
    if isinstance(schema.get("not"), dict):
        if len(validate_schema(value, schema["not"], path, depth + 1)) == 0:
            errors.append(f"{path}: must not match negated schema")
    if isinstance(schema.get("oneOf"), list):
        matches = sum(1 for sub in schema["oneOf"] if len(validate_schema(value, sub, path, depth + 1)) == 0)
        if matches != 1:
            errors.append(f"{path}: must match exactly one schema in oneOf")
    if isinstance(schema.get("anyOf"), list):
        if not any(len(validate_schema(value, sub, path, depth + 1)) == 0 for sub in schema["anyOf"]):
            errors.append(f"{path}: must match at least one schema in anyOf")
    if "const" in schema:
        if not _canonical_equals(value, schema["const"]):
            errors.append(f"{path}: value does not match const")
    if isinstance(schema.get("enum"), list):
        if not any(_canonical_equals(value, item) for item in schema["enum"]):
            errors.append(f"{path}: value not in enum")

    schema_type = schema.get("type")
    if isinstance(value, list):
        actual = "array"
    elif value is None:
        actual = "null"
    elif isinstance(value, bool):
        actual = "boolean"
    elif isinstance(value, (int, float)):
        actual = "number"
    elif isinstance(value, str):
        actual = "string"
    elif isinstance(value, dict):
        actual = "object"
    else:
        actual = type(value).__name__

    def _check_single_type(t: str) -> bool:
        if t == "number":
            return actual == "number" and _is_finite_number(value)
        if t == "integer":
            return actual == "number" and _is_int_strict(value)
        return t == actual

    if isinstance(schema_type, list):
        allowed_types = [t for t in schema_type if isinstance(t, str)]
        if allowed_types and not any(_check_single_type(t) for t in allowed_types):
            errors.append(f"{path}: expected one of [{', '.join(allowed_types)}], got {actual}")
    elif isinstance(schema_type, str):
        if schema_type == "number":
            if actual != "number" or not _is_finite_number(value):
                errors.append(f"{path}: expected finite number, got {value if actual == 'number' else actual}")
        elif schema_type == "integer":
            if actual != "number" or not _is_int_strict(value):
                errors.append(f"{path}: expected integer, got {actual}")
        elif schema_type != actual:
            errors.append(f"{path}: expected {schema_type}, got {actual}")

    if isinstance(value, str):
        min_len = schema.get("minLength")
        if _is_finite_number(min_len) and len(value) < min_len:
            errors.append(f"{path}: minLength {min_len}")
        max_len = schema.get("maxLength")
        if _is_finite_number(max_len) and len(value) > max_len:
            errors.append(f"{path}: maxLength {max_len}")
        pat = schema.get("pattern")
        if isinstance(pat, str):
            if len(value) > MAX_REGEX_INPUT_LENGTH:
                errors.append(f"{path}: input exceeds max regex length {MAX_REGEX_INPUT_LENGTH}")
            else:
                compiled = compile_safe_regex(pat)
                if compiled is None:
                    errors.append(f"{path}: invalid pattern")
                elif not compiled.search(value):
                    errors.append(f"{path}: pattern mismatch")
        fmt = schema.get("format")
        if isinstance(fmt, str) and fmt in ("email", "uuid", "uri", "date-time"):
            if not _validate_format(fmt, value):
                errors.append(f"{path}: invalid format {fmt}")

    if _is_finite_number(value):
        minimum = schema.get("minimum")
        if _is_finite_number(minimum) and value < minimum:
            errors.append(f"{path}: minimum {minimum}")
        maximum = schema.get("maximum")
        if _is_finite_number(maximum) and value > maximum:
            errors.append(f"{path}: maximum {maximum}")
        exc_min = schema.get("exclusiveMinimum")
        if _is_finite_number(exc_min) and value <= exc_min:
            errors.append(f"{path}: exclusiveMinimum {exc_min}")
        exc_max = schema.get("exclusiveMaximum")
        if _is_finite_number(exc_max) and value >= exc_max:
            errors.append(f"{path}: exclusiveMaximum {exc_max}")
        mult = schema.get("multipleOf")
        if _is_finite_number(mult) and mult > 0:
            try:
                rem = abs(value % mult)
                eps = 1e-9
                if rem > eps and abs(rem - mult) > eps:
                    errors.append(f"{path}: multipleOf {mult}")
            except OverflowError:
                errors.append(f"{path}: multipleOf {mult}")

    if isinstance(value, dict):
        keys = list(value.keys())
        min_props = schema.get("minProperties")
        if _is_finite_number(min_props) and len(keys) < min_props:
            errors.append(f"{path}: minProperties {min_props}")
        max_props = schema.get("maxProperties")
        if _is_finite_number(max_props) and len(keys) > max_props:
            errors.append(f"{path}: maxProperties {max_props}")
        if isinstance(schema.get("required"), list):
            for key in schema["required"]:
                if key not in value:
                    errors.append(f"{path}.{key}: required")
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        for key, child in props.items():
            if key in value:
                errors.extend(validate_schema(value[key], child, f"{path}.{key}", depth + 1))
        add_props = schema.get("additionalProperties")
        if add_props is False:
            for key in keys:
                if key not in props:
                    errors.append(f"{path}.{key}: additional property not allowed")
        elif isinstance(add_props, dict):
            for key in keys:
                if key not in props:
                    errors.extend(validate_schema(value[key], add_props, f"{path}.{key}", depth + 1))

    if isinstance(value, list):
        min_items = schema.get("minItems")
        if _is_finite_number(min_items) and len(value) < min_items:
            errors.append(f"{path}: minItems {min_items}")
        max_items = schema.get("maxItems")
        if _is_finite_number(max_items) and len(value) > max_items:
            errors.append(f"{path}: maxItems {max_items}")
        if schema.get("uniqueItems") is True:
            seen_items: set[str] = set()
            for idx, item in enumerate(value):
                try:
                    sig = canonical_json(item)
                except Exception:
                    errors.append(f"{path}[{idx}]: circular item not allowed")
                    break
                if sig in seen_items:
                    errors.append(f"{path}[{idx}]: duplicate item not allowed")
                    break
                seen_items.add(sig)
        if isinstance(schema.get("items"), dict):
            for idx, item in enumerate(value):
                errors.extend(validate_schema(item, schema["items"], f"{path}[{idx}]", depth + 1))
    return errors


def _obligations_of(policies: Sequence[Policy]) -> list[Obligation]:
    out: list[Obligation] = []
    for p in policies:
        if p.obligations:
            out.extend(p.obligations)
    return out


def _receipt_actor(subj: Subject | None) -> ActorRef:
    if subj is None or not subj.authenticated:
        return ActorRef(id="anonymous", type="anonymous")
    return ActorRef(id=subj.id, type=subj.type)


def _resource_refs_for(operation: Operation, capability_id: str, input_value: Any) -> list[ResourceRef]:
    if operation == "move":
        if isinstance(input_value, Mapping) and isinstance(input_value.get("id"), str) and isinstance(input_value.get("toType"), str):
            return [ResourceRef(id=input_value["id"]), ResourceRef(id=input_value["toType"])]
        return [ResourceRef(id=capability_id)]
    if operation in ("update", "delete"):
        if isinstance(input_value, Mapping) and isinstance(input_value.get("id"), str):
            return [ResourceRef(id=input_value["id"])]
        return [ResourceRef(id=capability_id)]
    return [ResourceRef(id=capability_id)]


def _set_bounded(od: OrderedDict[Any, Any], key: Any, value: Any, max_size: int) -> None:
    if key in od:
        del od[key]
    od[key] = value
    while len(od) > max_size:
        od.popitem(last=False)


def _add_bounded(od: OrderedDict[Any, None], value: Any, max_size: int) -> None:
    if value in od:
        del od[value]
    od[value] = None
    while len(od) > max_size:
        od.popitem(last=False)


# ---------------------------------------------------------------------------
# PolicyStore
# ---------------------------------------------------------------------------


class PolicyStore:
    def __init__(self) -> None:
        self._rules: list[Policy] = []
        self._revision: int = 0
        self._max_custom_priority: int | None = None
        self._change_listeners: list[Callable[[], None]] = []
        self._mutation_listeners: list[Callable[[dict[str, Any]], None]] = []

    def _notify(self) -> None:
        for listener in list(self._change_listeners):
            listener()

    def _notify_mutation(self, event: dict[str, Any]) -> None:
        for listener in list(self._mutation_listeners):
            listener(event)

    def _sort_rules(self) -> None:
        self._rules.sort(key=lambda r: r.priority, reverse=True)

    def _validate_policy_resource(self, policy: Policy) -> None:
        res = policy.resource
        if res is None or not isinstance(res.id, str):
            raise ValueError("GB_INVALID_RESOURCE_ID")
        has_ids = isinstance(res.ids, list) and len(res.ids) > 0
        if not has_ids and len(res.id) == 0:
            raise ValueError("GB_INVALID_RESOURCE_ID")
        if _has_control_chars(res.id):
            raise ValueError("GB_INVALID_RESOURCE_ID")
        if isinstance(res.ids, list):
            for rid in res.ids:
                if not isinstance(rid, str) or len(rid) == 0 or _has_control_chars(rid):
                    raise ValueError("GB_INVALID_RESOURCE_ID")

    def _normalize_policy(self, policy: Policy, *, allow_system: bool = False) -> Policy:
        self._validate_policy_resource(policy)
        is_allowed_system = bool(allow_system)
        if is_allowed_system:
            sanitized = policy
        else:
            sanitized = Policy.from_input(policy)
            sanitized.system = None
        if (
            self._max_custom_priority is not None
            and not is_allowed_system
            and sanitized.priority > self._max_custom_priority
        ):
            raise ValueError(
                f"GB_POLICY_PRIORITY_RESERVED:Priority {sanitized.priority} exceeds maxCustomPolicyPriority {self._max_custom_priority}"
            )
        return sanitized

    def on_change(self, listener: Callable[[], None]) -> Callable[[], None]:
        self._change_listeners.append(listener)

        def _unsub() -> None:
            if listener in self._change_listeners:
                self._change_listeners.remove(listener)

        return _unsub

    def on_mutation(self, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        self._mutation_listeners.append(listener)

        def _unsub() -> None:
            if listener in self._mutation_listeners:
                self._mutation_listeners.remove(listener)

        return _unsub

    def set_max_custom_priority(self, max_priority: int | None) -> None:
        self._max_custom_priority = max_priority

    def set_revision(self, revision: int) -> None:
        if _is_int_strict(revision) and revision >= 0:
            self._revision = max(self._revision, int(revision))

    def bump_revision(self) -> None:
        self._revision += 1
        self._notify()

    def allow(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        data = policy if policy is not None else kwargs
        pol = Policy.from_input(data, effect="allow")
        pol.system = None
        self.replace(pol)

    def deny(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        data = policy if policy is not None else kwargs
        pol = Policy.from_input(data, effect="deny")
        pol.system = None
        self.replace(pol)

    def register_system_policy(self, policy: Policy | Mapping[str, Any] | None = None, **kwargs: Any) -> None:
        """Register a host/system policy exempt from max_custom_policy_priority clamping."""
        data = policy if policy is not None else kwargs
        pol = Policy.from_input(data)
        pol.system = True
        self.replace(pol, allow_system=True)

    def guardrail(
        self,
        policy: Policy | Mapping[str, Any] | None = None,
        *,
        allow_system: bool = False,
        **kwargs: Any,
    ) -> None:
        raw: dict[str, Any]
        if isinstance(policy, Policy):
            raw = {
                "id": policy.id,
                "principal": policy.principal,
                "operation": policy.operation,
                "resource": policy.resource,
                "scope": policy.scope,
                "conditions": policy.conditions,
                "obligations": policy.obligations,
                "priority": policy.priority,
                "expires_at": policy.expires_at,
                "valid_during": policy.valid_during,
                "version": policy.version,
                "system": policy.system,
            }
        elif policy is not None:
            raw = dict(policy)
        else:
            raw = dict(kwargs)
        pol_id = str(raw.get("id", ""))
        existing = next((r for r in self._rules if r.id == pol_id), None)
        if existing is not None and existing.system is True and not allow_system:
            raise ValueError(f"GB_SYSTEM_POLICY_PROTECTED:Cannot overwrite system policy '{existing.id}' via guardrail() without allow_system")
        raw_priority = raw.get("priority")
        priority = 50 if raw_priority is None else _validate_policy_priority(raw_priority)
        raw["priority"] = priority
        if raw.get("system") is None:
            raw["system"] = priority >= 50
        self.replace(Policy.from_input(raw, effect="escalate"), allow_system=True)

    def remove(self, policy_id: str, *, allow_system: bool = False) -> bool:
        existing = next((rule for rule in self._rules if rule.id == policy_id), None)
        if existing is None:
            return False
        if existing.system is True and not allow_system:
            raise ValueError(f"GB_SYSTEM_POLICY_PROTECTED:Cannot remove system policy '{existing.id}' without allow_system")
        self._rules = [rule for rule in self._rules if rule.id != policy_id]
        self._revision += 1
        self._notify_mutation({"type": "remove", "policy_id": policy_id})
        self._notify()
        return True

    def replace(self, policy: Policy | Mapping[str, Any], *, allow_system: bool = False) -> None:
        parsed = Policy.from_input(policy)
        existing = next((r for r in self._rules if r.id == parsed.id), None)
        if existing is not None and existing.system is True and not allow_system:
            raise ValueError(f"GB_SYSTEM_POLICY_PROTECTED:Cannot overwrite system policy '{existing.id}' without allow_system")
        normalized = self._normalize_policy(parsed, allow_system=allow_system)
        idx = next((i for i, r in enumerate(self._rules) if r.id == normalized.id), -1)
        if idx == -1:
            self._rules.append(normalized)
        else:
            self._rules[idx] = normalized
        self._sort_rules()
        self._revision += 1
        self._notify_mutation({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
        self._notify()

    def batch(self, operations: Sequence[Mapping[str, Any]], *, allow_system: bool = False) -> None:
        """Apply multiple policy mutations with a single sort, revision bump, and change notification."""
        if not operations:
            return
        by_id: dict[str, Policy] = {r.id: r for r in self._rules}
        mutations: list[dict[str, Any]] = []
        for op in operations:
            op_type = op.get("type")
            if op_type == "remove":
                pid = str(op["id"])
                existing = by_id.get(pid)
                op_allow_sys = bool(op.get("allow_system", op.get("allowSystem", allow_system)))
                if existing is not None and existing.system is True and not op_allow_sys:
                    raise ValueError(f"GB_SYSTEM_POLICY_PROTECTED:Cannot remove system policy '{existing.id}' without allow_system")
                if pid in by_id:
                    del by_id[pid]
                    mutations.append({"type": "remove", "policy_id": pid})
            elif op_type == "allow":
                pol = Policy.from_input(op["input"], effect="allow")
                existing = by_id.get(pol.id)
                if existing is not None and existing.system is True and not allow_system:
                    raise ValueError(f"GB_SYSTEM_POLICY_PROTECTED:Cannot overwrite system policy '{existing.id}' without allow_system")
                pol.system = None
                normalized = self._normalize_policy(pol)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
            elif op_type == "deny":
                pol = Policy.from_input(op["input"], effect="deny")
                existing = by_id.get(pol.id)
                if existing is not None and existing.system is True and not allow_system:
                    raise ValueError(f"GB_SYSTEM_POLICY_PROTECTED:Cannot overwrite system policy '{existing.id}' without allow_system")
                pol.system = None
                normalized = self._normalize_policy(pol)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
            elif op_type == "guardrail":
                raw_in = op["input"]
                raw = dict(raw_in) if isinstance(raw_in, Mapping) else {
                    "id": raw_in.id,
                    "principal": raw_in.principal,
                    "operation": raw_in.operation,
                    "resource": raw_in.resource,
                    "scope": raw_in.scope,
                    "conditions": raw_in.conditions,
                    "obligations": raw_in.obligations,
                    "priority": raw_in.priority,
                    "expires_at": raw_in.expires_at,
                    "valid_during": raw_in.valid_during,
                    "version": raw_in.version,
                    "system": raw_in.system,
                }
                op_allow_sys = bool(op.get("allow_system", op.get("allowSystem", allow_system)))
                existing = by_id.get(str(raw.get("id", "")))
                if existing is not None and existing.system is True and not op_allow_sys:
                    raise ValueError(f"GB_SYSTEM_POLICY_PROTECTED:Cannot overwrite system policy '{existing.id}' via guardrail() without allow_system")
                raw_priority = raw.get("priority")
                priority = 50 if raw_priority is None else _validate_policy_priority(raw_priority)
                raw["priority"] = priority
                if raw.get("system") is None:
                    raw["system"] = priority >= 50
                normalized = self._normalize_policy(Policy.from_input(raw, effect="escalate"), allow_system=True)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
            elif op_type == "system":
                op_allow_sys = bool(op.get("allow_system", op.get("allowSystem", allow_system)))
                if not op_allow_sys:
                    raise ValueError("GB_SYSTEM_POLICY_PROTECTED:Cannot register system policy via batch() without allow_system")
                pol = Policy.from_input(op["policy"])
                pol.system = True
                normalized = self._normalize_policy(pol, allow_system=True)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
            elif op_type == "replace":
                op_allow_sys = bool(op.get("allow_system", op.get("allowSystem", allow_system)))
                parsed = Policy.from_input(op["policy"])
                existing = by_id.get(parsed.id)
                if existing is not None and existing.system is True and not op_allow_sys:
                    raise ValueError(f"GB_SYSTEM_POLICY_PROTECTED:Cannot overwrite system policy '{existing.id}' without allow_system")
                normalized = self._normalize_policy(parsed, allow_system=op_allow_sys)
                by_id[normalized.id] = normalized
                mutations.append({"type": "upsert", "policy": normalized, "policy_id": normalized.id})
        if not mutations:
            return
        self._rules = list(by_id.values())
        self._sort_rules()
        self._revision += 1
        for m in mutations:
            self._notify_mutation(m)
        self._notify()

    def load_snapshot(
        self,
        policies: Sequence[Policy],
        *,
        replace_existing: bool = False,
        min_revision: int | None = None,
        allow_system: bool = False,
        preserve_function_conditions: bool = False,
    ) -> None:
        existing_by_id: dict[str, Policy] = {r.id: r for r in self._rules}
        if replace_existing and not allow_system:
            for existing in existing_by_id.values():
                if existing.system is True:
                    raise ValueError(
                        f"GB_SYSTEM_POLICY_PROTECTED:Cannot replace existing system policy '{existing.id}' without allow_system"
                    )
        by_id: dict[str, Policy] = {} if replace_existing else dict(existing_by_id)
        if replace_existing and preserve_function_conditions:
            for pid, existing in existing_by_id.items():
                if any(callable(c) for c in (existing.conditions or [])):
                    by_id[pid] = existing
        for pol in policies:
            parsed = Policy.from_input(pol)
            existing = existing_by_id.get(parsed.id)
            if existing is not None and existing.system is True and not allow_system:
                raise ValueError(
                    f"GB_SYSTEM_POLICY_PROTECTED:Cannot overwrite system policy '{existing.id}' without allow_system"
                )
            normalized = self._normalize_policy(parsed, allow_system=allow_system and bool(parsed.system))
            by_id[normalized.id] = normalized
        self._rules = list(by_id.values())
        self._sort_rules()
        if min_revision is not None and _is_int_strict(min_revision) and int(min_revision) > self._revision:
            self._revision = int(min_revision)
        elif len(policies) > 0 or replace_existing:
            self._revision += 1
        self._notify()

    def list(self) -> list[Policy]:
        return [Policy.from_input(r) for r in self._rules]

    def version(self) -> str:
        return f"policy-{self._revision}"

    def matching(self, request: AuthorizationRequest | Mapping[str, Any], clock_now: datetime | None = None) -> list[Policy]:
        req = AuthorizationRequest.from_input(request)
        ctx_now = req.context.get("now")
        context_now = ctx_now if isinstance(ctx_now, datetime) else None
        now = clock_now or context_now or _utc_now()
        now_ms = float(dt_to_epoch_ms(now))

        if clock_now is not None and req.context.get("now") is not clock_now:
            eval_req = AuthorizationRequest(
                request_id=req.request_id,
                subject=req.subject,
                operation=req.operation,
                resource=req.resource,
                scope=req.scope,
                proposed_input=req.proposed_input,
                purpose=req.purpose,
                context={**req.context, "now": clock_now},
            )
        else:
            eval_req = req

        matched: list[Policy] = []
        for rule in self._rules:
            ops = rule.operation if isinstance(rule.operation, list) else [rule.operation]
            if req.operation not in ops:
                continue
            if isinstance(rule.resource.ids, list) and len(rule.resource.ids) > 0:
                resource_matches = any(matches_resource_pattern(pat, req.resource.id) for pat in rule.resource.ids)
            else:
                resource_matches = matches_resource_pattern(rule.resource.id, req.resource.id)
            if not resource_matches:
                continue
            if rule.resource.version is not None:
                if rule.effect == "allow":
                    if req.resource.version != rule.resource.version:
                        continue
                elif req.resource.version is not None and rule.resource.version != req.resource.version:
                    continue
            if not _matches_principal(rule.principal, req.subject):
                continue
            if not _matches_scope(rule.scope, req.scope):
                continue
            if rule.expires_at:
                exp_ms = parse_timestamp_ms(rule.expires_at)
                if not math.isfinite(exp_ms) or exp_ms <= now_ms:
                    continue
            if rule.valid_during:
                if rule.valid_during.starts_at:
                    start_ms = parse_timestamp_ms(rule.valid_during.starts_at)
                    if not math.isfinite(start_ms) or start_ms > now_ms:
                        continue
                if rule.valid_during.ends_at:
                    end_ms = parse_timestamp_ms(rule.valid_during.ends_at)
                    if not math.isfinite(end_ms) or end_ms <= now_ms:
                        continue
            if rule.conditions and not all(_evaluate_condition(cond, eval_req) for cond in rule.conditions):
                continue
            matched.append(rule)
        return matched


# ---------------------------------------------------------------------------
# Internal Helpers for Grantbound
# ---------------------------------------------------------------------------


def _default_approver_policy(ctx: ApproverContext) -> bool:
    return ctx.approver.authenticated and (
        (ctx.approver.id == ctx.subject.id and ctx.approver.type == "user")
        or (ctx.subject.type == "agent" and ctx.approver.type == "user")
    )


def _clone_subject(s: Subject) -> Subject:
    return Subject(id=s.id, type=s.type, authenticated=s.authenticated, attributes=dict(s.attributes))


def _is_well_formed_subject_dict(raw: Any) -> bool:
    if isinstance(raw, Subject):
        return (
            isinstance(raw.id, str)
            and len(raw.id) > 0
            and raw.type in ("user", "agent", "service", "group")
            and isinstance(raw.authenticated, bool)
            and isinstance(raw.attributes, Mapping)
        )
    if not isinstance(raw, Mapping):
        return False
    rid = raw.get("id")
    rtype = raw.get("type")
    rauth = raw.get("authenticated")
    rattrs = raw.get("attributes")
    return (
        isinstance(rid, str)
        and len(rid) > 0
        and rtype in ("user", "agent", "service", "group")
        and isinstance(rauth, bool)
        and (rattrs is None or isinstance(rattrs, Mapping))
    )


def _is_well_formed_delegation(raw: Any) -> bool:
    if isinstance(raw, DelegationGrant):
        return (
            isinstance(raw.id, str)
            and len(raw.id) > 0
            and _is_well_formed_subject_dict(raw.from_subject)
            and _is_well_formed_subject_dict(raw.to_subject)
            and isinstance(raw.capability, str)
            and len(raw.capability) > 0
            and isinstance(raw.operations, list)
            and all(isinstance(op, str) for op in raw.operations)
            and isinstance(raw.expires_at, str)
            and (raw.provenance is None or (isinstance(raw.provenance, list) and all(isinstance(t, str) for t in raw.provenance)))
        )
    if not isinstance(raw, Mapping):
        return False
    rid = raw.get("id")
    raw_from = raw.get("from", raw.get("from_subject"))
    raw_to = raw.get("to", raw.get("to_subject"))
    cap = raw.get("capability")
    ops = raw.get("operations")
    exp = raw.get("expiresAt", raw.get("expires_at"))
    prov = raw.get("provenance")
    return (
        isinstance(rid, str)
        and len(rid) > 0
        and _is_well_formed_subject_dict(raw_from)
        and _is_well_formed_subject_dict(raw_to)
        and isinstance(cap, str)
        and len(cap) > 0
        and isinstance(ops, list)
        and all(isinstance(op, str) for op in ops)
        and isinstance(exp, str)
        and (prov is None or (isinstance(prov, list) and all(isinstance(t, str) for t in prov)))
    )


def _clone_delegation(grant: DelegationGrant) -> DelegationGrant:
    return DelegationGrant(
        id=grant.id,
        from_subject=_clone_subject(grant.from_subject),
        to_subject=_clone_subject(grant.to_subject),
        capability=grant.capability,
        operations=list(grant.operations),
        scope=copy.deepcopy(grant.scope) if grant.scope is not None else None,
        purpose=grant.purpose,
        expires_at=grant.expires_at,
        parent_grant_id=grant.parent_grant_id,
        max_depth=grant.max_depth,
        obligations=copy.deepcopy(grant.obligations) if grant.obligations is not None else None,
        provenance=list(grant.provenance) if grant.provenance else None,
    )


def _delegation_structurally_matches(stored: DelegationGrant, candidate: DelegationGrant) -> bool:
    if stored is candidate:
        return True
    if not _is_well_formed_delegation(candidate):
        return False
    if (
        stored.id != candidate.id
        or stored.from_subject.id != candidate.from_subject.id
        or stored.from_subject.type != candidate.from_subject.type
        or stored.from_subject.authenticated != candidate.from_subject.authenticated
        or stored.to_subject.id != candidate.to_subject.id
        or stored.to_subject.type != candidate.to_subject.type
        or stored.capability != candidate.capability
        or stored.expires_at != candidate.expires_at
        or stored.parent_grant_id != candidate.parent_grant_id
        or (stored.max_depth or 0) != (candidate.max_depth or 0)
        or stored.purpose != candidate.purpose
    ):
        return False
    if not isinstance(candidate.operations, list) or len(stored.operations) != len(candidate.operations):
        return False
    if sorted(stored.operations) != sorted(candidate.operations):
        return False
    stored_prov = sorted(stored.provenance or [])
    cand_prov = sorted(candidate.provenance or [])
    if stored_prov != cand_prov:
        return False
    try:
        if canonical_json(stored.scope) != canonical_json(candidate.scope):
            return False
        if canonical_json(stored.obligations) != canonical_json(candidate.obligations):
            return False
    except Exception:
        return False
    return True


def _apply_delete_defaults(res: Resource) -> Resource:
    if isinstance(res, Capability) and res.operation == "delete":
        return copy.copy(res)
    return res


@dataclass
class _PreparedEntry:
    decision: Decision
    subject_id: str
    capability_id: str
    operation: Operation
    input_hash: str
    base_input_hash: str
    expires_at: int


_CONFIRMATION_LEVEL: dict[ConfirmationMode, int] = {
    "none": 0,
    "preview": 1,
    "explicit": 2,
    "human_review": 3,
}


def _required_confirmation_mode(obligations: Sequence[Obligation]) -> ConfirmationMode:
    mode: ConfirmationMode = "none"
    for ob in obligations:
        ob_type = ob.get("type")
        if ob_type == "human_review":
            return "human_review"
        if ob_type == "require_confirmation":
            m = ob.get("mode")
            if m in _CONFIRMATION_LEVEL and _CONFIRMATION_LEVEL[m] > _CONFIRMATION_LEVEL[mode]:  # type: ignore[index]
                mode = m  # type: ignore[assignment]
        elif ob_type == "preview_changes":
            if _CONFIRMATION_LEVEL["preview"] > _CONFIRMATION_LEVEL[mode]:
                mode = "preview"
    return mode


def _prune_and_add_ttl(od: OrderedDict[str, int], key: str, expires_at_ms: int, now_ms: int, max_size: int) -> None:
    if len(od) >= max_size:
        for k, exp in list(od.items()):
            if exp <= now_ms:
                del od[k]
    if key in od:
        del od[key]
    od[key] = expires_at_ms
    while len(od) > max_size:
        od.popitem(last=False)


def _has_active_ttl(od: OrderedDict[str, int], key: str, now_ms: int) -> bool:
    exp = od.get(key)
    if exp is None:
        return False
    if exp <= now_ms:
        od.pop(key, None)
        return False
    return True


@dataclass
class _ActiveSubscription:
    subject: Subject
    resource: str
    events: list[str]
    context: RequestContext
    decision: Decision
    scope: Scope | None = None
    purpose: str | None = None
    delegation: DelegationGrant | None = None
    confirmed_mode: ConfirmationMode = "none"
    event_callbacks: list[Callable[[ResourceEvent], None]] = field(default_factory=list)
    access_removed_callbacks: list[Callable[[ResourceEvent], None]] = field(default_factory=list)
    closed: bool = False


@dataclass
class _ActionTokenEntry:
    capability: str
    subject_id: str
    policy_version: str
    audience: str
    expires_at: int


@dataclass
class _IdempotencyEntry:
    input_hash: str | None
    receipt: Receipt
    result: Any = None
    provenance_tags: list[str] = field(default_factory=list)


@dataclass
class _InFlightIdempotency:
    input_hash: str
    task: asyncio.Task[ExecuteWithResult]


# ---------------------------------------------------------------------------
# Grantbound Runtime
# ---------------------------------------------------------------------------


class Grantbound:
    def __init__(
        self,
        receipts: ReceiptSink | None = None,
        *,
        registry: Sequence[Resource] | None = None,
        persistence: GrantboundPersistence | None = None,
        clock: Clock | None = None,
        nonce: NonceProvider | None = None,
        confirmation_key: str | None = None,
        write_denied_receipts: WriteDeniedReceipts = True,
        summarize_result: Callable[[ResultSummaryContext], Any] | None = None,
        approver_policy: ApproverPolicy | None = None,
        strict_delegation: bool = True,
        deny_overrides: bool = True,
        require_action_token: bool = False,
        validate_outputs: bool = False,
        resolve_subject: Callable[[str], Subject | None] | None = None,
        hash_chain_receipts: bool = True,
        sign_receipt: Callable[[Receipt], Union[str, Awaitable[str]]] | None = None,
        max_custom_policy_priority: int | None = None,
        persist_policies: bool = True,
    ) -> None:
        self.policy = PolicyStore()
        self._persistence = persistence
        self._persistent_receipt_sink: PersistentReceiptSink | None = None
        if receipts is not None:
            self.receipts: ReceiptSink = receipts
            if isinstance(receipts, PersistentReceiptSink):
                self._persistent_receipt_sink = receipts
        elif persistence is not None:
            self._persistent_receipt_sink = PersistentReceiptSink(persistence, hash_chain=hash_chain_receipts)
            self.receipts = self._persistent_receipt_sink
        else:
            self.receipts = MemoryReceiptSink(hash_chain=hash_chain_receipts)

        self._clock: Clock = clock or _utc_now
        self._nonce: NonceProvider = nonce or (lambda: str(uuid.uuid4()))

        if confirmation_key is not None and len(confirmation_key) == 0:
            raise ValueError("GB_INVALID_CONFIG:EMPTY_CONFIRMATION_KEY")
        if persistence is not None and confirmation_key is None:
            logger.warning(
                "Grantbound: persistence is configured without an explicit confirmation_key; using an ephemeral per-process key. Set confirmation_key for cross-restart confirmation verification."
            )
        self._confirmation_key: str = confirmation_key if confirmation_key is not None else secrets.token_hex(32)
        self._write_denied_receipts: WriteDeniedReceipts = write_denied_receipts
        self._summarize_result: Callable[[ResultSummaryContext], Any] = summarize_result or default_summarize_result
        self._approver_policy: ApproverPolicy = approver_policy or _default_approver_policy
        self._strict_delegation: bool = strict_delegation
        self._deny_overrides: bool = deny_overrides
        self._require_action_token: bool = require_action_token
        self._validate_outputs: bool = validate_outputs
        self._resolve_subject = resolve_subject
        self._sign_receipt = sign_receipt

        self._resources: dict[str, Resource] = {}
        self._capabilities: dict[str, Capability] = {}
        self._code_registered_resource_ids: set[str] = set()
        self._delegations: dict[str, DelegationGrant] = {}
        self._prepared: OrderedDict[str, _PreparedEntry] = OrderedDict()
        self._prepared_by_hash: OrderedDict[str, str] = OrderedDict()
        self._consumed_prepared_ids: OrderedDict[str, None] = OrderedDict()
        self._consumed_prepared_hashes: OrderedDict[str, int] = OrderedDict()
        self._consumed_approval_jtis: OrderedDict[str, int] = OrderedDict()
        self._subscriptions: dict[str, list[_ActiveSubscription]] = {}
        self._view_listeners: list[Callable[[ViewInvalidationEvent], None]] = []
        self._action_tokens: OrderedDict[str, _ActionTokenEntry] = OrderedDict()
        self._in_flight_action_tokens: set[str] = set()
        self._idempotency: OrderedDict[str, _IdempotencyEntry] = OrderedDict()
        self._in_flight_idempotency: dict[str, _InFlightIdempotency] = {}
        self._rate_limit_windows: OrderedDict[str, list[int]] = OrderedDict()
        self._budget_spent: OrderedDict[str, tuple[int, int]] = OrderedDict()
        self._reversed_receipts: OrderedDict[str, None] = OrderedDict()
        self._pending_persistence_tasks: set[asyncio.Task[Any]] = set()
        self._deferred_persistence_coros: list[tuple[Callable[[], Awaitable[Any]], str]] = []
        self._persistence_lock = _PerLoopLock()
        self._persistence_errors: list[Exception] = []
        self._hydrated_once: bool = False

        if max_custom_policy_priority is not None:
            self.policy.set_max_custom_priority(max_custom_policy_priority)

        if persist_policies and persistence is not None:
            persist = persistence

            def _on_policy_mutation(ev: dict[str, Any]) -> None:
                if ev["type"] == "upsert" and ev.get("policy") is not None and hasattr(persist, "save_policy"):
                    pol: Policy = ev["policy"]
                    if not any(callable(c) for c in (pol.conditions or [])):
                        self._track_persistence(lambda p=pol: persist.save_policy(p), "save_policy")
                    else:
                        logger.warning(
                            "Grantbound: skipping persistence for policy '%s' because it contains non-serializable function conditions; use declarative conditions for durable persistence.",
                            pol.id,
                        )
                elif ev["type"] == "remove" and hasattr(persist, "delete_policy"):
                    pid: str = ev["policy_id"]
                    self._track_persistence(lambda i=pid: persist.delete_policy(i), "delete_policy")

            self.policy.on_mutation(_on_policy_mutation)

        self.policy.on_change(
            lambda: self._emit_view_invalidation(
                ViewInvalidationEvent(
                    type="policy_changed",
                    policy_version=self.policy.version(),
                    at=to_iso_ms(self._clock()),
                )
            )
        )

        for item in registry or ():
            self.register(item)

    def _record_persistence_error(self, exc: Exception, label: str) -> None:
        self._persistence_errors.append(exc)
        if len(self._persistence_errors) > 64:
            self._persistence_errors.pop(0)
        logger.error("Grantbound persistence %s failed: %s", label, exc)

    def _track_persistence(self, factory: Callable[[], Awaitable[Any]], label: str) -> None:
        self._deferred_persistence_coros.append((factory, label))
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        async def _drain() -> None:
            async with self._persistence_lock.get():
                while self._deferred_persistence_coros:
                    fn, lbl = self._deferred_persistence_coros.pop(0)
                    try:
                        await fn()
                    except Exception as exc:
                        self._record_persistence_error(exc, lbl)

        task = loop.create_task(_drain())
        self._pending_persistence_tasks.add(task)
        task.add_done_callback(self._pending_persistence_tasks.discard)

    async def flush_persistence(self, *, throw_on_error: bool = False) -> None:
        """Wait for all background persistence writes (save_resource, delete_resource, save_policy, delete_policy, scrub_receipts_for_resource) to settle."""
        while self._deferred_persistence_coros or self._pending_persistence_tasks:
            if self._pending_persistence_tasks:
                await asyncio.gather(*list(self._pending_persistence_tasks), return_exceptions=True)
            if self._deferred_persistence_coros:
                async with self._persistence_lock.get():
                    while self._deferred_persistence_coros:
                        factory, label = self._deferred_persistence_coros.pop(0)
                        try:
                            await factory()
                        except Exception as exc:
                            self._record_persistence_error(exc, label)
        if throw_on_error and self._persistence_errors:
            err = self._persistence_errors.pop(0)
            self._persistence_errors.clear()
            raise err

    def _resolve_live_subject(self, subj: Subject) -> Subject | None:
        if self._resolve_subject is None:
            return subj
        resolved = self._resolve_subject(subj.id)
        if resolved is None:
            return None
        return resolved

    def _emit_view_invalidation(self, event: ViewInvalidationEvent) -> None:
        self._reauthorize_subscriptions()
        for listener in list(self._view_listeners):
            listener(event)

    def _reauthorize_subscriptions(self) -> None:
        for resource_id, subs in list(self._subscriptions.items()):
            res = self._resources.get(resource_id)
            for sub in list(subs):
                if sub.closed:
                    if sub in subs:
                        subs.remove(sub)
                    continue
                live_subject = self._resolve_live_subject(sub.subject)
                if live_subject is None or not live_subject.authenticated:
                    self._revoke_subscription(sub, subs, resource_id)
                    continue
                evaluated = (
                    self._authorize_read_or_delegated_with_grant_sync(
                        live_subject, res, sub.context, sub.scope, sub.purpose, sub.delegation
                    )
                    if res is not None
                    else None
                )
                next_decision = evaluated[0] if evaluated is not None else None
                required_mode = _required_confirmation_mode(next_decision.obligations) if next_decision is not None else "none"
                if (
                    next_decision is None
                    or next_decision.effect != "allow"
                    or _CONFIRMATION_LEVEL[required_mode] > _CONFIRMATION_LEVEL[sub.confirmed_mode]
                ):
                    self._revoke_subscription(sub, subs, resource_id)
                else:
                    sub.decision = next_decision
            if not subs and resource_id in self._subscriptions:
                del self._subscriptions[resource_id]

    def _revoke_subscription(self, sub: _ActiveSubscription, subs: list[_ActiveSubscription], resource_id: str) -> None:
        if sub.closed:
            return
        sub.closed = True
        if sub in subs:
            subs.remove(sub)
        if not subs and resource_id in self._subscriptions:
            del self._subscriptions[resource_id]
        removed_event = ResourceEvent(resource=ResourceRef(id=resource_id), type="access_removed")
        callbacks = list(sub.access_removed_callbacks)
        sub.event_callbacks.clear()
        sub.access_removed_callbacks.clear()
        for cb in callbacks:
            cb(removed_event)

    def _prune_expired_action_tokens(self) -> None:
        if len(self._action_tokens) <= 512:
            return
        now_ms = dt_to_epoch_ms(self._clock())
        for tok, entry in list(self._action_tokens.items()):
            if entry.expires_at <= now_ms:
                del self._action_tokens[tok]

    def _store_action_token(self, token: str, entry: _ActionTokenEntry) -> None:
        now_ms = dt_to_epoch_ms(self._clock())
        same_audience: list[str] = []
        other_audience: list[str] = []
        for k, v in list(self._action_tokens.items()):
            if v.subject_id == entry.subject_id:
                if v.expires_at <= now_ms:
                    self._action_tokens.pop(k, None)
                    continue
                if v.audience == entry.audience:
                    same_audience.append(k)
                else:
                    other_audience.append(k)
        subject_count = len(same_audience) + len(other_audience)
        if subject_count >= MAX_ACTION_TOKENS_PER_SUBJECT:
            to_evict = subject_count - MAX_ACTION_TOKENS_PER_SUBJECT + 1
            for k in (same_audience + other_audience)[:to_evict]:
                self._action_tokens.pop(k, None)
        if len(self._action_tokens) >= MAX_ACTION_TOKENS:
            for k, v in list(self._action_tokens.items()):
                if v.expires_at <= now_ms:
                    self._action_tokens.pop(k, None)
        _set_bounded(self._action_tokens, token, entry, MAX_ACTION_TOKENS)

    def _prune_expired_prepared(self) -> None:
        if len(self._prepared) < MAX_PREPARED_ENTRIES:
            return
        now_ms = dt_to_epoch_ms(self._clock())
        for pid, entry in list(self._prepared.items()):
            if entry.expires_at <= now_ms:
                del self._prepared[pid]
                if self._prepared_by_hash.get(entry.input_hash) == pid:
                    del self._prepared_by_hash[entry.input_hash]

    def _prune_expired_delegations(self) -> None:
        if len(self._delegations) <= 256:
            return
        now_ms = float(dt_to_epoch_ms(self._clock()))
        for gid, grant in list(self._delegations.items()):
            exp_ms = parse_timestamp_ms(grant.expires_at)
            if not math.isfinite(exp_ms) or exp_ms <= now_ms:
                del self._delegations[gid]

    def subscribe_view(self, callback: Callable[[ViewInvalidationEvent], None]) -> Callable[[], None]:
        self._view_listeners.append(callback)

        def _unsub() -> None:
            if callback in self._view_listeners:
                self._view_listeners.remove(callback)

        return _unsub

    def verify_receipt_chain(
        self,
        *,
        verify_signature: Callable[[Receipt], bool] | None = None,
        allow_legacy_scrubbed: bool = False,
    ) -> ReceiptChainVerification:
        if hasattr(self.receipts, "verify_chain") and callable(self.receipts.verify_chain):
            return self.receipts.verify_chain(
                verify_signature=verify_signature,
                allow_legacy_scrubbed=allow_legacy_scrubbed,
            )
        return verify_receipt_chain(
            self.receipts.all(),
            verify_signature=verify_signature,
            allow_legacy_scrubbed=allow_legacy_scrubbed,
        )

    async def hydrate(self, *, replace_policies: bool | None = None) -> None:
        if self._persistence is None:
            return
        await self.flush_persistence()
        resources, policies, delegations = await asyncio.gather(
            self._persistence.resources(),
            self._persistence.policies(),
            self._persistence.delegations(),
        )
        try:
            persisted_version: str | None = await self._persistence.policy_version()
        except Exception:
            persisted_version = None

        persisted_resource_ids = {r.id for r in resources}
        for rid in list(self._resources.keys()):
            if rid not in self._code_registered_resource_ids and rid not in persisted_resource_ids:
                self._resources.pop(rid, None)
                self._capabilities.pop(rid, None)
        for res in resources:
            if res.id not in self._resources or res.id not in self._code_registered_resource_ids:
                self._resources[res.id] = res

        min_revision: int | None = None
        if persisted_version:
            match = re.search(r"(\d+)$", persisted_version)
            if match:
                min_revision = int(match.group(1))
        should_replace_policies = replace_policies if replace_policies is not None else self._hydrated_once
        self.policy.load_snapshot(
            policies,
            min_revision=min_revision,
            replace_existing=should_replace_policies,
            allow_system=True,
            preserve_function_conditions=True,
        )
        self._delegations.clear()
        for grant in delegations:
            self._delegations[grant.id] = _clone_delegation(grant)
        if self._persistent_receipt_sink is not None:
            await self._persistent_receipt_sink.hydrate()
        if hasattr(self._persistence, "consumed_confirmation_tokens") and callable(
            self._persistence.consumed_confirmation_tokens
        ):
            now_ms = dt_to_epoch_ms(self._clock())
            now_iso = to_iso_ms(self._clock())
            fn = self._persistence.consumed_confirmation_tokens
            sig = inspect.signature(fn)
            if "now_iso" in sig.parameters or len(sig.parameters) >= 2:
                tokens = await fn(MAX_CONSUMED_PREPARED, now_iso)
            else:
                tokens = await fn(MAX_CONSUMED_PREPARED)
            default_exp = now_ms + MAX_APPROVAL_TOKEN_TTL_MS
            for tok in tokens:
                tkey = str(tok.get("tokenKey", ""))
                tkind = str(tok.get("kind", ""))
                raw_exp = tok.get("expiresAt", tok.get("expires_at"))
                exp_ms = int(parse_timestamp_ms(raw_exp)) if raw_exp is not None and math.isfinite(parse_timestamp_ms(raw_exp)) else default_exp
                if exp_ms <= now_ms:
                    continue
                if tkind == "approval_jti" or tkey.startswith("jti:"):
                    jti = tkey[4:] if tkey.startswith("jti:") else tkey
                    _prune_and_add_ttl(self._consumed_approval_jtis, jti, exp_ms, now_ms, MAX_CONSUMED_PREPARED)
                elif tkind == "confirmation_hash" or tkey.startswith("hash:"):
                    h = tkey[5:] if tkey.startswith("hash:") else tkey
                    _prune_and_add_ttl(self._consumed_prepared_hashes, h, exp_ms, now_ms, MAX_CONSUMED_PREPARED)
        self._hydrated_once = True

    def register(self, resource: Resource) -> None:
        if not isinstance(resource.id, str) or len(resource.id) == 0 or _has_control_chars(resource.id):
            raise ValueError("GB_INVALID_RESOURCE_ID")
        registered = _apply_delete_defaults(resource)
        self._resources[registered.id] = registered
        self._code_registered_resource_ids.add(registered.id)
        if isinstance(registered, Capability) and registered.type == "capability" and registered.handler is not None:
            self._capabilities[registered.id] = registered
        if self._persistence is not None and hasattr(self._persistence, "save_resource"):
            persist = self._persistence
            self._track_persistence(lambda r=registered: persist.save_resource(r), "save_resource")
        self._emit_view_invalidation(
            ViewInvalidationEvent(
                type="resource_changed",
                policy_version=self.policy.version(),
                resource_id=registered.id,
                at=to_iso_ms(self._clock()),
            )
        )

    def unregister(self, resource_id: str) -> bool:
        existed = resource_id in self._resources
        self._resources.pop(resource_id, None)
        self._capabilities.pop(resource_id, None)
        self._code_registered_resource_ids.discard(resource_id)
        if existed:
            if self._persistence is not None and hasattr(self._persistence, "delete_resource"):
                persist = self._persistence
                self._track_persistence(lambda rid=resource_id: persist.delete_resource(rid), "delete_resource")
            self._emit_view_invalidation(
                ViewInvalidationEvent(
                    type="resource_changed",
                    policy_version=self.policy.version(),
                    resource_id=resource_id,
                    at=to_iso_ms(self._clock()),
                )
            )
        return existed

    def get_resource(self, resource_id: str) -> Resource | None:
        return self._resources.get(resource_id)

    def list_resources(self) -> list[Resource]:
        return list(self._resources.values())

    def list_capabilities(self) -> list[Capability]:
        return list(self._capabilities.values())

    def list_delegations(self, subject_id: str | None = None) -> list[DelegationGrant]:
        self._prune_expired_delegations()
        return [
            _clone_delegation(g)
            for g in self._delegations.values()
            if self._is_delegation_chain_valid(g) and (subject_id is None or g.to_subject.id == subject_id)
        ]

    def scrub_for_resource(self, resource_id: str) -> list[Receipt]:
        for key, entry in list(self._idempotency.items()):
            if receipt_references_resource(entry.receipt, resource_id):
                self._idempotency[key] = _IdempotencyEntry(
                    input_hash=entry.input_hash,
                    receipt=strip_receipt_content(entry.receipt),
                )
        if self._persistent_receipt_sink is not None:
            return self._persistent_receipt_sink.scrub_for_resource(resource_id, self._track_persistence)
        if self._persistence is not None:
            persist = self._persistence
            self._track_persistence(lambda rid=resource_id: persist.scrub_receipts_for_resource(rid), "scrub_receipts_for_resource")
        if hasattr(self.receipts, "scrub_for_resource") and callable(self.receipts.scrub_for_resource):
            return self.receipts.scrub_for_resource(resource_id)
        return scrub_receipts_for_resource(self.receipts.all(), resource_id)

    def confirmation_hash(
        self,
        capability_id: str,
        input_value: Any,
        operation: Operation | None = None,
        binding: Mapping[str, Any] | None = None,
        *,
        subject_id: str | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
        request_id: str | None = None,
    ) -> str:
        cap = self._capabilities.get(capability_id)
        sid = subject_id if subject_id is not None else (binding.get("subjectId", binding.get("subject_id")) if binding else None)
        sc = scope if scope is not None else (binding.get("scope") if binding else None)
        purp = purpose if purpose is not None else (binding.get("purpose") if binding else None)
        rid = request_id if request_id is not None else (binding.get("requestId", binding.get("request_id")) if binding else None)
        payload: dict[str, Any] = {
            "capability": capability_id,
            "operation": operation or (cap.operation if cap is not None else "execute"),
            "input": input_value,
            "policyVersion": self.policy.version(),
        }
        if sid is not None:
            payload["subjectId"] = sid
        if sc is not None:
            payload["scope"] = sc
        if purp is not None:
            payload["purpose"] = purp
        if rid is not None:
            payload["requestId"] = rid
        return canonical_confirmation_hash(payload, self._confirmation_key)

    def _obligations_require_confirmation(self, obligations: Sequence[Obligation]) -> bool:
        return _required_confirmation_mode(obligations) != "none"

    def requires_confirmation(self, cap: Capability, decision: Decision) -> bool:
        return cap.confirmation != "none" or self._obligations_require_confirmation(decision.obligations)

    async def _is_confirmation_hash_consumed(self, input_hash: str) -> bool:
        now_ms = dt_to_epoch_ms(self._clock())
        if _has_active_ttl(self._consumed_prepared_hashes, input_hash, now_ms):
            return True
        if self._persistence is not None and hasattr(self._persistence, "is_confirmation_token_consumed"):
            try:
                # Raw key matches TypeScript persistence; also check legacy "hash:" prefix if present
                consumed = await self._persistence.is_confirmation_token_consumed(input_hash)
                if not consumed:
                    consumed = await self._persistence.is_confirmation_token_consumed(f"hash:{input_hash}")
                if consumed:
                    _prune_and_add_ttl(
                        self._consumed_prepared_hashes,
                        input_hash,
                        now_ms + MAX_APPROVAL_TOKEN_TTL_MS,
                        now_ms,
                        MAX_CONSUMED_PREPARED,
                    )
                    return True
            except Exception as exc:
                logger.error("Grantbound persistence is_confirmation_token_consumed failed: %s", exc)
                return True
        return False

    async def _mark_confirmation_hash_consumed(self, input_hash: str, expires_at_iso: str | None = None) -> bool:
        now_ms = dt_to_epoch_ms(self._clock())
        if _has_active_ttl(self._consumed_prepared_hashes, input_hash, now_ms):
            return False
        exp_ms = (
            int(parse_timestamp_ms(expires_at_iso))
            if expires_at_iso is not None and math.isfinite(parse_timestamp_ms(expires_at_iso))
            else now_ms + MAX_APPROVAL_TOKEN_TTL_MS
        )
        _prune_and_add_ttl(self._consumed_prepared_hashes, input_hash, exp_ms, now_ms, MAX_CONSUMED_PREPARED)
        if self._persistence is not None and hasattr(self._persistence, "consume_confirmation_token"):
            try:
                exp_val = expires_at_iso or to_iso_ms(epoch_ms_to_dt(exp_ms))
                return await self._persistence.consume_confirmation_token(input_hash, "confirmation_hash", exp_val)
            except Exception as exc:
                logger.error("Grantbound persistence consume_confirmation_token failed: %s", exc)
                return False
        return True

    def issue_approval_token(
        self,
        *,
        input_hash: str,
        subject_id: str,
        approver_id: str,
        request_id: str | None = None,
        expires_in_ms: int | float = DEFAULT_PREPARED_TTL_MS,
    ) -> str:
        if not _is_finite_number(expires_in_ms) or expires_in_ms <= 0 or expires_in_ms > MAX_APPROVAL_TOKEN_TTL_MS:
            raise ValueError("GB_INVALID_INPUT:INVALID_EXPIRES_IN_MS")
        payload: dict[str, Any] = {
            "v": 1,
            "jti": self._nonce(),
            "inputHash": input_hash,
            "subjectId": subject_id,
            "approverId": approver_id,
            "policyVersion": self.policy.version(),
            "expiresAt": dt_to_epoch_ms(self._clock()) + int(expires_in_ms),
        }
        if request_id is not None:
            payload["requestId"] = request_id
        encoded = _b64url_encode(canonical_json(payload).encode("utf-8"))
        sig = _b64url_encode(hmac.new(self._confirmation_key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest())
        return f"{encoded}.{sig}"

    def _parse_and_validate_approval_token(
        self,
        token: str,
        *,
        input_hash: str,
        subject_id: str,
        approver_id: str | None = None,
        request_id: str | None = None,
    ) -> tuple[ApprovalTokenVerification, str | None, int | None]:
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return ApprovalTokenVerification(valid=False, reason="MALFORMED_TOKEN"), None, None
        encoded, sig = parts[0], parts[1]
        expected_sig = _b64url_encode(
            hmac.new(self._confirmation_key.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256).digest()
        )
        if not hashes_match(sig, expected_sig):
            return ApprovalTokenVerification(valid=False, reason="INVALID_SIGNATURE"), None, None
        try:
            payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
            if (
                not isinstance(payload, dict)
                or payload.get("v") != 1
                or not isinstance(payload.get("inputHash"), str)
                or not isinstance(payload.get("subjectId"), str)
                or not isinstance(payload.get("approverId"), str)
                or not _is_finite_number(payload.get("expiresAt"))
            ):
                return ApprovalTokenVerification(valid=False, reason="MALFORMED_PAYLOAD"), None, None
            now_ms = dt_to_epoch_ms(self._clock())
            exp_ms = int(payload["expiresAt"])
            if exp_ms <= now_ms:
                return ApprovalTokenVerification(valid=False, reason="TOKEN_EXPIRED"), None, None
            if payload.get("policyVersion") != self.policy.version():
                return ApprovalTokenVerification(valid=False, reason="POLICY_VERSION_MISMATCH"), None, None
            if not hashes_match(payload["inputHash"], input_hash):
                return ApprovalTokenVerification(valid=False, reason="INPUT_HASH_MISMATCH"), None, None
            if payload["subjectId"] != subject_id:
                return ApprovalTokenVerification(valid=False, reason="SUBJECT_MISMATCH"), None, None
            if approver_id is not None and payload["approverId"] != approver_id:
                return ApprovalTokenVerification(valid=False, reason="APPROVER_MISMATCH"), None, None
            payload_req_id = payload.get("requestId")
            if payload_req_id is not None or request_id is not None:
                if payload_req_id != request_id:
                    return ApprovalTokenVerification(valid=False, reason="REQUEST_ID_MISMATCH"), None, None
            raw_jti = payload.get("jti")
            token_id = raw_jti if isinstance(raw_jti, str) and len(raw_jti) > 0 else sig
            return ApprovalTokenVerification(valid=True, approver_id=payload["approverId"]), token_id, exp_ms
        except Exception:
            return ApprovalTokenVerification(valid=False, reason="MALFORMED_PAYLOAD"), None, None

    def verify_approval_token(
        self,
        token: str,
        *,
        input_hash: str,
        subject_id: str,
        approver_id: str | None = None,
        request_id: str | None = None,
        consume: bool = True,
    ) -> ApprovalTokenVerification:
        res, token_id, exp_ms = self._parse_and_validate_approval_token(
            token,
            input_hash=input_hash,
            subject_id=subject_id,
            approver_id=approver_id,
            request_id=request_id,
        )
        if not res.valid or token_id is None or exp_ms is None:
            return res
        now_ms = dt_to_epoch_ms(self._clock())
        if _has_active_ttl(self._consumed_approval_jtis, token_id, now_ms):
            return ApprovalTokenVerification(valid=False, reason="TOKEN_ALREADY_USED")
        if consume:
            _prune_and_add_ttl(self._consumed_approval_jtis, token_id, exp_ms, now_ms, MAX_CONSUMED_PREPARED)
            if self._persistence is not None and hasattr(self._persistence, "consume_confirmation_token"):
                persist = self._persistence
                exp_iso = to_iso_ms(epoch_ms_to_dt(exp_ms))
                self._track_persistence(
                    lambda tid=token_id, e=exp_iso: persist.consume_confirmation_token(tid, "approval_jti", e),
                    "consume_confirmation_token",
                )
        return res

    async def verify_approval_token_async(
        self,
        token: str,
        *,
        input_hash: str,
        subject_id: str,
        approver_id: str | None = None,
        request_id: str | None = None,
        consume: bool = True,
    ) -> ApprovalTokenVerification:
        """Async multi-replica approval token verifier backed directly by durable persistence."""
        res, token_id, exp_ms = self._parse_and_validate_approval_token(
            token,
            input_hash=input_hash,
            subject_id=subject_id,
            approver_id=approver_id,
            request_id=request_id,
        )
        if not res.valid or token_id is None or exp_ms is None:
            return res
        now_ms = dt_to_epoch_ms(self._clock())
        if _has_active_ttl(self._consumed_approval_jtis, token_id, now_ms):
            return ApprovalTokenVerification(valid=False, reason="TOKEN_ALREADY_USED")
        if self._persistence is not None:
            if consume and hasattr(self._persistence, "consume_confirmation_token"):
                try:
                    exp_iso = to_iso_ms(epoch_ms_to_dt(exp_ms))
                    if hasattr(self._persistence, "is_confirmation_token_consumed"):
                        if await self._persistence.is_confirmation_token_consumed(f"jti:{token_id}"):
                            _prune_and_add_ttl(self._consumed_approval_jtis, token_id, exp_ms, now_ms, MAX_CONSUMED_PREPARED)
                            return ApprovalTokenVerification(valid=False, reason="TOKEN_ALREADY_USED")
                    consumed = await self._persistence.consume_confirmation_token(token_id, "approval_jti", exp_iso)
                    if not consumed:
                        _prune_and_add_ttl(self._consumed_approval_jtis, token_id, exp_ms, now_ms, MAX_CONSUMED_PREPARED)
                        return ApprovalTokenVerification(valid=False, reason="TOKEN_ALREADY_USED")
                except Exception as exc:
                    logger.error("Grantbound persistence verify_approval_token_async failed: %s", exc)
                    return ApprovalTokenVerification(valid=False, reason="TOKEN_ALREADY_USED")
            elif not consume and hasattr(self._persistence, "is_confirmation_token_consumed"):
                try:
                    used = await self._persistence.is_confirmation_token_consumed(token_id) or await self._persistence.is_confirmation_token_consumed(f"jti:{token_id}")
                    if used:
                        _prune_and_add_ttl(self._consumed_approval_jtis, token_id, exp_ms, now_ms, MAX_CONSUMED_PREPARED)
                        return ApprovalTokenVerification(valid=False, reason="TOKEN_ALREADY_USED")
                except Exception as exc:
                    logger.error("Grantbound persistence verify_approval_token_async check failed: %s", exc)
                    return ApprovalTokenVerification(valid=False, reason="TOKEN_ALREADY_USED")
        if consume:
            _prune_and_add_ttl(self._consumed_approval_jtis, token_id, exp_ms, now_ms, MAX_CONSUMED_PREPARED)
        return res

    def register_adapter(self, adapter: ResourceAdapter | ExecutionAdapter) -> None:
        if hasattr(adapter, "resource_id"):
            rid = adapter.resource_id
            res = self._resources.get(rid)
            if res is None:
                raise KeyError("GB_RESOURCE_NOT_FOUND")
            res.read = adapter.read
        elif hasattr(adapter, "capability_id"):
            cid = adapter.capability_id
            res = self._resources.get(cid)
            if res is None:
                raise KeyError("GB_RESOURCE_NOT_FOUND")
            if isinstance(res, Capability):
                res.handler = adapter.invoke
                self._capabilities[cid] = res
        else:
            raise ValueError("GB_RESOURCE_NOT_FOUND")

    def _resolve_request_resource(self, req: AuthorizationRequest) -> AuthorizationRequest:
        if req.resource.version is not None:
            return req
        registered = self._resources.get(req.resource.id)
        if registered is None:
            return req
        return AuthorizationRequest(
            request_id=req.request_id,
            subject=req.subject,
            operation=req.operation,
            resource=ResourceRef(id=req.resource.id, version=registered.version, ids=req.resource.ids),
            scope=req.scope,
            proposed_input=req.proposed_input,
            purpose=req.purpose,
            context=req.context,
        )

    def _field_filter_for(self, obligations: Sequence[Obligation]) -> list[FieldPermission] | None:
        redacted_paths = list(
            dict.fromkeys(
                p
                for ob in obligations
                if ob.get("type") == "redact"
                for p in ob.get("fields", [])
            )
        )
        return [FieldPermission(path=p, readable=False, writable=False) for p in redacted_paths] if redacted_paths else None

    def _merge_direct_and_delegated_decision(self, direct: Decision, delegated: Decision) -> Decision:
        matched_policies = list(dict.fromkeys([*direct.matched_policies, *delegated.matched_policies]))
        obligations = [*copy.deepcopy(direct.obligations), *copy.deepcopy(delegated.obligations)]
        field_filter = self._field_filter_for(obligations)
        return Decision(
            request_id=direct.request_id,
            effect="allow",
            reason_code=direct.reason_code,
            matched_policies=matched_policies,
            obligations=obligations,
            policy_version=direct.policy_version,
            expires_at=direct.expires_at or delegated.expires_at,
            field_filter=field_filter,
        )

    def authorize_sync(
        self,
        request: AuthorizationRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Decision:
        req = self._resolve_request_resource(AuthorizationRequest.from_input(request if request is not None else kwargs))
        request_id = req.request_id or self._nonce()
        if not isinstance(req.resource.id, str) or len(req.resource.id) == 0 or _has_control_chars(req.resource.id):
            return Decision(
                request_id=request_id,
                effect="deny",
                reason_code="INVALID_RESOURCE_ID",
                matched_policies=[],
                obligations=[],
                policy_version=self.policy.version(),
            )
        if not is_known_operation(req.operation):
            return Decision(
                request_id=request_id,
                effect="deny",
                reason_code="UNKNOWN_OPERATION",
                matched_policies=[],
                obligations=[],
                policy_version=self.policy.version(),
            )
        resource_obj = self._resources.get(req.resource.id)
        ceiling = req.context.get("sensitivityCeiling", req.context.get("sensitivity_ceiling"))
        if ceiling is not None:
            if not isinstance(ceiling, str) or ceiling not in SENSITIVITY_RANK:
                return Decision(
                    request_id=request_id,
                    effect="deny",
                    reason_code="SENSITIVITY_CEILING_EXCEEDED",
                    matched_policies=[],
                    obligations=[],
                    policy_version=self.policy.version(),
                )
            if resource_obj is not None and SENSITIVITY_RANK[resource_obj.sensitivity] > SENSITIVITY_RANK[ceiling]:  # type: ignore[index]
                return Decision(
                    request_id=request_id,
                    effect="deny",
                    reason_code="SENSITIVITY_CEILING_EXCEEDED",
                    matched_policies=[],
                    obligations=[],
                    policy_version=self.policy.version(),
                )

        raw_matched = self.policy.matching(req, self._clock())
        if req.subject.authenticated:
            matched = raw_matched
        else:
            matched = [
                rule
                for rule in raw_matched
                if rule.effect in ("deny", "escalate")
                or (
                    rule.principal.get("any") is True
                    and resource_obj is not None
                    and resource_obj.sensitivity == "public"
                )
            ]

        decision_rules = [rule for rule in matched if rule.effect in ("allow", "deny")]
        escalate_rules = [rule for rule in matched if rule.effect == "escalate"]

        if self._deny_overrides:
            deny_rules = [rule for rule in decision_rules if rule.effect == "deny"]
            if deny_rules:
                return Decision(
                    request_id=request_id,
                    effect="deny",
                    reason_code="EXPLICIT_DENY",
                    matched_policies=[rule.id for rule in deny_rules],
                    obligations=_obligations_of(deny_rules),
                    policy_version=self.policy.version(),
                    expires_at=next((rule.expires_at for rule in deny_rules if rule.expires_at), None),
                )

        priority = decision_rules[0].priority if decision_rules else None
        effective = [rule for rule in decision_rules if rule.priority == priority] if priority is not None else []
        denied = any(rule.effect == "deny" for rule in effective)
        allowed = any(rule.effect == "allow" for rule in effective)
        reason_code = (
            "EXPLICIT_DENY"
            if denied
            else "ALLOWED"
            if allowed
            else "NO_MATCHING_ALLOW"
            if req.subject.authenticated
            else "NO_ACCOUNT"
        )
        if denied or not allowed:
            return Decision(
                request_id=request_id,
                effect="deny",
                reason_code=reason_code,
                matched_policies=[rule.id for rule in effective],
                obligations=_obligations_of(effective),
                policy_version=self.policy.version(),
                expires_at=next((rule.expires_at for rule in effective if rule.expires_at), None),
            )

        combined = [*effective, *escalate_rules] if escalate_rules else effective
        obligations = _obligations_of(combined)
        field_filter = self._field_filter_for(obligations)
        return Decision(
            request_id=request_id,
            effect="allow",
            reason_code="ALLOWED",
            matched_policies=[rule.id for rule in combined],
            obligations=obligations,
            policy_version=self.policy.version(),
            expires_at=next((rule.expires_at for rule in effective if rule.expires_at), None),
            field_filter=field_filter,
        )

    def authorize_batch(self, requests: Sequence[AuthorizationRequest | Mapping[str, Any]]) -> list[Decision]:
        return [self.authorize_sync(req) for req in requests]

    def _escalate_rules_for(self, request: AuthorizationRequest) -> list[Policy]:
        resolved = self._resolve_request_resource(request)
        return [rule for rule in self.policy.matching(resolved, self._clock()) if rule.effect == "escalate"]

    def is_discoverable_sync(
        self,
        res: Resource,
        subject_value: Subject,
        context: RequestContext | None = None,
        scope: Scope | None = None,
    ) -> bool:
        ctx = dict(context or {})
        req = AuthorizationRequest(
            subject=subject_value,
            operation="discover",
            resource=ResourceRef(id=res.id, version=res.version),
            scope=scope,
            purpose=ctx.get("purpose"),
            context=ctx,
        )
        d = self.authorize_sync(req)
        if d.effect == "allow":
            return True
        if d.reason_code == "NO_MATCHING_ALLOW":
            grants = self._active_delegations_for(subject_value.id, res.id, "discover", ctx.get("purpose"), scope)
            return any(self._resolve_delegated_decision_sync(grant, req, d) is not None for grant in grants)
        return False

    def is_inspectable_sync(
        self,
        res: Resource,
        subject_value: Subject,
        context: RequestContext | None = None,
        scope: Scope | None = None,
    ) -> bool:
        ctx = dict(context or {})
        req = AuthorizationRequest(
            subject=subject_value,
            operation="inspect",
            resource=ResourceRef(id=res.id, version=res.version),
            scope=scope,
            purpose=ctx.get("purpose"),
            context=ctx,
        )
        d = self.authorize_sync(req)
        if d.effect == "allow":
            return True
        if d.reason_code == "NO_MATCHING_ALLOW":
            grants = self._active_delegations_for(subject_value.id, res.id, "inspect", ctx.get("purpose"), scope)
            return any(self._resolve_delegated_decision_sync(grant, req, d) is not None for grant in grants)
        return False

    async def authorize(
        self,
        request: AuthorizationRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Decision:
        return self.authorize_sync(request, **kwargs)

    async def simulate(
        self,
        request: AuthorizationRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> SimulateResult:
        req = self._resolve_request_resource(AuthorizationRequest.from_input(request if request is not None else kwargs))
        decision = await self.authorize(req)
        matched_policies = self.policy.matching(req, self._clock())
        matching_delegations = self._active_delegations_for(
            req.subject.id,
            req.resource.id,
            req.operation,
            req.purpose if req.purpose is not None else req.context.get("purpose"),
            req.scope,
        )
        if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and req.subject.authenticated:
            for grant in matching_delegations:
                delegated = self._resolve_delegated_decision_sync(grant, req, decision)
                if delegated is not None:
                    decision = delegated
                    break
        return SimulateResult(
            decision=decision,
            matched_policies=matched_policies,
            matching_delegations=[_clone_delegation(g) for g in matching_delegations],
        )

    def _is_delegation_chain_valid(self, grant: DelegationGrant) -> bool:
        now_ms = float(dt_to_epoch_ms(self._clock()))
        seen: set[str] = set()
        current: DelegationGrant | None = grant
        while current is not None:
            if current.id in seen:
                return False
            seen.add(current.id)
            stored = self._delegations.get(current.id)
            if stored is None or not _delegation_structurally_matches(stored, current):
                return False
            exp_ms = parse_timestamp_ms(stored.expires_at)
            if not math.isfinite(exp_ms) or exp_ms <= now_ms:
                return False
            if not stored.parent_grant_id:
                break
            parent = self._delegations.get(stored.parent_grant_id)
            if parent is None or parent.to_subject.id != stored.from_subject.id:
                return False
            current = parent
        return True

    def _resolve_delegation_chain(self, grant: DelegationGrant) -> list[DelegationGrant] | None:
        stored_leaf = self._delegations.get(grant.id)
        if stored_leaf is None or not _delegation_structurally_matches(stored_leaf, grant):
            return None
        chain: list[DelegationGrant] = []
        seen: set[str] = set()
        current: DelegationGrant | None = stored_leaf
        while current is not None:
            if current.id in seen:
                return None
            seen.add(current.id)
            chain.insert(0, current)
            if not current.parent_grant_id:
                break
            parent = self._delegations.get(current.parent_grant_id)
            if parent is None or parent.to_subject.id != current.from_subject.id:
                return None
            current = parent
        return chain

    def _delegation_chain_provenance(self, grant: DelegationGrant) -> list[str]:
        chain = self._resolve_delegation_chain(grant)
        if not chain:
            return _merge_provenance(grant.provenance)
        return _merge_provenance(*(hop.provenance for hop in chain))

    def _quota_subjects_for(self, subject_id: str, grant: DelegationGrant | None = None) -> list[str]:
        out: list[str] = [subject_id]
        seen: set[str] = {subject_id}
        if grant is not None:
            chain = self._resolve_delegation_chain(grant) or [grant]
            for hop in chain:
                if hop.from_subject.id not in seen:
                    seen.add(hop.from_subject.id)
                    out.append(hop.from_subject.id)
                if hop.to_subject.id not in seen:
                    seen.add(hop.to_subject.id)
                    out.append(hop.to_subject.id)
        return out

    def _resolve_delegated_decision_sync(
        self,
        grant: DelegationGrant,
        request: AuthorizationRequest,
        base_decision: Decision,
    ) -> Decision | None:
        if not request.subject.authenticated:
            return None
        chain = self._resolve_delegation_chain(grant)
        if not chain:
            return None
        stored_root_from = chain[0].from_subject
        if not stored_root_from.authenticated:
            return None
        root_from = self._resolve_live_subject(stored_root_from)
        if root_from is None or not root_from.authenticated:
            return None

        chain_prov = _merge_provenance(request.context.get("provenance"), *(hop.provenance for hop in chain))
        tainted_ctx = {**request.context, "provenance": chain_prov} if chain_prov else request.context
        tainted_req = (
            AuthorizationRequest(
                request_id=request.request_id,
                subject=request.subject,
                operation=request.operation,
                resource=request.resource,
                scope=request.scope,
                proposed_input=request.proposed_input,
                purpose=request.purpose,
                context=tainted_ctx,
            )
            if chain_prov
            else request
        )

        root_req = AuthorizationRequest(
            request_id=tainted_req.request_id,
            subject=root_from,
            operation=tainted_req.operation,
            resource=tainted_req.resource,
            scope=tainted_req.scope,
            proposed_input=tainted_req.proposed_input,
            purpose=tainted_req.purpose,
            context=tainted_req.context,
        )
        root_decision = self.authorize_sync(root_req)
        collected_obligations: list[Obligation] = []
        matched_policies: list[str] = []

        if root_decision.effect == "deny":
            if root_decision.reason_code in ("EXPLICIT_DENY", "SENSITIVITY_CEILING_EXCEEDED") or self._strict_delegation:
                return None
            del_req = AuthorizationRequest(
                request_id=tainted_req.request_id,
                subject=root_from,
                operation="delegate",
                resource=tainted_req.resource,
                scope=tainted_req.scope,
                proposed_input=tainted_req.proposed_input,
                purpose=tainted_req.purpose,
                context=tainted_req.context,
            )
            del_decision = self.authorize_sync(del_req)
            if del_decision.effect != "allow":
                return None
            collected_obligations.extend(del_decision.obligations)
            collected_obligations.extend(root_decision.obligations)
        else:
            collected_obligations.extend(root_decision.obligations)

        for i in range(len(chain) - 1):
            hop = chain[i]
            stored_inter = hop.to_subject
            intermediate = self._resolve_live_subject(stored_inter)
            if intermediate is None or not intermediate.authenticated:
                return None
            inter_req = AuthorizationRequest(
                request_id=tainted_req.request_id,
                subject=intermediate,
                operation=tainted_req.operation,
                resource=tainted_req.resource,
                scope=tainted_req.scope,
                proposed_input=tainted_req.proposed_input,
                purpose=tainted_req.purpose,
                context=tainted_req.context,
            )
            inter_decision = self.authorize_sync(inter_req)
            if inter_decision.reason_code in ("EXPLICIT_DENY", "SENSITIVITY_CEILING_EXCEEDED"):
                return None
            if inter_decision.obligations:
                collected_obligations.extend(inter_decision.obligations)
            for inter_rule in self._escalate_rules_for(inter_req):
                if inter_rule.id not in matched_policies:
                    matched_policies.append(inter_rule.id)
                if inter_rule.obligations:
                    collected_obligations.extend(inter_rule.obligations)

        for hop in chain:
            matched_policies.append(f"delegation:{hop.id}")
            if hop.obligations:
                collected_obligations.extend(hop.obligations)

        for rule in self._escalate_rules_for(tainted_req):
            if rule.id not in matched_policies:
                matched_policies.append(rule.id)
            if rule.obligations:
                collected_obligations.extend(rule.obligations)

        field_filter = self._field_filter_for(collected_obligations)
        return Decision(
            request_id=base_decision.request_id,
            effect="allow",
            reason_code="DELEGATED_ALLOW",
            matched_policies=matched_policies,
            obligations=collected_obligations,
            policy_version=base_decision.policy_version,
            expires_at=base_decision.expires_at,
            field_filter=field_filter,
        )

    def _authorize_read_or_delegated_with_grant_sync(
        self,
        subject_value: Subject,
        res: Resource,
        context: RequestContext,
        scope: Scope | None = None,
        purpose_override: str | None = None,
        explicit_delegation: DelegationGrant | Mapping[str, Any] | None = None,
    ) -> tuple[Decision, DelegationGrant | None, RequestContext]:
        purpose = purpose_override if purpose_override is not None else context.get("purpose")
        if explicit_delegation is not None:
            if not subject_value.authenticated or not _is_well_formed_delegation(explicit_delegation):
                return (
                    Decision(
                        request_id=self._nonce(),
                        effect="deny",
                        reason_code="INVALID_DELEGATION",
                        matched_policies=[],
                        obligations=[],
                        policy_version=self.policy.version(),
                    ),
                    None,
                    context,
                )
            g = DelegationGrant.from_dict(explicit_delegation)
            if (
                not self._is_delegation_chain_valid(g)
                or g.to_subject.id != subject_value.id
                or not matches_resource_pattern(g.capability, res.id)
                or "read" not in g.operations
                or (bool(g.purpose) and g.purpose != purpose)
                or not _matches_scope(g.scope, scope)
            ):
                return (
                    Decision(
                        request_id=self._nonce(),
                        effect="deny",
                        reason_code="INVALID_DELEGATION",
                        matched_policies=[],
                        obligations=[],
                        policy_version=self.policy.version(),
                    ),
                    None,
                    context,
                )
            stored_grant = self._delegations.get(g.id)
            if stored_grant is None:
                return (
                    Decision(
                        request_id=self._nonce(),
                        effect="deny",
                        reason_code="INVALID_DELEGATION",
                        matched_policies=[],
                        obligations=[],
                        policy_version=self.policy.version(),
                    ),
                    None,
                    context,
                )
            merged_prov = _merge_provenance(context.get("provenance"), self._delegation_chain_provenance(stored_grant))
            eval_ctx = {**context, "provenance": merged_prov} if merged_prov else context
            req = AuthorizationRequest(
                subject=subject_value,
                operation="read",
                resource=ResourceRef(id=res.id, version=res.version),
                scope=scope,
                purpose=purpose,
                context=eval_ctx,
            )
            direct_decision = self.authorize_sync(req)
            if direct_decision.effect == "deny" and direct_decision.reason_code != "NO_MATCHING_ALLOW":
                return direct_decision, None, eval_ctx
            delegated = self._resolve_delegated_decision_sync(stored_grant, req, direct_decision)
            if delegated is None:
                if direct_decision.effect == "allow":
                    return (
                        Decision(
                            request_id=direct_decision.request_id,
                            effect="deny",
                            reason_code="DELEGATION_DENIED",
                            matched_policies=list(direct_decision.matched_policies),
                            obligations=copy.deepcopy(direct_decision.obligations),
                            policy_version=direct_decision.policy_version,
                            expires_at=direct_decision.expires_at,
                        ),
                        None,
                        eval_ctx,
                    )
                return direct_decision, None, eval_ctx
            combined = (
                self._merge_direct_and_delegated_decision(direct_decision, delegated)
                if direct_decision.effect == "allow"
                else delegated
            )
            return combined, stored_grant, eval_ctx

        req = AuthorizationRequest(
            subject=subject_value,
            operation="read",
            resource=ResourceRef(id=res.id, version=res.version),
            scope=scope,
            purpose=purpose,
            context=context,
        )
        decision = self.authorize_sync(req)
        if decision.effect == "allow":
            return decision, None, context
        if decision.reason_code == "NO_MATCHING_ALLOW" and subject_value.authenticated:
            for grant in self._active_delegations_for(subject_value.id, res.id, "read", purpose, scope):
                delegated = self._resolve_delegated_decision_sync(grant, req, decision)
                if delegated is not None:
                    merged_prov = _merge_provenance(context.get("provenance"), self._delegation_chain_provenance(grant))
                    eval_ctx = {**context, "provenance": merged_prov} if merged_prov else context
                    return delegated, grant, eval_ctx
        return decision, None, context

    def _authorize_read_or_delegated_sync(
        self,
        subject_value: Subject,
        res: Resource,
        context: RequestContext,
        scope: Scope | None = None,
    ) -> Decision:
        decision, _, _ = self._authorize_read_or_delegated_with_grant_sync(subject_value, res, context, scope)
        return decision

    def _active_delegations_for(
        self,
        subject_id: str,
        resource_id: str,
        operation: Operation,
        purpose: str | None = None,
        scope: Scope | None = None,
    ) -> list[DelegationGrant]:
        return [
            grant
            for grant in self._delegations.values()
            if grant.to_subject.id == subject_id
            and self._is_delegation_chain_valid(grant)
            and matches_resource_pattern(grant.capability, resource_id)
            and operation in grant.operations
            and (not grant.purpose or grant.purpose == purpose)
            and _matches_scope(grant.scope, scope)
        ]

    def _delegation_chain_for(self, grant: DelegationGrant) -> list[str]:
        chain = self._resolve_delegation_chain(grant)
        return [g.id for g in chain] if chain else [grant.id]

    async def discover(
        self,
        *,
        subject: Subject,
        context: RequestContext | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
    ) -> list[AuthorizedResource]:
        ctx = dict(context or {})
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        output: list[AuthorizedResource] = []
        for res in self._resources.values():
            auth_req = AuthorizationRequest(
                subject=subject,
                operation="discover",
                resource=ResourceRef(id=res.id, version=res.version),
                scope=scope,
                purpose=eff_purpose,
                context=ctx,
            )
            d = await self.authorize(auth_req)
            allowed = d.effect == "allow"
            if not allowed and d.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
                grants = self._active_delegations_for(subject.id, res.id, "discover", eff_purpose, scope)
                allowed = any(self._resolve_delegated_decision_sync(g, auth_req, d) is not None for g in grants)
            if allowed:
                output.append(
                    AuthorizedResource(
                        ref=ResourceRef(id=res.id, version=res.version),
                        type=res.type,
                        visibility="listed",
                        sensitivity=res.sensitivity,
                        description=res.description,
                        capabilities=[],
                    )
                )
        return output

    async def project(
        self,
        *,
        subject: Subject,
        context: RequestContext | None = None,
        goal: str | None = None,
        scope: Scope | None = None,
        issue_tokens: bool = True,
    ) -> AuthorizedView:
        self._prune_expired_action_tokens()
        ctx = dict(context or {})
        purpose = ctx.get("purpose")
        resources_out: list[AuthorizedResource] = []
        capabilities_out: list[AuthorizedCapability] = []

        for res in self._resources.values():
            ref = ResourceRef(id=res.id, version=res.version)
            discover_req = AuthorizationRequest(subject=subject, operation="discover", resource=ref, scope=scope, purpose=purpose, context=ctx)
            discover = await self.authorize(discover_req)
            discover_allowed = discover.effect == "allow"
            if not discover_allowed and discover.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
                d_grants = self._active_delegations_for(subject.id, res.id, "discover", purpose, scope)
                r_grants = self._active_delegations_for(subject.id, res.id, "read", purpose, scope)
                read_base_req = AuthorizationRequest(subject=subject, operation="read", resource=ref, scope=scope, purpose=purpose, context=ctx)
                discover_allowed = any(
                    self._resolve_delegated_decision_sync(g, discover_req, discover) is not None for g in d_grants
                ) or any(
                    self._resolve_delegated_decision_sync(g, read_base_req, discover) is not None for g in r_grants
                )
            if not discover_allowed:
                continue

            visibility: Visibility = "listed"
            schema: JsonSchema | None = None
            inspect_req = AuthorizationRequest(subject=subject, operation="inspect", resource=ref, scope=scope, purpose=purpose, context=ctx)
            inspect_d = await self.authorize(inspect_req)
            inspect_allowed = inspect_d.effect == "allow" or (
                inspect_d.reason_code == "NO_MATCHING_ALLOW"
                and subject.authenticated
                and any(
                    self._resolve_delegated_decision_sync(g, inspect_req, inspect_d) is not None
                    for g in self._active_delegations_for(subject.id, res.id, "inspect", purpose, scope)
                )
            )
            if inspect_allowed:
                visibility = "inspectable"
                schema = res.schema

            read_req = AuthorizationRequest(subject=subject, operation="read", resource=ref, scope=scope, purpose=purpose, context=ctx)
            read_d = await self.authorize(read_req)
            if read_d.effect != "allow" and read_d.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
                for grant in self._active_delegations_for(subject.id, res.id, "read", purpose, scope):
                    delegated_read = self._resolve_delegated_decision_sync(grant, read_req, read_d)
                    if delegated_read is not None:
                        read_d = delegated_read
                        break

            fields: list[FieldPermission] | None = None
            if read_d.effect == "allow":
                visibility = "readable"
                schema = res.schema
                redacted_list = list(
                    dict.fromkeys(
                        p
                        for ob in read_d.obligations
                        if ob.get("type") == "redact"
                        for p in ob.get("fields", [])
                    )
                )
                redacted_set = set(redacted_list)
                update_allowed = (
                    self.authorize_sync(
                        AuthorizationRequest(
                            subject=subject,
                            operation="update",
                            resource=ref,
                            scope=scope,
                            purpose=purpose,
                            context=ctx,
                        )
                    ).effect
                    == "allow"
                )
                perm_list: list[FieldPermission] = [
                    FieldPermission(path=p, readable=False, writable=False) for p in redacted_list
                ]
                if update_allowed and isinstance(res.schema, Mapping) and isinstance(res.schema.get("properties"), Mapping):
                    for key in res.schema["properties"].keys():
                        if key not in redacted_set:
                            perm_list.append(FieldPermission(path=str(key), readable=True, writable=True))
                fields = perm_list

            resources_out.append(
                AuthorizedResource(
                    ref=ref,
                    type=res.type,
                    visibility=visibility,
                    sensitivity=res.sensitivity,
                    description=res.description,
                    schema=schema,
                    metadata=res.metadata,
                    fields=fields,
                    capabilities=[],
                )
            )

        for cap in self._capabilities.values():
            op = cap.operation
            ref = ResourceRef(id=cap.id, version=cap.version)
            cap_req = AuthorizationRequest(subject=subject, operation=op, resource=ref, scope=scope, purpose=purpose, context=ctx)
            d = await self.authorize(cap_req)
            if d.effect != "allow" and d.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
                for grant in self._active_delegations_for(subject.id, cap.id, op, purpose, scope):
                    delegated_cap = self._resolve_delegated_decision_sync(grant, cap_req, d)
                    if delegated_cap is not None:
                        d = delegated_cap
                        break
            if d.effect == "allow":
                action_token: str | None = None
                if issue_tokens:
                    action_token = _b64url_encode(secrets.token_bytes(24))
                    audience = str(ctx.get("channel") or "default")
                    self._store_action_token(
                        action_token,
                        _ActionTokenEntry(
                            capability=cap.id,
                            subject_id=subject.id,
                            policy_version=d.policy_version,
                            audience=audience,
                            expires_at=dt_to_epoch_ms(self._clock()) + 5 * 60_000,
                        ),
                    )
                authorized = AuthorizedCapability(
                    id=cap.id,
                    operation=cap.operation,
                    description=cap.description,
                    input_schema=cap.input_schema,
                    output_schema=cap.output_schema,
                    risk=cap.risk,
                    side_effects=list(cap.side_effects),
                    confirmation=cap.confirmation,
                    reversibility=cap.reversibility,
                    ui_hints=cap.ui_hints,
                    obligations=copy.deepcopy(d.obligations),
                    action_token=action_token,
                    provenance_tags=list(cap.provenance_tags) if cap.provenance_tags else None,
                )
                capabilities_out.append(authorized)
                parent = next((r for r in resources_out if r.ref.id == cap.id), None)
                if parent is not None:
                    parent.capabilities.append(authorized)
                    if parent.type == "capability" and parent.visibility != "readable":
                        parent.visibility = "usable"

        global_obligations: list[Obligation] = [
            copy.deepcopy(ob)
            for r in self._escalate_rules_for(
                AuthorizationRequest(
                    subject=subject,
                    operation="execute",
                    resource=ResourceRef(id="*"),
                    scope=scope,
                    purpose=purpose,
                    context=ctx,
                )
            )
            for ob in (r.obligations or [])
        ]

        return AuthorizedView(
            view_id=self._nonce(),
            subject_id=subject.id,
            goal=goal,
            purpose=purpose,
            generated_at=to_iso_ms(self._clock()),
            policy_version=self.policy.version(),
            resources=resources_out,
            capabilities=capabilities_out,
            global_obligations=global_obligations,
        )

    async def issue_capability_action_token(
        self,
        *,
        subject: Subject,
        capability: str,
        context: RequestContext | None = None,
        scope: Scope | None = None,
    ) -> str | None:
        """Mint a single actionToken for one authorized capability without re-projecting all capabilities."""
        cap = self._capabilities.get(capability)
        if cap is None:
            return None
        self._prune_expired_action_tokens()
        ctx = dict(context or {})
        purpose = ctx.get("purpose")
        op = cap.operation
        ref = ResourceRef(id=cap.id, version=cap.version)
        cap_req = AuthorizationRequest(subject=subject, operation=op, resource=ref, scope=scope, purpose=purpose, context=ctx)
        d = await self.authorize(cap_req)
        if d.effect != "allow" and d.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
            for grant in self._active_delegations_for(subject.id, cap.id, op, purpose, scope):
                delegated_cap = self._resolve_delegated_decision_sync(grant, cap_req, d)
                if delegated_cap is not None:
                    d = delegated_cap
                    break
        if d.effect != "allow":
            return None
        action_token = _b64url_encode(secrets.token_bytes(24))
        audience = str(ctx.get("channel") or "default")
        self._store_action_token(
            action_token,
            _ActionTokenEntry(
                capability=cap.id,
                subject_id=subject.id,
                policy_version=d.policy_version,
                audience=audience,
                expires_at=dt_to_epoch_ms(self._clock()) + 5 * 60_000,
            ),
        )
        return action_token

    def _build_quota_checks(
        self,
        subject_ids: str | Sequence[str],
        target_id: str,
        obligations: Sequence[Obligation],
        context: RequestContext,
    ) -> tuple[bool, str | None, list[dict[str, Any]]]:
        subjects = [subject_ids] if isinstance(subject_ids, str) else list(subject_ids)
        checks: list[dict[str, Any]] = []
        seen_rate_keys: set[str] = set()
        seen_budget_keys: set[str] = set()
        for ob in obligations:
            ob_type = ob.get("type")
            if ob_type == "rate_limit":
                max_calls = ob["maxCalls"]
                window_ms = ob["windowMs"]
                for sid in subjects:
                    key = f"{sid}:{target_id}:{window_ms}:{max_calls}"
                    if key in seen_rate_keys:
                        continue
                    seen_rate_keys.add(key)
                    checks.append({"kind": "rate_limit", "key": key, "maxCalls": max_calls, "windowMs": window_ms})
            elif ob_type == "budget_cap":
                max_units = ob["maxUnits"]
                window_ms = ob.get("windowMs", ob.get("window_ms"))
                units = context.get("budgetUnits", context.get("budget_units", 1))
                if units is None:
                    units = 1
                if not _is_int_strict(units) or int(units) < 1 or int(units) > (1 << 53) - 1:
                    return False, "INVALID_BUDGET_UNITS", []
                units_int = int(units)
                for sid in subjects:
                    key = f"{sid}:{target_id}:{window_ms if window_ms is not None else 'total'}:{max_units}"
                    if key in seen_budget_keys:
                        continue
                    seen_budget_keys.add(key)
                    checks.append(
                        {
                            "kind": "budget_cap",
                            "key": key,
                            "maxUnits": max_units,
                            "units": units_int,
                            "windowMs": window_ms,
                        }
                    )
        return True, None, checks

    def _prune_expired_quota_buckets(self, now_ms: int) -> None:
        for k, timestamps in list(self._rate_limit_windows.items()):
            # Format: sid:target:window_ms:max_calls
            parts = k.rsplit(":", 2)
            try:
                win = int(parts[1])
            except Exception:
                continue
            active = [ts for ts in timestamps if now_ms - ts < win]
            if not active:
                self._rate_limit_windows.pop(k, None)
            elif len(active) != len(timestamps):
                self._rate_limit_windows[k] = active
        for k, (spent, start_ms) in list(self._budget_spent.items()):
            parts = k.rsplit(":", 2)
            if parts[1] == "total":
                continue
            try:
                win = int(parts[1])
            except Exception:
                continue
            if win > 0 and now_ms - start_ms >= win:
                self._budget_spent.pop(k, None)

    def _evaluate_quotas(
        self,
        subject_ids: str | Sequence[str],
        target_id: str,
        obligations: Sequence[Obligation],
        context: RequestContext,
    ) -> tuple[bool, str | None, dict[str, list[int]], dict[str, tuple[int, int]]]:
        ok, err_reason, checks = self._build_quota_checks(subject_ids, target_id, obligations, context)
        if not ok:
            return False, err_reason, {}, {}
        pending_rate_limits: dict[str, list[int]] = {}
        pending_budgets: dict[str, tuple[int, int]] = {}
        now_ms = dt_to_epoch_ms(self._clock())
        pruned = False
        for chk in checks:
            if chk["kind"] == "rate_limit":
                key = chk["key"]
                window_ms = chk["windowMs"]
                max_calls = chk["maxCalls"]
                if key not in self._rate_limit_windows and len(self._rate_limit_windows) >= MAX_RATE_LIMIT_KEYS:
                    if not pruned:
                        self._prune_expired_quota_buckets(now_ms)
                        pruned = True
                    if len(self._rate_limit_windows) >= MAX_RATE_LIMIT_KEYS:
                        return False, "RATE_LIMIT_EXCEEDED", {}, {}
                current = [ts for ts in self._rate_limit_windows.get(key, []) if now_ms - ts < window_ms]
                if len(current) >= max_calls:
                    return False, "RATE_LIMIT_EXCEEDED", {}, {}
                pending_rate_limits[key] = [*current, now_ms]
            else:
                key = chk["key"]
                window_ms = chk["windowMs"]
                max_units = chk["maxUnits"]
                units_int = chk["units"]
                if key not in self._budget_spent and len(self._budget_spent) >= MAX_BUDGET_KEYS:
                    if not pruned:
                        self._prune_expired_quota_buckets(now_ms)
                        pruned = True
                    if len(self._budget_spent) >= MAX_BUDGET_KEYS:
                        return False, "BUDGET_EXCEEDED", {}, {}
                existing = self._budget_spent.get(key)
                expired = (
                    existing is not None
                    and _is_finite_number(window_ms)
                    and window_ms > 0
                    and (now_ms - existing[1] >= window_ms)
                )
                spent = 0 if (existing is None or expired) else existing[0]
                window_start_ms = now_ms if (existing is None or expired) else existing[1]
                if spent + units_int > max_units:
                    return False, "BUDGET_EXCEEDED", {}, {}
                pending_budgets[key] = (spent + units_int, window_start_ms)
        return True, None, pending_rate_limits, pending_budgets

    def _commit_quotas(
        self,
        pending_rate_limits: Mapping[str, list[int]],
        pending_budgets: Mapping[str, tuple[int, int]],
    ) -> None:
        for key, nxt in pending_rate_limits.items():
            self._rate_limit_windows[key] = nxt
            self._rate_limit_windows.move_to_end(key)
        for key, nxt in pending_budgets.items():
            self._budget_spent[key] = nxt
            self._budget_spent.move_to_end(key)

    async def _precheck_quotas_durable(
        self,
        subject_ids: str | Sequence[str],
        target_id: str,
        obligations: Sequence[Obligation],
        context: RequestContext,
    ) -> tuple[bool, str | None]:
        ok, reason, checks = self._build_quota_checks(subject_ids, target_id, obligations, context)
        if not ok:
            return False, reason
        if not checks:
            return True, None
        if self._persistence is not None and hasattr(self._persistence, "check_quotas") and callable(self._persistence.check_quotas):
            try:
                res = await self._persistence.check_quotas(checks, dt_to_epoch_ms(self._clock()))
                if not res.get("ok"):
                    return False, str(res.get("reasonCode") or "RATE_LIMIT_EXCEEDED")
                return True, None
            except Exception as exc:
                logger.error("Grantbound persistence check_quotas failed: %s", exc)
                return False, "RATE_LIMIT_EXCEEDED"
        mem_ok, mem_reason, _, _ = self._evaluate_quotas(subject_ids, target_id, obligations, context)
        return mem_ok, mem_reason

    async def _consume_quotas_durable(
        self,
        subject_ids: str | Sequence[str],
        target_id: str,
        obligations: Sequence[Obligation],
        context: RequestContext,
    ) -> tuple[bool, str | None]:
        ok, reason, checks = self._build_quota_checks(subject_ids, target_id, obligations, context)
        if not ok:
            return False, reason
        if not checks:
            return True, None
        if self._persistence is not None and hasattr(self._persistence, "consume_quotas") and callable(self._persistence.consume_quotas):
            try:
                res = await self._persistence.consume_quotas(checks, dt_to_epoch_ms(self._clock()))
                if not res.get("ok"):
                    return False, str(res.get("reasonCode") or "RATE_LIMIT_EXCEEDED")
                return True, None
            except Exception as exc:
                logger.error("Grantbound persistence consume_quotas failed: %s", exc)
                return False, "RATE_LIMIT_EXCEEDED"
        mem_ok, mem_reason, pending_rl, pending_b = self._evaluate_quotas(subject_ids, target_id, obligations, context)
        if not mem_ok:
            return False, mem_reason
        self._commit_quotas(pending_rl, pending_b)
        return True, None

    async def prepare_read(
        self,
        *,
        subject: Subject,
        resource: str,
        context: RequestContext | None = None,
        query: dict[str, Any] | None = None,
        fields: list[str] | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
    ) -> PreparedReadResult:
        """Prepare a read() call on a data resource so human_review / confirmation obligations bind to a single-use request_id."""
        res = self._resources.get(resource)
        if res is None or res.read is None:
            raise RuntimeError("GB_RESOURCE_NOT_READABLE")
        try:
            snapped_query = _snapshot_plain_data(query) if query is not None else None
            snapped_fields = _snapshot_plain_data(fields) if fields is not None else None
            snapped_scope = _snapshot_plain_data(scope) if scope is not None else None
        except Exception:
            raise ValueError("GB_INVALID_INPUT:CIRCULAR_INPUT")
        ctx = dict(context or {})
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        eval_ctx = dict(ctx)
        if snapped_fields is not None:
            eval_ctx["fields"] = snapped_fields
        else:
            eval_ctx.pop("fields", None)
        ref = ResourceRef(id=res.id, version=res.version)
        auth_req = AuthorizationRequest(
            subject=subject,
            operation="read",
            resource=ref,
            scope=snapped_scope,
            purpose=eff_purpose,
            context=eval_ctx,
        )
        decision = await self.authorize(auth_req)
        if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
            for grant in self._active_delegations_for(subject.id, res.id, "read", eff_purpose, snapped_scope):
                delegated_dec = self._resolve_delegated_decision_sync(grant, auth_req, decision)
                if delegated_dec is not None:
                    decision = delegated_dec
                    break
        if decision.effect != "allow":
            raise PermissionError(f"GB_NOT_AUTHORIZED:{decision.reason_code}")

        read_input: dict[str, Any] = {}
        if snapped_query is not None:
            read_input["query"] = snapped_query
        if snapped_fields is not None:
            read_input["fields"] = snapped_fields
        if snapped_scope is not None:
            read_input["scope"] = snapped_scope

        base_binding: dict[str, Any] = {
            "capability": res.id,
            "operation": "read",
            "input": read_input,
            "policyVersion": decision.policy_version,
            "subjectId": subject.id,
        }
        if snapped_scope is not None:
            base_binding["scope"] = snapped_scope
        if eff_purpose is not None:
            base_binding["purpose"] = eff_purpose
        base_input_hash = canonical_confirmation_hash(base_binding, self._confirmation_key)
        input_hash = canonical_confirmation_hash(
            {**base_binding, "requestId": decision.request_id},
            self._confirmation_key,
        )
        expires_at = dt_to_epoch_ms(self._clock()) + DEFAULT_PREPARED_TTL_MS
        self._prune_expired_prepared()
        if self._persistence is not None:
            await self._persistence.save_prepared_action(
                {
                    "requestId": decision.request_id,
                    "subjectId": subject.id,
                    "capabilityId": res.id,
                    "inputHash": input_hash,
                    "input": {},
                    "decision": decision.to_dict(),
                    "policyVersion": decision.policy_version,
                    "expiresAt": to_iso_ms(epoch_ms_to_dt(expires_at)),
                }
            )
        _set_bounded(
            self._prepared,
            decision.request_id,
            _PreparedEntry(
                decision=decision,
                subject_id=subject.id,
                capability_id=res.id,
                operation="read",
                input_hash=input_hash,
                base_input_hash=base_input_hash,
                expires_at=expires_at,
            ),
            MAX_PREPARED_ENTRIES,
        )
        _set_bounded(self._prepared_by_hash, input_hash, decision.request_id, MAX_PREPARED_ENTRIES)
        requires_conf = self._obligations_require_confirmation(decision.obligations)
        prep_req = PreparedReadRequest(
            request_id=decision.request_id,
            subject=subject,
            resource=resource,
            query=snapped_query,
            fields=snapped_fields,
            scope=snapped_scope,
            purpose=eff_purpose,
            context=eval_ctx,
        )
        return PreparedReadResult(
            request=prep_req,
            input_hash=input_hash,
            obligations=copy.deepcopy(decision.obligations),
            requires_confirmation=requires_conf,
        )

    async def read(
        self,
        request: PreparedReadRequest | Mapping[str, Any] | None = None,
        *,
        request_id: str | None = None,
        subject: Subject | None = None,
        resource: str | None = None,
        context: RequestContext | None = None,
        query: dict[str, Any] | None = None,
        fields: list[str] | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
        delegation: DelegationGrant | Mapping[str, Any] | None = None,
        confirmation: Confirmation | Mapping[str, Any] | None = None,
    ) -> ReadResult:
        if isinstance(request, PreparedReadRequest):
            request_id = request_id if request_id is not None else request.request_id
            subject = subject if subject is not None else request.subject
            resource = resource if resource is not None else request.resource
            context = context if context is not None else request.context
            query = query if query is not None else request.query
            fields = fields if fields is not None else request.fields
            scope = scope if scope is not None else request.scope
            purpose = purpose if purpose is not None else request.purpose
        elif isinstance(request, Mapping):
            request_id = request_id if request_id is not None else request.get("request_id", request.get("requestId"))
            if subject is None and "subject" in request:
                subject = Subject.from_dict(request["subject"])
            resource = resource if resource is not None else request.get("resource")
            context = context if context is not None else request.get("context")
            query = query if query is not None else request.get("query")
            fields = fields if fields is not None else request.get("fields")
            scope = scope if scope is not None else request.get("scope")
            purpose = purpose if purpose is not None else request.get("purpose")
            delegation = delegation if delegation is not None else request.get("delegation")
            confirmation = confirmation if confirmation is not None else request.get("confirmation")

        if subject is None or resource is None:
            raise ValueError("GB_INVALID_INPUT:subject and resource are required")

        res = self._resources.get(resource)
        if res is None or res.read is None:
            raise RuntimeError("GB_RESOURCE_NOT_READABLE")

        ctx = dict(context or {})
        try:
            snapped_query = _snapshot_plain_data(query) if query is not None else None
            snapped_fields = _snapshot_plain_data(fields) if fields is not None else None
            snapped_scope = _snapshot_plain_data(scope) if scope is not None else None
        except Exception:
            denied_dec = Decision(
                request_id=request_id or self._nonce(),
                effect="deny",
                reason_code="INVALID_INPUT",
                matched_policies=[],
                obligations=[],
                policy_version=self.policy.version(),
            )
            await self._record_denied(
                actor=_receipt_actor(subject),
                capability=res.id,
                operation="read",
                resource_refs=[ResourceRef(id=res.id)],
                decision=denied_dec,
                denied_subject=subject,
            )
            raise ValueError("GB_INVALID_INPUT:CIRCULAR_INPUT")
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        # Always bind eval_ctx["fields"] strictly to snapped_fields (never allow pre-populated context["fields"] to bypass fieldsWithin)
        base_eval_ctx = dict(ctx)
        if snapped_fields is not None:
            base_eval_ctx["fields"] = snapped_fields
        else:
            base_eval_ctx.pop("fields", None)

        decision, used_grant, eval_ctx = self._authorize_read_or_delegated_with_grant_sync(
            subject, res, base_eval_ctx, snapped_scope, eff_purpose, delegation
        )
        if request_id is not None:
            decision = Decision(
                request_id=request_id,
                effect=decision.effect,
                reason_code=decision.reason_code,
                matched_policies=list(decision.matched_policies),
                obligations=copy.deepcopy(decision.obligations),
                policy_version=decision.policy_version,
                expires_at=decision.expires_at,
                field_filter=decision.field_filter,
            )

        obo_raw = eval_ctx.get("onBehalfOf", eval_ctx.get("on_behalf_of"))
        obo = ActorRef.from_dict(obo_raw) if obo_raw is not None else None
        caller_prov = _merge_provenance(eval_ctx.get("provenance"))
        prov_opt = caller_prov if caller_prov else None

        if decision.effect != "allow":
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                capability=res.id,
                operation="read",
                resource_refs=[ResourceRef(id=res.id)],
                provenance=prov_opt,
                decision=decision,
                denied_subject=subject,
            )
            raise PermissionError(f"GB_NOT_AUTHORIZED:{decision.reason_code}")

        read_input: dict[str, Any] = {}
        if snapped_query is not None:
            read_input["query"] = snapped_query
        if snapped_fields is not None:
            read_input["fields"] = snapped_fields
        if snapped_scope is not None:
            read_input["scope"] = snapped_scope

        base_read_binding: dict[str, Any] = {
            "capability": res.id,
            "operation": "read",
            "input": read_input,
            "policyVersion": decision.policy_version,
            "subjectId": subject.id,
        }
        if snapped_scope is not None:
            base_read_binding["scope"] = snapped_scope
        if eff_purpose is not None:
            base_read_binding["purpose"] = eff_purpose
        base_read_input_hash = canonical_confirmation_hash(base_read_binding, self._confirmation_key)
        expected_read_confirm_hash = (
            canonical_confirmation_hash({**base_read_binding, "requestId": request_id}, self._confirmation_key)
            if request_id is not None
            else base_read_input_hash
        )
        bound_prepared_read_id: str | None = None
        conf_obj = Confirmation.from_dict(confirmation) if confirmation is not None else None
        now_ms = dt_to_epoch_ms(self._clock())

        async def _deny_read(reason: str, input_hash: str) -> NoReturn:
            denied_dec = Decision(
                request_id=decision.request_id,
                effect="deny",
                reason_code=reason,
                matched_policies=list(decision.matched_policies),
                obligations=copy.deepcopy(decision.obligations),
                policy_version=decision.policy_version,
                expires_at=decision.expires_at,
            )
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                capability=res.id,
                operation="read",
                resource_refs=[ResourceRef(id=res.id)],
                provenance=prov_opt,
                input_hash=input_hash,
                decision=denied_dec,
                denied_subject=subject,
            )
            raise PermissionError(f"GB_NOT_AUTHORIZED:{reason}")

        if request_id:
            if request_id in self._consumed_prepared_ids:
                await _deny_read("PREPARED_DECISION_STALE", base_read_input_hash)
            mem_prepared = self._prepared.get(request_id)
            if mem_prepared is not None:
                bound_prepared_read_id = request_id
                if (
                    mem_prepared.decision.policy_version != self.policy.version()
                    or mem_prepared.subject_id != subject.id
                    or mem_prepared.capability_id != res.id
                    or not hashes_match(mem_prepared.input_hash, expected_read_confirm_hash)
                    or mem_prepared.expires_at <= now_ms
                ):
                    await _deny_read("PREPARED_DECISION_STALE", base_read_input_hash)
            elif self._persistence is not None:
                try:
                    persisted = await self._persistence.prepared_action(request_id)
                except Exception as exc:
                    logger.error("Grantbound persistence prepared_action lookup failed on read(): %s", exc)
                    await _deny_read("PREPARED_DECISION_STALE", base_read_input_hash)
                if persisted is not None:
                    bound_prepared_read_id = request_id
                    raw_exp = persisted.get("expiresAt")
                    exp_ms = parse_timestamp_ms(raw_exp) if raw_exp is not None else math.inf
                    if (
                        persisted.get("policyVersion") != self.policy.version()
                        or bool(persisted.get("consumedAt"))
                        or persisted.get("subjectId") != subject.id
                        or persisted.get("capabilityId") != res.id
                        or not hashes_match(str(persisted.get("inputHash", "")), expected_read_confirm_hash)
                        or (not math.isfinite(exp_ms) and raw_exp is not None)
                        or exp_ms <= now_ms
                    ):
                        await _deny_read("PREPARED_DECISION_STALE", base_read_input_hash)
        elif conf_obj is not None:
            if await self._is_confirmation_hash_consumed(conf_obj.input_hash):
                await _deny_read("PREPARED_DECISION_STALE", base_read_input_hash)
            mapped_id = self._prepared_by_hash.get(conf_obj.input_hash)
            if mapped_id is not None:
                mem_prepared = self._prepared.get(mapped_id)
                if (
                    mem_prepared is None
                    or mapped_id in self._consumed_prepared_ids
                    or mem_prepared.decision.policy_version != self.policy.version()
                    or mem_prepared.subject_id != subject.id
                    or mem_prepared.capability_id != res.id
                    or not hashes_match(mem_prepared.base_input_hash, base_read_input_hash)
                    or mem_prepared.expires_at <= now_ms
                ):
                    await _deny_read("PREPARED_DECISION_STALE", base_read_input_hash)
                bound_prepared_read_id = mapped_id
                expected_read_confirm_hash = mem_prepared.input_hash
            elif self._persistence is not None and hasattr(self._persistence, "prepared_action_by_input_hash"):
                try:
                    persisted_by_hash = await self._persistence.prepared_action_by_input_hash(conf_obj.input_hash)
                except Exception as exc:
                    logger.error("Grantbound persistence prepared_action_by_input_hash failed on read(): %s", exc)
                    await _deny_read("PREPARED_DECISION_STALE", base_read_input_hash)
                if persisted_by_hash is not None:
                    raw_exp = persisted_by_hash.get("expiresAt")
                    exp_ms = parse_timestamp_ms(raw_exp) if raw_exp is not None else math.inf
                    if (
                        bool(persisted_by_hash.get("consumedAt"))
                        or persisted_by_hash.get("policyVersion") != self.policy.version()
                        or (not math.isfinite(exp_ms) and raw_exp is not None)
                        or exp_ms <= now_ms
                    ):
                        await _deny_read("PREPARED_DECISION_STALE", base_read_input_hash)
                    p_req_id = str(persisted_by_hash["requestId"])
                    p_hash = str(persisted_by_hash.get("inputHash", ""))
                    req_bound = canonical_confirmation_hash({**base_read_binding, "requestId": p_req_id}, self._confirmation_key)
                    if (
                        persisted_by_hash.get("subjectId") != subject.id
                        or persisted_by_hash.get("capabilityId") != res.id
                        or (not hashes_match(p_hash, req_bound) and not hashes_match(p_hash, base_read_input_hash))
                    ):
                        await _deny_read("CONFIRMATION_REQUIRED", base_read_input_hash)
                    bound_prepared_read_id = p_req_id
                    expected_read_confirm_hash = p_hash

        quota_subjects = self._quota_subjects_for(subject.id, used_grant)
        requires_read_conf = self._obligations_require_confirmation(decision.obligations)
        if requires_read_conf:
            is_hr = any(
                ob.get("type") == "human_review" or (ob.get("type") == "require_confirmation" and ob.get("mode") == "human_review")
                for ob in decision.obligations
            )
            synthetic_cap = Capability(
                id=res.id,
                type="capability",
                version=res.version,
                sensitivity=res.sensitivity,
                schema=res.schema,
                operation="read",
                input_schema=res.schema,
                output_schema=res.schema,
                side_effects=[],
                risk="medium",
                confirmation="human_review" if is_hr else "explicit",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: None,
            )
            synthetic_exec_req = ExecutionRequest(
                request_id=request_id,
                subject=subject,
                capability=res.id,
                operation="read",
                input=read_input,
                scope=snapped_scope,
                purpose=eff_purpose,
                confirmation=conf_obj,
                context=eval_ctx,
            )
            if not await self._verify_confirmation(conf_obj, expected_read_confirm_hash, synthetic_exec_req, synthetic_cap, decision):
                await _deny_read("CONFIRMATION_REQUIRED", expected_read_confirm_hash)
            # Pre-check quotas before consuming single-use confirmation
            pre_ok, pre_reason = await self._precheck_quotas_durable(quota_subjects, res.id, decision.obligations, eval_ctx)
            if not pre_ok:
                await _deny_read(pre_reason or "RATE_LIMIT_EXCEEDED", expected_read_confirm_hash)
            # Enforce single-use confirmation on read() (prepared or unprepared, including unprepared with request_id)
            if bound_prepared_read_id is not None:
                if bound_prepared_read_id in self._consumed_prepared_ids:
                    await _deny_read("PREPARED_DECISION_STALE", expected_read_confirm_hash)
                self._prepared.pop(bound_prepared_read_id, None)
                if self._prepared_by_hash.get(expected_read_confirm_hash) == bound_prepared_read_id:
                    del self._prepared_by_hash[expected_read_confirm_hash]
                _add_bounded(self._consumed_prepared_ids, bound_prepared_read_id, MAX_CONSUMED_PREPARED)
                marked = await self._mark_confirmation_hash_consumed(expected_read_confirm_hash)
                if self._persistence is not None and hasattr(self._persistence, "consume_prepared_action"):
                    try:
                        consumed = await self._persistence.consume_prepared_action(bound_prepared_read_id)
                        if consumed is False:
                            await _deny_read("PREPARED_DECISION_STALE", expected_read_confirm_hash)
                    except PermissionError:
                        raise
                    except Exception as exc:
                        logger.error("Grantbound persistence consume_prepared_action failed on read(): %s", exc)
                        await _deny_read("PREPARED_DECISION_STALE", expected_read_confirm_hash)
                elif not marked:
                    await _deny_read("PREPARED_DECISION_STALE", expected_read_confirm_hash)
            elif conf_obj is not None:
                if await self._is_confirmation_hash_consumed(conf_obj.input_hash):
                    await _deny_read("PREPARED_DECISION_STALE", expected_read_confirm_hash)
                ok = await self._mark_confirmation_hash_consumed(conf_obj.input_hash)
                if not ok:
                    await _deny_read("PREPARED_DECISION_STALE", expected_read_confirm_hash)

        # Atomically evaluate AND commit quotas AFTER all awaits
        ok_quota, quota_reason = await self._consume_quotas_durable(quota_subjects, res.id, decision.obligations, eval_ctx)
        if not ok_quota:
            await _deny_read(quota_reason or "RATE_LIMIT_EXCEEDED", expected_read_confirm_hash)

        raw = await maybe_await(
            res.read(
                {
                    "subject": subject,
                    "query": snapped_query,
                    "fields": snapped_fields,
                    "scope": snapped_scope,
                    "context": eval_ctx,
                }
            )
        )
        redact_fields = [p for ob in decision.obligations if ob.get("type") == "redact" for p in ob.get("fields", [])]
        items = [redact_value(item, redact_fields) for item in raw]
        prov_tags = _merge_provenance(res.provenance_tags, ["restricted_data"] if res.sensitivity == "restricted" else None)
        receipt_prov = _merge_provenance(caller_prov, prov_tags)
        receipt = await self._record(
            status="succeeded",
            actor=_receipt_actor(subject),
            on_behalf_of=obo,
            delegation_chain=self._delegation_chain_for(used_grant) if used_grant is not None else None,
            approved_by=conf_obj.confirmed_by if conf_obj is not None else None,
            provenance=receipt_prov if receipt_prov else None,
            capability=res.id,
            operation="read",
            resource_refs=[ResourceRef(id=res.id)],
            input_hash=_hash_value(read_input, self._confirmation_key),
            decision=decision,
        )
        return ReadResult(items=items, receipt_id=receipt.id, provenance_tags=prov_tags)

    async def prepare(
        self,
        *,
        subject: Subject,
        capability: str,
        input: Any,
        context: RequestContext | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
    ) -> PreparedActionResult:
        cap = self._capabilities.get(capability)
        if cap is None:
            raise KeyError("GB_CAPABILITY_NOT_FOUND")
        try:
            snapped_input = _snapshot_plain_data(input)
            snapped_scope = _snapshot_plain_data(scope) if scope is not None else None
        except Exception:
            raise ValueError("GB_INVALID_INPUT:CIRCULAR_INPUT")
        errors = validate_schema(snapped_input, cap.input_schema)
        if errors:
            raise ValueError(f"GB_INVALID_INPUT:{';'.join(errors)}")
        ctx = dict(context or {})
        op = cap.operation
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        ref = ResourceRef(id=cap.id, version=cap.version)
        auth_req = AuthorizationRequest(
            subject=subject,
            operation=op,
            resource=ref,
            scope=snapped_scope,
            proposed_input=snapped_input,
            purpose=eff_purpose,
            context=ctx,
        )
        decision = await self.authorize(auth_req)
        if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
            for grant in self._active_delegations_for(subject.id, cap.id, op, eff_purpose, snapped_scope):
                delegated_dec = self._resolve_delegated_decision_sync(grant, auth_req, decision)
                if delegated_dec is not None:
                    decision = delegated_dec
                    break
        if decision.effect != "allow":
            raise PermissionError(f"GB_NOT_AUTHORIZED:{decision.reason_code}")

        base_binding: dict[str, Any] = {
            "capability": cap.id,
            "operation": op,
            "input": snapped_input,
            "policyVersion": decision.policy_version,
            "subjectId": subject.id,
        }
        if snapped_scope is not None:
            base_binding["scope"] = snapped_scope
        if eff_purpose is not None:
            base_binding["purpose"] = eff_purpose
        base_input_hash = canonical_confirmation_hash(base_binding, self._confirmation_key)
        # Bind prepared inputHash to the unique decision.request_id so re-prepare() yields a distinct hash
        # and can NEVER replay a previously approved confirmation.
        input_hash = canonical_confirmation_hash(
            {**base_binding, "requestId": decision.request_id},
            self._confirmation_key,
        )
        expires_at = dt_to_epoch_ms(self._clock()) + DEFAULT_PREPARED_TTL_MS
        self._prune_expired_prepared()
        if self._persistence is not None:
            await self._persistence.save_prepared_action(
                {
                    "requestId": decision.request_id,
                    "subjectId": subject.id,
                    "capabilityId": cap.id,
                    "inputHash": input_hash,
                    "input": {},
                    "decision": decision.to_dict(),
                    "policyVersion": decision.policy_version,
                    "expiresAt": to_iso_ms(epoch_ms_to_dt(expires_at)),
                }
            )
        _set_bounded(
            self._prepared,
            decision.request_id,
            _PreparedEntry(
                decision=decision,
                subject_id=subject.id,
                capability_id=cap.id,
                operation=op,
                input_hash=input_hash,
                base_input_hash=base_input_hash,
                expires_at=expires_at,
            ),
            MAX_PREPARED_ENTRIES,
        )
        _set_bounded(self._prepared_by_hash, input_hash, decision.request_id, MAX_PREPARED_ENTRIES)

        exec_req = ExecutionRequest(
            request_id=decision.request_id,
            subject=subject,
            capability=cap.id,
            operation=op,
            resource=ref,
            input=snapped_input,
            scope=snapped_scope,
            purpose=eff_purpose,
            context=ctx,
        )
        return PreparedActionResult(
            request=exec_req,
            input_hash=input_hash,
            preview=PreparedPreview(
                capability=cap.id,
                input=snapped_input,
                side_effects=list(cap.side_effects),
                risk=cap.risk,
                ui_hints=cap.ui_hints,
            ),
            obligations=copy.deepcopy(decision.obligations),
            requires_confirmation=self.requires_confirmation(cap, decision),
        )

    async def _verify_confirmation(
        self,
        confirmation: Confirmation | None,
        input_hash: str,
        request: ExecutionRequest,
        cap: Capability,
        decision: Decision,
    ) -> bool:
        if confirmation is None or not hashes_match(confirmation.input_hash, input_hash):
            return False
        requires_human_review = cap.confirmation == "human_review" or any(
            ob.get("type") == "human_review"
            or (ob.get("type") == "require_confirmation" and ob.get("mode") == "human_review")
            for ob in decision.obligations
        )
        if requires_human_review:
            if request.subject.type == "user" and request.subject.authenticated and confirmation.confirmed_by == request.subject.id:
                return bool(
                    await maybe_await(
                        self._approver_policy(
                            ApproverContext(subject=request.subject, approver=request.subject, capability=cap, input=request.input)
                        )
                    )
                )
            approver = confirmation.approver_subject
            if (
                approver is not None
                and approver.id == confirmation.confirmed_by
                and approver.authenticated
                and approver.type == "user"
            ):
                return bool(
                    await maybe_await(
                        self._approver_policy(
                            ApproverContext(subject=request.subject, approver=approver, capability=cap, input=request.input)
                        )
                    )
                )
            return False

        # Unconditionally require authenticated approver before invoking approver_policy (H-10)
        if confirmation.confirmed_by == request.subject.id:
            if not request.subject.authenticated:
                return False
            return bool(
                await maybe_await(
                    self._approver_policy(
                        ApproverContext(subject=request.subject, approver=request.subject, capability=cap, input=request.input)
                    )
                )
            )
        approver = confirmation.approver_subject
        if approver is not None and approver.id == confirmation.confirmed_by and approver.authenticated:
            return bool(
                await maybe_await(
                    self._approver_policy(
                        ApproverContext(subject=request.subject, approver=approver, capability=cap, input=request.input)
                    )
                )
            )
        return False

    def _build_execution_request(
        self,
        request: ExecutionRequest | Mapping[str, Any] | None,
        overrides: dict[str, Any],
    ) -> ExecutionRequest:
        if isinstance(request, ExecutionRequest):
            base: dict[str, Any] = {
                "request_id": request.request_id,
                "subject": request.subject,
                "capability": request.capability,
                "operation": request.operation,
                "resource": request.resource,
                "input": request.input,
                "scope": request.scope,
                "purpose": request.purpose,
                "context": dict(request.context),
                "action_token": request.action_token,
                "confirmation": request.confirmation,
                "idempotency_key": request.idempotency_key,
                "delegation": request.delegation,
                "signal": request.signal,
                "on_progress": request.on_progress,
                "on_behalf_of": request.on_behalf_of,
            }
        elif isinstance(request, Mapping):
            base = dict(request)
        else:
            base = {}

        base.update({k: v for k, v in overrides.items() if v is not None or k in ("input",)})
        raw_conf = base.get("confirmation")
        raw_del = base.get("delegation")
        raw_obo = base.get("on_behalf_of", base.get("onBehalfOf"))
        raw_res = base.get("resource")
        res_ref = (
            ResourceRef(id=raw_res.id, version=raw_res.version)
            if isinstance(raw_res, Resource)
            else ResourceRef.from_dict(raw_res)
            if raw_res is not None
            else None
        )
        parsed_del: Any
        if raw_del is None:
            parsed_del = None
        elif _is_well_formed_delegation(raw_del):
            parsed_del = DelegationGrant.from_dict(raw_del)
        else:
            parsed_del = raw_del  # preserve malformed delegation so execute_with_result records INVALID_DELEGATION cleanly
        return ExecutionRequest(
            request_id=base.get("request_id", base.get("requestId")),
            subject=Subject.from_dict(base["subject"]),
            capability=str(base["capability"]),
            operation=base.get("operation"),
            resource=res_ref,
            input=base.get("input"),
            scope=base.get("scope"),
            purpose=base.get("purpose"),
            context=dict(base.get("context") or {}),
            action_token=base.get("action_token", base.get("actionToken")),
            confirmation=Confirmation.from_dict(raw_conf) if raw_conf is not None else None,
            idempotency_key=base.get("idempotency_key", base.get("idempotencyKey")),
            delegation=parsed_del,
            signal=base.get("signal"),
            on_progress=base.get("on_progress", base.get("onProgress")),
            on_behalf_of=ActorRef.from_dict(raw_obo) if raw_obo is not None else None,
        )

    async def execute_with_result(
        self,
        request: ExecutionRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> ExecuteWithResult:
        req = self._build_execution_request(request, kwargs)
        cap = self._capabilities.get(req.capability)
        actor = _receipt_actor(req.subject)
        obo = req.on_behalf_of
        if obo is None:
            raw_ctx_obo = req.context.get("onBehalfOf", req.context.get("on_behalf_of"))
            if raw_ctx_obo is not None:
                obo = ActorRef.from_dict(raw_ctx_obo)
        purpose = req.purpose if req.purpose is not None else req.context.get("purpose")
        capability_provenance = (
            _merge_provenance(cap.provenance_tags, ["restricted_data"] if cap.sensitivity == "restricted" else None)
            if cap is not None
            else []
        )

        # Deep-snapshot caller input & scope ONCE at boundary entry to defeat getter/custom-Mapping TOCTOU mutations
        try:
            snapped_input = _snapshot_plain_data(req.input)
            snapped_scope: Scope | None = _snapshot_plain_data(req.scope) if req.scope is not None else None
        except Exception:
            initial_prov = _merge_provenance(req.context.get("provenance"), capability_provenance)
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=initial_prov or None,
                    capability=req.capability,
                    operation=cap.operation if cap is not None else (req.operation or "execute"),
                    decision=self._denial(req, "INVALID_INPUT"),
                    denied_subject=req.subject,
                ),
                provenance_tags=initial_prov,
            )

        snapped_req = ExecutionRequest(
            request_id=req.request_id,
            subject=req.subject,
            capability=req.capability,
            operation=req.operation,
            input=snapped_input,
            scope=snapped_scope,
            purpose=req.purpose,
            idempotency_key=req.idempotency_key,
            confirmation=req.confirmation,
            action_token=req.action_token,
            on_behalf_of=req.on_behalf_of,
            delegation=req.delegation,
            context=req.context,
            signal=req.signal,
            on_progress=req.on_progress,
        )

        base_binding: dict[str, Any] = {
            "capability": cap.id if cap is not None else req.capability,
            "operation": cap.operation if cap is not None else (req.operation or "execute"),
            "input": snapped_input,
            "policyVersion": self.policy.version(),
            "subjectId": req.subject.id,
        }
        if snapped_scope is not None:
            base_binding["scope"] = snapped_scope
        if purpose is not None:
            base_binding["purpose"] = purpose

        try:
            base_input_hash = canonical_confirmation_hash(base_binding, self._confirmation_key)
        except Exception:
            initial_prov = _merge_provenance(req.context.get("provenance"), capability_provenance)
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=initial_prov or None,
                    capability=req.capability,
                    operation=cap.operation if cap is not None else (req.operation or "execute"),
                    decision=self._denial(snapped_req, "INVALID_INPUT"),
                    denied_subject=req.subject,
                ),
                provenance_tags=initial_prov,
            )
        expected_confirm_hash = base_input_hash

        if cap is None:
            initial_prov = _merge_provenance(req.context.get("provenance"))
            dec = await self.authorize(
                AuthorizationRequest(
                    request_id=req.request_id,
                    subject=req.subject,
                    operation=req.operation or "execute",
                    resource=ResourceRef(id=req.capability),
                    scope=snapped_scope,
                    proposed_input=snapped_input,
                    purpose=purpose,
                    context=req.context,
                )
            )
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=initial_prov or None,
                    capability=req.capability,
                    operation=req.operation or "execute",
                    input_hash=base_input_hash,
                    decision=dec,
                    denied_subject=req.subject,
                ),
                provenance_tags=initial_prov,
            )

        operation = cap.operation
        refs = _resource_refs_for(operation, cap.id, snapped_input)
        eval_ctx: RequestContext = dict(req.context)
        receipt_provenance = _merge_provenance(eval_ctx.get("provenance"), capability_provenance)

        def _prov_opt() -> list[str] | None:
            return receipt_provenance if receipt_provenance else None

        if operation == "move":
            if not isinstance(snapped_input, Mapping) or not isinstance(snapped_input.get("id"), str) or not isinstance(snapped_input.get("toType"), str):
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=_prov_opt(),
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(snapped_req, "INVALID_INPUT"),
                        denied_subject=req.subject,
                    ),
                    provenance_tags=receipt_provenance,
                )

        if cap.idempotency == "required" and not req.idempotency_key:
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=_prov_opt(),
                    capability=cap.id,
                    operation=operation,
                    resource_refs=refs,
                    input_hash=base_input_hash,
                    decision=self._denial(snapped_req, "IDEMPOTENCY_KEY_REQUIRED"),
                    denied_subject=req.subject,
                ),
                provenance_tags=receipt_provenance,
            )

        # Synchronously validate and reserve single-use actionToken to eliminate async TOCTOU races
        reserved_action_token: str | None = None
        if self._require_action_token and not req.action_token:
            return ExecuteWithResult(
                receipt=await self._record_denied(
                    actor=actor,
                    on_behalf_of=obo,
                    provenance=_prov_opt(),
                    capability=cap.id,
                    operation=operation,
                    resource_refs=refs,
                    input_hash=base_input_hash,
                    decision=self._denial(snapped_req, "INVALID_ACTION_TOKEN"),
                    denied_subject=req.subject,
                ),
                provenance_tags=receipt_provenance,
            )
        if req.action_token:
            if req.action_token in self._in_flight_action_tokens:
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=_prov_opt(),
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(snapped_req, "INVALID_ACTION_TOKEN"),
                        denied_subject=req.subject,
                    ),
                    provenance_tags=receipt_provenance,
                )
            token = self._action_tokens.get(req.action_token)
            if (
                token is None
                or token.capability != cap.id
                or token.subject_id != req.subject.id
                or token.audience != str(req.context.get("channel") or "default")
                or token.policy_version != self.policy.version()
                or token.expires_at <= dt_to_epoch_ms(self._clock())
            ):
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=_prov_opt(),
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(snapped_req, "INVALID_ACTION_TOKEN"),
                        denied_subject=req.subject,
                    ),
                    provenance_tags=receipt_provenance,
                )
            self._in_flight_action_tokens.add(req.action_token)
            reserved_action_token = req.action_token

        def _release_action_token() -> None:
            nonlocal reserved_action_token
            if reserved_action_token is not None:
                self._in_flight_action_tokens.discard(reserved_action_token)
                reserved_action_token = None

        def _consume_action_token() -> None:
            nonlocal reserved_action_token
            if reserved_action_token is not None:
                self._action_tokens.pop(reserved_action_token, None)
                self._in_flight_action_tokens.discard(reserved_action_token)
                reserved_action_token = None

        try:
            explicit_delegation = req.delegation
            stored_explicit_grant: DelegationGrant | None = None
            if explicit_delegation is not None:
                if not _is_well_formed_delegation(explicit_delegation) or not self._valid_delegation(explicit_delegation, snapped_req, cap):
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=_prov_opt(),
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=base_input_hash,
                            decision=self._denial(snapped_req, "INVALID_DELEGATION"),
                            denied_subject=req.subject,
                        ),
                        provenance_tags=receipt_provenance,
                    )
                stored_explicit_grant = self._delegations.get(explicit_delegation.id)
                if stored_explicit_grant is None:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=_prov_opt(),
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=base_input_hash,
                            decision=self._denial(snapped_req, "INVALID_DELEGATION"),
                            denied_subject=req.subject,
                        ),
                        provenance_tags=receipt_provenance,
                    )
                # Merge delegation chain provenance into eval_ctx BEFORE authorization so Priority-50 guardrails observe it
                merged_prov = _merge_provenance(eval_ctx.get("provenance"), self._delegation_chain_provenance(stored_explicit_grant))
                if merged_prov:
                    eval_ctx = {**eval_ctx, "provenance": merged_prov}
                    receipt_provenance = _merge_provenance(eval_ctx.get("provenance"), capability_provenance)

            errors = validate_schema(snapped_input, cap.input_schema)
            if errors:
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=_prov_opt(),
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=self._denial(snapped_req, "INVALID_INPUT"),
                        denied_subject=req.subject,
                    ),
                    provenance_tags=receipt_provenance,
                )

            auth_req = AuthorizationRequest(
                request_id=req.request_id,
                subject=req.subject,
                operation=operation,
                resource=ResourceRef(id=cap.id, version=cap.version),
                scope=snapped_scope,
                proposed_input=snapped_input,
                purpose=purpose,
                context=eval_ctx,
            )
            decision = await self.authorize(auth_req)
            used_grant: DelegationGrant | None = None
            if stored_explicit_grant is not None:
                # Explicit delegation MUST NEVER silently drop inherited obligations or skip ancestor explicit denies
                if decision.effect == "allow" or (decision.reason_code == "NO_MATCHING_ALLOW" and req.subject.authenticated):
                    delegated_dec = self._resolve_delegated_decision_sync(stored_explicit_grant, auth_req, decision)
                    if delegated_dec is None:
                        if decision.effect == "allow":
                            decision = Decision(
                                request_id=decision.request_id,
                                effect="deny",
                                reason_code="DELEGATION_DENIED",
                                matched_policies=list(decision.matched_policies),
                                obligations=copy.deepcopy(decision.obligations),
                                policy_version=decision.policy_version,
                                expires_at=decision.expires_at,
                            )
                    else:
                        used_grant = stored_explicit_grant
                        decision = (
                            self._merge_direct_and_delegated_decision(decision, delegated_dec)
                            if decision.effect == "allow"
                            else delegated_dec
                        )
            elif decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and req.subject.authenticated:
                candidates = self._active_delegations_for(req.subject.id, cap.id, operation, purpose, snapped_scope)
                for candidate in candidates:
                    delegated_dec = self._resolve_delegated_decision_sync(candidate, auth_req, decision)
                    if delegated_dec is not None:
                        used_grant = candidate
                        decision = delegated_dec
                        merged_prov = _merge_provenance(eval_ctx.get("provenance"), self._delegation_chain_provenance(candidate))
                        if merged_prov:
                            eval_ctx = {**eval_ctx, "provenance": merged_prov}
                            receipt_provenance = _merge_provenance(eval_ctx.get("provenance"), capability_provenance)
                        break

            if decision.effect != "allow":
                if req.request_id and req.subject.authenticated:
                    mem_prepared = self._prepared.get(req.request_id)
                    if (
                        mem_prepared is not None
                        and mem_prepared.subject_id == req.subject.id
                        and mem_prepared.capability_id == cap.id
                        and mem_prepared.decision.policy_version != self.policy.version()
                    ):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=_prov_opt(),
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=base_input_hash,
                        decision=decision,
                        denied_subject=req.subject,
                    ),
                    provenance_tags=receipt_provenance,
                )

            # Check idempotency cache BEFORE prepared-consumption rejection so prepared+idempotent retries succeed cleanly
            idemp_key = f"{req.subject.id}:{cap.id}:{req.idempotency_key}" if req.idempotency_key else None
            if idemp_key is not None:
                prior = self._idempotency.get(idemp_key)
                if prior is not None:
                    if prior.input_hash is not None and not hashes_match(prior.input_hash, base_input_hash):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=Decision(
                                    request_id=decision.request_id,
                                    effect="deny",
                                    reason_code="IDEMPOTENCY_KEY_CONFLICT",
                                    matched_policies=list(decision.matched_policies),
                                    obligations=copy.deepcopy(decision.obligations),
                                    policy_version=decision.policy_version,
                                    expires_at=decision.expires_at,
                                ),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                    req_bound_hash = (
                        canonical_confirmation_hash({**base_binding, "requestId": req.request_id}, self._confirmation_key)
                        if req.request_id
                        else base_input_hash
                    )
                    retry_hash = (
                        req_bound_hash
                        if (req.confirmation is not None and hashes_match(req.confirmation.input_hash, req_bound_hash))
                        else base_input_hash
                    )
                    if self.requires_confirmation(cap, decision) and not await self._verify_confirmation(
                        req.confirmation, retry_hash, snapped_req, cap, decision
                    ):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=retry_hash,
                                decision=Decision(
                                    request_id=decision.request_id,
                                    effect="deny",
                                    reason_code="CONFIRMATION_REQUIRED",
                                    matched_policies=list(decision.matched_policies),
                                    obligations=copy.deepcopy(decision.obligations),
                                    policy_version=decision.policy_version,
                                    expires_at=decision.expires_at,
                                ),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                    _consume_action_token()
                    return ExecuteWithResult(
                        receipt=_clone_receipt(prior.receipt),
                        result=prior.result,
                        provenance_tags=list(prior.provenance_tags),
                    )
                in_flight = self._in_flight_idempotency.get(idemp_key)
                if in_flight is not None:
                    if not hashes_match(in_flight.input_hash, base_input_hash):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=Decision(
                                    request_id=decision.request_id,
                                    effect="deny",
                                    reason_code="IDEMPOTENCY_KEY_CONFLICT",
                                    matched_policies=list(decision.matched_policies),
                                    obligations=copy.deepcopy(decision.obligations),
                                    policy_version=decision.policy_version,
                                    expires_at=decision.expires_at,
                                ),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                    req_bound_hash = (
                        canonical_confirmation_hash({**base_binding, "requestId": req.request_id}, self._confirmation_key)
                        if req.request_id
                        else base_input_hash
                    )
                    retry_hash = (
                        req_bound_hash
                        if (req.confirmation is not None and hashes_match(req.confirmation.input_hash, req_bound_hash))
                        else base_input_hash
                    )
                    if self.requires_confirmation(cap, decision) and not await self._verify_confirmation(
                        req.confirmation, retry_hash, snapped_req, cap, decision
                    ):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=retry_hash,
                                decision=Decision(
                                    request_id=decision.request_id,
                                    effect="deny",
                                    reason_code="CONFIRMATION_REQUIRED",
                                    matched_policies=list(decision.matched_policies),
                                    obligations=copy.deepcopy(decision.obligations),
                                    policy_version=decision.policy_version,
                                    expires_at=decision.expires_at,
                                ),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                    _consume_action_token()
                    shared_res = await asyncio.shield(in_flight.task)
                    return ExecuteWithResult(
                        receipt=_clone_receipt(shared_res.receipt),
                        result=shared_res.result,
                        provenance_tags=list(shared_res.provenance_tags),
                    )

            bound_prepared_request_id: str | None = None
            has_prepared_binding = False
            now_ms = dt_to_epoch_ms(self._clock())

            if req.request_id:
                if req.request_id in self._consumed_prepared_ids:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=_prov_opt(),
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=base_input_hash,
                            decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        ),
                        provenance_tags=receipt_provenance,
                    )
                req_bound_hash = canonical_confirmation_hash({**base_binding, "requestId": req.request_id}, self._confirmation_key)
                mem_prepared = self._prepared.get(req.request_id)
                if mem_prepared is not None:
                    has_prepared_binding = True
                    bound_prepared_request_id = req.request_id
                    expected_confirm_hash = mem_prepared.input_hash
                    if (
                        mem_prepared.decision.policy_version != self.policy.version()
                        or mem_prepared.subject_id != req.subject.id
                        or mem_prepared.capability_id != cap.id
                        or not hashes_match(mem_prepared.input_hash, req_bound_hash)
                        or mem_prepared.expires_at <= now_ms
                    ):
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=req_bound_hash,
                                decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                elif self._persistence is not None:
                    try:
                        persisted_prepared = await self._persistence.prepared_action(req.request_id)
                    except Exception as exc:
                        logger.error("Grantbound persistence prepared_action lookup failed: %s", exc)
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=req_bound_hash,
                                decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                    if persisted_prepared is not None:
                        has_prepared_binding = True
                        bound_prepared_request_id = req.request_id
                        persisted_hash = str(persisted_prepared.get("inputHash", ""))
                        expected_confirm_hash = persisted_hash
                        raw_exp = persisted_prepared.get("expiresAt")
                        exp_ms = parse_timestamp_ms(raw_exp) if raw_exp is not None else math.inf
                        hash_matches_prepared = hashes_match(persisted_hash, req_bound_hash) or hashes_match(persisted_hash, base_input_hash)
                        if (
                            persisted_prepared.get("policyVersion") != self.policy.version()
                            or bool(persisted_prepared.get("consumedAt"))
                            or persisted_prepared.get("subjectId") != req.subject.id
                            or persisted_prepared.get("capabilityId") != cap.id
                            or not hash_matches_prepared
                            or (not math.isfinite(exp_ms) and raw_exp is not None)
                            or exp_ms <= now_ms
                        ):
                            return ExecuteWithResult(
                                receipt=await self._record_denied(
                                    actor=actor,
                                    on_behalf_of=obo,
                                    provenance=_prov_opt(),
                                    capability=cap.id,
                                    operation=operation,
                                    resource_refs=refs,
                                    input_hash=req_bound_hash,
                                    decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                                    denied_subject=req.subject,
                                ),
                                provenance_tags=receipt_provenance,
                            )
            elif req.confirmation is not None:
                supplied_hash = req.confirmation.input_hash
                if await self._is_confirmation_hash_consumed(supplied_hash):
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=_prov_opt(),
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=supplied_hash,
                            decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        ),
                        provenance_tags=receipt_provenance,
                    )
                mapped_id = self._prepared_by_hash.get(supplied_hash)
                if mapped_id is not None:
                    mem_prepared = self._prepared.get(mapped_id)
                    if (
                        mem_prepared is None
                        or mapped_id in self._consumed_prepared_ids
                        or mem_prepared.decision.policy_version != self.policy.version()
                        or mem_prepared.subject_id != req.subject.id
                        or mem_prepared.capability_id != cap.id
                        or not hashes_match(mem_prepared.base_input_hash, base_input_hash)
                        or mem_prepared.expires_at <= now_ms
                    ):
                        reason = (
                            "PREPARED_DECISION_STALE"
                            if (
                                mem_prepared is None
                                or mapped_id in self._consumed_prepared_ids
                                or mem_prepared.decision.policy_version != self.policy.version()
                                or mem_prepared.expires_at <= now_ms
                            )
                            else "CONFIRMATION_REQUIRED"
                        )
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=self._denial(snapped_req, reason),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                    has_prepared_binding = True
                    bound_prepared_request_id = mapped_id
                    expected_confirm_hash = mem_prepared.input_hash
                elif self._persistence is not None and hasattr(self._persistence, "prepared_action_by_input_hash"):
                    try:
                        persisted_by_hash = await self._persistence.prepared_action_by_input_hash(supplied_hash)
                    except Exception as exc:
                        logger.error("Grantbound persistence prepared_action_by_input_hash failed: %s", exc)
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=base_input_hash,
                                decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                    if persisted_by_hash is not None:
                        raw_exp = persisted_by_hash.get("expiresAt")
                        exp_ms = parse_timestamp_ms(raw_exp) if raw_exp is not None else math.inf
                        if (
                            bool(persisted_by_hash.get("consumedAt"))
                            or persisted_by_hash.get("policyVersion") != self.policy.version()
                            or (not math.isfinite(exp_ms) and raw_exp is not None)
                            or exp_ms <= now_ms
                        ):
                            return ExecuteWithResult(
                                receipt=await self._record_denied(
                                    actor=actor,
                                    on_behalf_of=obo,
                                    provenance=_prov_opt(),
                                    capability=cap.id,
                                    operation=operation,
                                    resource_refs=refs,
                                    input_hash=base_input_hash,
                                    decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                                    denied_subject=req.subject,
                                ),
                                provenance_tags=receipt_provenance,
                            )
                        p_req_id = str(persisted_by_hash["requestId"])
                        p_hash = str(persisted_by_hash.get("inputHash", ""))
                        req_bound = canonical_confirmation_hash({**base_binding, "requestId": p_req_id}, self._confirmation_key)
                        if (
                            persisted_by_hash.get("subjectId") != req.subject.id
                            or persisted_by_hash.get("capabilityId") != cap.id
                            or (not hashes_match(p_hash, req_bound) and not hashes_match(p_hash, base_input_hash))
                        ):
                            return ExecuteWithResult(
                                receipt=await self._record_denied(
                                    actor=actor,
                                    on_behalf_of=obo,
                                    provenance=_prov_opt(),
                                    capability=cap.id,
                                    operation=operation,
                                    resource_refs=refs,
                                    input_hash=base_input_hash,
                                    decision=self._denial(snapped_req, "CONFIRMATION_REQUIRED"),
                                    denied_subject=req.subject,
                                ),
                                provenance_tags=receipt_provenance,
                            )
                        has_prepared_binding = True
                        bound_prepared_request_id = p_req_id
                        expected_confirm_hash = p_hash

            # Check confirmation BEFORE consuming rate_limit or budget_cap slots
            needs_confirm = self.requires_confirmation(cap, decision)
            if needs_confirm and not await self._verify_confirmation(
                req.confirmation, expected_confirm_hash, snapped_req, cap, decision
            ):
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=_prov_opt(),
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=Decision(
                            request_id=decision.request_id,
                            effect="deny",
                            reason_code="CONFIRMATION_REQUIRED",
                            matched_policies=list(decision.matched_policies),
                            obligations=copy.deepcopy(decision.obligations),
                            policy_version=decision.policy_version,
                            expires_at=decision.expires_at,
                        ),
                        denied_subject=req.subject,
                    ),
                    provenance_tags=receipt_provenance,
                )

            # Pre-check quotas across the full delegation chain before consuming confirmation so already-exceeded calls don't burn approvals
            quota_subjects = self._quota_subjects_for(req.subject.id, used_grant)
            pre_ok, pre_reason = await self._precheck_quotas_durable(quota_subjects, cap.id, decision.obligations, eval_ctx)
            if not pre_ok:
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=_prov_opt(),
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=Decision(
                            request_id=decision.request_id,
                            effect="deny",
                            reason_code=pre_reason or "RATE_LIMIT_EXCEEDED",
                            matched_policies=list(decision.matched_policies),
                            obligations=copy.deepcopy(decision.obligations),
                            policy_version=decision.policy_version,
                            expires_at=decision.expires_at,
                        ),
                        denied_subject=req.subject,
                    ),
                    provenance_tags=receipt_provenance,
                )

            # Consume prepared binding (or unprepared confirmation hash) BEFORE dispatching handler
            if bound_prepared_request_id is not None and has_prepared_binding:
                if bound_prepared_request_id in self._consumed_prepared_ids:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=_prov_opt(),
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=expected_confirm_hash,
                            decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        ),
                        provenance_tags=receipt_provenance,
                    )
                self._prepared.pop(bound_prepared_request_id, None)
                if self._prepared_by_hash.get(expected_confirm_hash) == bound_prepared_request_id:
                    del self._prepared_by_hash[expected_confirm_hash]
                _add_bounded(self._consumed_prepared_ids, bound_prepared_request_id, MAX_CONSUMED_PREPARED)
                marked_prepared = await self._mark_confirmation_hash_consumed(expected_confirm_hash)
                if self._persistence is not None and hasattr(self._persistence, "consume_prepared_action"):
                    try:
                        consumed = await self._persistence.consume_prepared_action(bound_prepared_request_id)
                        if consumed is False:
                            return ExecuteWithResult(
                                receipt=await self._record_denied(
                                    actor=actor,
                                    on_behalf_of=obo,
                                    provenance=_prov_opt(),
                                    capability=cap.id,
                                    operation=operation,
                                    resource_refs=refs,
                                    input_hash=expected_confirm_hash,
                                    decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                                    denied_subject=req.subject,
                                ),
                                provenance_tags=receipt_provenance,
                            )
                    except Exception as exc:
                        logger.error("Grantbound persistence consume_prepared_action failed: %s", exc)
                        return ExecuteWithResult(
                            receipt=await self._record_denied(
                                actor=actor,
                                on_behalf_of=obo,
                                provenance=_prov_opt(),
                                capability=cap.id,
                                operation=operation,
                                resource_refs=refs,
                                input_hash=expected_confirm_hash,
                                decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                                denied_subject=req.subject,
                            ),
                            provenance_tags=receipt_provenance,
                        )
                elif not marked_prepared:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=_prov_opt(),
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=expected_confirm_hash,
                            decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        ),
                        provenance_tags=receipt_provenance,
                    )
            elif needs_confirm and req.confirmation is not None:
                if await self._is_confirmation_hash_consumed(req.confirmation.input_hash):
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=_prov_opt(),
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=expected_confirm_hash,
                            decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        ),
                        provenance_tags=receipt_provenance,
                    )
                marked = await self._mark_confirmation_hash_consumed(req.confirmation.input_hash)
                if not marked:
                    return ExecuteWithResult(
                        receipt=await self._record_denied(
                            actor=actor,
                            on_behalf_of=obo,
                            provenance=_prov_opt(),
                            capability=cap.id,
                            operation=operation,
                            resource_refs=refs,
                            input_hash=expected_confirm_hash,
                            decision=self._denial(snapped_req, "PREPARED_DECISION_STALE"),
                            denied_subject=req.subject,
                        ),
                        provenance_tags=receipt_provenance,
                    )

            # Atomically re-evaluate AND commit quotas AFTER all confirmation awaits
            ok_quota, quota_reason = await self._consume_quotas_durable(
                quota_subjects, cap.id, decision.obligations, eval_ctx
            )
            if not ok_quota:
                return ExecuteWithResult(
                    receipt=await self._record_denied(
                        actor=actor,
                        on_behalf_of=obo,
                        provenance=_prov_opt(),
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=Decision(
                            request_id=decision.request_id,
                            effect="deny",
                            reason_code=quota_reason or "RATE_LIMIT_EXCEEDED",
                            matched_policies=list(decision.matched_policies),
                            obligations=copy.deepcopy(decision.obligations),
                            policy_version=decision.policy_version,
                            expires_at=decision.expires_at,
                        ),
                        denied_subject=req.subject,
                    ),
                    provenance_tags=receipt_provenance,
                )

            _consume_action_token()

            delegation_chain = self._delegation_chain_for(used_grant) if used_grant is not None else None
            approved_by = req.confirmation.confirmed_by if req.confirmation is not None else None
            redact_fields = [p for ob in decision.obligations if ob.get("type") == "redact" for p in ob.get("fields", [])]
            final_provenance = list(receipt_provenance)

            async def _run_execution() -> ExecuteWithResult:
                try:
                    exec_ctx = ExecutionContext(
                        eval_ctx,
                        request_id=decision.request_id,
                        idempotency_key=req.idempotency_key,
                        actor_id=req.subject.id,
                        signal=req.signal,
                        on_progress=req.on_progress,
                    )
                    assert cap.handler is not None
                    raw_result = await maybe_await(cap.handler(snapped_input, exec_ctx))
                    if self._validate_outputs and raw_result is not None:
                        out_errors = validate_schema(raw_result, cap.output_schema)
                        if out_errors:
                            raise ValueError(f"GB_INVALID_OUTPUT:{';'.join(out_errors)}")
                    result = redact_value(raw_result, redact_fields) if (redact_fields and raw_result is not None) else raw_result
                    result_summary = self._summarize_result(
                        ResultSummaryContext(operation=operation, capability=cap.id, status="succeeded", result=result)
                    )
                    receipt = await self._record(
                        status="succeeded",
                        actor=actor,
                        on_behalf_of=obo,
                        delegation_chain=delegation_chain,
                        approved_by=approved_by,
                        provenance=final_provenance or None,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=decision,
                        reversible_by=cap.reverse_capability if cap.reversibility != "irreversible" else None,
                        result_summary=result_summary,
                    )
                    if idemp_key is not None:
                        _set_bounded(
                            self._idempotency,
                            idemp_key,
                            _IdempotencyEntry(
                                input_hash=base_input_hash,
                                receipt=_clone_receipt(receipt),
                                result=result,
                                provenance_tags=final_provenance,
                            ),
                            MAX_IDEMPOTENCY_ENTRIES,
                        )
                    return ExecuteWithResult(receipt=receipt, result=result, provenance_tags=final_provenance)
                except Exception as exc:
                    err_result = {"error": str(exc) if isinstance(exc, Exception) else "unknown error"}
                    failed_dec = Decision(
                        request_id=decision.request_id,
                        effect=decision.effect,
                        reason_code="HANDLER_FAILED",
                        matched_policies=list(decision.matched_policies),
                        obligations=copy.deepcopy(decision.obligations),
                        policy_version=decision.policy_version,
                        expires_at=decision.expires_at,
                    )
                    receipt = await self._record(
                        status="failed",
                        actor=actor,
                        on_behalf_of=obo,
                        delegation_chain=delegation_chain,
                        approved_by=approved_by,
                        provenance=final_provenance or None,
                        capability=cap.id,
                        operation=operation,
                        resource_refs=refs,
                        input_hash=expected_confirm_hash,
                        decision=failed_dec,
                        result_summary=self._summarize_result(
                            ResultSummaryContext(operation=operation, capability=cap.id, status="failed", result=err_result)
                        ),
                    )
                    return ExecuteWithResult(receipt=receipt, result=err_result, provenance_tags=final_provenance)
                finally:
                    if idemp_key is not None:
                        self._in_flight_idempotency.pop(idemp_key, None)

            if idemp_key is not None:
                task = asyncio.create_task(_run_execution())
                self._in_flight_idempotency[idemp_key] = _InFlightIdempotency(input_hash=base_input_hash, task=task)
                res = await asyncio.shield(task)
                return ExecuteWithResult(
                    receipt=_clone_receipt(res.receipt),
                    result=res.result,
                    provenance_tags=list(res.provenance_tags),
                )
            return await _run_execution()
        finally:
            _release_action_token()

    async def execute(
        self,
        request: ExecutionRequest | Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> Receipt:
        return (await self.execute_with_result(request, **kwargs)).receipt

    async def delegate(
        self,
        *,
        from_subject: Subject,
        to_subject: Subject,
        capability: str,
        operations: Sequence[Operation],
        expires_in_ms: int | float,
        scope: Scope | None = None,
        purpose: str | None = None,
        context: RequestContext | None = None,
        parent_grant_id: str | None = None,
        max_depth: int = 0,
        enforce_attenuation: bool = False,
        obligations: Sequence[Obligation] | None = None,
        confirmation: Confirmation | Mapping[str, Any] | None = None,
        request_id: str | None = None,
    ) -> DelegationGrant:
        eval_ctx: RequestContext = dict(context or {})
        if purpose is not None:
            eval_ctx["purpose"] = purpose
        actor = _receipt_actor(from_subject)
        confirmation_obj = (
            confirmation
            if isinstance(confirmation, Confirmation)
            else Confirmation.from_dict(confirmation)
            if isinstance(confirmation, Mapping)
            else None
        )

        if not from_subject.authenticated:
            await self._record_denied(
                actor=actor,
                provenance=eval_ctx.get("provenance"),
                capability=capability,
                operation="delegate",
                resource_refs=[ResourceRef(id=capability)],
                decision=Decision(
                    request_id=request_id or self._nonce(),
                    effect="deny",
                    reason_code="NO_ACCOUNT",
                    matched_policies=[],
                    obligations=[],
                    policy_version=self.policy.version(),
                ),
                denied_subject=from_subject,
            )
            raise PermissionError("GB_NOT_AUTHORIZED:NO_ACCOUNT")
        if not _is_finite_number(expires_in_ms) or expires_in_ms <= 0:
            raise ValueError("GB_INVALID_INPUT:INVALID_EXPIRES_IN_MS")
        if not isinstance(operations, (list, tuple)) or len(operations) == 0 or not all(is_known_operation(op) for op in operations):
            raise ValueError("GB_INVALID_INPUT:INVALID_OPERATIONS")
        if not _is_int_strict(max_depth) or int(max_depth) < 0 or int(max_depth) > 32:
            raise ValueError("GB_INVALID_INPUT:INVALID_MAX_DEPTH")
        requested_max_depth = int(max_depth)
        if not isinstance(capability, str) or len(capability) == 0 or _has_control_chars(capability):
            raise ValueError("GB_INVALID_RESOURCE_ID")

        try:
            snapped_scope: Scope | None = _snapshot_plain_data(scope) if scope is not None else None
        except Exception:
            raise ValueError("GB_INVALID_INPUT:CIRCULAR_INPUT")

        res = self._resources.get(capability)
        if res is None and "*" not in capability:
            raise KeyError("GB_RESOURCE_NOT_FOUND")
        target_ref = ResourceRef(id=res.id, version=res.version) if res is not None else ResourceRef(id=capability)
        expires_at_ms = dt_to_epoch_ms(self._clock()) + int(expires_in_ms)
        if expires_at_ms > 8_640_000_000_000_000:
            raise ValueError("GB_INVALID_INPUT:INVALID_EXPIRES_IN_MS")
        try:
            expires_at_iso = to_iso_ms(epoch_ms_to_dt(expires_at_ms))
        except (OverflowError, OSError, ValueError):
            raise ValueError("GB_INVALID_INPUT:INVALID_EXPIRES_IN_MS")
        inherited_obligations: list[Obligation] | None = copy.deepcopy(list(obligations)) if obligations is not None else None

        def _append_obligations(obs: Sequence[Obligation]) -> None:
            nonlocal inherited_obligations
            if not obs:
                return
            inherited_obligations = [*(inherited_obligations or []), *copy.deepcopy(list(obs))]

        decision_for_receipt = Decision(
            request_id=request_id or self._nonce(),
            effect="allow",
            reason_code="ALLOWED",
            matched_policies=[],
            obligations=[],
            policy_version=self.policy.version(),
        )
        delegate_obligations: list[Obligation] = []
        parent_grant: DelegationGrant | None = None

        async def _deny_and_raise(reason_code: str, decision_override: Decision | None = None) -> NoReturn:
            dec = decision_override or Decision(
                request_id=request_id or self._nonce(),
                effect="deny",
                reason_code=reason_code,
                matched_policies=[],
                obligations=[],
                policy_version=self.policy.version(),
            )
            await self._record_denied(
                actor=actor,
                provenance=eval_ctx.get("provenance"),
                capability=capability,
                operation="delegate",
                resource_refs=[ResourceRef(id=capability)],
                decision=dec,
                denied_subject=from_subject,
            )
            raise PermissionError(f"GB_NOT_AUTHORIZED:{reason_code}")

        def _allow_covers_wildcard(dec: Decision, pattern: str) -> bool:
            if "*" not in pattern:
                return True
            rules_by_id = {r.id: r for r in self.policy.list()}
            for pid in dec.matched_policies:
                rule = rules_by_id.get(pid)
                if rule is None or rule.effect != "allow":
                    continue
                rule_patterns = rule.resource.ids if (rule.resource.ids and len(rule.resource.ids) > 0) else [rule.resource.id]
                if any(is_pattern_subset_of(rp, pattern) for rp in rule_patterns):
                    return True
            return False

        grant_provenance = _merge_provenance(eval_ctx.get("provenance"))

        if parent_grant_id is not None:
            parent = self._delegations.get(parent_grant_id)
            if parent is None or parent.to_subject.id != from_subject.id or not self._is_delegation_chain_valid(parent):
                await _deny_and_raise("INVALID_PARENT_GRANT")
            parent_grant = parent
            # Inherit transitive taint from parent delegation chain BEFORE evaluating sub-delegation policies/guardrails
            grant_provenance = _merge_provenance(eval_ctx.get("provenance"), self._delegation_chain_provenance(parent))
            if grant_provenance:
                eval_ctx["provenance"] = grant_provenance
            parent_depth = parent.max_depth or 0
            if parent_depth <= 0 or requested_max_depth >= parent_depth or requested_max_depth < 0:
                await _deny_and_raise("DELEGATION_DEPTH_EXCEEDED")
            if not is_pattern_subset_of(parent.capability, capability):
                await _deny_and_raise("ATTENUATION_VIOLATION")
            if not all(op in parent.operations for op in operations):
                await _deny_and_raise("ATTENUATION_VIOLATION")
            parent_exp_ms = parse_timestamp_ms(parent.expires_at)
            if not math.isfinite(parent_exp_ms) or expires_at_ms > parent_exp_ms:
                await _deny_and_raise("ATTENUATION_VIOLATION")
            if parent.purpose and purpose != parent.purpose:
                await _deny_and_raise("ATTENUATION_VIOLATION")
            if parent.scope and not _matches_scope(parent.scope, snapped_scope):
                await _deny_and_raise("ATTENUATION_VIOLATION")
            sub_del_req = AuthorizationRequest(
                subject=from_subject,
                operation="delegate",
                resource=target_ref,
                purpose=purpose,
                scope=snapped_scope,
                context=eval_ctx,
            )
            sub_del_auth = await self.authorize(sub_del_req)
            if sub_del_auth.reason_code in ("EXPLICIT_DENY", "SENSITIVITY_CEILING_EXCEEDED"):
                await _deny_and_raise(sub_del_auth.reason_code, sub_del_auth)
            sub_escalate = self._escalate_rules_for(sub_del_req)
            if parent.obligations:
                inherited_obligations = [*copy.deepcopy(parent.obligations), *(inherited_obligations or [])]
            _append_obligations(sub_del_auth.obligations)
            for rule in sub_escalate:
                _append_obligations(rule.obligations or [])
            delegate_obligations = [
                *(parent.obligations or []),
                *sub_del_auth.obligations,
                *(ob for r in sub_escalate for ob in (r.obligations or [])),
            ]
            decision_for_receipt = Decision(
                request_id=sub_del_auth.request_id,
                effect="allow",
                reason_code="DELEGATED_ALLOW",
                matched_policies=list(
                    dict.fromkeys([f"delegation:{parent.id}", *sub_del_auth.matched_policies, *(r.id for r in sub_escalate)])
                ),
                obligations=copy.deepcopy(inherited_obligations or []),
                policy_version=sub_del_auth.policy_version,
                expires_at=sub_del_auth.expires_at,
            )
        else:
            d = await self.authorize(
                AuthorizationRequest(
                    subject=from_subject,
                    operation="delegate",
                    resource=target_ref,
                    purpose=purpose,
                    scope=snapped_scope,
                    context=eval_ctx,
                )
            )
            if d.effect != "allow":
                await _deny_and_raise(d.reason_code, d)
            if not _allow_covers_wildcard(d, capability):
                await _deny_and_raise(
                    "ATTENUATION_VIOLATION",
                    Decision(
                        request_id=d.request_id,
                        effect="deny",
                        reason_code="ATTENUATION_VIOLATION",
                        matched_policies=list(d.matched_policies),
                        obligations=copy.deepcopy(d.obligations),
                        policy_version=d.policy_version,
                        expires_at=d.expires_at,
                    ),
                )
            _append_obligations(d.obligations)
            delegate_obligations = list(d.obligations)
            decision_for_receipt = d
            if self._strict_delegation or enforce_attenuation:
                for op in operations:
                    check = await self.authorize(
                        AuthorizationRequest(
                            subject=from_subject,
                            operation=op,
                            resource=target_ref,
                            purpose=purpose,
                            scope=snapped_scope,
                            context=eval_ctx,
                        )
                    )
                    if check.effect != "allow" or not _allow_covers_wildcard(check, capability):
                        await _deny_and_raise(
                            f"ATTENUATION_VIOLATION:{op}",
                            Decision(
                                request_id=check.request_id,
                                effect="deny",
                                reason_code=f"ATTENUATION_VIOLATION:{op}",
                                matched_policies=list(check.matched_policies),
                                obligations=copy.deepcopy(check.obligations),
                                policy_version=check.policy_version,
                                expires_at=check.expires_at,
                            ),
                        )
                    _append_obligations(check.obligations)

        # Enforce confirmation / human_review obligations attached to the delegate decision itself
        requires_delegate_confirm = self._obligations_require_confirmation(delegate_obligations)
        delegate_quota_subjects = self._quota_subjects_for(from_subject.id, parent_grant)
        if requires_delegate_confirm:
            delegate_input: dict[str, Any] = {
                "to": to_subject.id,
                "capability": capability,
                "operations": sorted(set(operations)),
                "maxDepth": requested_max_depth,
            }
            if snapped_scope is not None:
                delegate_input["scope"] = snapped_scope
            if purpose is not None:
                delegate_input["purpose"] = purpose
            if parent_grant_id is not None:
                delegate_input["parentGrantId"] = parent_grant_id
            binding: dict[str, Any] = {
                "capability": capability,
                "operation": "delegate",
                "input": delegate_input,
                "policyVersion": decision_for_receipt.policy_version,
                "subjectId": from_subject.id,
            }
            if snapped_scope is not None:
                binding["scope"] = snapped_scope
            if purpose is not None:
                binding["purpose"] = purpose
            if request_id is not None:
                binding["requestId"] = request_id
            expected_delegate_hash = canonical_confirmation_hash(binding, self._confirmation_key)
            confirm_mode: ConfirmationMode = (
                "human_review"
                if any(
                    o.get("type") == "human_review"
                    or (o.get("type") == "require_confirmation" and o.get("mode") == "human_review")
                    for o in delegate_obligations
                )
                else "explicit"
            )
            synthetic_cap = Capability(
                id=capability,
                type="capability",
                version=res.version if res is not None else "1.0",
                sensitivity=res.sensitivity if res is not None else "confidential",
                schema={"type": "object"},
                operation="delegate",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["delegate"],
                risk="high",
                confirmation=confirm_mode,
                idempotency="none",
                reversibility="reversible",
                handler=lambda _inp, _ctx: None,
            )
            synthetic_req = ExecutionRequest(
                request_id=request_id,
                subject=from_subject,
                capability=capability,
                operation="delegate",
                input=delegate_input,
                scope=snapped_scope,
                purpose=purpose,
                confirmation=confirmation_obj,
                context=eval_ctx,
            )
            confirm_decision = Decision(
                request_id=decision_for_receipt.request_id,
                effect=decision_for_receipt.effect,
                reason_code=decision_for_receipt.reason_code,
                matched_policies=list(decision_for_receipt.matched_policies),
                obligations=copy.deepcopy(delegate_obligations),
                policy_version=decision_for_receipt.policy_version,
                expires_at=decision_for_receipt.expires_at,
            )
            if not await self._verify_confirmation(
                confirmation_obj, expected_delegate_hash, synthetic_req, synthetic_cap, confirm_decision
            ):
                await _deny_and_raise(
                    "CONFIRMATION_REQUIRED",
                    Decision(
                        request_id=decision_for_receipt.request_id,
                        effect="deny",
                        reason_code="CONFIRMATION_REQUIRED",
                        matched_policies=list(decision_for_receipt.matched_policies),
                        obligations=copy.deepcopy(decision_for_receipt.obligations),
                        policy_version=decision_for_receipt.policy_version,
                        expires_at=decision_for_receipt.expires_at,
                    ),
                )
            if confirmation_obj is not None and await self._is_confirmation_hash_consumed(confirmation_obj.input_hash):
                await _deny_and_raise(
                    "PREPARED_DECISION_STALE",
                    Decision(
                        request_id=decision_for_receipt.request_id,
                        effect="deny",
                        reason_code="PREPARED_DECISION_STALE",
                        matched_policies=list(decision_for_receipt.matched_policies),
                        obligations=copy.deepcopy(decision_for_receipt.obligations),
                        policy_version=decision_for_receipt.policy_version,
                        expires_at=decision_for_receipt.expires_at,
                    ),
                )
            pre_ok, pre_reason = await self._precheck_quotas_durable(
                delegate_quota_subjects, capability, delegate_obligations, eval_ctx
            )
            if not pre_ok:
                await _deny_and_raise(
                    pre_reason or "RATE_LIMIT_EXCEEDED",
                    Decision(
                        request_id=decision_for_receipt.request_id,
                        effect="deny",
                        reason_code=pre_reason or "RATE_LIMIT_EXCEEDED",
                        matched_policies=list(decision_for_receipt.matched_policies),
                        obligations=copy.deepcopy(decision_for_receipt.obligations),
                        policy_version=decision_for_receipt.policy_version,
                        expires_at=decision_for_receipt.expires_at,
                    ),
                )
            if confirmation_obj is not None:
                marked = await self._mark_confirmation_hash_consumed(confirmation_obj.input_hash)
                if not marked:
                    await _deny_and_raise(
                        "PREPARED_DECISION_STALE",
                        Decision(
                            request_id=decision_for_receipt.request_id,
                            effect="deny",
                            reason_code="PREPARED_DECISION_STALE",
                            matched_policies=list(decision_for_receipt.matched_policies),
                            obligations=copy.deepcopy(decision_for_receipt.obligations),
                            policy_version=decision_for_receipt.policy_version,
                            expires_at=decision_for_receipt.expires_at,
                        ),
                    )

        # Re-check parent grant validity after awaits before consuming quotas / persisting
        if parent_grant_id is not None:
            current_parent = self._delegations.get(parent_grant_id)
            if current_parent is None or not self._is_delegation_chain_valid(current_parent):
                await _deny_and_raise("INVALID_PARENT_GRANT")

        # Atomically evaluate AND commit quotas AFTER awaits
        ok_quota, quota_reason = await self._consume_quotas_durable(
            delegate_quota_subjects, capability, delegate_obligations, eval_ctx
        )
        if not ok_quota:
            await _deny_and_raise(
                quota_reason or "RATE_LIMIT_EXCEEDED",
                Decision(
                    request_id=decision_for_receipt.request_id,
                    effect="deny",
                    reason_code=quota_reason or "RATE_LIMIT_EXCEEDED",
                    matched_policies=list(decision_for_receipt.matched_policies),
                    obligations=copy.deepcopy(decision_for_receipt.obligations),
                    policy_version=decision_for_receipt.policy_version,
                    expires_at=decision_for_receipt.expires_at,
                ),
            )

        self._prune_expired_delegations()
        deduped_ops = list(dict.fromkeys(operations))
        grant = _clone_delegation(
            DelegationGrant(
                id=self._nonce(),
                from_subject=from_subject,
                to_subject=to_subject,
                capability=capability,
                operations=deduped_ops,
                scope=snapped_scope,
                purpose=purpose,
                expires_at=expires_at_iso,
                parent_grant_id=parent_grant_id,
                max_depth=requested_max_depth,
                obligations=inherited_obligations,
                provenance=grant_provenance or None,
            )
        )
        if self._persistence is not None:
            await self._persistence.append_delegation(grant)
        self._delegations[grant.id] = grant
        await self._record(
            status="succeeded",
            actor=actor,
            delegation_chain=self._delegation_chain_for(parent_grant) if parent_grant is not None else None,
            approved_by=confirmation_obj.confirmed_by if confirmation_obj is not None else None,
            provenance=grant_provenance or None,
            capability=grant.capability,
            operation="delegate",
            resource_refs=[ResourceRef(id=grant.capability)],
            decision=decision_for_receipt,
            result_summary={"grantId": grant.id, "to": grant.to_subject.id, "operations": list(grant.operations)},
        )
        self._emit_view_invalidation(
            ViewInvalidationEvent(
                type="grant_added",
                policy_version=self.policy.version(),
                grant_id=grant.id,
                subject_id=grant.to_subject.id,
                resource_id=grant.capability,
                at=to_iso_ms(self._clock()),
            )
        )
        return _clone_delegation(grant)

    def revoke_grant(self, grant_id: str) -> _AwaitableVoid:
        """Revoke a delegation grant and cascade-revoke all descendants. Updates memory synchronously and tracks/returns durable persistence."""
        to_revoke: set[str] = {grant_id}
        added = True
        while added:
            added = False
            for g in self._delegations.values():
                if g.parent_grant_id and g.parent_grant_id in to_revoke and g.id not in to_revoke:
                    to_revoke.add(g.id)
                    added = True

        revoked_entries: list[tuple[str, DelegationGrant | None]] = []
        for gid in to_revoke:
            existing = self._delegations.pop(gid, None)
            revoked_entries.append((gid, existing))

        if any(existing is not None for _, existing in revoked_entries):
            self.policy.bump_revision()

        now_iso = to_iso_ms(self._clock())
        for gid, existing in revoked_entries:
            self._emit_view_invalidation(
                ViewInvalidationEvent(
                    type="grant_revoked",
                    policy_version=self.policy.version(),
                    grant_id=gid,
                    subject_id=existing.to_subject.id if existing is not None else None,
                    resource_id=existing.capability if existing is not None else None,
                    at=now_iso,
                )
            )

        if self._persistence is None:
            return _AwaitableVoid(None)

        persist = self._persistence
        completed = False
        completion_future: asyncio.Future[None] | None = None

        async def _persist_revoke() -> None:
            nonlocal completed, completion_future
            if completed:
                return
            if completion_future is not None:
                await asyncio.shield(completion_future)
                return
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[None] = loop.create_future()
            completion_future = fut
            try:
                # Call persistence.revoke_grant(grant_id) once so SQL recursive CTE revokes all descendants cleanly
                await persist.revoke_grant(grant_id)
                completed = True
                if not fut.done():
                    fut.set_result(None)
            except BaseException as exc:
                if not fut.done():
                    fut.set_exception(exc)
                    fut.exception()
                raise

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self._deferred_persistence_coros.append((_persist_revoke, "revoke_grant"))
            return _AwaitableVoid(_persist_revoke)

        async def _tracked_revoke() -> None:
            try:
                await _persist_revoke()
            except Exception as exc:
                self._record_persistence_error(exc, "revoke_grant")
                raise

        task = loop.create_task(_tracked_revoke())
        self._pending_persistence_tasks.add(task)

        def _on_done(t: asyncio.Task[None]) -> None:
            self._pending_persistence_tasks.discard(t)
            if not t.cancelled():
                t.exception()

        task.add_done_callback(_on_done)
        return _AwaitableVoid(task)

    async def reverse(
        self,
        receipt_id: str,
        *,
        subject: Subject,
        context: RequestContext | None = None,
        capability: str | None = None,
        idempotency_key: str | None = None,
        purpose: str | None = None,
        scope: Scope | None = None,
        confirmation: Confirmation | Mapping[str, Any] | None = None,
        action_token: str | None = None,
        delegation: DelegationGrant | Mapping[str, Any] | None = None,
    ) -> Receipt:
        ctx = dict(context or {})
        if not subject.authenticated:
            unauth_req = ExecutionRequest(
                subject=subject,
                capability=capability or "unknown",
                input={"receiptId": receipt_id},
                context=ctx,
            )
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=capability or "unknown",
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(unauth_req, "NO_ACCOUNT"),
                denied_subject=subject,
            )

        original: Receipt | None = None
        has_receipt_by_id = self._persistence is not None and hasattr(self._persistence, "receipt_by_id")
        if has_receipt_by_id:
            assert self._persistence is not None
            original = await self._persistence.receipt_by_id(receipt_id)
        if original is None:
            try:
                original = next((r for r in self.receipts.all() if r.id == receipt_id), None)
            except Exception:
                original = None
        if original is None and self._persistence is not None and not has_receipt_by_id:
            persisted = await self._persistence.receipts()
            original = next((r for r in persisted if r.id == receipt_id), None)

        req_for_denial = ExecutionRequest(
            subject=subject,
            capability=capability or (original.reversible_by if original and original.reversible_by else "unknown"),
            input={"receiptId": receipt_id},
            context=ctx,
        )

        if original is None or not original.reversible_by:
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=capability or "unknown",
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "RECEIPT_NOT_REVERSIBLE"),
                denied_subject=subject,
            )
        if capability is not None and capability != original.reversible_by:
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=capability,
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "REVERSAL_CAPABILITY_MISMATCH"),
                denied_subject=subject,
            )
        if receipt_id in self._reversed_receipts or bool(original.reversed_at):
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=original.reversible_by,
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "RECEIPT_ALREADY_REVERSED"),
                denied_subject=subject,
            )
        original_summary = original.result_summary
        if original.actor.id != subject.id:
            can_inspect = await self.authorize(
                AuthorizationRequest(
                    subject=subject,
                    operation="read",
                    resource=ResourceRef(id=original.capability),
                    scope=scope,
                    purpose=purpose if purpose is not None else ctx.get("purpose"),
                    context=ctx,
                )
            )
            if can_inspect.effect != "allow" or self._obligations_require_confirmation(can_inspect.obligations):
                return await self._record_denied(
                    actor=_receipt_actor(subject),
                    capability=original.reversible_by,
                    operation="execute",
                    input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                    decision=self._denial(req_for_denial, "NOT_AUTHORIZED_TO_REVERSE"),
                    denied_subject=subject,
                )
            inspect_redact = [p for ob in can_inspect.obligations if ob.get("type") == "redact" for p in ob.get("fields", [])]
            if inspect_redact and original_summary is not None:
                original_summary = redact_value(original_summary, inspect_redact)

        # Synchronously claim in-process lock, then atomically claim DB row BEFORE dispatching reversal capability
        if receipt_id in self._reversed_receipts:
            return await self._record_denied(
                actor=_receipt_actor(subject),
                capability=original.reversible_by,
                operation="execute",
                input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                decision=self._denial(req_for_denial, "RECEIPT_ALREADY_REVERSED"),
                denied_subject=subject,
            )
        _add_bounded(self._reversed_receipts, receipt_id, MAX_REVERSED_RECEIPTS)
        reversed_at = to_iso_ms(self._clock())
        claimed_in_persistence = False

        async def _rollback_reversal_claim() -> None:
            self._reversed_receipts.pop(receipt_id, None)
            if claimed_in_persistence and self._persistence is not None and hasattr(self._persistence, "unmark_receipt_reversed"):
                try:
                    try:
                        await self._persistence.unmark_receipt_reversed(receipt_id, reversed_at)
                    except TypeError:
                        await self._persistence.unmark_receipt_reversed(receipt_id)
                except Exception:
                    pass

        try:
            if self._persistence is not None and hasattr(self._persistence, "mark_receipt_reversed"):
                claimed = await self._persistence.mark_receipt_reversed(receipt_id, reversed_at)
                if claimed is False:
                    self._reversed_receipts.pop(receipt_id, None)
                    return await self._record_denied(
                        actor=_receipt_actor(subject),
                        capability=original.reversible_by,
                        operation="execute",
                        input_hash=_hash_value({"receiptId": receipt_id}, self._confirmation_key),
                        decision=self._denial(req_for_denial, "RECEIPT_ALREADY_REVERSED"),
                        denied_subject=subject,
                    )
                claimed_in_persistence = claimed is True

            result = await self.execute(
                subject=subject,
                capability=original.reversible_by,
                input={"receiptId": receipt_id, "original": original_summary},
                scope=scope,
                purpose=purpose,
                idempotency_key=idempotency_key,
                confirmation=confirmation,
                action_token=action_token,
                delegation=delegation,
                context={**ctx, "purpose": purpose or "reverse"},
            )
            if result.status != "succeeded":
                await _rollback_reversal_claim()
            else:
                original.reversed_at = reversed_at
                mark_rev = getattr(self.receipts, "mark_reversed", None)
                if callable(mark_rev):
                    mark_rev(receipt_id, reversed_at)
            return result
        except BaseException:
            await _rollback_reversal_claim()
            raise

    def confirm(
        self,
        token: str,
        input_value: Any,
        subject_id: str,
        approver_subject: Subject | None = None,
        *,
        audience: str | None = None,
        scope: Scope | None = None,
        purpose: str | None = None,
        request_id: str | None = None,
    ) -> Confirmation:
        action = self._action_tokens.get(token)
        if action is None or action.expires_at <= dt_to_epoch_ms(self._clock()):
            raise ValueError("INVALID_ACTION_TOKEN")
        if action.policy_version != self.policy.version():
            raise ValueError("INVALID_ACTION_TOKEN")
        if audience is not None and action.audience != audience:
            raise ValueError("INVALID_ACTION_TOKEN")
        if action.subject_id != subject_id:
            if (
                approver_subject is None
                or approver_subject.id != subject_id
                or not approver_subject.authenticated
                or approver_subject.type != "user"
            ):
                raise ValueError("INVALID_ACTION_TOKEN")
        cap = self._capabilities.get(action.capability)
        binding: dict[str, Any] = {
            "capability": action.capability,
            "operation": cap.operation if cap is not None else "execute",
            "input": input_value,
            "policyVersion": action.policy_version,
            "subjectId": action.subject_id,
        }
        if scope is not None:
            binding["scope"] = scope
        if purpose is not None:
            binding["purpose"] = purpose
        if request_id is not None:
            binding["requestId"] = request_id
        return Confirmation(
            input_hash=canonical_confirmation_hash(binding, self._confirmation_key),
            confirmed_by=subject_id,
            approver_subject=approver_subject,
        )

    async def subscribe(
        self,
        *,
        subject: Subject,
        resource: str,
        events: Sequence[str],
        scope: Scope | None = None,
        purpose: str | None = None,
        delegation: DelegationGrant | Mapping[str, Any] | None = None,
        confirmation: Confirmation | Mapping[str, Any] | None = None,
        request_id: str | None = None,
        context: RequestContext | None = None,
    ) -> Subscription:
        res = self._resources.get(resource)
        if res is None:
            raise KeyError("GB_RESOURCE_NOT_FOUND")
        try:
            snapped_scope: Scope | None = _snapshot_plain_data(scope) if scope is not None else None
            snapped_events = [str(e) for e in events]
        except Exception:
            raise ValueError("GB_INVALID_INPUT:CIRCULAR_INPUT")
        ctx = dict(context or {})
        eff_purpose = purpose if purpose is not None else ctx.get("purpose")
        confirmation_obj = (
            confirmation
            if isinstance(confirmation, Confirmation)
            else Confirmation.from_dict(confirmation)
            if isinstance(confirmation, Mapping)
            else None
        )
        decision, used_grant, eval_ctx = self._authorize_read_or_delegated_with_grant_sync(
            subject, res, ctx, snapped_scope, eff_purpose, delegation
        )
        raw_ctx_obo = eval_ctx.get("onBehalfOf", eval_ctx.get("on_behalf_of"))
        obo = ActorRef.from_dict(raw_ctx_obo) if raw_ctx_obo is not None else None
        if decision.effect != "allow":
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                provenance=eval_ctx.get("provenance"),
                capability=res.id,
                operation="read",
                resource_refs=[ResourceRef(id=res.id)],
                decision=decision,
                denied_subject=subject,
            )
            raise PermissionError(f"GB_NOT_AUTHORIZED:{decision.reason_code}")

        quota_subjects = self._quota_subjects_for(subject.id, used_grant)
        required_confirm_mode = _required_confirmation_mode(decision.obligations)
        requires_sub_confirm = required_confirm_mode != "none"
        confirmed_mode: ConfirmationMode = "none"
        if requires_sub_confirm:
            sub_input: dict[str, Any] = {"events": sorted(snapped_events)}
            if snapped_scope is not None:
                sub_input["scope"] = snapped_scope
            binding: dict[str, Any] = {
                "capability": res.id,
                "operation": "read",
                "input": sub_input,
                "policyVersion": decision.policy_version,
                "subjectId": subject.id,
            }
            if snapped_scope is not None:
                binding["scope"] = snapped_scope
            if eff_purpose is not None:
                binding["purpose"] = eff_purpose
            if request_id is not None:
                binding["requestId"] = request_id
            expected_sub_hash = canonical_confirmation_hash(binding, self._confirmation_key)
            synthetic_cap = Capability(
                id=res.id,
                type="capability",
                version=res.version,
                sensitivity=res.sensitivity,
                description=res.description,
                schema=res.schema,
                owner=res.owner,
                metadata=res.metadata,
                provenance_tags=res.provenance_tags,
                operation="read",
                input_schema=res.schema,
                output_schema=res.schema,
                side_effects=[],
                risk="medium",
                confirmation=required_confirm_mode,
                idempotency="none",
                reversibility="reversible",
                handler=lambda _inp, _ctx: None,
            )
            synthetic_req = ExecutionRequest(
                request_id=request_id,
                subject=subject,
                capability=res.id,
                operation="read",
                input=sub_input,
                scope=snapped_scope,
                purpose=eff_purpose,
                confirmation=confirmation_obj,
                context=eval_ctx,
            )
            if not await self._verify_confirmation(confirmation_obj, expected_sub_hash, synthetic_req, synthetic_cap, decision):
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    provenance=eval_ctx.get("provenance"),
                    capability=res.id,
                    operation="read",
                    resource_refs=[ResourceRef(id=res.id)],
                    input_hash=expected_sub_hash,
                    decision=Decision(
                        request_id=decision.request_id,
                        effect="deny",
                        reason_code="CONFIRMATION_REQUIRED",
                        matched_policies=list(decision.matched_policies),
                        obligations=copy.deepcopy(decision.obligations),
                        policy_version=decision.policy_version,
                        expires_at=decision.expires_at,
                    ),
                    denied_subject=subject,
                )
                raise PermissionError("GB_NOT_AUTHORIZED:CONFIRMATION_REQUIRED")
            if confirmation_obj is not None and await self._is_confirmation_hash_consumed(confirmation_obj.input_hash):
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    provenance=eval_ctx.get("provenance"),
                    capability=res.id,
                    operation="read",
                    resource_refs=[ResourceRef(id=res.id)],
                    input_hash=expected_sub_hash,
                    decision=Decision(
                        request_id=decision.request_id,
                        effect="deny",
                        reason_code="PREPARED_DECISION_STALE",
                        matched_policies=list(decision.matched_policies),
                        obligations=copy.deepcopy(decision.obligations),
                        policy_version=decision.policy_version,
                        expires_at=decision.expires_at,
                    ),
                    denied_subject=subject,
                )
                raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")
            pre_ok, pre_reason = await self._precheck_quotas_durable(quota_subjects, res.id, decision.obligations, eval_ctx)
            if not pre_ok:
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    provenance=eval_ctx.get("provenance"),
                    capability=res.id,
                    operation="read",
                    resource_refs=[ResourceRef(id=res.id)],
                    input_hash=expected_sub_hash,
                    decision=Decision(
                        request_id=decision.request_id,
                        effect="deny",
                        reason_code=pre_reason or "RATE_LIMIT_EXCEEDED",
                        matched_policies=list(decision.matched_policies),
                        obligations=copy.deepcopy(decision.obligations),
                        policy_version=decision.policy_version,
                        expires_at=decision.expires_at,
                    ),
                    denied_subject=subject,
                )
                raise PermissionError(f"GB_NOT_AUTHORIZED:{pre_reason or 'RATE_LIMIT_EXCEEDED'}")
            if confirmation_obj is not None:
                marked = await self._mark_confirmation_hash_consumed(confirmation_obj.input_hash)
                if not marked:
                    await self._record_denied(
                        actor=_receipt_actor(subject),
                        on_behalf_of=obo,
                        provenance=eval_ctx.get("provenance"),
                        capability=res.id,
                        operation="read",
                        resource_refs=[ResourceRef(id=res.id)],
                        input_hash=expected_sub_hash,
                        decision=Decision(
                            request_id=decision.request_id,
                            effect="deny",
                            reason_code="PREPARED_DECISION_STALE",
                            matched_policies=list(decision.matched_policies),
                            obligations=copy.deepcopy(decision.obligations),
                            policy_version=decision.policy_version,
                            expires_at=decision.expires_at,
                        ),
                        denied_subject=subject,
                    )
                    raise PermissionError("GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE")
            confirmed_mode = required_confirm_mode

        ok_quota, quota_reason = await self._consume_quotas_durable(
            quota_subjects, res.id, decision.obligations, eval_ctx
        )
        if not ok_quota:
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                provenance=eval_ctx.get("provenance"),
                capability=res.id,
                operation="read",
                resource_refs=[ResourceRef(id=res.id)],
                decision=Decision(
                    request_id=decision.request_id,
                    effect="deny",
                    reason_code=quota_reason or "RATE_LIMIT_EXCEEDED",
                    matched_policies=list(decision.matched_policies),
                    obligations=copy.deepcopy(decision.obligations),
                    policy_version=decision.policy_version,
                    expires_at=decision.expires_at,
                ),
                denied_subject=subject,
            )
            raise PermissionError(f"GB_NOT_AUTHORIZED:{quota_reason or 'RATE_LIMIT_EXCEEDED'}")

        resource_provenance = _merge_provenance(
            eval_ctx.get("provenance"),
            res.provenance_tags,
            ["restricted_data"] if res.sensitivity == "restricted" else None,
        )
        await self._record(
            status="succeeded",
            actor=_receipt_actor(subject),
            on_behalf_of=obo,
            delegation_chain=self._delegation_chain_for(used_grant) if used_grant is not None else None,
            approved_by=confirmation_obj.confirmed_by if confirmation_obj is not None else None,
            provenance=resource_provenance or None,
            capability=res.id,
            operation="read",
            resource_refs=[ResourceRef(id=res.id)],
            decision=decision,
            result_summary={"subscribed": True, "events": list(snapped_events)},
        )

        subs = self._subscriptions.setdefault(resource, [])
        active = _ActiveSubscription(
            subject=_clone_subject(subject),
            resource=resource,
            events=list(snapped_events),
            scope=snapped_scope,
            purpose=eff_purpose,
            delegation=_clone_delegation(used_grant) if used_grant is not None else None,
            context=copy.deepcopy(eval_ctx),
            decision=decision,
            confirmed_mode=confirmed_mode,
        )
        subs.append(active)

        def _on(event: Literal["event", "access_removed"], callback: Callable[[ResourceEvent], None]) -> None:
            if active.closed:
                return
            if event == "event" and callback not in active.event_callbacks:
                active.event_callbacks.append(callback)
            elif event == "access_removed" and callback not in active.access_removed_callbacks:
                active.access_removed_callbacks.append(callback)

        def _close() -> None:
            active.closed = True
            active.event_callbacks.clear()
            active.access_removed_callbacks.clear()
            if active in subs:
                subs.remove(active)
            if not subs and resource in self._subscriptions:
                del self._subscriptions[resource]

        return Subscription(on=_on, close=_close)

    def publish(self, event: ResourceEvent | Mapping[str, Any]) -> None:
        ev = (
            event
            if isinstance(event, ResourceEvent)
            else ResourceEvent(
                resource=ResourceRef.from_dict(event["resource"]),
                type=str(event["type"]),
                data=event.get("data"),
                provenance_tags=event.get("provenanceTags", event.get("provenance_tags")),
            )
        )
        subs = self._subscriptions.get(ev.resource.id)
        if not subs:
            return
        res = self._resources.get(ev.resource.id)
        event_provenance = _merge_provenance(
            ev.provenance_tags,
            res.provenance_tags if res is not None else None,
            ["restricted_data"] if (res is not None and res.sensitivity == "restricted") else None,
        )
        for sub in list(subs):
            if sub.closed:
                if sub in subs:
                    subs.remove(sub)
                continue
            live_subject = self._resolve_live_subject(sub.subject)
            if live_subject is None:
                self._revoke_subscription(sub, subs, ev.resource.id)
                continue
            evaluated = (
                self._authorize_read_or_delegated_with_grant_sync(
                    live_subject, res, sub.context, sub.scope, sub.purpose, sub.delegation
                )
                if res is not None
                else None
            )
            next_dec = evaluated[0] if evaluated is not None else None
            required_mode = _required_confirmation_mode(next_dec.obligations) if next_dec is not None else "none"
            if (
                next_dec is None
                or next_dec.effect != "allow"
                or _CONFIRMATION_LEVEL[required_mode] > _CONFIRMATION_LEVEL[sub.confirmed_mode]
            ):
                self._revoke_subscription(sub, subs, ev.resource.id)
                continue
            sub.decision = next_dec
            if sub.events and "*" not in sub.events and ev.type not in sub.events:
                continue
            redact_fields = [p for ob in sub.decision.obligations if ob.get("type") == "redact" for p in ob.get("fields", [])]
            delivered_data = redact_value(ev.data, redact_fields) if (redact_fields and ev.data is not None) else ev.data
            delivered = ResourceEvent(
                resource=ev.resource,
                type=ev.type,
                data=delivered_data,
                provenance_tags=list(event_provenance) if event_provenance else None,
            )
            for cb in list(sub.event_callbacks):
                cb(delivered)
        if not subs and ev.resource.id in self._subscriptions:
            del self._subscriptions[ev.resource.id]

    async def _execute_mcp_prompt(
        self,
        *,
        prompt: MCPPrompt,
        target_resource_id: str,
        require_policy: bool,
        subject: Subject,
        args: Mapping[str, Any],
        scope: Scope | None,
        context: RequestContext,
        confirmation: Confirmation | None,
        request_id: str | None,
    ) -> tuple[bool, Any]:
        raw_ctx_obo = context.get("onBehalfOf", context.get("on_behalf_of"))
        obo = ActorRef.from_dict(raw_ctx_obo) if raw_ctx_obo is not None else None
        try:
            snapped_args = _snapshot_plain_data(dict(args))
        except Exception:
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                provenance=context.get("provenance"),
                capability=target_resource_id,
                operation="read",
                resource_refs=[ResourceRef(id=target_resource_id)],
                decision=Decision(
                    request_id=request_id or self._nonce(),
                    effect="deny",
                    reason_code="INVALID_INPUT",
                    matched_policies=[],
                    obligations=[],
                    policy_version=self.policy.version(),
                ),
                denied_subject=subject,
            )
            return False, "GB_INVALID_INPUT:CIRCULAR_INPUT"

        auth_req = AuthorizationRequest(
            request_id=request_id,
            subject=subject,
            operation="read",
            resource=ResourceRef(id=target_resource_id),
            scope=scope,
            purpose=context.get("purpose"),
            proposed_input=snapped_args,
            context=context,
        )
        decision = await self.authorize(auth_req)
        used_grant: DelegationGrant | None = None
        eval_ctx: RequestContext = dict(context)
        if decision.effect != "allow" and decision.reason_code == "NO_MATCHING_ALLOW" and subject.authenticated:
            for grant in self._active_delegations_for(subject.id, target_resource_id, "read", context.get("purpose"), scope):
                delegated = self._resolve_delegated_decision_sync(grant, auth_req, decision)
                if delegated is not None:
                    used_grant = grant
                    decision = delegated
                    merged_prov = _merge_provenance(eval_ctx.get("provenance"), self._delegation_chain_provenance(grant))
                    if merged_prov:
                        eval_ctx = {**eval_ctx, "provenance": merged_prov}
                    break

        if require_policy:
            if decision.effect != "allow":
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    provenance=eval_ctx.get("provenance"),
                    capability=target_resource_id,
                    operation="read",
                    resource_refs=[ResourceRef(id=target_resource_id)],
                    decision=decision,
                    denied_subject=subject,
                )
                return False, f"GB_NOT_AUTHORIZED:{decision.reason_code}"
        elif not subject.authenticated:
            denied = Decision(
                request_id=request_id or self._nonce(),
                effect="deny",
                reason_code="NO_ACCOUNT",
                matched_policies=[],
                obligations=[],
                policy_version=self.policy.version(),
            )
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                provenance=eval_ctx.get("provenance"),
                capability=target_resource_id,
                operation="read",
                resource_refs=[ResourceRef(id=target_resource_id)],
                decision=denied,
                denied_subject=subject,
            )
            return False, "GB_NOT_AUTHORIZED:NO_ACCOUNT"
        elif decision.effect != "allow":
            # Even when require_policy is False, explicit denies, sensitivity ceilings, and invalid resource IDs MUST still deny.
            if decision.reason_code != "NO_MATCHING_ALLOW":
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    provenance=eval_ctx.get("provenance"),
                    capability=target_resource_id,
                    operation="read",
                    resource_refs=[ResourceRef(id=target_resource_id)],
                    decision=decision,
                    denied_subject=subject,
                )
                return False, f"GB_NOT_AUTHORIZED:{decision.reason_code}"
            escalate_rules = self._escalate_rules_for(auth_req)
            decision = Decision(
                request_id=request_id or self._nonce(),
                effect="allow",
                reason_code="ALLOWED",
                matched_policies=[r.id for r in escalate_rules],
                obligations=_obligations_of(escalate_rules),
                policy_version=self.policy.version(),
            )

        quota_subjects = self._quota_subjects_for(subject.id, used_grant)
        if self._obligations_require_confirmation(decision.obligations):
            binding: dict[str, Any] = {
                "capability": target_resource_id,
                "operation": "read",
                "input": snapped_args,
                "policyVersion": decision.policy_version,
                "subjectId": subject.id,
            }
            if scope is not None:
                binding["scope"] = scope
            if eval_ctx.get("purpose") is not None:
                binding["purpose"] = eval_ctx.get("purpose")
            if request_id is not None:
                binding["requestId"] = request_id
            expected_hash = canonical_confirmation_hash(binding, self._confirmation_key)
            confirm_mode: ConfirmationMode = (
                "human_review"
                if any(
                    o.get("type") == "human_review"
                    or (o.get("type") == "require_confirmation" and o.get("mode") == "human_review")
                    for o in decision.obligations
                )
                else "explicit"
            )
            prompt_res_meta = self._resources.get(target_resource_id)
            synthetic_cap = Capability(
                id=target_resource_id,
                type="capability",
                version=prompt_res_meta.version if prompt_res_meta is not None else "1.0",
                sensitivity=prompt_res_meta.sensitivity if prompt_res_meta is not None else "confidential",
                schema={"type": "object"},
                operation="read",
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="medium",
                confirmation=confirm_mode,
                idempotency="none",
                reversibility="reversible",
                handler=lambda _inp, _ctx: None,
            )
            synthetic_req = ExecutionRequest(
                request_id=request_id,
                subject=subject,
                capability=target_resource_id,
                operation="read",
                input=snapped_args,
                scope=scope,
                purpose=eval_ctx.get("purpose"),
                confirmation=confirmation,
                context=eval_ctx,
            )
            if not await self._verify_confirmation(confirmation, expected_hash, synthetic_req, synthetic_cap, decision):
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    provenance=eval_ctx.get("provenance"),
                    capability=target_resource_id,
                    operation="read",
                    resource_refs=[ResourceRef(id=target_resource_id)],
                    input_hash=expected_hash,
                    decision=Decision(
                        request_id=decision.request_id,
                        effect="deny",
                        reason_code="CONFIRMATION_REQUIRED",
                        matched_policies=list(decision.matched_policies),
                        obligations=copy.deepcopy(decision.obligations),
                        policy_version=decision.policy_version,
                        expires_at=decision.expires_at,
                    ),
                    denied_subject=subject,
                )
                return False, "GB_NOT_AUTHORIZED:CONFIRMATION_REQUIRED"
            if confirmation is not None and await self._is_confirmation_hash_consumed(confirmation.input_hash):
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    provenance=eval_ctx.get("provenance"),
                    capability=target_resource_id,
                    operation="read",
                    resource_refs=[ResourceRef(id=target_resource_id)],
                    input_hash=expected_hash,
                    decision=Decision(
                        request_id=decision.request_id,
                        effect="deny",
                        reason_code="PREPARED_DECISION_STALE",
                        matched_policies=list(decision.matched_policies),
                        obligations=copy.deepcopy(decision.obligations),
                        policy_version=decision.policy_version,
                        expires_at=decision.expires_at,
                    ),
                    denied_subject=subject,
                )
                return False, "GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE"
            pre_ok, pre_reason = await self._precheck_quotas_durable(quota_subjects, target_resource_id, decision.obligations, eval_ctx)
            if not pre_ok:
                await self._record_denied(
                    actor=_receipt_actor(subject),
                    on_behalf_of=obo,
                    provenance=eval_ctx.get("provenance"),
                    capability=target_resource_id,
                    operation="read",
                    resource_refs=[ResourceRef(id=target_resource_id)],
                    input_hash=expected_hash,
                    decision=Decision(
                        request_id=decision.request_id,
                        effect="deny",
                        reason_code=pre_reason or "RATE_LIMIT_EXCEEDED",
                        matched_policies=list(decision.matched_policies),
                        obligations=copy.deepcopy(decision.obligations),
                        policy_version=decision.policy_version,
                        expires_at=decision.expires_at,
                    ),
                    denied_subject=subject,
                )
                return False, f"GB_NOT_AUTHORIZED:{pre_reason or 'RATE_LIMIT_EXCEEDED'}"
            if confirmation is not None:
                marked = await self._mark_confirmation_hash_consumed(confirmation.input_hash)
                if not marked:
                    await self._record_denied(
                        actor=_receipt_actor(subject),
                        on_behalf_of=obo,
                        provenance=eval_ctx.get("provenance"),
                        capability=target_resource_id,
                        operation="read",
                        resource_refs=[ResourceRef(id=target_resource_id)],
                        input_hash=expected_hash,
                        decision=Decision(
                            request_id=decision.request_id,
                            effect="deny",
                            reason_code="PREPARED_DECISION_STALE",
                            matched_policies=list(decision.matched_policies),
                            obligations=copy.deepcopy(decision.obligations),
                            policy_version=decision.policy_version,
                            expires_at=decision.expires_at,
                        ),
                        denied_subject=subject,
                    )
                    return False, "GB_NOT_AUTHORIZED:PREPARED_DECISION_STALE"

        ok_quota, quota_reason = await self._consume_quotas_durable(
            quota_subjects, target_resource_id, decision.obligations, eval_ctx
        )
        if not ok_quota:
            await self._record_denied(
                actor=_receipt_actor(subject),
                on_behalf_of=obo,
                provenance=eval_ctx.get("provenance"),
                capability=target_resource_id,
                operation="read",
                resource_refs=[ResourceRef(id=target_resource_id)],
                decision=Decision(
                    request_id=decision.request_id,
                    effect="deny",
                    reason_code=quota_reason or "RATE_LIMIT_EXCEEDED",
                    matched_policies=list(decision.matched_policies),
                    obligations=copy.deepcopy(decision.obligations),
                    policy_version=decision.policy_version,
                    expires_at=decision.expires_at,
                ),
                denied_subject=subject,
            )
            return False, f"GB_NOT_AUTHORIZED:{quota_reason or 'RATE_LIMIT_EXCEEDED'}"

        raw_prompt_result = await maybe_await(prompt.get(snapped_args, subject))
        redact_fields = [p for ob in decision.obligations if ob.get("type") == "redact" for p in ob.get("fields", [])]
        prompt_result = redact_value(raw_prompt_result, redact_fields) if (redact_fields and raw_prompt_result is not None) else raw_prompt_result
        prompt_res = self._resources.get(target_resource_id)
        receipt_prov = _merge_provenance(
            eval_ctx.get("provenance"),
            prompt_res.provenance_tags if prompt_res is not None else None,
            ["restricted_data"] if (prompt_res is not None and prompt_res.sensitivity == "restricted") else None,
        )
        await self._record(
            status="succeeded",
            actor=_receipt_actor(subject),
            on_behalf_of=obo,
            delegation_chain=self._delegation_chain_for(used_grant) if used_grant is not None else None,
            approved_by=confirmation.confirmed_by if confirmation is not None else None,
            provenance=receipt_prov or None,
            capability=target_resource_id,
            operation="read",
            resource_refs=[ResourceRef(id=target_resource_id)],
            input_hash=_hash_value(snapped_args, self._confirmation_key),
            decision=decision,
        )
        return True, prompt_result

    def _now(self) -> datetime:
        return self._clock()

    def _next_nonce(self) -> str:
        return self._nonce()

    def _valid_delegation(self, grant: DelegationGrant, request: ExecutionRequest, cap: Capability) -> bool:
        purpose = request.purpose if request.purpose is not None else request.context.get("purpose")
        return (
            request.subject.authenticated
            and self._is_delegation_chain_valid(grant)
            and grant.to_subject.id == request.subject.id
            and matches_resource_pattern(grant.capability, cap.id)
            and cap.operation in grant.operations
            and (not grant.purpose or grant.purpose == purpose)
            and _matches_scope(grant.scope, request.scope)
        )

    def _denial(self, request: ExecutionRequest, reason_code: str) -> Decision:
        return Decision(
            request_id=request.request_id or self._nonce(),
            effect="deny",
            reason_code=reason_code,
            matched_policies=[],
            obligations=[],
            policy_version=self.policy.version(),
        )

    def _should_write_denied(self, ctx: DeniedReceiptContext) -> bool:
        setting = self._write_denied_receipts
        if setting is False:
            return False
        if callable(setting):
            return bool(setting(ctx))
        return True

    async def _finalize_and_append_receipt(self, receipt: Receipt) -> None:
        if hasattr(self.receipts, "append_with_signer") and callable(self.receipts.append_with_signer):
            await self.receipts.append_with_signer(receipt, self._sign_receipt)
            return
        if self._sign_receipt is not None:
            receipt.signature = await maybe_await(self._sign_receipt(receipt))
        await self.receipts.append(receipt)

    async def _record_denied(
        self,
        *,
        actor: ActorRef,
        capability: str,
        decision: Decision,
        operation: Operation | None = None,
        on_behalf_of: ActorRef | None = None,
        provenance: list[str] | None = None,
        resource_refs: list[ResourceRef] | None = None,
        input_hash: str | None = None,
        denied_subject: Subject | None = None,
    ) -> Receipt:
        receipt = Receipt(
            id=self._nonce(),
            status="denied",
            actor=actor,
            on_behalf_of=on_behalf_of,
            provenance=provenance,
            capability=capability,
            operation=operation,
            resource_refs=resource_refs,
            input_hash=input_hash,
            decision=decision,
            created_at=to_iso_ms(self._clock()),
        )
        if self._should_write_denied(
            DeniedReceiptContext(
                operation=receipt.operation or "execute",
                capability=receipt.capability,
                actor=receipt.actor,
                reason_code=receipt.decision.reason_code,
                subject=denied_subject,
            )
        ):
            try:
                await self._finalize_and_append_receipt(receipt)
            except Exception as exc:
                logger.error("Grantbound denied-receipt write failed: %s", exc)
        return receipt

    async def _record(
        self,
        *,
        status: ReceiptStatus,
        actor: ActorRef,
        capability: str,
        decision: Decision,
        operation: Operation | None = None,
        on_behalf_of: ActorRef | None = None,
        delegation_chain: list[str] | None = None,
        approved_by: str | None = None,
        provenance: list[str] | None = None,
        resource_refs: list[ResourceRef] | None = None,
        input_hash: str | None = None,
        reversible_by: str | None = None,
        result_summary: Any = None,
    ) -> Receipt:
        receipt = Receipt(
            id=self._nonce(),
            status=status,
            actor=actor,
            on_behalf_of=on_behalf_of,
            delegation_chain=delegation_chain,
            approved_by=approved_by,
            provenance=provenance,
            capability=capability,
            operation=operation,
            resource_refs=resource_refs,
            input_hash=input_hash,
            decision=decision,
            reversible_by=reversible_by,
            result_summary=result_summary,
            created_at=to_iso_ms(self._clock()),
        )
        await self._finalize_and_append_receipt(receipt)
        return receipt


# ---------------------------------------------------------------------------
# Factory Functions, Conditions, Obligations
# ---------------------------------------------------------------------------


def create_grantbound(**kwargs: Any) -> Grantbound:
    return Grantbound(**kwargs)


def deny_by_default(**kwargs: Any) -> Grantbound:
    """Create a Grantbound instance making the deny-by-default guarantee explicit."""
    return create_grantbound(**kwargs)


def verify_action_token(view: AuthorizedView, token: str) -> AuthorizedCapability | None:
    matched: AuthorizedCapability | None = None
    for cap in view.capabilities:
        if isinstance(cap.action_token, str) and hashes_match(cap.action_token, token):
            matched = cap
    return matched


def subject(subject_id: str, attributes: Mapping[str, Any] | None = None, authenticated: bool = True) -> Subject:
    if subject_id.startswith("agent:"):
        stype: SubjectType = "agent"
    elif subject_id.startswith("service:"):
        stype = "service"
    elif subject_id.startswith("group:"):
        stype = "group"
    else:
        stype = "user"
    return Subject(id=subject_id, type=stype, authenticated=authenticated, attributes=dict(attributes or {}))


def resource(resource_id: str, version: str = "1.0") -> ResourceRef:
    return ResourceRef(id=resource_id, version=version)


def capability(capability_id: str) -> ResourceRef:
    return ResourceRef(id=capability_id)


def define_capability(
    *,
    id: str,
    operation: Operation,
    version: str = "1.0",
    sensitivity: Sensitivity = "confidential",
    schema: JsonSchema | None = None,
    input_schema: JsonSchema | None = None,
    output_schema: JsonSchema | None = None,
    side_effects: Sequence[str] = (),
    risk: Risk | None = None,
    confirmation: ConfirmationMode | None = None,
    idempotency: IdempotencyMode = "none",
    reversibility: ReversibilityMode = "irreversible",
    handler: Callable[[Any, ExecutionContext], Any],
    description: str | None = None,
    owner: str | None = None,
    metadata: dict[str, Any] | None = None,
    provenance_tags: list[str] | None = None,
    reverse_capability: str | None = None,
    ui_hints: UiHints | Mapping[str, Any] | None = None,
) -> Capability:
    is_delete = operation == "delete"
    hints = UiHints.from_dict(ui_hints) if ui_hints is not None else None
    return Capability(
        id=id,
        type="capability",
        version=version,
        sensitivity=sensitivity,
        description=description,
        schema=dict(schema) if schema is not None else {"type": "object"},
        owner=owner,
        metadata=metadata,
        provenance_tags=provenance_tags,
        operation=operation,
        input_schema=dict(input_schema) if input_schema is not None else {"type": "object"},
        output_schema=dict(output_schema) if output_schema is not None else {"type": "object"},
        side_effects=list(side_effects),
        risk=risk if risk is not None else ("high" if is_delete else "medium"),
        confirmation=confirmation if confirmation is not None else ("explicit" if is_delete else "none"),
        idempotency=idempotency,
        reversibility=reversibility,
        reverse_capability=reverse_capability,
        ui_hints=hints,
        handler=handler,
    )


def in_memory_receipts() -> MemoryReceiptSink:
    return MemoryReceiptSink()


_BUILTIN_SECRET_REGEXES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[a-zA-Z0-9_-]{16,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[a-zA-Z0-9_]{20,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b"),
    re.compile(r"-----BEGIN (?:[A-Z ]* )?PRIVATE KEY-----"),
    re.compile(r"\bxox[baprs]-[a-zA-Z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}(?![A-Za-z0-9._~+/=-])", re.IGNORECASE),
)


class _ConditionsNamespace:
    @staticmethod
    def subject_is(subject_id: str) -> Condition:
        return lambda req: req.subject.id == subject_id

    @staticmethod
    def role_is(role: str) -> Condition:
        return lambda req: (
            req.subject.attributes.get("role") == role
            or (isinstance(req.subject.attributes.get("roles"), list) and role in req.subject.attributes["roles"])
        )

    @staticmethod
    def owner_is_subject(owner: str) -> Condition:
        return lambda req: owner == req.subject.id

    @staticmethod
    def resource_in_workspace(workspace: str) -> Condition:
        return lambda req: (
            (req.scope is not None and req.scope.get("workspace") == workspace)
            or req.context.get("workspace") == workspace
            or req.context.get("workspaceId") == workspace
        )

    @staticmethod
    def fields_within(fields: Sequence[str]) -> Condition:
        allowed = set(fields)

        def _check(req: AuthorizationRequest) -> bool:
            requested = req.context.get("fields")
            if requested is None and req.scope is not None:
                requested = req.scope.get("fields")
            return isinstance(requested, list) and len(requested) > 0 and all(isinstance(f, str) and f in allowed for f in requested)

        return _check

    @staticmethod
    def purpose_is(purpose: str) -> Condition:
        return lambda req: req.purpose == purpose

    @staticmethod
    def approval_present(approval: str) -> Condition:
        return lambda req: req.context.get("approval") == approval or req.context.get("approvalId") == approval

    @staticmethod
    def time_between(start_hour: int, end_hour: int) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            raw_now = req.context.get("now")
            now = _as_utc(raw_now) if isinstance(raw_now, datetime) else _utc_now()
            hour = now.hour
            if start_hour <= end_hour:
                return start_hour <= hour < end_hour
            return hour >= start_hour or hour < end_hour

        return _check

    @staticmethod
    def device_trust_at_least(level: float) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            v = req.context.get("deviceTrust", req.context.get("device_trust"))
            return _is_finite_number(v) and v >= 0 and v >= level

        return _check

    @staticmethod
    def mfa_recent(max_age_ms: float) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            v = req.context.get("mfaAgeMs", req.context.get("mfa_age_ms"))
            return _is_finite_number(v) and 0 <= v <= max_age_ms

        return _check

    @staticmethod
    def recipient_count_at_most(max_count: int) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            if not isinstance(req.proposed_input, Mapping):
                return False
            recips = req.proposed_input.get("recipients")
            return isinstance(recips, list) and len(recips) <= max_count

        return _check

    @staticmethod
    def amount_at_most(max_amount: float) -> Condition:
        def _check(req: AuthorizationRequest) -> bool:
            if not isinstance(req.proposed_input, Mapping):
                return False
            v = req.proposed_input.get("amount")
            return _is_finite_number(v) and 0 <= v <= max_amount

        return _check

    @staticmethod
    def domain_is(domain: str) -> Condition:
        return lambda req: isinstance(req.proposed_input, Mapping) and req.proposed_input.get("domain") == domain

    @staticmethod
    def query_contains_no_secrets(patterns: Sequence[str] = ("password", "token", "secret")) -> Condition:
        lowered = [p.lower() for p in patterns]

        def _check(req: AuthorizationRequest) -> bool:
            try:
                serialized = json.dumps(
                    {"proposedInput": req.proposed_input, "context": req.context},
                    ensure_ascii=False,
                    default=lambda v: str(v.value) if isinstance(v, BigIntValue) else str(v),
                )
                if any(regex.search(serialized) for regex in _BUILTIN_SECRET_REGEXES):
                    return False
                lower = serialized.lower()
                return all(pat not in lower for pat in lowered)
            except Exception:
                return False

        return _check

    @staticmethod
    def input_field_equals(field_name: str, expected: Any) -> Condition:
        return lambda req: isinstance(req.proposed_input, Mapping) and _strict_eq(req.proposed_input.get(field_name), expected)

    @staticmethod
    def input_prefix(field_name: str, prefix: str) -> DeclarativeCondition:
        return {"field": f"input.{field_name}", "op": "prefix", "value": prefix}

    @staticmethod
    def input_eq(field_name: str, value: Any) -> DeclarativeCondition:
        return {"field": f"input.{field_name}", "op": "eq", "value": value}

    @staticmethod
    def provenance_absent(tag: str) -> DeclarativeCondition:
        return {"field": "context.provenance", "op": "absent", "value": tag}

    @staticmethod
    def provenance_present(tag: str) -> DeclarativeCondition:
        return {"field": "context.provenance", "op": "present", "value": tag}


conditions = _ConditionsNamespace()


def require_confirmation(mode: ConfirmationMode = "explicit") -> Obligation:
    return {"type": "require_confirmation", "mode": mode}


def write_receipt() -> Obligation:
    return {"type": "write_receipt"}


def redact(fields: Sequence[str]) -> Obligation:
    return {"type": "redact", "fields": list(fields)}


def preview_changes() -> Obligation:
    return {"type": "preview_changes"}


def require_human_review() -> Obligation:
    return {"type": "human_review"}


def rate_limit(max_calls: int, window_ms: int) -> Obligation:
    return {"type": "rate_limit", "maxCalls": max_calls, "windowMs": window_ms}


def budget_cap(max_units: int, window_ms: int | None = None) -> Obligation:
    out: Obligation = {"type": "budget_cap", "maxUnits": max_units}
    if window_ms is not None:
        out["windowMs"] = window_ms
    return out


# ---------------------------------------------------------------------------
# MCP Server Profile (JSON-RPC 2.0)
# ---------------------------------------------------------------------------


class MCPRequest(TypedDict, total=False):
    jsonrpc: Literal["2.0"]
    id: str | int
    method: str
    params: dict[str, Any]


class MCPResponse(TypedDict, total=False):
    jsonrpc: Literal["2.0"]
    id: str | int
    result: Any
    error: dict[str, Any]


@dataclass
class MCPPrompt:
    name: str
    get: Callable[[dict[str, Any], Subject], Any]
    description: str | None = None
    arguments: list[dict[str, Any]] | None = None


def _sanitize_mcp_context(raw: Any) -> RequestContext:
    # Default to server-controlled 'mcp' channel; never trust wire-supplied channel for actionToken audience.
    out: RequestContext = {"channel": "mcp"}
    if isinstance(raw, Mapping):
        if isinstance(raw.get("purpose"), str):
            out["purpose"] = raw["purpose"]
    return out


def _sanitize_mcp_confirmation(raw: Any) -> Confirmation | None:
    if not isinstance(raw, Mapping):
        return None
    ih = raw.get("inputHash", raw.get("input_hash"))
    cb = raw.get("confirmedBy", raw.get("confirmed_by"))
    if not isinstance(ih, str) or not isinstance(cb, str):
        return None
    # Never trust wire-supplied approverSubject; hosts must verify approvals via resolve_confirmation.
    return Confirmation(input_hash=ih, confirmed_by=cb)


_GB_ERROR_PATTERN = re.compile(r"^GB_[A-Z0-9_]+(?::[^\r\n]*)?\Z")


def _sanitize_mcp_error(error: BaseException) -> str:
    msg = str(error)
    if _GB_ERROR_PATTERN.fullmatch(msg):
        return msg[:200]
    return "Request failed"


def _sanitize_receipt_for_wire(receipt: Receipt, expose_policy_metadata: bool) -> dict[str, Any]:
    raw = receipt.to_dict()
    if expose_policy_metadata:
        return raw
    raw["decision"] = {
        **raw["decision"],
        "matchedPolicies": [],
        "policyVersion": "redacted",
    }
    return raw


_OPEN_WORLD_RE = re.compile(r"external|network|email|http|webhook|send|publish", re.IGNORECASE)


def _mcp_annotations_for(cap: AuthorizedCapability) -> dict[str, bool]:
    is_read_only = cap.operation in ("read", "discover", "inspect")
    is_destructive = cap.operation == "delete" or cap.risk in ("high", "critical")
    is_idempotent = is_read_only or len(cap.side_effects) == 0
    open_world_hint = any(_OPEN_WORLD_RE.search(se) for se in cap.side_effects)
    return {
        "readOnlyHint": is_read_only,
        "destructiveHint": is_destructive,
        "idempotentHint": is_idempotent,
        "openWorldHint": open_world_hint,
    }


class MCPServer:
    def __init__(
        self,
        *,
        grantbound: Grantbound,
        name: str,
        authenticate: Callable[[dict[str, Any]], Union[Subject, Awaitable[Subject]]] | None = None,
        resolve_context: Callable[[dict[str, Any], Subject, RequestContext], Union[RequestContext, Awaitable[RequestContext]]] | None = None,
        resolve_scope: Callable[[dict[str, Any], Subject, Scope | None], Union[Scope | None, Awaitable[Scope | None]]] | None = None,
        resolve_confirmation: Callable[[dict[str, Any], Subject, Confirmation | None], Union[Confirmation | None, Awaitable[Confirmation | None]]] | None = None,
        on_resource_event: Callable[[dict[str, Any]], None] | None = None,
        prompts: Sequence[MCPPrompt] | None = None,
        expose_policy_metadata: bool = False,
        require_explicit_prompt_policy: bool = False,
        list_discoverable_tools: bool = False,
    ) -> None:
        self._grantbound = grantbound
        self._name = name
        self._authenticate = authenticate
        self._resolve_context = resolve_context
        self._resolve_scope = resolve_scope
        self._resolve_confirmation = resolve_confirmation
        self._on_resource_event = on_resource_event
        self._prompts = list(prompts or [])
        self._expose_policy_metadata = expose_policy_metadata
        self._require_explicit_prompt_policy = require_explicit_prompt_policy
        self._list_discoverable_tools = list_discoverable_tools
        self._active_subscriptions: dict[str, tuple[str, str, Subscription]] = {}
        self._pending_subscriptions_total: int = 0
        self._pending_subscriptions_by_subject: dict[str, int] = {}

    def _prompt_resource_id(self, prompt_name: str) -> str | None:
        if self._grantbound.get_resource(f"prompt:{prompt_name}") is not None:
            return f"prompt:{prompt_name}"
        if self._grantbound.get_resource(prompt_name) is not None:
            return prompt_name
        return None

    async def handle(self, request: Mapping[str, Any]) -> dict[str, Any]:
        req_id = request.get("id")
        method = str(request.get("method", ""))
        try:
            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}
            if method == "notifications/initialized":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}

            params = dict(request.get("params") or {})
            if self._authenticate is not None:
                subject_value = await maybe_await(self._authenticate(dict(request)))
            else:
                subject_value = Subject(id="anonymous", type="service", authenticated=False, attributes={})

            client_ctx = _sanitize_mcp_context(params.get("context"))
            context = (
                await maybe_await(self._resolve_context(dict(request), subject_value, client_ctx))
                if self._resolve_context is not None
                else client_ctx
            )
            raw_scope_val = params.get("scope")
            raw_scope: Scope | None = dict(raw_scope_val) if isinstance(raw_scope_val, Mapping) else None
            scope: Scope | None = (
                await maybe_await(self._resolve_scope(dict(request), subject_value, raw_scope))
                if self._resolve_scope is not None
                else None
            )
            now = self._grantbound._now()
            session: dict[str, Any] = {
                "id": self._grantbound._next_nonce(),
                "subject": subject_value.to_dict(),
                "purpose": context.get("purpose"),
                "transport": "stdio" if context.get("channel") == "stdio" else "streamable_http",
                "createdAt": to_iso_ms(now),
                "expiresAt": to_iso_ms(now + timedelta(hours=24)),
            }
            if self._expose_policy_metadata:
                session["policyVersion"] = self._grantbound.policy.version()

            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2025-06-18",
                        "serverInfo": {"name": self._name, "version": "0.6.0"},
                        "capabilities": {
                            "resources": {"subscribe": True},
                            "tools": {"listChanged": True},
                            "prompts": {"listChanged": False},
                        },
                        "_grantbound": {"session": session, "operations": list(OPERATIONS)},
                    },
                }

            if method == "resources/list":
                discovered = await self._grantbound.discover(
                    subject=subject_value, scope=scope, purpose=context.get("purpose"), context=context
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"resources": [r.to_dict() for r in discovered]},
                }

            if method == "resources/prepare":
                uri = str(params.get("uri") or "")
                rid = re.sub(r"^grantbound://", "", uri)
                raw_query = params.get("query")
                query = dict(raw_query) if isinstance(raw_query, Mapping) else None
                raw_fields = params.get("fields")
                fields = [f for f in raw_fields if isinstance(f, str)] if isinstance(raw_fields, list) else None
                prepared_read = await self._grantbound.prepare_read(
                    subject=subject_value,
                    resource=rid,
                    query=query,
                    fields=fields,
                    scope=scope,
                    purpose=context.get("purpose"),
                    context=context,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "requestId": prepared_read.request.request_id,
                        "inputHash": prepared_read.input_hash,
                        "requiresConfirmation": prepared_read.requires_confirmation,
                        "obligations": prepared_read.obligations,
                    },
                }

            if method == "resources/read":
                uri = str(params.get("uri") or "")
                rid = re.sub(r"^grantbound://", "", uri)
                raw_query = params.get("query")
                query = dict(raw_query) if isinstance(raw_query, Mapping) else None
                raw_fields = params.get("fields")
                fields = [f for f in raw_fields if isinstance(f, str)] if isinstance(raw_fields, list) else None
                wire_confirmation = _sanitize_mcp_confirmation(params.get("confirmation"))
                confirmation = (
                    await maybe_await(self._resolve_confirmation(dict(request), subject_value, wire_confirmation))
                    if self._resolve_confirmation is not None
                    else wire_confirmation
                )
                raw_rid = params.get("requestId")
                request_id = raw_rid if isinstance(raw_rid, str) and raw_rid else None
                read_res = await self._grantbound.read(
                    request_id=request_id,
                    subject=subject_value,
                    resource=rid,
                    query=query,
                    fields=fields,
                    scope=scope,
                    purpose=context.get("purpose"),
                    confirmation=confirmation,
                    delegation=params.get("delegation"),
                    context=context,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "items": read_res.items,
                        "receiptId": read_res.receipt_id,
                        "provenanceTags": read_res.provenance_tags,
                    },
                }

            if method == "resources/templates/list":
                view = await self._grantbound.project(subject=subject_value, scope=scope, context=context, issue_tokens=False)
                templates = [
                    {"uriTemplate": f"grantbound://{r.ref.id}", "name": r.ref.id, "schema": r.schema}
                    for r in view.resources
                    if r.visibility in ("inspectable", "readable", "usable")
                ]
                return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": templates}}

            if method == "tools/list":
                view = await self._grantbound.project(
                    subject=subject_value, goal=str(params.get("goal") or ""), scope=scope, context=context
                )
                tools: list[dict[str, Any]] = [
                    {
                        "name": c.id,
                        "description": c.description or f"{c.id} ({c.risk} risk)",
                        "inputSchema": c.input_schema,
                        "annotations": _mcp_annotations_for(c),
                        "_grantbound": {**c.to_dict(), "callable": True},
                    }
                    for c in view.capabilities
                ]
                if self._list_discoverable_tools:
                    seen = {c.id for c in view.capabilities}
                    for cap in self._grantbound.list_capabilities():
                        if cap.id in seen:
                            continue
                        if self._grantbound.is_discoverable_sync(cap, subject_value, context, scope):
                            can_inspect = self._grantbound.is_inspectable_sync(cap, subject_value, context, scope)
                            tool_entry: dict[str, Any] = {
                                "name": cap.id,
                                "description": cap.description or f"{cap.id} ({cap.risk} risk)",
                                "_grantbound": {
                                    "id": cap.id,
                                    "operation": cap.operation,
                                    "risk": cap.risk,
                                    "confirmation": cap.confirmation,
                                    "callable": False,
                                },
                            }
                            if can_inspect:
                                tool_entry["inputSchema"] = cap.input_schema
                            tools.append(tool_entry)
                return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

            if method == "tools/prepare":
                name = str(params.get("name") or "")
                args = params.get("arguments")
                if args is None:
                    args = {}
                prepared = await self._grantbound.prepare(
                    subject=subject_value,
                    capability=name,
                    input=args,
                    scope=scope,
                    purpose=context.get("purpose"),
                    context=context,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "requestId": prepared.request.request_id,
                        "inputHash": prepared.input_hash,
                        "requiresConfirmation": prepared.requires_confirmation,
                        "preview": prepared.preview.to_dict(),
                        "obligations": prepared.obligations,
                    },
                }

            if method == "tools/call":
                name = str(params.get("name") or "")
                args = params.get("arguments")
                if args is None:
                    args = {}
                wire_confirmation = _sanitize_mcp_confirmation(params.get("confirmation"))
                confirmation = (
                    await maybe_await(self._resolve_confirmation(dict(request), subject_value, wire_confirmation))
                    if self._resolve_confirmation is not None
                    else wire_confirmation
                )
                raw_ik = params.get("idempotencyKey")
                idempotency_key = raw_ik if isinstance(raw_ik, str) and raw_ik else None
                raw_at = params.get("actionToken")
                action_token = raw_at if isinstance(raw_at, str) else None
                raw_rid = params.get("requestId")
                request_id = raw_rid if isinstance(raw_rid, str) and raw_rid else None
                exec_res = await self._grantbound.execute_with_result(
                    request_id=request_id,
                    subject=subject_value,
                    capability=name,
                    input=args,
                    scope=scope,
                    purpose=context.get("purpose"),
                    context=context,
                    confirmation=confirmation,
                    idempotency_key=idempotency_key,
                    action_token=action_token,
                    delegation=params.get("delegation"),
                )
                wire_receipt = _sanitize_receipt_for_wire(exec_res.receipt, self._expose_policy_metadata)
                wire_result = exec_res.result
                if (
                    exec_res.receipt.status == "failed"
                    and isinstance(wire_result, Mapping)
                    and "error" in wire_result
                ):
                    wire_result = {"error": _sanitize_mcp_error(Exception(str(wire_result.get("error") or "")))}
                structured: dict[str, Any] = {"receipt": wire_receipt}
                if wire_result is not None:
                    structured["result"] = wire_result
                if exec_res.provenance_tags:
                    structured["provenanceTags"] = list(exec_res.provenance_tags)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "isError": exec_res.receipt.status != "succeeded",
                        "content": [{"type": "text", "text": json.dumps(wire_receipt, separators=(",", ":"))}],
                        "structuredContent": structured,
                    },
                }

            if method == "prompts/list":
                visible: list[dict[str, Any]] = []
                for prompt in self._prompts:
                    res_id = self._prompt_resource_id(prompt.name)
                    target_id = res_id or f"prompt:{prompt.name}"
                    if res_id is not None or self._require_explicit_prompt_policy:
                        d = await self._grantbound.authorize(
                            subject=subject_value,
                            operation="discover",
                            resource=ResourceRef(id=target_id),
                            scope=scope,
                            purpose=context.get("purpose"),
                            context=context,
                        )
                        if d.effect != "allow":
                            continue
                    elif not subject_value.authenticated:
                        continue
                    else:
                        d = await self._grantbound.authorize(
                            subject=subject_value,
                            operation="discover",
                            resource=ResourceRef(id=target_id),
                            scope=scope,
                            purpose=context.get("purpose"),
                            context=context,
                        )
                        if d.effect != "allow" and d.reason_code != "NO_MATCHING_ALLOW":
                            continue
                    visible.append(
                        _strip_none(
                            {
                                "name": prompt.name,
                                "description": prompt.description,
                                "arguments": prompt.arguments,
                            }
                        )
                    )
                return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": visible}}

            if method == "prompts/get":
                prompt_name = str(params.get("name") or "")
                prompt = next((p for p in self._prompts if p.name == prompt_name), None)
                if prompt is None:
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "Prompt not found"}}
                res_id = self._prompt_resource_id(prompt.name)
                target_resource_id = res_id or f"prompt:{prompt.name}"
                require_policy = bool(res_id is not None or self._require_explicit_prompt_policy)
                wire_confirmation = _sanitize_mcp_confirmation(params.get("confirmation"))
                confirmation = (
                    await maybe_await(self._resolve_confirmation(dict(request), subject_value, wire_confirmation))
                    if self._resolve_confirmation is not None
                    else wire_confirmation
                )
                raw_rid = params.get("requestId")
                request_id = raw_rid if isinstance(raw_rid, str) and raw_rid else None
                prompt_args = params.get("arguments")
                ok_prompt, prompt_outcome = await self._grantbound._execute_mcp_prompt(
                    prompt=prompt,
                    target_resource_id=target_resource_id,
                    require_policy=require_policy,
                    subject=subject_value,
                    args=dict(prompt_args) if isinstance(prompt_args, Mapping) else {},
                    scope=scope,
                    context=context,
                    confirmation=confirmation,
                    request_id=request_id,
                )
                if not ok_prompt:
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(prompt_outcome)}}
                return {"jsonrpc": "2.0", "id": req_id, "result": prompt_outcome}

            if method == "resources/subscribe":
                subject_subs = self._pending_subscriptions_by_subject.get(subject_value.id, 0) + sum(
                    1 for entry in self._active_subscriptions.values() if entry[0] == subject_value.id
                )
                if (
                    len(self._active_subscriptions) + self._pending_subscriptions_total >= MAX_MCP_SUBSCRIPTIONS
                    or subject_subs >= MAX_MCP_SUBSCRIPTIONS_PER_SUBJECT
                ):
                    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": "GB_SUBSCRIPTION_LIMIT_REACHED"}}
                self._pending_subscriptions_total += 1
                self._pending_subscriptions_by_subject[subject_value.id] = (
                    self._pending_subscriptions_by_subject.get(subject_value.id, 0) + 1
                )
                try:
                    uri = str(params.get("uri") or "")
                    resource_id = re.sub(r"^grantbound://", "", uri)
                    wire_confirmation = _sanitize_mcp_confirmation(params.get("confirmation"))
                    confirmation = (
                        await maybe_await(self._resolve_confirmation(dict(request), subject_value, wire_confirmation))
                        if self._resolve_confirmation is not None
                        else wire_confirmation
                    )
                    raw_rid = params.get("requestId")
                    request_id = raw_rid if isinstance(raw_rid, str) and raw_rid else None
                    raw_events = params.get("events")
                    events = [e for e in raw_events if isinstance(e, str)] if isinstance(raw_events, list) else ["updated"]
                    sub = await self._grantbound.subscribe(
                        subject=subject_value,
                        resource=resource_id,
                        events=events,
                        scope=scope,
                        purpose=context.get("purpose"),
                        delegation=params.get("delegation"),
                        confirmation=confirmation,
                        request_id=request_id,
                        context=context,
                    )
                    sub_id = self._grantbound._next_nonce()
                    self._active_subscriptions[sub_id] = (subject_value.id, resource_id, sub)

                    def _on_ev(ev: ResourceEvent, sid: str = sub_id, rid: str = resource_id, subj_id: str = subject_value.id) -> None:
                        if self._on_resource_event is not None:
                            self._on_resource_event(
                                {"subscriptionId": sid, "subjectId": subj_id, "uri": f"grantbound://{rid}", "event": ev}
                            )

                    def _on_removed(ev: ResourceEvent, sid: str = sub_id, rid: str = resource_id, subj_id: str = subject_value.id) -> None:
                        self._active_subscriptions.pop(sid, None)
                        if self._on_resource_event is not None:
                            self._on_resource_event(
                                {"subscriptionId": sid, "subjectId": subj_id, "uri": f"grantbound://{rid}", "event": ev}
                            )

                    sub.on("event", _on_ev)
                    sub.on("access_removed", _on_removed)
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"subscribed": True, "subscriptionId": sub_id, "close": callable(sub.close)},
                    }
                finally:
                    self._pending_subscriptions_total = max(0, self._pending_subscriptions_total - 1)
                    rem = self._pending_subscriptions_by_subject.get(subject_value.id, 1) - 1
                    if rem <= 0:
                        self._pending_subscriptions_by_subject.pop(subject_value.id, None)
                    else:
                        self._pending_subscriptions_by_subject[subject_value.id] = rem

            if method == "resources/unsubscribe":
                sub_id = params.get("subscriptionId") if isinstance(params.get("subscriptionId"), str) else None
                raw_uri = params.get("uri")
                uri_id = re.sub(r"^grantbound://", "", raw_uri) if isinstance(raw_uri, str) else None
                closed = 0
                if sub_id is not None:
                    entry = self._active_subscriptions.get(sub_id)
                    if entry is not None and entry[0] == subject_value.id:
                        entry[2].close()
                        del self._active_subscriptions[sub_id]
                        closed += 1
                elif uri_id is not None:
                    for sid, entry in list(self._active_subscriptions.items()):
                        if entry[0] == subject_value.id and entry[1] == uri_id:
                            entry[2].close()
                            del self._active_subscriptions[sid]
                            closed += 1
                return {"jsonrpc": "2.0", "id": req_id, "result": {"unsubscribed": closed > 0, "closed": closed}}

            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": _sanitize_mcp_error(exc)}}

    def close_all_subscriptions(self) -> None:
        for _, _, sub in self._active_subscriptions.values():
            sub.close()
        self._active_subscriptions.clear()


def create_mcp_server(
    *,
    grantbound: Grantbound,
    name: str,
    authenticate: Callable[[dict[str, Any]], Union[Subject, Awaitable[Subject]]] | None = None,
    resolve_context: Callable[[dict[str, Any], Subject, RequestContext], Union[RequestContext, Awaitable[RequestContext]]] | None = None,
    resolve_scope: Callable[[dict[str, Any], Subject, Scope | None], Union[Scope | None, Awaitable[Scope | None]]] | None = None,
    resolve_confirmation: Callable[[dict[str, Any], Subject, Confirmation | None], Union[Confirmation | None, Awaitable[Confirmation | None]]] | None = None,
    on_resource_event: Callable[[dict[str, Any]], None] | None = None,
    prompts: Sequence[MCPPrompt] | None = None,
    expose_policy_metadata: bool = False,
    require_explicit_prompt_policy: bool = False,
    list_discoverable_tools: bool = False,
) -> MCPServer:
    return MCPServer(
        grantbound=grantbound,
        name=name,
        authenticate=authenticate,
        resolve_context=resolve_context,
        resolve_scope=resolve_scope,
        resolve_confirmation=resolve_confirmation,
        on_resource_event=on_resource_event,
        prompts=prompts,
        expose_policy_metadata=expose_policy_metadata,
        require_explicit_prompt_policy=require_explicit_prompt_policy,
        list_discoverable_tools=list_discoverable_tools,
    )
