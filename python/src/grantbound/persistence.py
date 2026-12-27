"""Grantbound SQLite and PostgreSQL persistence layers with zero runtime dependencies."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
import json
import math
import re
import sqlite3
import threading
from typing import Any, Protocol, TypeVar, runtime_checkable
from weakref import WeakKeyDictionary

from .runtime import (
    ActorRef,
    Clock,
    Confirmation,
    Decision,
    DelegationGrant,
    Policy,
    Receipt,
    ReceiptQuery,
    Resource,
    ResourceRef,
    Subject,
    TimeWindow,
    _PerLoopLock,
    _is_finite_number,
    _utc_now,
    epoch_ms_to_dt,
    maybe_await,
    operation_from_capability_id,
    parse_timestamp_ms,
    subject,
    to_iso_ms,
)

_T = TypeVar("_T")


@dataclass
class SqlQueryResult:
    rows: list[dict[str, Any]]


@runtime_checkable
class SqlClient(Protocol):
    async def query(self, sql: str, values: Sequence[Any] = ()) -> Any: ...


def _extract_rows(result: Any) -> list[dict[str, Any]]:
    if isinstance(result, SqlQueryResult):
        return result.rows
    if isinstance(result, Mapping):
        return list(result.get("rows", []))
    return list(getattr(result, "rows", []))


_client_locks: WeakKeyDictionary[Any, _PerLoopLock] = WeakKeyDictionary()
_client_locks_guard = threading.Lock()


def _get_client_lock(db: Any) -> asyncio.Lock | None:
    with _client_locks_guard:
        try:
            per_loop = _client_locks.get(db)
            if per_loop is None:
                per_loop = _PerLoopLock()
                _client_locks[db] = per_loop
            return per_loop.get()
        except TypeError:
            return None


async def _with_serialized_client(db: SqlClient, work: Callable[[], Awaitable[_T]]) -> _T:
    connect_fn = getattr(db, "connect", None)
    if callable(connect_fn):
        return await work()
    lock = _get_client_lock(db)
    if lock is None:
        return await work()
    async with lock:
        return await work()


async def _in_sql_transaction(
    db: SqlClient,
    work: Callable[[SqlClient], Awaitable[_T]],
    *,
    immediate: bool = False,
) -> _T:
    begin_sql = "begin immediate" if immediate else "begin"
    connect_fn = getattr(db, "connect", None)
    if callable(connect_fn):
        conn = await maybe_await(connect_fn())
        try:
            await maybe_await(conn.query(begin_sql))
            try:
                result = await work(conn)
                await maybe_await(conn.query("commit"))
                return result
            except BaseException:
                try:
                    await maybe_await(conn.query("rollback"))
                except Exception:
                    pass
                raise
        finally:
            release = getattr(conn, "release", None)
            if callable(release):
                await maybe_await(release())

    async def _run_serialized() -> _T:
        await maybe_await(db.query(begin_sql))
        try:
            result = await work(db)
            await maybe_await(db.query("commit"))
            return result
        except BaseException:
            try:
                await maybe_await(db.query("rollback"))
            except Exception:
                pass
            raise

    return await _with_serialized_client(db, _run_serialized)


def _subject_row_from_actor(actor: ActorRef) -> tuple[str, str, bool]:
    if actor.type == "anonymous" or actor.id == "anonymous":
        return actor.id, "service", False
    return actor.id, actor.type, True


def _to_iso_timestamp(value: Any, field: str) -> str:
    ms = parse_timestamp_ms(value)
    if not math.isfinite(ms):
        raise ValueError(f"GB_INVALID_TIMESTAMP:{field}")
    return to_iso_ms(epoch_ms_to_dt(ms))


def _parse_stored_subject(raw: Any, fallback_id: str) -> Subject:
    if isinstance(raw, Mapping) and isinstance(raw.get("id"), str) and isinstance(raw.get("type"), str):
        attrs = raw.get("attributes")
        raw_auth = raw.get("authenticated")
        auth = raw_auth is True if "authenticated" in raw else True
        return Subject(
            id=raw["id"],
            type=raw["type"],
            authenticated=auth,
            attributes=dict(attrs) if isinstance(attrs, Mapping) else {},
        )
    return subject(fallback_id)


def _parse_resource_ref(raw: Any, fallback_id: str) -> ResourceRef:
    if isinstance(raw, Mapping):
        raw_ids = raw.get("ids")
        ids: list[str] | None = None
        if isinstance(raw_ids, list):
            filtered = [item for item in raw_ids if isinstance(item, str)]
            if filtered:
                ids = filtered
        raw_id = raw.get("id")
        if isinstance(raw_id, str) and len(raw_id) > 0:
            rid = raw_id
        elif ids:
            rid = ""
        else:
            rid = fallback_id
        version = raw.get("version") if isinstance(raw.get("version"), str) else None
        return ResourceRef(id=rid, version=version, ids=ids)
    return ResourceRef(id=fallback_id)


def _resource_id_for_column(ref: ResourceRef) -> str:
    if isinstance(ref.id, str) and len(ref.id) > 0:
        return ref.id
    if ref.ids:
        return ref.ids[0]
    return ""


def _serialize_resource_ref(ref: ResourceRef) -> str:
    out: dict[str, Any] = {}
    if isinstance(ref.id, str) and len(ref.id) > 0:
        out["id"] = ref.id
    if ref.version is not None:
        out["version"] = ref.version
    if ref.ids:
        out["ids"] = list(ref.ids)
    return _json_dumps(out)


def _json_dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _parse_json(text: Any) -> Any:
    if not isinstance(text, str):
        return text
    try:
        return json.loads(text)
    except Exception:
        return None


def _parse_json_strict(text: Any, field: str) -> Any:
    if not isinstance(text, str):
        if text is None:
            raise ValueError(f"GB_CORRUPT_PERSISTENCE_JSON:{field}")
        return text
    try:
        return json.loads(text)
    except Exception as exc:
        raise ValueError(f"GB_CORRUPT_PERSISTENCE_JSON:{field}") from exc


def _parse_optional_json_strict(text: Any, field: str) -> Any:
    if text is None:
        return None
    if not isinstance(text, str):
        return text
    try:
        return json.loads(text)
    except Exception as exc:
        raise ValueError(f"GB_CORRUPT_PERSISTENCE_JSON:{field}") from exc


def _parse_jsonb(value: Any, field: str) -> Any:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception as exc:
            raise ValueError(f"GB_CORRUPT_PERSISTENCE_JSON:{field}") from exc
    return value


def _parse_nullable_json(text: Any) -> Any:
    val = _parse_json(text)
    return None if val is None else val


@runtime_checkable
class GrantboundPersistence(Protocol):
    async def policy_version(self) -> str: ...
    async def resources(self) -> list[Resource]: ...
    async def save_resource(self, resource: Resource) -> None: ...
    async def delete_resource(self, resource_id: str) -> None: ...
    async def policies(self) -> list[Policy]: ...
    async def save_policy(self, policy: Policy) -> None: ...
    async def delete_policy(self, policy_id: str) -> None: ...
    async def append_receipt(self, receipt: Receipt) -> None: ...
    async def receipts(self, query: ReceiptQuery | Mapping[str, Any] | None = None) -> list[Receipt]: ...
    async def receipt_by_id(self, receipt_id: str) -> Receipt | None: ...
    async def latest_receipt_head(self) -> dict[str, Any] | None: ...
    async def mark_receipt_reversed(self, receipt_id: str, reversed_at: str | None = None) -> bool | None: ...
    async def unmark_receipt_reversed(
        self, receipt_id: str, expected_reversed_at: str | None = None
    ) -> None: ...
    async def scrub_receipts_for_resource(self, resource_id: str) -> int: ...
    async def append_delegation(self, grant: DelegationGrant) -> None: ...
    async def delegations(self, subject_id: str | None = None) -> list[DelegationGrant]: ...
    async def revoke_grant(self, grant_id: str) -> None: ...
    async def save_prepared_action(self, action: Mapping[str, Any]) -> None: ...
    async def prepared_action(self, request_id: str) -> dict[str, Any] | None: ...
    async def prepared_action_by_input_hash(self, input_hash: str) -> dict[str, Any] | None: ...
    async def consume_prepared_action(self, request_id: str) -> bool: ...
    async def consume_confirmation_token(
        self, token_key: str, kind: str, expires_at: str | None = None
    ) -> bool: ...
    async def is_confirmation_token_consumed(self, token_key: str) -> bool: ...
    async def consumed_confirmation_tokens(
        self, limit: int = 4096, now_iso: str | None = None
    ) -> list[dict[str, Any]]: ...
    async def check_quotas(
        self, checks: Sequence[Mapping[str, Any]], now_ms: int | None = None
    ) -> dict[str, Any]: ...
    async def consume_quotas(
        self, checks: Sequence[Mapping[str, Any]], now_ms: int | None = None
    ) -> dict[str, Any]: ...


GRANTBOUND_POSTGRES_SCHEMA = """
create extension if not exists pgcrypto;
create table if not exists gb_subjects (
  id text primary key,
  subject_type text not null check (subject_type in ('user', 'agent', 'service', 'group')),
  authenticated boolean not null default true,
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create table if not exists gb_resources (
  id text primary key,
  resource_type text not null check (resource_type in ('data', 'capability', 'workflow', 'view', 'agent')),
  version text not null,
  sensitivity text not null check (sensitivity in ('public', 'personal', 'confidential', 'restricted')),
  description text,
  schema_json jsonb not null,
  owner_subject_id text references gb_subjects(id),
  metadata jsonb not null default '{}'::jsonb,
  provenance_tags jsonb,
  active boolean not null default true,
  updated_at timestamptz not null default now()
);
create table if not exists gb_capabilities (
  resource_id text primary key references gb_resources(id) on delete cascade,
  operation text not null,
  input_schema jsonb not null,
  output_schema jsonb not null,
  side_effects jsonb not null default '[]'::jsonb,
  risk text not null,
  confirmation text not null,
  idempotency text not null,
  reversibility text not null,
  handler_key text not null
);
create table if not exists gb_policies (
  id uuid primary key default gen_random_uuid(),
  policy_key text not null unique,
  effect text not null check (effect in ('allow', 'deny', 'escalate')),
  principal jsonb not null,
  operation jsonb not null,
  resource_id text not null,
  resource_json jsonb,
  scope jsonb,
  conditions jsonb not null default '[]'::jsonb,
  obligations jsonb not null default '[]'::jsonb,
  priority integer not null,
  system boolean not null default false,
  expires_at timestamptz,
  valid_during_starts_at timestamptz,
  valid_during_ends_at timestamptz,
  active boolean not null default true,
  updated_at timestamptz not null default now()
);
create table if not exists gb_prepared_actions (
  request_id text primary key,
  subject_id text not null references gb_subjects(id),
  capability_id text not null,
  input_hash text not null,
  input_json jsonb not null,
  decision jsonb not null,
  policy_version text not null,
  prepared_at timestamptz not null default now(),
  expires_at timestamptz,
  consumed_at timestamptz
);
create table if not exists gb_consumed_confirmations (
  token_key text primary key,
  kind text not null,
  consumed_at timestamptz not null default now(),
  expires_at timestamptz
);
create table if not exists gb_quotas (
  quota_key text primary key,
  kind text not null check (kind in ('rate_limit', 'budget_cap')),
  state_json jsonb not null,
  updated_at timestamptz not null default now()
);
create table if not exists gb_delegation_grants (
  id text primary key,
  from_subject_id text not null references gb_subjects(id),
  to_subject_id text not null references gb_subjects(id),
  from_subject_json jsonb,
  to_subject_json jsonb,
  capability_id text not null,
  operations jsonb not null,
  scope jsonb,
  purpose text,
  obligations jsonb,
  provenance_json jsonb,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  parent_grant_id text,
  max_depth integer not null default 0 check (max_depth >= 0)
);
create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null check (status in ('succeeded', 'failed', 'denied', 'pending')),
  actor_id text not null references gb_subjects(id),
  actor_type text not null check (actor_type in ('user', 'agent', 'service', 'group', 'anonymous')),
  on_behalf_of jsonb,
  delegation_chain jsonb,
  approved_by text,
  provenance jsonb,
  capability_id text not null,
  operation text,
  resource_refs jsonb,
  input_hash text,
  decision jsonb not null,
  confirmation jsonb,
  result_summary jsonb,
  reversible_by text,
  reversed_at timestamptz,
  scrubbed boolean not null default false,
  seq bigint,
  prev_hash text,
  content_hash text,
  event_hash text,
  signature text,
  created_at timestamptz not null
);
create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
create index if not exists gb_receipts_capability_time on gb_receipts(capability_id, created_at desc);
create index if not exists gb_receipts_request on gb_receipts(request_id);
create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;
create index if not exists gb_policies_resource_priority on gb_policies(resource_id, priority desc) where active = true;
create index if not exists gb_grants_recipient_expiry on gb_delegation_grants(to_subject_id, expires_at) where revoked_at is null;
create index if not exists gb_grants_parent on gb_delegation_grants(parent_grant_id) where parent_grant_id is not null;
create index if not exists gb_prepared_expires on gb_prepared_actions(expires_at) where consumed_at is null;
create index if not exists gb_prepared_input_hash on gb_prepared_actions(input_hash);
create index if not exists gb_consumed_confirmations_expires on gb_consumed_confirmations(expires_at);
create index if not exists gb_consumed_confirmations_consumed_at on gb_consumed_confirmations(consumed_at desc);
create table if not exists gb_policy_revisions (
  singleton boolean primary key default true check (singleton),
  version bigint not null default 0,
  updated_at timestamptz not null default now()
);
insert into gb_policy_revisions(singleton, version) values(true, 0) on conflict(singleton) do nothing;
insert into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', false, '{}'::jsonb) on conflict (id) do nothing;
"""


def _map_postgres_receipt_row(row: Mapping[str, Any]) -> Receipt:
    obo = _parse_jsonb(row.get("on_behalf_of"), "receipt.on_behalf_of")
    del_chain = _parse_jsonb(row.get("delegation_chain"), "receipt.delegation_chain")
    prov = _parse_jsonb(row.get("provenance"), "receipt.provenance")
    refs = _parse_jsonb(row.get("resource_refs"), "receipt.resource_refs")
    dec = _parse_jsonb(row.get("decision"), "receipt.decision")
    conf = _parse_jsonb(row.get("confirmation"), "receipt.confirmation")
    res_summary = _parse_jsonb(row.get("result_summary"), "receipt.result_summary")
    rev_at = row.get("reversed_at")
    created_at = row.get("created_at")
    seq = row.get("seq")
    return Receipt(
        id=str(row["id"]),
        status=row["status"],
        actor=ActorRef(id=str(row["actor_id"]), type=row["actor_type"]),
        on_behalf_of=ActorRef.from_dict(obo) if obo is not None else None,
        delegation_chain=list(del_chain) if isinstance(del_chain, list) else None,
        approved_by=row.get("approved_by"),
        provenance=list(prov) if isinstance(prov, list) else None,
        capability=str(row["capability_id"]),
        operation=row.get("operation"),
        resource_refs=[ResourceRef.from_dict(r) for r in refs] if isinstance(refs, list) else None,
        input_hash=row.get("input_hash"),
        decision=Decision.from_dict(dec),
        confirmation=Confirmation.from_dict(conf) if isinstance(conf, Mapping) else None,
        result_summary=res_summary,
        reversible_by=row.get("reversible_by"),
        reversed_at=_to_iso_timestamp(rev_at, "receipt.reversed_at") if rev_at is not None else None,
        scrubbed=True if row.get("scrubbed") else None,
        seq=int(seq) if seq is not None else None,
        prev_hash=row.get("prev_hash"),
        content_hash=row.get("content_hash"),
        event_hash=row.get("event_hash"),
        signature=row.get("signature"),
        created_at=_to_iso_timestamp(created_at, "receipt.created_at"),
    )


class PostgresPersistence:
    """PostgreSQL read/write repository. Handler functions remain in application code."""

    def __init__(
        self,
        db: SqlClient,
        *,
        clock: Clock | None = None,
        store_raw_prepared_input: bool = False,
    ) -> None:
        self._db = db
        self._clock: Clock = clock or _utc_now
        self._store_raw_prepared_input = bool(store_raw_prepared_input)

    def _now_iso(self) -> str:
        return to_iso_ms(self._clock())

    def _now_ms(self) -> int:
        return int(self._clock().timestamp() * 1000)

    async def _query(self, sql: str, values: Sequence[Any] = ()) -> Any:
        return await _with_serialized_client(self._db, lambda: maybe_await(self._db.query(sql, values)))

    async def policy_version(self) -> str:
        rows = _extract_rows(
            await self._query("select version::text from gb_policy_revisions where singleton = true")
        )
        ver = rows[0].get("version", "0") if rows else "0"
        return f"policy-{ver}"

    async def resources(self) -> list[Resource]:
        rows = _extract_rows(
            await self._query(
                "select id, resource_type, version, sensitivity, description, schema_json, owner_subject_id, metadata, provenance_tags from gb_resources where active = true order by id"
            )
        )
        return [
            Resource(
                id=row["id"],
                type=row["resource_type"],
                version=row["version"],
                sensitivity=row["sensitivity"],
                description=row.get("description"),
                schema=_parse_jsonb(row["schema_json"], "resource.schema_json"),
                owner=row.get("owner_subject_id"),
                metadata=_parse_jsonb(row.get("metadata"), "resource.metadata"),
                provenance_tags=_parse_jsonb(row.get("provenance_tags"), "resource.provenance_tags"),
            )
            for row in rows
        ]

    async def save_resource(self, resource: Resource) -> None:
        now = self._now_iso()

        async def _work(tx: SqlClient) -> None:
            if resource.owner:
                owner_sub = subject(resource.owner)
                await maybe_await(
                    tx.query(
                        "insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing",
                        [owner_sub.id, owner_sub.type, owner_sub.authenticated, "{}"],
                    )
                )
            await maybe_await(
                tx.query(
                    """insert into gb_resources (id, resource_type, version, sensitivity, description, schema_json, owner_subject_id, metadata, provenance_tags, active, updated_at)
         values ($1,$2,$3,$4,$5,$6::jsonb,$7,$8::jsonb,$9::jsonb,true,$10)
         on conflict (id) do update set
           resource_type = excluded.resource_type,
           version = excluded.version,
           sensitivity = excluded.sensitivity,
           description = excluded.description,
           schema_json = excluded.schema_json,
           owner_subject_id = excluded.owner_subject_id,
           metadata = excluded.metadata,
           provenance_tags = excluded.provenance_tags,
           active = true,
           updated_at = excluded.updated_at""",
                    [
                        resource.id,
                        resource.type,
                        resource.version,
                        resource.sensitivity,
                        resource.description,
                        _json_dumps(resource.schema if resource.schema is not None else {}),
                        resource.owner,
                        _json_dumps(resource.metadata if resource.metadata is not None else {}),
                        _json_dumps(resource.provenance_tags) if resource.provenance_tags is not None else None,
                        now,
                    ],
                )
            )

        await _in_sql_transaction(self._db, _work)

    async def delete_resource(self, resource_id: str) -> None:
        await self._query(
            "update gb_resources set active = false, updated_at = $1 where id = $2",
            [self._now_iso(), resource_id],
        )

    async def policies(self) -> list[Policy]:
        now = self._now_iso()
        rows = _extract_rows(
            await self._query(
                "select policy_key, effect, principal, operation, resource_id, resource_json, scope, conditions, obligations, priority, system, expires_at, valid_during_starts_at, valid_during_ends_at from gb_policies where active = true and (expires_at is null or expires_at > $1) order by priority desc",
                [now],
            )
        )
        out: list[Policy] = []
        for row in rows:
            s_at = row.get("valid_during_starts_at")
            e_at = row.get("valid_during_ends_at")
            vd = (
                TimeWindow(
                    starts_at=_to_iso_timestamp(s_at, "policy.valid_during_starts_at") if s_at is not None else None,
                    ends_at=_to_iso_timestamp(e_at, "policy.valid_during_ends_at") if e_at is not None else None,
                )
                if (s_at is not None or e_at is not None)
                else None
            )
            exp = row.get("expires_at")
            res_json = _parse_jsonb(row.get("resource_json"), "policy.resource_json")
            out.append(
                Policy(
                    id=row["policy_key"],
                    effect=row["effect"],
                    principal=_parse_jsonb(row["principal"], "policy.principal"),
                    operation=_parse_jsonb(row["operation"], "policy.operation"),
                    resource=_parse_resource_ref(res_json, row["resource_id"]) if res_json is not None else ResourceRef(id=row["resource_id"]),
                    scope=_parse_jsonb(row.get("scope"), "policy.scope"),
                    conditions=_parse_jsonb(row.get("conditions"), "policy.conditions") or [],
                    obligations=_parse_jsonb(row.get("obligations"), "policy.obligations") or [],
                    priority=int(row["priority"]),
                    system=True if row.get("system") else None,
                    expires_at=_to_iso_timestamp(exp, "policy.expires_at") if exp is not None else None,
                    valid_during=vd,
                )
            )
        return out

    async def save_policy(self, policy: Policy | Mapping[str, Any]) -> None:
        pol = Policy.from_input(policy)
        if any(callable(c) for c in (pol.conditions or [])):
            raise ValueError(
                "GB_UNSERIALIZABLE_POLICY_CONDITION: Function conditions cannot be persisted; use declarative conditions"
            )
        expires_at = _to_iso_timestamp(pol.expires_at, "policy.expiresAt") if pol.expires_at else None
        starts_at = (
            _to_iso_timestamp(pol.valid_during.starts_at, "policy.validDuring.startsAt")
            if pol.valid_during and pol.valid_during.starts_at
            else None
        )
        ends_at = (
            _to_iso_timestamp(pol.valid_during.ends_at, "policy.validDuring.endsAt")
            if pol.valid_during and pol.valid_during.ends_at
            else None
        )
        now = self._now_iso()

        async def _work(tx: SqlClient) -> None:
            await maybe_await(
                tx.query(
                    """insert into gb_policies (policy_key, effect, principal, operation, resource_id, resource_json, scope, conditions, obligations, priority, system, expires_at, valid_during_starts_at, valid_during_ends_at, active, updated_at)
         values ($1,$2,$3::jsonb,$4::jsonb,$5,$6::jsonb,$7::jsonb,$8::jsonb,$9::jsonb,$10,$11,$12,$13,$14,true,$15)
         on conflict (policy_key) do update set
           effect = excluded.effect,
           principal = excluded.principal,
           operation = excluded.operation,
           resource_id = excluded.resource_id,
           resource_json = excluded.resource_json,
           scope = excluded.scope,
           conditions = excluded.conditions,
           obligations = excluded.obligations,
           priority = excluded.priority,
           system = excluded.system,
           expires_at = excluded.expires_at,
           valid_during_starts_at = excluded.valid_during_starts_at,
           valid_during_ends_at = excluded.valid_during_ends_at,
           active = true,
           updated_at = excluded.updated_at""",
                    [
                        pol.id,
                        pol.effect,
                        _json_dumps(pol.principal),
                        _json_dumps(pol.operation),
                        _resource_id_for_column(pol.resource),
                        _serialize_resource_ref(pol.resource),
                        _json_dumps(pol.scope) if pol.scope is not None else None,
                        _json_dumps(pol.conditions or []),
                        _json_dumps(pol.obligations or []),
                        pol.priority,
                        bool(pol.system),
                        expires_at,
                        starts_at,
                        ends_at,
                        now,
                    ],
                )
            )
            await maybe_await(
                tx.query("update gb_policy_revisions set version = version + 1, updated_at = $1 where singleton = true", [now])
            )

        await _in_sql_transaction(self._db, _work)

    async def delete_policy(self, policy_id: str) -> None:
        now = self._now_iso()

        async def _work(tx: SqlClient) -> None:
            updated = _extract_rows(
                await maybe_await(
                    tx.query(
                        "update gb_policies set active = false, updated_at = $1 where policy_key = $2 and active = true returning policy_key",
                        [now, policy_id],
                    )
                )
            )
            if updated:
                await maybe_await(
                    tx.query("update gb_policy_revisions set version = version + 1, updated_at = $1 where singleton = true", [now])
                )

        await _in_sql_transaction(self._db, _work)

    async def append_receipt(self, receipt: Receipt | Mapping[str, Any]) -> None:
        rc = Receipt.from_dict(receipt)
        actor_id, actor_type, actor_auth = _subject_row_from_actor(rc.actor)

        async def _work(tx: SqlClient) -> None:
            await maybe_await(
                tx.query(
                    "insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing",
                    [actor_id, actor_type, actor_auth, "{}"],
                )
            )
            await maybe_await(
                tx.query(
                    "insert into gb_receipts (id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at) values ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8,$9::jsonb,$10,$11,$12::jsonb,$13,$14::jsonb,$15::jsonb,$16::jsonb,$17,$18,$19,$20,$21,$22,$23,$24,$25)",
                    [
                        rc.id,
                        rc.decision.request_id,
                        rc.status,
                        rc.actor.id,
                        rc.actor.type,
                        _json_dumps(rc.on_behalf_of.to_dict() if rc.on_behalf_of is not None else None),
                        _json_dumps(rc.delegation_chain),
                        rc.approved_by,
                        _json_dumps(rc.provenance),
                        rc.capability,
                        rc.operation,
                        _json_dumps([r.to_dict() for r in rc.resource_refs] if rc.resource_refs is not None else None),
                        rc.input_hash,
                        _json_dumps(rc.decision.to_dict()),
                        _json_dumps(rc.confirmation.to_dict()) if rc.confirmation is not None else None,
                        _json_dumps(rc.result_summary),
                        rc.reversible_by,
                        rc.reversed_at,
                        bool(rc.scrubbed),
                        rc.seq,
                        rc.prev_hash,
                        rc.content_hash,
                        rc.event_hash,
                        rc.signature,
                        rc.created_at,
                    ],
                )
            )

        await _in_sql_transaction(self._db, _work)

    async def receipts(self, query: ReceiptQuery | Mapping[str, Any] | None = None, **kwargs: Any) -> list[Receipt]:
        q = ReceiptQuery.from_input(query if query is not None else kwargs)
        limit = max(0, int(q.limit)) if q.limit is not None and _is_finite_number(q.limit) else None
        offset = max(0, int(q.offset)) if q.offset is not None and _is_finite_number(q.offset) else 0
        if limit is not None:
            sql = (
                "select id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, "
                "capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at "
                "from gb_receipts where ($1::text is null or actor_id = $1) and ($2::text is null or capability_id = $2) and ($3::text is null or status = $3) and ($4::text is null or request_id = $4) "
                "order by seq desc nulls last, created_at desc limit $5 offset $6"
            )
            params: list[Any] = [q.actor_id, q.capability, q.status, q.request_id, limit, offset]
        else:
            sql = (
                "select id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, "
                "capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at "
                "from gb_receipts where ($1::text is null or actor_id = $1) and ($2::text is null or capability_id = $2) and ($3::text is null or status = $3) and ($4::text is null or request_id = $4) "
                "order by seq desc nulls last, created_at desc offset $5"
            )
            params = [q.actor_id, q.capability, q.status, q.request_id, offset]
        rows = _extract_rows(await self._query(sql, params))
        return [_map_postgres_receipt_row(r) for r in rows]

    async def receipt_by_id(self, receipt_id: str) -> Receipt | None:
        rows = _extract_rows(
            await self._query(
                "select id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at from gb_receipts where id = $1",
                [receipt_id],
            )
        )
        return _map_postgres_receipt_row(rows[0]) if rows else None

    async def latest_receipt_head(self) -> dict[str, Any] | None:
        rows = _extract_rows(
            await self._query(
                "select seq, event_hash from gb_receipts where seq is not null order by seq desc limit 1"
            )
        )
        if not rows or rows[0].get("event_hash") is None:
            return None
        return {"seq": int(rows[0]["seq"]), "eventHash": str(rows[0]["event_hash"])}

    async def mark_receipt_reversed(self, receipt_id: str, reversed_at: str | None = None) -> bool:
        ts = _to_iso_timestamp(reversed_at, "receipt.reversedAt") if reversed_at else self._now_iso()
        rows = _extract_rows(
            await self._query(
                "update gb_receipts set reversed_at = $1 where id = $2 and reversed_at is null returning id",
                [ts, receipt_id],
            )
        )
        return len(rows) > 0

    async def unmark_receipt_reversed(
        self, receipt_id: str, expected_reversed_at: str | None = None
    ) -> None:
        if expected_reversed_at is not None:
            ts = _to_iso_timestamp(expected_reversed_at, "receipt.expectedReversedAt")
            await self._query(
                "update gb_receipts set reversed_at = null where id = $1 and reversed_at = $2",
                [receipt_id, ts],
            )
            return
        await self._query("update gb_receipts set reversed_at = null where id = $1", [receipt_id])

    async def append_delegation(self, grant: DelegationGrant | Mapping[str, Any]) -> None:
        g = DelegationGrant.from_dict(grant)
        now_ms = self._now_ms()

        async def _work(tx: SqlClient) -> None:
            if g.parent_grant_id is not None:
                parent_rows = _extract_rows(
                    await maybe_await(
                        tx.query(
                            "select revoked_at, expires_at from gb_delegation_grants where id = $1 for update",
                            [g.parent_grant_id],
                        )
                    )
                )
                if parent_rows:
                    p = parent_rows[0]
                    p_exp = parse_timestamp_ms(p.get("expires_at"))
                    if p.get("revoked_at") is not None or not math.isfinite(p_exp) or p_exp <= now_ms:
                        raise PermissionError("GB_NOT_AUTHORIZED:INVALID_PARENT_GRANT")
            await maybe_await(
                tx.query(
                    "insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing",
                    [g.from_subject.id, g.from_subject.type, g.from_subject.authenticated, _json_dumps(g.from_subject.attributes)],
                )
            )
            await maybe_await(
                tx.query(
                    "insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing",
                    [g.to_subject.id, g.to_subject.type, g.to_subject.authenticated, _json_dumps(g.to_subject.attributes)],
                )
            )
            await maybe_await(
                tx.query(
                    "insert into gb_delegation_grants (id, from_subject_id, to_subject_id, from_subject_json, to_subject_json, capability_id, operations, scope, purpose, obligations, provenance_json, expires_at, parent_grant_id, max_depth) values ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7::jsonb,$8::jsonb,$9,$10::jsonb,$11::jsonb,$12,$13,$14)",
                    [
                        g.id,
                        g.from_subject.id,
                        g.to_subject.id,
                        _json_dumps(g.from_subject.to_dict()),
                        _json_dumps(g.to_subject.to_dict()),
                        g.capability,
                        _json_dumps(g.operations),
                        _json_dumps(g.scope),
                        g.purpose,
                        _json_dumps(g.obligations),
                        _json_dumps(g.provenance),
                        _to_iso_timestamp(g.expires_at, "grant.expiresAt"),
                        g.parent_grant_id,
                        g.max_depth if g.max_depth is not None else 0,
                    ],
                )
            )

        await _in_sql_transaction(self._db, _work)

    async def delegations(self, subject_id: str | None = None) -> list[DelegationGrant]:
        now = self._now_iso()
        rows = _extract_rows(
            await self._query(
                "select id, from_subject_id, to_subject_id, from_subject_json, to_subject_json, capability_id, operations, scope, purpose, obligations, provenance_json, expires_at, parent_grant_id, max_depth from gb_delegation_grants where revoked_at is null and expires_at > $1 and ($2::text is null or to_subject_id = $2)",
                [now, subject_id],
            )
        )
        out: list[DelegationGrant] = []
        for row in rows:
            prov = _parse_jsonb(row.get("provenance_json"), "delegation.provenance_json")
            out.append(
                DelegationGrant(
                    id=row["id"],
                    from_subject=_parse_stored_subject(_parse_jsonb(row.get("from_subject_json"), "delegation.from_subject_json"), row["from_subject_id"]),
                    to_subject=_parse_stored_subject(_parse_jsonb(row.get("to_subject_json"), "delegation.to_subject_json"), row["to_subject_id"]),
                    capability=row["capability_id"],
                    operations=_parse_jsonb(row["operations"], "delegation.operations"),
                    scope=_parse_jsonb(row.get("scope"), "delegation.scope"),
                    purpose=row.get("purpose"),
                    obligations=_parse_jsonb(row.get("obligations"), "delegation.obligations"),
                    provenance=list(prov) if isinstance(prov, list) else None,
                    expires_at=_to_iso_timestamp(row["expires_at"], "delegation.expires_at"),
                    parent_grant_id=row.get("parent_grant_id"),
                    max_depth=int(row["max_depth"]) if row.get("max_depth") is not None else 0,
                )
            )
        return out

    async def revoke_grant(self, grant_id: str) -> None:
        now = self._now_iso()

        async def _work(tx: SqlClient) -> None:
            revoked = _extract_rows(
                await maybe_await(
                    tx.query(
                        """with recursive descendants(id) as (
           select id from gb_delegation_grants where id = $2
           union
           select g.id from gb_delegation_grants g
           join descendants d on g.parent_grant_id = d.id
         )
         update gb_delegation_grants set revoked_at = $1
         where id in (select id from descendants) and revoked_at is null
         returning id""",
                        [now, grant_id],
                    )
                )
            )
            if revoked:
                await maybe_await(
                    tx.query(
                        "update gb_policy_revisions set version = version + 1, updated_at = $1 where singleton = true",
                        [now],
                    )
                )

        await _in_sql_transaction(self._db, _work)

    async def save_prepared_action(self, action: Mapping[str, Any]) -> None:
        req_id = action.get("requestId", action.get("request_id"))
        sub_id = action.get("subjectId", action.get("subject_id"))
        cap_id = action.get("capabilityId", action.get("capability_id"))
        in_hash = action.get("inputHash", action.get("input_hash"))
        pv = action.get("policyVersion", action.get("policy_version"))
        raw_exp = action.get("expiresAt", action.get("expires_at"))
        expires_at = _to_iso_timestamp(raw_exp, "preparedAction.expiresAt") if raw_exp else None
        sub = subject(str(sub_id))
        raw_input = action.get("input")
        stored_input = _json_dumps(raw_input if raw_input is not None else {}) if self._store_raw_prepared_input else "{}"

        async def _work(tx: SqlClient) -> None:
            await maybe_await(
                tx.query(
                    "insert into gb_subjects (id, subject_type, authenticated, attributes) values ($1,$2,$3,$4::jsonb) on conflict (id) do nothing",
                    [sub.id, sub.type, sub.authenticated, "{}"],
                )
            )
            inserted = _extract_rows(
                await maybe_await(
                    tx.query(
                        "insert into gb_prepared_actions (request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at) values ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8) on conflict (request_id) do nothing returning request_id",
                        [req_id, sub_id, cap_id, in_hash, stored_input, _json_dumps(action.get("decision")), pv, expires_at],
                    )
                )
            )
            if not inserted:
                existing = _extract_rows(
                    await maybe_await(
                        tx.query(
                            "select subject_id, capability_id, input_hash, policy_version, consumed_at from gb_prepared_actions where request_id = $1",
                            [req_id],
                        )
                    )
                )
                row = existing[0] if existing else None
                if row is not None and (
                    row.get("subject_id") != sub_id
                    or row.get("capability_id") != cap_id
                    or row.get("input_hash") != in_hash
                    or row.get("policy_version") != pv
                    or row.get("consumed_at") is not None
                ):
                    raise ValueError("GB_PREPARED_ACTION_CONFLICT:request_id already exists")

        await _in_sql_transaction(self._db, _work)

    async def prepared_action(self, request_id: str) -> dict[str, Any] | None:
        rows = _extract_rows(
            await self._query(
                "select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where request_id = $1",
                [request_id],
            )
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "requestId": row["request_id"],
            "subjectId": row["subject_id"],
            "capabilityId": row["capability_id"],
            "inputHash": row["input_hash"],
            "input": _parse_jsonb(row["input_json"], "prepared_action.input_json"),
            "decision": _parse_jsonb(row["decision"], "prepared_action.decision"),
            "policyVersion": row["policy_version"],
            "expiresAt": _to_iso_timestamp(row["expires_at"], "prepared_action.expires_at") if row.get("expires_at") else None,
            "consumedAt": _to_iso_timestamp(row["consumed_at"], "prepared_action.consumed_at") if row.get("consumed_at") else None,
        }

    async def prepared_action_by_input_hash(self, input_hash: str) -> dict[str, Any] | None:
        rows = _extract_rows(
            await self._query(
                "select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where input_hash = $1 order by prepared_at desc limit 1",
                [input_hash],
            )
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "requestId": row["request_id"],
            "subjectId": row["subject_id"],
            "capabilityId": row["capability_id"],
            "inputHash": row["input_hash"],
            "input": _parse_jsonb(row["input_json"], "prepared_action.input_json"),
            "decision": _parse_jsonb(row["decision"], "prepared_action.decision"),
            "policyVersion": row["policy_version"],
            "expiresAt": _to_iso_timestamp(row["expires_at"], "prepared_action.expires_at") if row.get("expires_at") else None,
            "consumedAt": _to_iso_timestamp(row["consumed_at"], "prepared_action.consumed_at") if row.get("consumed_at") else None,
        }

    async def consume_prepared_action(self, request_id: str) -> bool:
        now = self._now_iso()
        rows = _extract_rows(
            await self._query(
                "update gb_prepared_actions set consumed_at = $1, input_json = '{}'::jsonb where request_id = $2 and consumed_at is null and (expires_at is null or expires_at > $1::timestamptz) returning request_id",
                [now, request_id],
            )
        )
        return len(rows) > 0

    async def consume_confirmation_token(
        self, token_key: str, kind: str, expires_at: str | None = None
    ) -> bool:
        exp = _to_iso_timestamp(expires_at, "confirmation.expiresAt") if expires_at else None
        rows = _extract_rows(
            await self._query(
                "insert into gb_consumed_confirmations (token_key, kind, consumed_at, expires_at) values ($1, $2, $3, $4) on conflict (token_key) do nothing returning token_key",
                [token_key, kind, self._now_iso(), exp],
            )
        )
        return len(rows) > 0

    async def is_confirmation_token_consumed(self, token_key: str) -> bool:
        rows = _extract_rows(
            await self._query(
                "select token_key from gb_consumed_confirmations where token_key = $1",
                [token_key],
            )
        )
        return len(rows) > 0

    async def consumed_confirmation_tokens(
        self, limit: int = 4096, now_iso: str | None = None
    ) -> list[dict[str, Any]]:
        safe_limit = max(0, int(limit)) if _is_finite_number(limit) else 4096
        if now_iso is not None:
            rows = _extract_rows(
                await self._query(
                    "select token_key, kind, expires_at from gb_consumed_confirmations where expires_at is null or expires_at > $1 order by consumed_at desc limit $2",
                    [_to_iso_timestamp(now_iso, "confirmation.nowIso"), safe_limit],
                )
            )
        else:
            rows = _extract_rows(
                await self._query(
                    "select token_key, kind, expires_at from gb_consumed_confirmations order by consumed_at desc limit $1",
                    [safe_limit],
                )
            )
        out: list[dict[str, Any]] = []
        for r in rows:
            entry: dict[str, Any] = {"tokenKey": str(r["token_key"]), "kind": str(r["kind"])}
            if r.get("expires_at") is not None:
                entry["expiresAt"] = _to_iso_timestamp(r["expires_at"], "confirmation.expires_at")
            out.append(entry)
        return out

    async def check_quotas(
        self, checks: Sequence[Mapping[str, Any]], now_ms: int | None = None
    ) -> dict[str, Any]:
        if not checks:
            return {"ok": True}
        now_val = int(now_ms) if now_ms is not None else self._now_ms()

        async def _run() -> dict[str, Any]:
            for check in checks:
                rows = _extract_rows(
                    await maybe_await(self._db.query("select state_json from gb_quotas where quota_key = $1", [check["key"]]))
                )
                state = _parse_jsonb(rows[0].get("state_json"), "quota.state_json") if rows else None
                if check["kind"] == "rate_limit":
                    timestamps = state.get("timestamps", []) if isinstance(state, Mapping) else []
                    active = [ts for ts in timestamps if _is_finite_number(ts) and (now_val - ts) < check["windowMs"]]
                    if len(active) >= check["maxCalls"]:
                        return {"ok": False, "reasonCode": "RATE_LIMIT_EXCEEDED"}
                else:
                    prev_start = state.get("windowStartMs", now_val) if isinstance(state, Mapping) and _is_finite_number(state.get("windowStartMs")) else now_val
                    prev_spent = state.get("spent", 0) if isinstance(state, Mapping) and _is_finite_number(state.get("spent")) else 0
                    win_ms = check.get("windowMs")
                    expired = isinstance(state, Mapping) and win_ms is not None and _is_finite_number(win_ms) and float(win_ms) > 0 and (now_val - prev_start >= float(win_ms))
                    spent = 0 if (not isinstance(state, Mapping) or expired) else int(prev_spent)
                    next_spent = spent + int(check["units"])
                    if next_spent > (1 << 53) - 1 or next_spent > check["maxUnits"]:
                        return {"ok": False, "reasonCode": "BUDGET_EXCEEDED"}
            return {"ok": True}

        return await _with_serialized_client(self._db, _run)

    async def consume_quotas(
        self, checks: Sequence[Mapping[str, Any]], now_ms: int | None = None
    ) -> dict[str, Any]:
        if not checks:
            return {"ok": True}
        now_val = int(now_ms) if now_ms is not None else self._now_ms()
        now_iso = to_iso_ms(epoch_ms_to_dt(now_val))
        ordered = sorted(checks, key=lambda c: str(c["key"]))

        async def _work(tx: SqlClient) -> dict[str, Any]:
            pending: dict[str, tuple[str, dict[str, Any]]] = {}
            for check in ordered:
                key = str(check["key"])
                if key in pending:
                    state: Any = pending[key][1]
                else:
                    rows = _extract_rows(
                        await maybe_await(tx.query("select state_json from gb_quotas where quota_key = $1 for update", [key]))
                    )
                    state = _parse_jsonb(rows[0].get("state_json"), "quota.state_json") if rows else None
                if check["kind"] == "rate_limit":
                    timestamps = state.get("timestamps", []) if isinstance(state, Mapping) else []
                    active = [ts for ts in timestamps if _is_finite_number(ts) and (now_val - ts) < check["windowMs"]]
                    if len(active) >= check["maxCalls"]:
                        return {"ok": False, "reasonCode": "RATE_LIMIT_EXCEEDED"}
                    pending[key] = ("rate_limit", {"timestamps": [*active, now_val]})
                else:
                    prev_start = state.get("windowStartMs", now_val) if isinstance(state, Mapping) and _is_finite_number(state.get("windowStartMs")) else now_val
                    prev_spent = state.get("spent", 0) if isinstance(state, Mapping) and _is_finite_number(state.get("spent")) else 0
                    win_ms = check.get("windowMs")
                    expired = isinstance(state, Mapping) and win_ms is not None and _is_finite_number(win_ms) and float(win_ms) > 0 and (now_val - prev_start >= float(win_ms))
                    spent = 0 if (not isinstance(state, Mapping) or expired) else int(prev_spent)
                    window_start_ms = now_val if (not isinstance(state, Mapping) or expired) else int(prev_start)
                    next_spent = spent + int(check["units"])
                    if next_spent > (1 << 53) - 1 or next_spent > check["maxUnits"]:
                        return {"ok": False, "reasonCode": "BUDGET_EXCEEDED"}
                    pending[key] = ("budget_cap", {"spent": next_spent, "windowStartMs": window_start_ms})
            for key, (kind, next_state) in pending.items():
                await maybe_await(
                    tx.query(
                        """insert into gb_quotas (quota_key, kind, state_json, updated_at)
                           values ($1, $2, $3::jsonb, $4)
                           on conflict (quota_key) do update set state_json = excluded.state_json, updated_at = excluded.updated_at""",
                        [key, kind, _json_dumps(next_state), now_iso],
                    )
                )
            return {"ok": True}

        return await _in_sql_transaction(self._db, _work)

    async def scrub_receipts_for_resource(self, resource_id: str) -> int:
        rows = _extract_rows(
            await self._query(
                """with scrubbed_prepared as (
         update gb_prepared_actions set input_json = '{}'::jsonb where capability_id = $1
       )
       update gb_receipts
       set result_summary = null, input_hash = null, approved_by = null, on_behalf_of = null, delegation_chain = null, provenance = null, reversible_by = null, confirmation = null, scrubbed = true
       where capability_id = $1
          or (jsonb_typeof(resource_refs) = 'array' and exists (
            select 1 from jsonb_array_elements(resource_refs) elem where jsonb_typeof(elem) = 'object' and elem->>'id' = $1
          ))
       returning id""",
                [resource_id],
            )
        )
        return len(rows)


def subject_from_row(row: Mapping[str, Any]) -> Subject:
    attrs = _parse_jsonb(row.get("attributes"), "subject.attributes")
    return Subject(
        id=str(row["id"]),
        type=row["subject_type"],
        authenticated=bool(row["authenticated"]),
        attributes=dict(attrs) if isinstance(attrs, Mapping) else {},
    )


GRANTBOUND_SQLITE_SCHEMA = """
create table if not exists gb_subjects (
  id text primary key,
  subject_type text not null check (subject_type in ('user', 'agent', 'service', 'group')),
  authenticated integer not null default 1 check (authenticated in (0, 1)),
  attributes text not null default '{}',
  created_at text not null default (datetime('now'))
);
create table if not exists gb_resources (
  id text primary key,
  resource_type text not null check (resource_type in ('data', 'capability', 'workflow', 'view', 'agent')),
  version text not null,
  sensitivity text not null check (sensitivity in ('public', 'personal', 'confidential', 'restricted')),
  description text,
  schema_json text not null,
  owner_subject_id text,
  metadata text not null default '{}',
  provenance_tags text,
  active integer not null default 1 check (active in (0, 1)),
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_capabilities (
  resource_id text primary key,
  operation text not null,
  input_schema text not null,
  output_schema text not null,
  side_effects text not null default '[]',
  risk text not null,
  confirmation text not null,
  idempotency text not null,
  reversibility text not null,
  handler_key text not null
);
create table if not exists gb_policies (
  id text primary key,
  policy_key text not null unique,
  effect text not null check (effect in ('allow', 'deny', 'escalate')),
  principal text not null,
  operation text not null,
  resource_id text not null,
  resource_json text,
  scope text,
  conditions text not null default '[]',
  obligations text not null default '[]',
  priority integer not null,
  system integer not null default 0 check (system in (0, 1)),
  expires_at text,
  valid_during_starts_at text,
  valid_during_ends_at text,
  active integer not null default 1 check (active in (0, 1)),
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_prepared_actions (
  request_id text primary key,
  subject_id text not null,
  capability_id text not null,
  input_hash text not null,
  input_json text not null,
  decision text not null,
  policy_version text not null,
  prepared_at text not null default (datetime('now')),
  expires_at text,
  consumed_at text
);
create table if not exists gb_consumed_confirmations (
  token_key text primary key,
  kind text not null,
  consumed_at text not null default (datetime('now')),
  expires_at text
);
create table if not exists gb_quotas (
  quota_key text primary key,
  kind text not null check (kind in ('rate_limit', 'budget_cap')),
  state_json text not null,
  updated_at text not null default (datetime('now'))
);
create table if not exists gb_delegation_grants (
  id text primary key,
  from_subject_id text not null,
  to_subject_id text not null,
  from_subject_json text,
  to_subject_json text,
  capability_id text not null,
  operations text not null,
  scope text,
  purpose text,
  obligations text,
  provenance_json text,
  expires_at text not null,
  revoked_at text,
  parent_grant_id text,
  max_depth integer not null default 0 check (max_depth >= 0)
);
create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null check (status in ('succeeded', 'failed', 'denied', 'pending')),
  actor_id text not null references gb_subjects(id),
  actor_type text not null check (actor_type in ('user', 'agent', 'service', 'group', 'anonymous')),
  on_behalf_of text,
  delegation_chain text,
  approved_by text,
  provenance text,
  capability_id text not null,
  operation text,
  resource_refs text,
  input_hash text,
  decision text not null,
  confirmation text,
  result_summary text,
  reversible_by text,
  reversed_at text,
  scrubbed integer not null default 0 check (scrubbed in (0, 1)),
  seq integer,
  prev_hash text,
  content_hash text,
  event_hash text,
  signature text,
  created_at text not null
);
create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
create index if not exists gb_receipts_capability_time on gb_receipts(capability_id, created_at desc);
create index if not exists gb_receipts_request on gb_receipts(request_id);
create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;
create index if not exists gb_policies_resource_priority on gb_policies(resource_id, priority desc) where active = 1;
create index if not exists gb_grants_recipient_expiry on gb_delegation_grants(to_subject_id, expires_at) where revoked_at is null;
create index if not exists gb_grants_parent on gb_delegation_grants(parent_grant_id) where parent_grant_id is not null;
create index if not exists gb_prepared_expires on gb_prepared_actions(expires_at) where consumed_at is null;
create index if not exists gb_prepared_input_hash on gb_prepared_actions(input_hash);
create index if not exists gb_consumed_confirmations_expires on gb_consumed_confirmations(expires_at);
create index if not exists gb_consumed_confirmations_consumed_at on gb_consumed_confirmations(consumed_at desc);
create table if not exists gb_policy_revisions (
  singleton integer primary key default 1 check (singleton = 1),
  version integer not null default 0,
  updated_at text not null default (datetime('now'))
);
insert or ignore into gb_policy_revisions(singleton, version) values(1, 0);
insert or ignore into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', 0, '{}');
"""

GRANTBOUND_SQLITE_V0_2_RECEIPTS_SCHEMA = """
create table if not exists gb_receipts (
  id text primary key,
  request_id text not null,
  status text not null,
  actor_id text not null,
  actor_type text not null,
  capability_id text not null,
  input_hash text not null,
  decision text not null,
  result_summary text,
  created_at text not null
);
create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
"""


def _split_sql_statements(sql: str) -> list[str]:
    """Split semicolon-delimited SQL statements without triggering sqlite3.executescript's implicit COMMIT."""
    statements: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    in_line_comment = False
    in_block_comment = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if in_line_comment:
            buf.append(ch)
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            buf.append(ch)
            if ch == "*" and nxt == "/":
                buf.append(nxt)
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if not in_single and not in_double and ch == "-" and nxt == "-":
            in_line_comment = True
            buf.append(ch)
            buf.append(nxt)
            i += 2
            continue
        if not in_single and not in_double and ch == "/" and nxt == "*":
            in_block_comment = True
            buf.append(ch)
            buf.append(nxt)
            i += 2
            continue
        if ch == "'" and not in_double:
            buf.append(ch)
            if in_single and nxt == "'":
                buf.append(nxt)
                i += 2
                continue
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            buf.append(ch)
            if in_double and nxt == '"':
                buf.append(nxt)
                i += 2
                continue
            in_double = not in_double
            i += 1
            continue
        if ch == ";" and not in_single and not in_double:
            stmt = "".join(buf).strip()
            if stmt:
                statements.append(stmt)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        statements.append(tail)
    return statements


def _strip_sqlite_top_level_sql(sql: str) -> str:
    """Strip SQL comments, quoted strings/identifiers, and parenthesized groups to expose top-level SQL tokens."""
    out: list[str] = []
    depth = 0
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        nxt = sql[i + 1] if i + 1 < n else ""
        if ch == "-" and nxt == "-":
            while i < n and sql[i] != "\n":
                i += 1
            out.append(" ")
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n and not (sql[i] == "*" and (i + 1 < n and sql[i + 1] == "/")):
                i += 1
            i += 2
            out.append(" ")
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            out.append(" ")
            continue
        if ch == "[":
            i += 1
            while i < n and sql[i] != "]":
                i += 1
            i += 1
            out.append(" ")
            continue
        if ch == "(":
            depth += 1
            out.append(" ")
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            out.append(" ")
            i += 1
            continue
        if depth == 0:
            out.append(ch)
        i += 1
    return "".join(out)


_SQLITE_FIRST_KW_RE = re.compile(r"^\s*([a-z_]+)\b", re.IGNORECASE)
_SQLITE_RETURNING_RE = re.compile(r"\breturning\b", re.IGNORECASE)
_SQLITE_TOP_LEVEL_DML_RE = re.compile(r"\b(select|insert|update|delete|values)\b", re.IGNORECASE)


def _is_row_returning_sqlite_sql(sql: str) -> bool:
    top = _strip_sqlite_top_level_sql(sql).strip()
    m = _SQLITE_FIRST_KW_RE.match(top)
    if not m:
        return False
    first = m.group(1).lower()
    if first in ("select", "pragma", "values", "explain"):
        return True
    if _SQLITE_RETURNING_RE.search(top):
        return True
    if first == "with":
        # Top-level CTE body after paren stripping: check first top-level DML keyword
        for match in _SQLITE_TOP_LEVEL_DML_RE.finditer(top):
            kw = match.group(1).lower()
            return kw in ("select", "values")
    return False


class _SqliteSqlClient:
    def __init__(self, conn: sqlite3.Connection, conn_lock: threading.Lock) -> None:
        self._conn = conn
        self._conn_lock = conn_lock

    async def query(self, sql: str, values: Sequence[Any] = ()) -> SqlQueryResult:
        params = [1 if v is True else 0 if v is False else v for v in values]
        with self._conn_lock:
            cur = self._conn.execute(sql, params)
            if _is_row_returning_sqlite_sql(sql) or cur.description is not None:
                rows = [dict(row) for row in cur.fetchall()]
                return SqlQueryResult(rows=rows)
            return SqlQueryResult(rows=[])


@dataclass
class SqliteHandle:
    client: SqlClient
    exec: Callable[[str], None]
    close: Callable[[], None]


def open_sqlite(location: str = ":memory:") -> SqliteHandle:
    """Open a SQLite database via Python's stdlib sqlite3 adapted to the SqlClient interface."""
    conn = sqlite3.connect(location, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn_lock = threading.Lock()
    with conn_lock:
        conn.execute("pragma journal_mode = WAL;")
        conn.execute("pragma foreign_keys = ON;")
        conn.execute("pragma busy_timeout = 5000;")
        conn.execute("pragma synchronous = NORMAL;")
        conn.execute("pragma temp_store = MEMORY;")
        conn.execute("pragma cache_size = -64000;")

    client = _SqliteSqlClient(conn, conn_lock)

    def _exec(sql: str) -> None:
        with conn_lock:
            for stmt in _split_sql_statements(sql):
                conn.execute(stmt)

    def _close() -> None:
        with conn_lock:
            conn.close()

    return SqliteHandle(client=client, exec=_exec, close=_close)


async def migrate_sqlite_grantbound_schema(handle: SqliteHandle) -> None:
    """Upgrade an existing 0.2.0/0.3.0/0.4.0/0.5.0/0.6.0 SQLite Grantbound database in place with no receipt loss."""

    async def _run_migration() -> None:
        receipt_tables = _extract_rows(
            await maybe_await(handle.client.query("select name from sqlite_master where type = 'table' and name = 'gb_receipts'"))
        )
        has_receipts = len(receipt_tables) > 0
        rebuild = False
        columns: dict[str, dict[str, Any]] = {}
        if has_receipts:
            info = _extract_rows(await maybe_await(handle.client.query("pragma table_info(gb_receipts)")))
            columns = {row["name"]: row for row in info}
            input_hash_col = columns.get("input_hash")
            rebuild = input_hash_col is not None and int(input_hash_col["notnull"]) == 1

        def col(name: str, fallback: str = "null") -> str:
            return name if name in columns else fallback

        handle.exec("BEGIN IMMEDIATE")
        try:
            handle.exec(
                """
                create table if not exists gb_subjects (
                  id text primary key,
                  subject_type text not null check (subject_type in ('user', 'agent', 'service', 'group')),
                  authenticated integer not null default 1 check (authenticated in (0, 1)),
                  attributes text not null default '{}',
                  created_at text not null default (datetime('now'))
                );
                insert or ignore into gb_subjects (id, subject_type, authenticated, attributes) values ('anonymous', 'service', 0, '{}');
                """
            )
            if has_receipts:
                if "seq" in columns:
                    dup_seqs = _extract_rows(
                        await maybe_await(
                            handle.client.query(
                                "select seq, count(*) as cnt from gb_receipts where seq is not null group by seq having count(*) > 1 limit 1"
                            )
                        )
                    )
                    if dup_seqs:
                        raise ValueError(f"GB_DUPLICATE_RECEIPT_SEQ:duplicate seq {dup_seqs[0]['seq']} in gb_receipts")
                if rebuild:
                    handle.exec(
                        """
                        insert or ignore into gb_subjects (id, subject_type, authenticated, attributes)
                        select distinct actor_id, case when actor_type = 'anonymous' then 'service' else actor_type end, case when actor_type = 'anonymous' then 0 else 1 end, '{}'
                        from gb_receipts;
                        """
                    )
                    handle.exec(
                        f"""
                        create table gb_receipts__v7 (
                          id text primary key,
                          request_id text not null,
                          status text not null check (status in ('succeeded', 'failed', 'denied', 'pending')),
                          actor_id text not null references gb_subjects(id),
                          actor_type text not null check (actor_type in ('user', 'agent', 'service', 'group', 'anonymous')),
                          on_behalf_of text,
                          delegation_chain text,
                          approved_by text,
                          provenance text,
                          capability_id text not null,
                          operation text,
                          resource_refs text,
                          input_hash text,
                          decision text not null,
                          confirmation text,
                          result_summary text,
                          reversible_by text,
                          reversed_at text,
                          scrubbed integer not null default 0 check (scrubbed in (0, 1)),
                          seq integer,
                          prev_hash text,
                          content_hash text,
                          event_hash text,
                          signature text,
                          created_at text not null
                        );
                        insert into gb_receipts__v7 (
                          id, request_id, status, actor_id, actor_type,
                          on_behalf_of, delegation_chain, approved_by, provenance,
                          capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary,
                          reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at
                        )
                        select
                          id, request_id, status, actor_id, actor_type,
                          {col('on_behalf_of')}, {col('delegation_chain')}, {col('approved_by')}, {col('provenance')},
                          capability_id, {col('operation')}, {col('resource_refs')}, input_hash, decision, {col('confirmation')}, result_summary,
                          {col('reversible_by')}, {col('reversed_at')}, {col('scrubbed', '0')}, {col('seq')}, {col('prev_hash')}, {col('content_hash')}, {col('event_hash')}, {col('signature')}, created_at
                        from gb_receipts;
                        drop table gb_receipts;
                        alter table gb_receipts__v7 rename to gb_receipts;
                        """
                    )
                else:
                    for col_name, col_type in (
                        ("operation", "text"),
                        ("resource_refs", "text"),
                        ("on_behalf_of", "text"),
                        ("delegation_chain", "text"),
                        ("approved_by", "text"),
                        ("provenance", "text"),
                        ("confirmation", "text"),
                        ("reversible_by", "text"),
                        ("reversed_at", "text"),
                        ("scrubbed", "integer not null default 0"),
                        ("seq", "integer"),
                        ("prev_hash", "text"),
                        ("content_hash", "text"),
                        ("event_hash", "text"),
                        ("signature", "text"),
                    ):
                        if col_name not in columns:
                            handle.exec(f"alter table gb_receipts add column {col_name} {col_type}")

                handle.exec(
                    """
                    create index if not exists gb_receipts_actor_time on gb_receipts(actor_id, created_at desc);
                    create index if not exists gb_receipts_capability_time on gb_receipts(capability_id, created_at desc);
                    create index if not exists gb_receipts_request on gb_receipts(request_id);
                    create unique index if not exists gb_receipts_seq_unique on gb_receipts(seq) where seq is not null;
                    """
                )
                missing_ops = _extract_rows(
                    await maybe_await(handle.client.query("select id, capability_id from gb_receipts where operation is null or operation = ''"))
                )
                for row in missing_ops:
                    await maybe_await(
                        handle.client.query(
                            "update gb_receipts set operation = ? where id = ?",
                            [operation_from_capability_id(row["capability_id"]), row["id"]],
                        )
                    )

            res_tables = _extract_rows(
                await maybe_await(
                    handle.client.query("select name from sqlite_master where type = 'table' and name = 'gb_resources'")
                )
            )
            if res_tables:
                res_info = _extract_rows(await maybe_await(handle.client.query("pragma table_info(gb_resources)")))
                res_cols = {r["name"] for r in res_info}
                if "description" not in res_cols:
                    handle.exec("alter table gb_resources add column description text")
                if "provenance_tags" not in res_cols:
                    handle.exec("alter table gb_resources add column provenance_tags text")

            del_tables = _extract_rows(
                await maybe_await(
                    handle.client.query("select name from sqlite_master where type = 'table' and name = 'gb_delegation_grants'")
                )
            )
            if del_tables:
                del_info = _extract_rows(await maybe_await(handle.client.query("pragma table_info(gb_delegation_grants)")))
                del_cols = {r["name"] for r in del_info}
                if "parent_grant_id" not in del_cols:
                    handle.exec("alter table gb_delegation_grants add column parent_grant_id text")
                if "max_depth" not in del_cols:
                    handle.exec("alter table gb_delegation_grants add column max_depth integer not null default 0")
                if "from_subject_json" not in del_cols:
                    handle.exec("alter table gb_delegation_grants add column from_subject_json text")
                if "to_subject_json" not in del_cols:
                    handle.exec("alter table gb_delegation_grants add column to_subject_json text")
                if "obligations" not in del_cols:
                    handle.exec("alter table gb_delegation_grants add column obligations text")
                if "provenance_json" not in del_cols:
                    handle.exec("alter table gb_delegation_grants add column provenance_json text")
                handle.exec(
                    """
                    create index if not exists gb_grants_recipient_expiry on gb_delegation_grants(to_subject_id, expires_at) where revoked_at is null;
                    create index if not exists gb_grants_parent on gb_delegation_grants(parent_grant_id) where parent_grant_id is not null;
                    """
                )

            pol_tables = _extract_rows(
                await maybe_await(handle.client.query("select name from sqlite_master where type = 'table' and name = 'gb_policies'"))
            )
            if pol_tables:
                pol_info = _extract_rows(await maybe_await(handle.client.query("pragma table_info(gb_policies)")))
                pol_cols = {r["name"] for r in pol_info}
                if "system" not in pol_cols:
                    handle.exec("alter table gb_policies add column system integer not null default 0")
                if "valid_during_starts_at" not in pol_cols:
                    handle.exec("alter table gb_policies add column valid_during_starts_at text")
                if "valid_during_ends_at" not in pol_cols:
                    handle.exec("alter table gb_policies add column valid_during_ends_at text")
                if "resource_json" not in pol_cols:
                    handle.exec("alter table gb_policies add column resource_json text")

            prep_tables = _extract_rows(
                await maybe_await(handle.client.query("select name from sqlite_master where type = 'table' and name = 'gb_prepared_actions'"))
            )
            if prep_tables:
                handle.exec("create index if not exists gb_prepared_input_hash on gb_prepared_actions(input_hash)")

            handle.exec(
                """
                create table if not exists gb_consumed_confirmations (
                  token_key text primary key,
                  kind text not null,
                  consumed_at text not null default (datetime('now')),
                  expires_at text
                );
                create index if not exists gb_consumed_confirmations_expires on gb_consumed_confirmations(expires_at);
                create index if not exists gb_consumed_confirmations_consumed_at on gb_consumed_confirmations(consumed_at desc);
                create table if not exists gb_quotas (
                  quota_key text primary key,
                  kind text not null check (kind in ('rate_limit', 'budget_cap')),
                  state_json text not null,
                  updated_at text not null default (datetime('now'))
                );
                """
            )

            handle.exec("COMMIT")
        except BaseException:
            try:
                handle.exec("ROLLBACK")
            except Exception:
                pass
            raise

    await _with_serialized_client(handle.client, _run_migration)


def _map_sqlite_receipt_row(row: Mapping[str, Any]) -> Receipt:
    obo = _parse_optional_json_strict(row.get("on_behalf_of"), "receipt.on_behalf_of")
    refs = _parse_optional_json_strict(row.get("resource_refs"), "receipt.resource_refs")
    del_chain = _parse_optional_json_strict(row.get("delegation_chain"), "receipt.delegation_chain")
    prov = _parse_optional_json_strict(row.get("provenance"), "receipt.provenance")
    conf = _parse_optional_json_strict(row.get("confirmation"), "receipt.confirmation")
    res_summary = _parse_optional_json_strict(row.get("result_summary"), "receipt.result_summary")
    seq = row.get("seq")
    return Receipt(
        id=str(row["id"]),
        status=row["status"],
        actor=ActorRef(id=str(row["actor_id"]), type=row["actor_type"]),
        on_behalf_of=ActorRef.from_dict(obo) if obo is not None else None,
        delegation_chain=list(del_chain) if isinstance(del_chain, list) else None,
        approved_by=row.get("approved_by"),
        provenance=list(prov) if isinstance(prov, list) else None,
        capability=str(row["capability_id"]),
        operation=row.get("operation"),
        resource_refs=[ResourceRef.from_dict(r) for r in refs] if isinstance(refs, list) else None,
        input_hash=row.get("input_hash"),
        decision=Decision.from_dict(_parse_json_strict(row.get("decision"), "receipt.decision")),
        confirmation=Confirmation.from_dict(conf) if isinstance(conf, Mapping) else None,
        result_summary=res_summary,
        reversible_by=row.get("reversible_by"),
        reversed_at=row.get("reversed_at"),
        scrubbed=True if row.get("scrubbed") else None,
        seq=int(seq) if seq is not None else None,
        prev_hash=row.get("prev_hash"),
        content_hash=row.get("content_hash"),
        event_hash=row.get("event_hash"),
        signature=row.get("signature"),
        created_at=str(row["created_at"]),
    )


class SqliteGrantboundPersistence:
    """SQLite read/write repository. Handler functions remain in application code."""

    def __init__(
        self,
        db: SqlClient,
        *,
        clock: Clock | None = None,
        store_raw_prepared_input: bool = False,
    ) -> None:
        self._db = db
        self._clock: Clock = clock or _utc_now
        self._store_raw_prepared_input = bool(store_raw_prepared_input)

    def _now_iso(self) -> str:
        return to_iso_ms(self._clock())

    def _now_ms(self) -> int:
        return int(self._clock().timestamp() * 1000)

    async def _query(self, sql: str, values: Sequence[Any] = ()) -> Any:
        return await _with_serialized_client(self._db, lambda: maybe_await(self._db.query(sql, values)))

    async def policy_version(self) -> str:
        rows = _extract_rows(await self._query("select version from gb_policy_revisions where singleton = 1"))
        ver = rows[0].get("version", 0) if rows else 0
        return f"policy-{ver}"

    async def resources(self) -> list[Resource]:
        rows = _extract_rows(
            await self._query(
                "select id, resource_type, version, sensitivity, description, schema_json, owner_subject_id, metadata, provenance_tags from gb_resources where active = 1 order by id"
            )
        )
        return [
            Resource(
                id=row["id"],
                type=row["resource_type"],
                version=row["version"],
                sensitivity=row["sensitivity"],
                description=row.get("description"),
                schema=_parse_json_strict(row["schema_json"], "resource.schema_json"),
                owner=row.get("owner_subject_id"),
                metadata=_parse_json_strict(row["metadata"], "resource.metadata") if row.get("metadata") is not None else None,
                provenance_tags=_parse_optional_json_strict(row.get("provenance_tags"), "resource.provenance_tags"),
            )
            for row in rows
        ]

    async def save_resource(self, resource: Resource) -> None:
        now = self._now_iso()
        await self._query(
            """insert into gb_resources (id, resource_type, version, sensitivity, description, schema_json, owner_subject_id, metadata, provenance_tags, active, updated_at)
       values (?,?,?,?,?,?,?,?,?,1,?)
       on conflict(id) do update set
         resource_type = excluded.resource_type,
         version = excluded.version,
         sensitivity = excluded.sensitivity,
         description = excluded.description,
         schema_json = excluded.schema_json,
         owner_subject_id = excluded.owner_subject_id,
         metadata = excluded.metadata,
         provenance_tags = excluded.provenance_tags,
         active = 1,
         updated_at = excluded.updated_at""",
            [
                resource.id,
                resource.type,
                resource.version,
                resource.sensitivity,
                resource.description,
                _json_dumps(resource.schema if resource.schema is not None else {}),
                resource.owner,
                _json_dumps(resource.metadata if resource.metadata is not None else {}),
                _json_dumps(resource.provenance_tags) if resource.provenance_tags is not None else None,
                now,
            ],
        )

    async def delete_resource(self, resource_id: str) -> None:
        await self._query("update gb_resources set active = 0, updated_at = ? where id = ?", [self._now_iso(), resource_id])

    async def policies(self) -> list[Policy]:
        now = self._now_iso()
        rows = _extract_rows(
            await self._query(
                "select policy_key, effect, principal, operation, resource_id, resource_json, scope, conditions, obligations, priority, system, expires_at, valid_during_starts_at, valid_during_ends_at from gb_policies where active = 1 and (expires_at is null or expires_at > ?) order by priority desc",
                [now],
            )
        )
        out: list[Policy] = []
        for row in rows:
            s_at = row.get("valid_during_starts_at")
            e_at = row.get("valid_during_ends_at")
            vd = (
                TimeWindow(
                    starts_at=_to_iso_timestamp(s_at, "policy.valid_during_starts_at") if s_at else None,
                    ends_at=_to_iso_timestamp(e_at, "policy.valid_during_ends_at") if e_at else None,
                )
                if (s_at or e_at)
                else None
            )
            res_json = row.get("resource_json")
            out.append(
                Policy(
                    id=row["policy_key"],
                    effect=row["effect"],
                    principal=_parse_json_strict(row["principal"], "policy.principal"),
                    operation=_parse_json_strict(row["operation"], "policy.operation"),
                    resource=(
                        _parse_resource_ref(_parse_json_strict(res_json, "policy.resource_json"), row["resource_id"])
                        if res_json is not None
                        else ResourceRef(id=row["resource_id"])
                    ),
                    scope=_parse_json_strict(row["scope"], "policy.scope") if row.get("scope") is not None else None,
                    conditions=_parse_json_strict(row["conditions"], "policy.conditions") if row.get("conditions") is not None else [],
                    obligations=_parse_json_strict(row["obligations"], "policy.obligations") if row.get("obligations") is not None else [],
                    priority=int(row["priority"]),
                    system=True if row.get("system") else None,
                    expires_at=_to_iso_timestamp(row["expires_at"], "policy.expires_at") if row.get("expires_at") else None,
                    valid_during=vd,
                )
            )
        return out

    async def save_policy(self, policy: Policy | Mapping[str, Any]) -> None:
        pol = Policy.from_input(policy)
        if any(callable(c) for c in (pol.conditions or [])):
            raise ValueError(
                "GB_UNSERIALIZABLE_POLICY_CONDITION: Function conditions cannot be persisted; use declarative conditions"
            )
        expires_at = _to_iso_timestamp(pol.expires_at, "policy.expiresAt") if pol.expires_at else None
        starts_at = (
            _to_iso_timestamp(pol.valid_during.starts_at, "policy.validDuring.startsAt")
            if pol.valid_during and pol.valid_during.starts_at
            else None
        )
        ends_at = (
            _to_iso_timestamp(pol.valid_during.ends_at, "policy.validDuring.endsAt")
            if pol.valid_during and pol.valid_during.ends_at
            else None
        )
        now = self._now_iso()

        async def _work(tx: SqlClient) -> None:
            await maybe_await(
                tx.query(
                    """insert into gb_policies (id, policy_key, effect, principal, operation, resource_id, resource_json, scope, conditions, obligations, priority, system, expires_at, valid_during_starts_at, valid_during_ends_at, active, updated_at)
         values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)
         on conflict(policy_key) do update set
           effect = excluded.effect,
           principal = excluded.principal,
           operation = excluded.operation,
           resource_id = excluded.resource_id,
           resource_json = excluded.resource_json,
           scope = excluded.scope,
           conditions = excluded.conditions,
           obligations = excluded.obligations,
           priority = excluded.priority,
           system = excluded.system,
           expires_at = excluded.expires_at,
           valid_during_starts_at = excluded.valid_during_starts_at,
           valid_during_ends_at = excluded.valid_during_ends_at,
           active = 1,
           updated_at = excluded.updated_at""",
                    [
                        pol.id,
                        pol.id,
                        pol.effect,
                        _json_dumps(pol.principal),
                        _json_dumps(pol.operation),
                        _resource_id_for_column(pol.resource),
                        _serialize_resource_ref(pol.resource),
                        _json_dumps(pol.scope) if pol.scope is not None else None,
                        _json_dumps(pol.conditions or []),
                        _json_dumps(pol.obligations or []),
                        pol.priority,
                        1 if pol.system else 0,
                        expires_at,
                        starts_at,
                        ends_at,
                        now,
                    ],
                )
            )
            await maybe_await(
                tx.query("update gb_policy_revisions set version = version + 1, updated_at = ? where singleton = 1", [now])
            )

        await _in_sql_transaction(self._db, _work, immediate=True)

    async def delete_policy(self, policy_id: str) -> None:
        now = self._now_iso()

        async def _work(tx: SqlClient) -> None:
            updated = _extract_rows(
                await maybe_await(
                    tx.query(
                        "update gb_policies set active = 0, updated_at = ? where policy_key = ? and active = 1 returning policy_key",
                        [now, policy_id],
                    )
                )
            )
            if updated:
                await maybe_await(
                    tx.query("update gb_policy_revisions set version = version + 1, updated_at = ? where singleton = 1", [now])
                )

        await _in_sql_transaction(self._db, _work, immediate=True)

    async def append_receipt(self, receipt: Receipt | Mapping[str, Any]) -> None:
        rc = Receipt.from_dict(receipt)
        actor_id, actor_type, actor_auth = _subject_row_from_actor(rc.actor)
        created_at = _to_iso_timestamp(rc.created_at, "receipt.createdAt")

        async def _work(tx: SqlClient) -> None:
            await maybe_await(
                tx.query(
                    "insert into gb_subjects (id, subject_type, authenticated, attributes) values (?,?,?,?) on conflict(id) do nothing",
                    [actor_id, actor_type, actor_auth, "{}"],
                )
            )
            await maybe_await(
                tx.query(
                    "insert into gb_receipts (id, request_id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    [
                        rc.id,
                        rc.decision.request_id,
                        rc.status,
                        rc.actor.id,
                        rc.actor.type,
                        _json_dumps(rc.on_behalf_of.to_dict() if rc.on_behalf_of is not None else None),
                        _json_dumps(rc.delegation_chain),
                        rc.approved_by,
                        _json_dumps(rc.provenance),
                        rc.capability,
                        rc.operation,
                        _json_dumps([r.to_dict() for r in rc.resource_refs] if rc.resource_refs is not None else None),
                        rc.input_hash,
                        _json_dumps(rc.decision.to_dict()),
                        _json_dumps(rc.confirmation.to_dict()) if rc.confirmation is not None else None,
                        _json_dumps(rc.result_summary),
                        rc.reversible_by,
                        rc.reversed_at,
                        1 if rc.scrubbed else 0,
                        rc.seq,
                        rc.prev_hash,
                        rc.content_hash,
                        rc.event_hash,
                        rc.signature,
                        created_at,
                    ],
                )
            )

        await _in_sql_transaction(self._db, _work, immediate=True)

    async def receipts(self, query: ReceiptQuery | Mapping[str, Any] | None = None, **kwargs: Any) -> list[Receipt]:
        q = ReceiptQuery.from_input(query if query is not None else kwargs)
        clauses: list[str] = []
        params: list[Any] = []
        if q.request_id is not None:
            clauses.append("request_id = ?")
            params.append(q.request_id)
        if q.actor_id is not None:
            clauses.append("actor_id = ?")
            params.append(q.actor_id)
        if q.capability is not None:
            clauses.append("capability_id = ?")
            params.append(q.capability)
        if q.status is not None:
            clauses.append("status = ?")
            params.append(q.status)
        where = f"where {' and '.join(clauses)}" if clauses else ""
        paging = ""
        if q.limit is not None and _is_finite_number(q.limit):
            paging = " limit ?"
            params.append(max(0, int(q.limit)))
            if q.offset is not None and _is_finite_number(q.offset) and q.offset > 0:
                paging += " offset ?"
                params.append(int(q.offset))
        elif q.offset is not None and _is_finite_number(q.offset) and q.offset > 0:
            paging = " limit -1 offset ?"
            params.append(int(q.offset))
        rows = _extract_rows(
            await self._query(
                f"select id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at from gb_receipts {where} order by case when seq is null then 1 else 0 end asc, seq desc, created_at desc{paging}",
                params,
            )
        )
        return [_map_sqlite_receipt_row(r) for r in rows]

    async def receipt_by_id(self, receipt_id: str) -> Receipt | None:
        rows = _extract_rows(
            await self._query(
                "select id, status, actor_id, actor_type, on_behalf_of, delegation_chain, approved_by, provenance, capability_id, operation, resource_refs, input_hash, decision, confirmation, result_summary, reversible_by, reversed_at, scrubbed, seq, prev_hash, content_hash, event_hash, signature, created_at from gb_receipts where id = ?",
                [receipt_id],
            )
        )
        return _map_sqlite_receipt_row(rows[0]) if rows else None

    async def latest_receipt_head(self) -> dict[str, Any] | None:
        rows = _extract_rows(
            await self._query(
                "select seq, event_hash from gb_receipts where seq is not null order by seq desc limit 1"
            )
        )
        if not rows or rows[0].get("event_hash") is None:
            return None
        return {"seq": int(rows[0]["seq"]), "eventHash": str(rows[0]["event_hash"])}

    async def mark_receipt_reversed(self, receipt_id: str, reversed_at: str | None = None) -> bool:
        ts = _to_iso_timestamp(reversed_at, "receipt.reversedAt") if reversed_at else self._now_iso()
        rows = _extract_rows(
            await self._query(
                "update gb_receipts set reversed_at = ? where id = ? and reversed_at is null returning id",
                [ts, receipt_id],
            )
        )
        return len(rows) > 0

    async def unmark_receipt_reversed(
        self, receipt_id: str, expected_reversed_at: str | None = None
    ) -> None:
        if expected_reversed_at is not None:
            ts = _to_iso_timestamp(expected_reversed_at, "receipt.expectedReversedAt")
            await self._query(
                "update gb_receipts set reversed_at = null where id = ? and reversed_at = ?",
                [receipt_id, ts],
            )
            return
        await self._query("update gb_receipts set reversed_at = null where id = ?", [receipt_id])

    async def append_delegation(self, grant: DelegationGrant | Mapping[str, Any]) -> None:
        g = DelegationGrant.from_dict(grant)
        now_ms = self._now_ms()

        async def _work(tx: SqlClient) -> None:
            if g.parent_grant_id is not None:
                parent_rows = _extract_rows(
                    await maybe_await(
                        tx.query(
                            "select revoked_at, expires_at from gb_delegation_grants where id = ?",
                            [g.parent_grant_id],
                        )
                    )
                )
                if parent_rows:
                    p = parent_rows[0]
                    p_exp = parse_timestamp_ms(p.get("expires_at"))
                    if p.get("revoked_at") is not None or not math.isfinite(p_exp) or p_exp <= now_ms:
                        raise PermissionError("GB_NOT_AUTHORIZED:INVALID_PARENT_GRANT")
            await maybe_await(
                tx.query(
                    "insert into gb_delegation_grants (id, from_subject_id, to_subject_id, from_subject_json, to_subject_json, capability_id, operations, scope, purpose, obligations, provenance_json, expires_at, parent_grant_id, max_depth) values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    [
                        g.id,
                        g.from_subject.id,
                        g.to_subject.id,
                        _json_dumps(g.from_subject.to_dict()),
                        _json_dumps(g.to_subject.to_dict()),
                        g.capability,
                        _json_dumps(g.operations),
                        _json_dumps(g.scope),
                        g.purpose,
                        _json_dumps(g.obligations),
                        _json_dumps(g.provenance),
                        _to_iso_timestamp(g.expires_at, "grant.expiresAt"),
                        g.parent_grant_id,
                        g.max_depth if g.max_depth is not None else 0,
                    ],
                )
            )

        await _in_sql_transaction(self._db, _work, immediate=True)

    async def delegations(self, subject_id: str | None = None) -> list[DelegationGrant]:
        now = self._now_iso()
        clauses = ["revoked_at is null", "expires_at > ?"]
        params: list[Any] = [now]
        if subject_id is not None:
            clauses.append("to_subject_id = ?")
            params.append(subject_id)
        rows = _extract_rows(
            await self._query(
                f"select id, from_subject_id, to_subject_id, from_subject_json, to_subject_json, capability_id, operations, scope, purpose, obligations, provenance_json, expires_at, parent_grant_id, max_depth from gb_delegation_grants where {' and '.join(clauses)}",
                params,
            )
        )
        out: list[DelegationGrant] = []
        for row in rows:
            parsed_prov = _parse_optional_json_strict(row.get("provenance_json"), "delegation.provenance_json")
            out.append(
                DelegationGrant(
                    id=row["id"],
                    from_subject=_parse_stored_subject(
                        _parse_optional_json_strict(row.get("from_subject_json"), "delegation.from_subject_json"),
                        row["from_subject_id"],
                    ),
                    to_subject=_parse_stored_subject(
                        _parse_optional_json_strict(row.get("to_subject_json"), "delegation.to_subject_json"),
                        row["to_subject_id"],
                    ),
                    capability=row["capability_id"],
                    operations=_parse_json_strict(row["operations"], "delegation.operations"),
                    scope=_parse_json_strict(row["scope"], "delegation.scope") if row.get("scope") is not None else None,
                    purpose=row.get("purpose"),
                    obligations=_parse_json_strict(row["obligations"], "delegation.obligations") if row.get("obligations") is not None else None,
                    provenance=list(parsed_prov) if isinstance(parsed_prov, list) else None,
                    expires_at=_to_iso_timestamp(row["expires_at"], "delegation.expires_at"),
                    parent_grant_id=row.get("parent_grant_id"),
                    max_depth=int(row["max_depth"]) if row.get("max_depth") is not None else 0,
                )
            )
        return out

    async def revoke_grant(self, grant_id: str) -> None:
        now = self._now_iso()

        async def _work(tx: SqlClient) -> None:
            revoked = _extract_rows(
                await maybe_await(
                    tx.query(
                        """with recursive descendants(id) as (
           select id from gb_delegation_grants where id = ?
           union
           select g.id from gb_delegation_grants g
           join descendants d on g.parent_grant_id = d.id
         )
         update gb_delegation_grants set revoked_at = ?
         where id in (select id from descendants) and revoked_at is null
         returning id""",
                        [grant_id, now],
                    )
                )
            )
            if revoked:
                await maybe_await(
                    tx.query(
                        "update gb_policy_revisions set version = version + 1, updated_at = ? where singleton = 1",
                        [now],
                    )
                )

        await _in_sql_transaction(self._db, _work, immediate=True)

    async def save_prepared_action(self, action: Mapping[str, Any]) -> None:
        req_id = action.get("requestId", action.get("request_id"))
        sub_id = action.get("subjectId", action.get("subject_id"))
        cap_id = action.get("capabilityId", action.get("capability_id"))
        in_hash = action.get("inputHash", action.get("input_hash"))
        pv = action.get("policyVersion", action.get("policy_version"))
        raw_exp = action.get("expiresAt", action.get("expires_at"))
        expires_at = _to_iso_timestamp(raw_exp, "preparedAction.expiresAt") if raw_exp else None
        raw_input = action.get("input")
        stored_input = _json_dumps(raw_input if raw_input is not None else {}) if self._store_raw_prepared_input else "{}"

        async def _work(tx: SqlClient) -> None:
            inserted = _extract_rows(
                await maybe_await(
                    tx.query(
                        "insert into gb_prepared_actions (request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at) values (?,?,?,?,?,?,?,?) on conflict(request_id) do nothing returning request_id",
                        [req_id, sub_id, cap_id, in_hash, stored_input, _json_dumps(action.get("decision")), pv, expires_at],
                    )
                )
            )
            if not inserted:
                existing = _extract_rows(
                    await maybe_await(
                        tx.query(
                            "select subject_id, capability_id, input_hash, policy_version, consumed_at from gb_prepared_actions where request_id = ?",
                            [req_id],
                        )
                    )
                )
                row = existing[0] if existing else None
                if row is not None and (
                    row.get("subject_id") != sub_id
                    or row.get("capability_id") != cap_id
                    or row.get("input_hash") != in_hash
                    or row.get("policy_version") != pv
                    or row.get("consumed_at") is not None
                ):
                    raise ValueError("GB_PREPARED_ACTION_CONFLICT:request_id already exists")

        await _in_sql_transaction(self._db, _work, immediate=True)

    async def prepared_action(self, request_id: str) -> dict[str, Any] | None:
        rows = _extract_rows(
            await self._query(
                "select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where request_id = ?",
                [request_id],
            )
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "requestId": row["request_id"],
            "subjectId": row["subject_id"],
            "capabilityId": row["capability_id"],
            "inputHash": row["input_hash"],
            "input": _parse_json_strict(row["input_json"], "prepared_action.input_json"),
            "decision": _parse_json_strict(row["decision"], "prepared_action.decision"),
            "policyVersion": row["policy_version"],
            "expiresAt": row.get("expires_at"),
            "consumedAt": row.get("consumed_at"),
        }

    async def prepared_action_by_input_hash(self, input_hash: str) -> dict[str, Any] | None:
        rows = _extract_rows(
            await self._query(
                "select request_id, subject_id, capability_id, input_hash, input_json, decision, policy_version, expires_at, consumed_at from gb_prepared_actions where input_hash = ? order by prepared_at desc limit 1",
                [input_hash],
            )
        )
        if not rows:
            return None
        row = rows[0]
        return {
            "requestId": row["request_id"],
            "subjectId": row["subject_id"],
            "capabilityId": row["capability_id"],
            "inputHash": row["input_hash"],
            "input": _parse_json_strict(row["input_json"], "prepared_action.input_json"),
            "decision": _parse_json_strict(row["decision"], "prepared_action.decision"),
            "policyVersion": row["policy_version"],
            "expiresAt": row.get("expires_at"),
            "consumedAt": row.get("consumed_at"),
        }

    async def consume_prepared_action(self, request_id: str) -> bool:
        now = self._now_iso()
        rows = _extract_rows(
            await self._query(
                "update gb_prepared_actions set consumed_at = ?, input_json = '{}' where request_id = ? and consumed_at is null and (expires_at is null or expires_at > ?) returning request_id",
                [now, request_id, now],
            )
        )
        return len(rows) > 0

    async def consume_confirmation_token(
        self, token_key: str, kind: str, expires_at: str | None = None
    ) -> bool:
        exp = _to_iso_timestamp(expires_at, "confirmation.expiresAt") if expires_at else None
        rows = _extract_rows(
            await self._query(
                "insert into gb_consumed_confirmations (token_key, kind, consumed_at, expires_at) values (?, ?, ?, ?) on conflict(token_key) do nothing returning token_key",
                [token_key, kind, self._now_iso(), exp],
            )
        )
        return len(rows) > 0

    async def is_confirmation_token_consumed(self, token_key: str) -> bool:
        rows = _extract_rows(
            await self._query(
                "select token_key from gb_consumed_confirmations where token_key = ?",
                [token_key],
            )
        )
        return len(rows) > 0

    async def consumed_confirmation_tokens(
        self, limit: int = 4096, now_iso: str | None = None
    ) -> list[dict[str, Any]]:
        safe_limit = max(0, int(limit)) if _is_finite_number(limit) else 4096
        if now_iso is not None:
            rows = _extract_rows(
                await self._query(
                    "select token_key, kind, expires_at from gb_consumed_confirmations where expires_at is null or expires_at > ? order by consumed_at desc limit ?",
                    [_to_iso_timestamp(now_iso, "confirmation.nowIso"), safe_limit],
                )
            )
        else:
            rows = _extract_rows(
                await self._query(
                    "select token_key, kind, expires_at from gb_consumed_confirmations order by consumed_at desc limit ?",
                    [safe_limit],
                )
            )
        out: list[dict[str, Any]] = []
        for r in rows:
            entry: dict[str, Any] = {"tokenKey": str(r["token_key"]), "kind": str(r["kind"])}
            if r.get("expires_at") is not None:
                entry["expiresAt"] = _to_iso_timestamp(r["expires_at"], "confirmation.expires_at")
            out.append(entry)
        return out

    async def check_quotas(
        self, checks: Sequence[Mapping[str, Any]], now_ms: int | None = None
    ) -> dict[str, Any]:
        if not checks:
            return {"ok": True}
        now_val = int(now_ms) if now_ms is not None else self._now_ms()

        async def _run() -> dict[str, Any]:
            for check in checks:
                rows = _extract_rows(
                    await maybe_await(self._db.query("select state_json from gb_quotas where quota_key = ?", [check["key"]]))
                )
                state = _parse_json_strict(rows[0]["state_json"], "quota.state_json") if rows else None
                if check["kind"] == "rate_limit":
                    timestamps = state.get("timestamps", []) if isinstance(state, Mapping) else []
                    active = [ts for ts in timestamps if _is_finite_number(ts) and (now_val - ts) < check["windowMs"]]
                    if len(active) >= check["maxCalls"]:
                        return {"ok": False, "reasonCode": "RATE_LIMIT_EXCEEDED"}
                else:
                    prev_start = state.get("windowStartMs", now_val) if isinstance(state, Mapping) and _is_finite_number(state.get("windowStartMs")) else now_val
                    prev_spent = state.get("spent", 0) if isinstance(state, Mapping) and _is_finite_number(state.get("spent")) else 0
                    win_ms = check.get("windowMs")
                    expired = isinstance(state, Mapping) and win_ms is not None and _is_finite_number(win_ms) and float(win_ms) > 0 and (now_val - prev_start >= float(win_ms))
                    spent = 0 if (not isinstance(state, Mapping) or expired) else int(prev_spent)
                    next_spent = spent + int(check["units"])
                    if next_spent > (1 << 53) - 1 or next_spent > check["maxUnits"]:
                        return {"ok": False, "reasonCode": "BUDGET_EXCEEDED"}
            return {"ok": True}

        return await _with_serialized_client(self._db, _run)

    async def consume_quotas(
        self, checks: Sequence[Mapping[str, Any]], now_ms: int | None = None
    ) -> dict[str, Any]:
        if not checks:
            return {"ok": True}
        now_val = int(now_ms) if now_ms is not None else self._now_ms()
        now_iso = to_iso_ms(epoch_ms_to_dt(now_val))
        ordered = sorted(checks, key=lambda c: str(c["key"]))

        async def _work(tx: SqlClient) -> dict[str, Any]:
            pending: dict[str, tuple[str, dict[str, Any]]] = {}
            for check in ordered:
                key = str(check["key"])
                if key in pending:
                    state: Any = pending[key][1]
                else:
                    rows = _extract_rows(
                        await maybe_await(tx.query("select state_json from gb_quotas where quota_key = ?", [key]))
                    )
                    state = _parse_json_strict(rows[0]["state_json"], "quota.state_json") if rows else None
                if check["kind"] == "rate_limit":
                    timestamps = state.get("timestamps", []) if isinstance(state, Mapping) else []
                    active = [ts for ts in timestamps if _is_finite_number(ts) and (now_val - ts) < check["windowMs"]]
                    if len(active) >= check["maxCalls"]:
                        return {"ok": False, "reasonCode": "RATE_LIMIT_EXCEEDED"}
                    pending[key] = ("rate_limit", {"timestamps": [*active, now_val]})
                else:
                    prev_start = state.get("windowStartMs", now_val) if isinstance(state, Mapping) and _is_finite_number(state.get("windowStartMs")) else now_val
                    prev_spent = state.get("spent", 0) if isinstance(state, Mapping) and _is_finite_number(state.get("spent")) else 0
                    win_ms = check.get("windowMs")
                    expired = isinstance(state, Mapping) and win_ms is not None and _is_finite_number(win_ms) and float(win_ms) > 0 and (now_val - prev_start >= float(win_ms))
                    spent = 0 if (not isinstance(state, Mapping) or expired) else int(prev_spent)
                    window_start_ms = now_val if (not isinstance(state, Mapping) or expired) else int(prev_start)
                    next_spent = spent + int(check["units"])
                    if next_spent > (1 << 53) - 1 or next_spent > check["maxUnits"]:
                        return {"ok": False, "reasonCode": "BUDGET_EXCEEDED"}
                    pending[key] = ("budget_cap", {"spent": next_spent, "windowStartMs": window_start_ms})
            for key, (kind, next_state) in pending.items():
                await maybe_await(
                    tx.query(
                        """insert into gb_quotas (quota_key, kind, state_json, updated_at)
                           values (?, ?, ?, ?)
                           on conflict(quota_key) do update set state_json = excluded.state_json, updated_at = excluded.updated_at""",
                        [key, kind, _json_dumps(next_state), now_iso],
                    )
                )
            return {"ok": True}

        return await _in_sql_transaction(self._db, _work, immediate=True)

    async def scrub_receipts_for_resource(self, resource_id: str) -> int:
        async def _work(tx: SqlClient) -> int:
            await maybe_await(
                tx.query("update gb_prepared_actions set input_json = '{}' where capability_id = ?", [resource_id])
            )
            rows = _extract_rows(
                await maybe_await(
                    tx.query(
                        """update gb_receipts
         set result_summary = null, input_hash = null, approved_by = null, on_behalf_of = null, delegation_chain = null, provenance = null, reversible_by = null, confirmation = null, scrubbed = 1
         where capability_id = ?
            or (resource_refs is not null and json_valid(resource_refs) and json_type(resource_refs) = 'array' and exists (
              select 1 from json_each(resource_refs) where json_type(value) = 'object' and json_extract(value, '$.id') = ?
            ))
         returning id""",
                        [resource_id, resource_id],
                    )
                )
            )
            return len(rows)

        return await _in_sql_transaction(self._db, _work, immediate=True)
