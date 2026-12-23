"""Port of test/persistence.test.ts — SQLite & PostgreSQL persistence, migrations, scrubbing, and transactions."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import pytest

from grantbound import (
    GRANTBOUND_SQLITE_SCHEMA,
    GRANTBOUND_SQLITE_V0_2_RECEIPTS_SCHEMA,
    ActorRef,
    Decision,
    DelegationGrant,
    PostgresPersistence,
    Receipt,
    ResourceRef,
    SqliteGrantboundPersistence,
    Subject,
    migrate_sqlite_grantbound_schema,
    open_sqlite,
    to_iso_ms,
)


def setup_sqlite():
    handle = open_sqlite(":memory:")
    handle.exec(GRANTBOUND_SQLITE_SCHEMA)
    return handle, SqliteGrantboundPersistence(handle.client)


def test_sqlite_policy_version_defaults_to_policy_0():
    async def run():
        handle, p = setup_sqlite()
        try:
            assert await p.policy_version() == "policy-0"
        finally:
            handle.close()

    asyncio.run(run())


def test_sqlite_resources_and_policies_round_trip():
    async def run():
        handle, p = setup_sqlite()
        try:
            await handle.client.query(
                "insert into gb_resources (id, resource_type, version, sensitivity, schema_json, owner_subject_id, metadata, active) values (?,?,?,?,?,?,?,1)",
                ["notes.summarize", "capability", "1.0", "personal", json.dumps({"type": "object"}), "user:john", json.dumps({"k": 1})],
            )
            await handle.client.query(
                "insert into gb_policies (id, policy_key, effect, principal, operation, resource_id, scope, conditions, obligations, priority, active) values (?,?,?,?,?,?,?,?,?,?,1)",
                ["p1", "john-exec", "allow", json.dumps({"id": "user:john"}), json.dumps("execute"), "notes.summarize", None, json.dumps([]), json.dumps([]), 10],
            )

            resources = await p.resources()
            assert len(resources) == 1
            assert resources[0].id == "notes.summarize"
            assert resources[0].owner == "user:john"
            assert resources[0].metadata == {"k": 1}

            policies = await p.policies()
            assert len(policies) == 1
            assert policies[0].effect == "allow"
            assert policies[0].priority == 10
            assert policies[0].principal == {"id": "user:john"}
            assert policies[0].operation == "execute"
        finally:
            handle.close()

    asyncio.run(run())


def test_sqlite_append_receipt_and_filtered_receipts():
    async def run():
        handle, p = setup_sqlite()
        try:
            dec = Decision(request_id="r1", effect="allow", reason_code="ALLOWED", matched_policies=[], obligations=[], policy_version="policy-0")
            at = to_iso_ms(datetime.now(timezone.utc))
            await p.append_receipt(
                Receipt(
                    id="rc1",
                    status="succeeded",
                    actor=ActorRef(id="agent:coder", type="agent"),
                    capability="workspace.read",
                    operation="read",
                    input_hash="h",
                    decision=dec,
                    result_summary={"id": "w1"},
                    created_at=at,
                )
            )
            await p.append_receipt(
                Receipt(
                    id="rc2",
                    status="denied",
                    actor=ActorRef(id="agent:coder", type="agent"),
                    capability="workspace.bash",
                    operation="execute",
                    decision=Decision(request_id="r2", effect="allow", reason_code="ALLOWED", matched_policies=[], obligations=[], policy_version="policy-0"),
                    created_at=at,
                )
            )

            assert len(await p.receipts()) == 2
            denied = await p.receipts({"status": "denied"})
            assert len(denied) == 1
            assert denied[0].capability == "workspace.bash"
            reads = await p.receipts({"capability": "workspace.read"})
            assert len(reads) == 1
            assert reads[0].result_summary == {"id": "w1"}
            assert reads[0].operation == "read"
            assert denied[0].operation == "execute"
            assert denied[0].input_hash is None
        finally:
            handle.close()

    asyncio.run(run())


def test_sqlite_delegation_grant_list_and_revoke():
    async def run():
        handle, p = setup_sqlite()
        try:
            grant = DelegationGrant(
                id="g1",
                from_subject=Subject(id="agent:coder", type="agent", authenticated=True, attributes={}),
                to_subject=Subject(id="agent:sub:reviewer", type="agent", authenticated=True, attributes={}),
                capability="workspace.read",
                operations=["execute"],
                scope={"path": "src"},
                purpose="review",
                expires_at=to_iso_ms(datetime.now(timezone.utc) + timedelta(seconds=60)),
            )
            await p.append_delegation(grant)
            grants = await p.delegations("agent:sub:reviewer")
            assert len(grants) == 1
            assert grants[0].capability == "workspace.read"
            assert grants[0].operations == ["execute"]
            assert grants[0].scope == {"path": "src"}

            await p.revoke_grant("g1")
            grants = await p.delegations("agent:sub:reviewer")
            assert len(grants) == 0
        finally:
            handle.close()

    asyncio.run(run())


def test_sqlite_prepared_action_upsert_and_lookup():
    async def run():
        handle, p = setup_sqlite()
        try:
            await p.save_prepared_action(
                {
                    "requestId": "req1",
                    "subjectId": "agent:coder",
                    "capabilityId": "mail.send",
                    "inputHash": "h1",
                    "input": {"to": "x"},
                    "decision": {"effect": "allow"},
                    "policyVersion": "policy-0",
                }
            )
            action = await p.prepared_action("req1")
            assert action is not None
            assert action["inputHash"] == "h1"
            # H-6: Raw unredacted input is NOT persisted by default (redacted to {})
            assert action["input"] == {}

            # H-6: Overwriting an existing request_id with a different hash is rejected
            with pytest.raises(ValueError, match="GB_PREPARED_ACTION_CONFLICT"):
                await p.save_prepared_action(
                    {
                        "requestId": "req1",
                        "subjectId": "agent:coder",
                        "capabilityId": "mail.send",
                        "inputHash": "h2",
                        "input": {"to": "y"},
                        "decision": {"effect": "allow"},
                        "policyVersion": "policy-0",
                    }
                )
            action = await p.prepared_action("req1")
            assert action is not None
            assert action["inputHash"] == "h1"
            assert await p.prepared_action("missing") is None
        finally:
            handle.close()

    asyncio.run(run())


def test_sqlite_migrate_upgrades_v0_2_receipts_in_place():
    async def run():
        handle = open_sqlite(":memory:")
        try:
            handle.exec(GRANTBOUND_SQLITE_V0_2_RECEIPTS_SCHEMA)
            decision = json.dumps(
                {"requestId": "r1", "effect": "allow", "reasonCode": "ALLOWED", "matchedPolicies": [], "obligations": [], "policyVersion": "policy-0"}
            )
            at = "2030-01-01T00:00:00.000Z"
            await handle.client.query(
                "insert into gb_receipts (id, request_id, status, actor_id, actor_type, capability_id, input_hash, decision, result_summary, created_at) values (?,?,?,?,?,?,?,?,?,?)",
                ["old-exec", "req-1", "succeeded", "user:john", "user", "mail.execute", "hash-1", decision, json.dumps({"sent": True}), at],
            )
            await handle.client.query(
                "insert into gb_receipts (id, request_id, status, actor_id, actor_type, capability_id, input_hash, decision, result_summary, created_at) values (?,?,?,?,?,?,?,?,?,?)",
                ["old-read", "req-2", "succeeded", "user:john", "user", "notes.john", "hash-2", decision, json.dumps({"title": "kept"}), at],
            )
            await migrate_sqlite_grantbound_schema(handle)
            await migrate_sqlite_grantbound_schema(handle)
            p = SqliteGrantboundPersistence(handle.client)
            rows = await p.receipts()
            assert len(rows) == 2
            ex = next(r for r in rows if r.id == "old-exec")
            rd = next(r for r in rows if r.id == "old-read")
            assert ex.operation == "execute"
            assert ex.input_hash == "hash-1"
            assert ex.result_summary == {"sent": True}
            assert rd.operation == "read"
            assert rd.result_summary["title"] == "kept"

            info = await handle.client.query("pragma table_info(gb_receipts)")
            ih_col = next(c for c in info.rows if c["name"] == "input_hash")
            assert ih_col["notnull"] == 0

            await p.append_receipt(
                Receipt(
                    id="new-denied",
                    status="denied",
                    actor=ActorRef(id="anonymous", type="anonymous"),
                    capability="mail.execute",
                    operation="execute",
                    decision=Decision(
                        request_id="req-3",
                        effect="deny",
                        reason_code="NO_ACCOUNT",
                        matched_policies=[],
                        obligations=[],
                        policy_version="policy-0",
                    ),
                    created_at=at,
                )
            )
            assert len(await p.receipts()) == 3
        finally:
            handle.close()

    asyncio.run(run())


def test_sqlite_scrub_receipts_for_resource_drops_summaries():
    async def run():
        handle, p = setup_sqlite()
        try:
            dec = Decision(request_id="r1", effect="allow", reason_code="ALLOWED", matched_policies=[], obligations=[], policy_version="policy-0")
            at = to_iso_ms(datetime.now(timezone.utc))
            await p.append_receipt(
                Receipt(
                    id="rc1",
                    status="succeeded",
                    actor=ActorRef(id="user:john", type="user"),
                    capability="notes.john",
                    operation="read",
                    resource_refs=[ResourceRef(id="notes.john")],
                    input_hash="h",
                    decision=dec,
                    result_summary={"title": "secret"},
                    created_at=at,
                )
            )
            await p.append_receipt(
                Receipt(
                    id="rc2",
                    status="succeeded",
                    actor=ActorRef(id="user:john", type="user"),
                    capability="mail.send",
                    operation="execute",
                    input_hash="h2",
                    decision=Decision(request_id="r2", effect="allow", reason_code="ALLOWED", matched_policies=[], obligations=[], policy_version="policy-0"),
                    result_summary={"sent": True},
                    created_at=at,
                )
            )
            assert await p.scrub_receipts_for_resource("notes.john") == 1
            notes = await p.receipts({"capability": "notes.john"})
            assert notes[0].result_summary is None
            assert notes[0].input_hash is None
            mail = await p.receipts({"capability": "mail.send"})
            assert mail[0].result_summary == {"sent": True}
        finally:
            handle.close()

    asyncio.run(run())


def denied_read_receipt(actor_id: str, actor_type: str = "user") -> Receipt:
    return Receipt(
        id="denied-1",
        status="denied",
        actor=ActorRef(id=actor_id, type=actor_type),  # type: ignore[arg-type]
        capability="notes.john",
        operation="read",
        decision=Decision(
            request_id="req-denied",
            effect="deny",
            reason_code="NO_MATCHING_ALLOW",
            matched_policies=[],
            obligations=[],
            policy_version="policy-0",
        ),
        created_at=to_iso_ms(datetime.now(timezone.utc)),
    )


def test_sqlite_append_receipt_upserts_missing_authenticated_actor():
    async def run():
        handle, p = setup_sqlite()
        try:
            before = await handle.client.query("select id from gb_subjects where id = ?", ["user:signed-in"])
            assert len(before.rows) == 0
            await p.append_receipt(denied_read_receipt("user:signed-in"))
            rows = await p.receipts({"actorId": "user:signed-in", "status": "denied"})
            assert len(rows) == 1
            assert rows[0].id == "denied-1"
            assert rows[0].capability == "notes.john"
            sub = await handle.client.query("select id, subject_type from gb_subjects where id = ?", ["user:signed-in"])
            assert sub.rows[0]["id"] == "user:signed-in"
            assert sub.rows[0]["subject_type"] == "user"
        finally:
            handle.close()

    asyncio.run(run())


def test_postgres_append_receipt_upserts_actor_in_one_transaction_and_scrub_is_single_update():
    async def run():
        subjects = set()
        inserted = []
        in_txn = False

        class MockPg:
            async def query(self, sql, values=()):
                nonlocal in_txn
                cmd = sql.strip().lower()
                if cmd == "begin":
                    in_txn = True
                    return {"rows": []}
                if cmd in ("commit", "rollback"):
                    in_txn = False
                    return {"rows": []}
                if "insert into gb_subjects" in cmd:
                    assert in_txn is True
                    assert "on conflict (id) do nothing" in cmd
                    assert values[0] == "user:signed-in"
                    assert values[1] == "user"
                    subjects.add(str(values[0]))
                    return {"rows": []}
                if "insert into gb_receipts" in cmd:
                    assert in_txn is True
                    actor_id = str(values[3])
                    if actor_id not in subjects:
                        raise RuntimeError("fk cup_receipts_actor_id_fkey")
                    inserted.append(str(values[0]))
                    return {"rows": []}
                return {"rows": []}

        store = PostgresPersistence(MockPg())
        await store.append_receipt(denied_read_receipt("user:signed-in"))
        assert "user:signed-in" in subjects
        assert inserted == ["denied-1"]

        calls = []

        class MockPgScrub:
            async def query(self, sql, values=()):
                calls.append((sql, values))
                if "update gb_receipts" in sql.lower() and "returning id" in sql.lower():
                    return {"rows": [{"id": "r1"}]}
                return {"rows": []}

        store2 = PostgresPersistence(MockPgScrub())
        assert await store2.scrub_receipts_for_resource("notes.john") == 1
        assert len(calls) == 1
        assert "set result_summary = null" in calls[0][0].lower()
        assert "confirmation = null" in calls[0][0].lower()

    asyncio.run(run())
