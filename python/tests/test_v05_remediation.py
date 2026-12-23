from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

import pytest

from grantbound import (
    GRANTBOUND_SQLITE_SCHEMA,
    ActorRef,
    Confirmation,
    Decision,
    MCPPrompt,
    MemoryReceiptSink,
    PersistentReceiptSink,
    Projector,
    Receipt,
    Resource,
    ResourceEvent,
    ResourceRef,
    SqliteGrantboundPersistence,
    WebMcpBridgeOptions,
    bind_web_mcp_context,
    create_mcp_server,
    define_capability,
    deny_by_default,
    mount_mcp,
    open_sqlite,
    project_to_web_mcp_tools,
    redact_value,
    run_grantbound_cli,
    subject,
    validate_schema,
    verify_receipt_chain,
)

alice = subject("user:alice", {"role": "owner", "roles": ["owner", "finance"], "department": "ops"})
bob = subject("user:bob", {"role": "viewer", "roles": ["viewer"]})
agent = subject("agent:worker", {"role": "assistant"})


def make_cap(cap_id: str, handler: Any, **extra: Any):
    defaults: dict[str, Any] = {
        "id": cap_id,
        "version": "1.0",
        "sensitivity": "personal",
        "schema": {"type": "object"},
        "operation": "execute",
        "input_schema": {"type": "object"},
        "output_schema": {"type": "object"},
        "side_effects": ["external"],
        "risk": "high",
        "confirmation": "explicit",
        "idempotency": "supported",
        "reversibility": "irreversible",
        "handler": handler,
    }
    defaults.update(extra)
    return define_capability(**defaults)


def make_res(res_id: str, read: Any = None) -> Resource:
    return Resource(
        id=res_id,
        type="data",
        version="1.0",
        sensitivity="personal",
        schema={"type": "object"},
        read=read,
    )


def test_wave1_reprepare_cannot_unconsume_prior_hash_and_fresh_prepare_succeeds():
    async def run():
        gb = deny_by_default(confirmation_key="test-key")
        calls = 0

        async def handler(_inp: Any, _ctx: Any) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"ok": True, "n": calls}

        gb.register(make_cap("wire.send", handler))
        gb.policy.allow(
            id="allow-wire",
            principal={"id": alice.id},
            operation="execute",
            resource={"id": "wire.send"},
            priority=10,
        )

        payload = {"to": "acct-1", "amount": 100}
        prep1 = await gb.prepare(subject=alice, capability="wire.send", input=payload, context={})
        r1 = await gb.execute(
            subject=alice,
            capability="wire.send",
            input=payload,
            confirmation=Confirmation(input_hash=prep1.input_hash, confirmed_by=alice.id),
            context={},
        )
        assert r1.status == "succeeded"
        assert calls == 1

        # Re-preparing with the identical input must produce a new requestId-bound hash
        # and must NOT un-consume prep1.input_hash
        prep2 = await gb.prepare(subject=alice, capability="wire.send", input=payload, context={})
        assert prep2.input_hash != prep1.input_hash

        replay_old = await gb.execute(
            subject=alice,
            capability="wire.send",
            input=payload,
            confirmation=Confirmation(input_hash=prep1.input_hash, confirmed_by=alice.id),
            context={},
        )
        assert replay_old.status == "denied"
        assert replay_old.decision.reason_code == "PREPARED_DECISION_STALE"
        assert calls == 1

        # Fresh prep2 succeeds once and cannot be replayed either
        r2 = await gb.execute(
            subject=alice,
            capability="wire.send",
            input=payload,
            confirmation=Confirmation(input_hash=prep2.input_hash, confirmed_by=alice.id),
            context={},
        )
        assert r2.status == "succeeded"
        assert calls == 2

        replay_new = await gb.execute(
            subject=alice,
            capability="wire.send",
            input=payload,
            confirmation=Confirmation(input_hash=prep2.input_hash, confirmed_by=alice.id),
            context={},
        )
        assert replay_new.status == "denied"
        assert replay_new.decision.reason_code == "PREPARED_DECISION_STALE"
        assert calls == 2

    asyncio.run(run())


def test_wave1_prepared_with_idempotency_key_retry_returns_cached_receipt():
    async def run():
        gb = deny_by_default(confirmation_key="test-key")
        calls = 0

        async def handler(_inp: Any, _ctx: Any) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            return {"paid": calls}

        gb.register(make_cap("pay.send", handler))
        gb.policy.allow(
            id="allow-pay",
            principal={"id": alice.id},
            operation="execute",
            resource={"id": "pay.send"},
            priority=10,
        )

        payload = {"amount": 50}
        prep = await gb.prepare(subject=alice, capability="pay.send", input=payload, context={})
        req_kwargs = {
            "request_id": prep.request.request_id,
            "subject": prep.request.subject,
            "capability": prep.request.capability,
            "input": prep.request.input,
            "context": prep.request.context,
            "idempotency_key": "idem-1",
            "confirmation": Confirmation(input_hash=prep.input_hash, confirmed_by=alice.id),
        }
        first = await gb.execute_with_result(**req_kwargs)
        assert first.receipt.status == "succeeded"
        assert calls == 1

        retry = await gb.execute_with_result(**req_kwargs)
        assert retry.receipt.status == "succeeded"
        assert retry.receipt.id == first.receipt.id
        assert retry.result == {"paid": 1}
        assert calls == 1

    asyncio.run(run())


def test_wave1_prepare_read_confirmation_replay_unprepared_single_use_and_approval_jti():
    async def run():
        gb = deny_by_default(confirmation_key="secret-key")
        reads = 0

        async def read_vault(_req: Any) -> list[dict[str, Any]]:
            nonlocal reads
            reads += 1
            return [{"id": "s1", "val": reads}]

        gb.register(make_res("vault.secrets", read_vault))
        gb.policy.allow(
            id="read-vault",
            principal={"id": alice.id},
            operation="read",
            resource={"id": "vault.secrets"},
            obligations=[{"type": "require_confirmation", "mode": "explicit"}],
            priority=10,
        )

        prep_read = await gb.prepare_read(subject=alice, resource="vault.secrets", context={})
        tok = gb.issue_approval_token(
            input_hash=prep_read.input_hash,
            approver_id=alice.id,
            subject_id=alice.id,
            request_id=prep_read.request.request_id,
            expires_in_ms=60_000,
        )
        # First verify_approval_token succeeds and consumes jti; second replay fails
        v1 = gb.verify_approval_token(
            tok,
            input_hash=prep_read.input_hash,
            subject_id=alice.id,
            request_id=prep_read.request.request_id,
        )
        assert v1.valid is True
        assert v1.approver_id == alice.id
        v2 = gb.verify_approval_token(
            tok,
            input_hash=prep_read.input_hash,
            subject_id=alice.id,
            request_id=prep_read.request.request_id,
        )
        assert v2.valid is False

        ok = await gb.read(
            request_id=prep_read.request.request_id,
            subject=alice,
            resource="vault.secrets",
            context={},
            confirmation=Confirmation(input_hash=prep_read.input_hash, confirmed_by=alice.id),
        )
        assert len(ok.items) == 1
        assert reads == 1

        # Replay of prepared read is blocked
        with pytest.raises(PermissionError, match="PREPARED_DECISION_STALE"):
            await gb.read(
                request_id=prep_read.request.request_id,
                subject=alice,
                resource="vault.secrets",
                context={},
                confirmation=Confirmation(input_hash=prep_read.input_hash, confirmed_by=alice.id),
            )

        # Unprepared confirmation hash is also single-use
        raw_hash = gb.confirmation_hash("vault.secrets", {}, "read", subject_id=alice.id)
        r1 = await gb.read(
            subject=alice,
            resource="vault.secrets",
            context={},
            confirmation=Confirmation(input_hash=raw_hash, confirmed_by=alice.id),
        )
        assert len(r1.items) == 1
        with pytest.raises(PermissionError, match="PREPARED_DECISION_STALE"):
            await gb.read(
                subject=alice,
                resource="vault.secrets",
                context={},
                confirmation=Confirmation(input_hash=raw_hash, confirmed_by=alice.id),
            )

    asyncio.run(run())


def test_wave1_redact_value_handles_dag_shared_references_and_projector_handles_cycles_and_dates():
    shared = {"public": "ok", "secret": "leaked"}
    payload = {"a": shared, "b": shared}
    redacted = redact_value(payload, ["a.secret", "b.secret"])
    assert redacted["a"] == {"public": "ok"}
    assert redacted["b"] == {"public": "ok"}
    assert "secret" not in redacted["b"]

    list_redacted = redact_value([shared, shared], ["secret"])
    assert list_redacted == [{"public": "ok"}, {"public": "ok"}]

    created_at = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    cyclic: dict[str, Any] = {"keep": "yes", "token": "drop", "createdAt": created_at}
    cyclic["self"] = cyclic
    gb = deny_by_default()
    projector = Projector(gb)
    out = projector.redact(
        cyclic,
        Decision(
            request_id="req-1",
            effect="allow",
            reason_code="ALLOWED",
            matched_policies=[],
            obligations=[{"type": "redact", "fields": ["token"]}],
            policy_version="policy-1",
        ),
    )
    assert out["keep"] == "yes"
    assert "token" not in out
    assert isinstance(out["createdAt"], datetime)


def test_wave1_delegate_checks_context_propagates_obligations_emits_receipt_and_honors_live_resolve_subject():
    async def run():
        alice_active = True
        active_alice = subject("user:alice", {"active": True, "role": "owner"})
        gb = deny_by_default(
            resolve_subject=lambda sid: (
                subject(active_alice.id, {"active": alice_active, "role": "owner"})
                if sid == active_alice.id
                else None
            )
        )
        gb.register(make_cap("docs.export", lambda _i, _c: {"ok": True}, confirmation="none"))
        gb.policy.allow(
            id="alice-all",
            principal={"id": active_alice.id},
            operation=["execute", "delegate"],
            resource={"id": "docs.export"},
            conditions=[{"op": "eq", "field": "subject.attributes.active", "value": True}],
            obligations=[{"type": "redact", "fields": ["ssn"]}],
            priority=10,
        )

        grant = await gb.delegate(
            from_subject=active_alice,
            to_subject=agent,
            capability="docs.export",
            operations=["execute"],
            expires_in_ms=60_000,
            obligations=[{"type": "require_confirmation", "mode": "explicit"}],
            context={"channel": "api"},
        )
        # Delegation emits an audit receipt
        delegate_receipts = [
            r for r in gb.receipts.all() if r.operation == "delegate" and r.capability == "docs.export"
        ]
        assert len(delegate_receipts) == 1
        assert delegate_receipts[0].status == "succeeded"

        # Agent inherits grant obligations (require_confirmation)
        denied_no_confirm = await gb.execute(
            subject=agent,
            capability="docs.export",
            input={},
            delegation=grant,
            context={},
        )
        assert denied_no_confirm.status == "denied"
        assert denied_no_confirm.decision.reason_code == "CONFIRMATION_REQUIRED"

        # If alice's live attributes become inactive via resolve_subject, delegation immediately fails!
        alice_active = False
        denied_after_revoke = await gb.execute(
            subject=agent,
            capability="docs.export",
            input={},
            delegation=grant,
            context={},
        )
        assert denied_after_revoke.status == "denied"

    asyncio.run(run())


def test_wave1_sign_receipt_after_hash_chain_verify_chain_eviction_scrubbing_and_persistent_rollback():
    async def run():
        signed_hashes: list[str] = []
        sink = MemoryReceiptSink(max_entries=3, hash_chain=True)

        def sign_fn(r: Receipt) -> str:
            assert isinstance(r.seq, int)
            assert isinstance(r.event_hash, str) and len(r.event_hash) == 64
            signed_hashes.append(r.event_hash)
            return f"sig:{r.event_hash[:8]}"

        gb = deny_by_default(receipts=sink, sign_receipt=sign_fn)
        gb.register(make_cap("ping.run", lambda _i, _c: {"pong": True, "secret": "x"}, confirmation="none"))
        gb.policy.allow(
            id="a",
            principal={"id": alice.id},
            operation="execute",
            resource={"id": "ping.run"},
            priority=10,
        )

        for i in range(5):
            rec = await gb.execute(subject=alice, capability="ping.run", input={"i": i}, context={})
            assert rec.event_hash is not None
            assert rec.signature == f"sig:{rec.event_hash[:8]}"
        assert len(signed_hashes) == 5

        # After ring-buffer eviction (kept 3 of 5), verify_receipt_chain uses internal chain_anchor_hash
        ver = gb.verify_receipt_chain()
        assert ver.valid is True
        assert ver.checked == 3

        # Scrubbing preserves hash chain fields and marks scrubbed=True
        gb.scrub_for_resource("ping.run")
        assert gb.verify_receipt_chain().valid is True
        assert sink.all()[0].scrubbed is True

        # Unchained row spliced into a chained array must fail verification
        first = sink.all()[0]
        injected = Receipt(
            id="injected",
            status=first.status,
            actor=first.actor,
            capability=first.capability,
            operation=first.operation,
            resource_refs=list(first.resource_refs),
            decision=first.decision,
            created_at=first.created_at,
            seq=None,
            prev_hash=None,
            event_hash=None,
        )
        tampered = [*sink.all(), injected]
        assert verify_receipt_chain(tampered, expected_first_prev_hash=first.prev_hash).valid is False

        # PersistentReceiptSink rollback on DB write failure
        fail_next = True
        saved: list[Receipt] = []

        class FlakyPersistence:
            async def policy_version(self) -> str:
                return "policy-1"

            async def resources(self) -> list[Any]:
                return []

            async def policies(self) -> list[Any]:
                return []

            async def append_receipt(self, r: Receipt) -> None:
                nonlocal fail_next
                if fail_next:
                    fail_next = False
                    raise RuntimeError("disk full")
                saved.append(r)

            async def receipts(self, query: Any = None) -> list[Receipt]:
                return list(saved)

            async def scrub_receipts_for_resource(self, resource_id: str) -> int:
                return 0

            async def append_delegation(self, grant: Any) -> None:
                return None

            async def delegations(self) -> list[Any]:
                return []

            async def revoke_grant(self, grant_id: str) -> None:
                return None

            async def save_prepared_action(self, record: dict[str, Any]) -> None:
                return None

            async def prepared_action(self, request_id: str) -> dict[str, Any] | None:
                return None

            async def consume_prepared_action(self, request_id: str) -> bool:
                return True

        psink = PersistentReceiptSink(FlakyPersistence(), hash_chain=True)  # type: ignore[arg-type]
        base_decision = Decision(
            request_id="req1",
            effect="allow",
            reason_code="ALLOWED",
            matched_policies=[],
            obligations=[],
            policy_version="policy-1",
        )
        r_fail = Receipt(
            id="r-fail",
            status="succeeded",
            actor=ActorRef(id=alice.id, type="user"),
            capability="ping.run",
            operation="execute",
            resource_refs=[],
            decision=base_decision,
            created_at="2026-01-01T00:00:00.000Z",
        )
        with pytest.raises(RuntimeError, match="disk full"):
            await psink.append(r_fail)

        r_ok = Receipt(
            id="r-ok",
            status="succeeded",
            actor=ActorRef(id=alice.id, type="user"),
            capability="ping.run",
            operation="execute",
            resource_refs=[],
            decision=base_decision,
            created_at="2026-01-01T00:00:00.000Z",
        )
        await psink.append(r_ok)
        assert len(saved) == 1
        assert saved[0].seq == 1
        assert verify_receipt_chain(saved).valid is True

    asyncio.run(run())


def test_wave1_atomic_action_token_reservation_require_action_token_and_atomic_reverse_rollback():
    async def run():
        gb = deny_by_default(require_action_token=True)
        exec_calls = 0

        async def create_order(_inp: Any, _ctx: Any) -> dict[str, Any]:
            nonlocal exec_calls
            await asyncio.sleep(0.015)
            exec_calls += 1
            return {"orderId": f"o-{exec_calls}"}

        gb.register(make_cap("order.create", create_order, confirmation="none"))
        gb.policy.allow(
            id="a",
            principal={"id": alice.id},
            operation=["discover", "execute"],
            resource={"id": "order.*"},
            priority=10,
        )

        # Missing action_token denied when require_action_token=True
        missing_tok = await gb.execute(subject=alice, capability="order.create", input={}, context={})
        assert missing_tok.status == "denied"
        assert missing_tok.decision.reason_code == "INVALID_ACTION_TOKEN"

        view = await gb.project(subject=alice, context={})
        cap_view = next((c for c in view.capabilities if c.id == "order.create"), None)
        assert cap_view is not None and cap_view.action_token
        tok = cap_view.action_token

        # Concurrent race with same single-use action_token: exactly 1 succeeds, 1 denied
        c1, c2 = await asyncio.gather(
            gb.execute(subject=alice, capability="order.create", input={}, action_token=tok, context={}),
            gb.execute(subject=alice, capability="order.create", input={}, action_token=tok, context={}),
        )
        assert sorted([c1.status, c2.status]) == ["denied", "succeeded"]
        assert exec_calls == 1

        # Atomic concurrent reverse + rollback on failure
        gb2 = deny_by_default()
        rev_calls = 0
        should_fail = True

        async def delete_item(_inp: Any, _ctx: Any) -> dict[str, Any]:
            nonlocal rev_calls
            await asyncio.sleep(0.015)
            rev_calls += 1
            if should_fail:
                raise RuntimeError("upstream timeout")
            return {"ok": True}

        gb2.register(
            make_cap(
                "item.create",
                lambda _i, _c: {"id": "i1"},
                confirmation="none",
                reversibility="reversible",
                reverse_capability="item.delete",
            )
        )
        gb2.register(make_cap("item.delete", delete_item, confirmation="none"))
        gb2.policy.allow(
            id="a2",
            principal={"id": alice.id},
            operation="execute",
            resource={"id": "item.*"},
            priority=10,
        )

        created = await gb2.execute(subject=alice, capability="item.create", input={}, context={})
        failed_rev = await gb2.reverse(created.id, subject=alice, context={})
        assert failed_rev.status == "failed"

        # After failure rollback, concurrent retry allows exactly 1 reversal
        should_fail = False
        rv1, rv2 = await asyncio.gather(
            gb2.reverse(created.id, subject=alice, context={}),
            gb2.reverse(created.id, subject=alice, context={}),
        )
        assert rev_calls == 2  # 1 failed + 1 succeeded
        assert sorted([rv1.status, rv2.status]) == ["denied", "succeeded"]

    asyncio.run(run())


def test_wave1_max_custom_policy_priority_blocks_system_spoofing_batch_selectors_conditions_and_schema():
    async def run():
        gb = deny_by_default(max_custom_policy_priority=49)
        with pytest.raises(ValueError, match="GB_POLICY_PRIORITY_RESERVED"):
            gb.policy.allow(
                id="spoof",
                principal={"id": alice.id},
                operation="execute",
                resource={"id": "*"},
                priority=100,
                system=True,
            )

        gb.policy.register_system_policy(
            id="sys-guard",
            effect="escalate",
            principal={"any": True},
            operation="execute",
            resource={"id": "admin.*"},
            priority=80,
            obligations=[{"type": "require_confirmation", "mode": "explicit"}],
        )

        rev_before = gb.policy.version()
        gb.policy.batch(
            [
                {
                    "type": "allow",
                    "input": {
                        "id": "p1",
                        "principal": {"roles": ["finance", "audit"]},
                        "operation": "execute",
                        "resource": {"id": "admin.*", "ids": ["admin.pay", "admin.refund"]},
                        "conditions": [
                            {"op": "lt", "field": "input.amount", "value": 1000},
                            {"op": "gt", "field": "input.amount", "value": 0},
                        ],
                        "priority": 20,
                    },
                },
                {
                    "type": "allow",
                    "input": {
                        "id": "p2",
                        "principal": {"ids": [alice.id, bob.id]},
                        "operation": "read",
                        "resource": {"id": "docs.public"},
                        "priority": 10,
                    },
                },
            ]
        )
        # Batch bumps policy version exactly once
        num_before = int(rev_before.split("-")[1])
        num_after = int(gb.policy.version().split("-")[1])
        assert num_after == num_before + 1

        gb.register(make_cap("admin.pay", lambda _i, _c: {"ok": True}, confirmation="none"))
        ok_dec = await gb.authorize(
            subject=alice,
            operation="execute",
            resource=ResourceRef(id="admin.pay"),
            proposed_input={"amount": 500},
            context={},
        )
        assert ok_dec.effect == "allow"
        assert any(o.get("type") == "require_confirmation" for o in ok_dec.obligations)

        denied_over = await gb.authorize(
            subject=alice,
            operation="execute",
            resource=ResourceRef(id="admin.pay"),
            proposed_input={"amount": 1500},
            context={},
        )
        assert denied_over.effect == "deny"

        # Expanded validate_schema + ReDoS protection
        schema_errs = validate_schema(
            {"email": "bad", "n": 5, "items": [1, 1], "extra": True},
            {
                "type": "object",
                "properties": {
                    "email": {"type": "string", "format": "email"},
                    "n": {"type": "number", "exclusiveMinimum": 5, "multipleOf": 2},
                    "items": {"type": "array", "uniqueItems": True},
                },
                "additionalProperties": False,
            },
        )
        assert len(schema_errs) >= 4
        redos_err = validate_schema("aaaa", {"type": "string", "pattern": "a{1,50000}"})
        assert any("invalid pattern" in e for e in redos_err)

    asyncio.run(run())


def test_wave1_webmcp_second_call_refreshes_action_token_and_mount_mcp_survives_transient_outage():
    async def run():
        gb = deny_by_default(require_action_token=True)
        count = 0

        async def add_note(_inp: Any, _ctx: Any) -> dict[str, Any]:
            nonlocal count
            count += 1
            return {"n": count}

        gb.register(make_cap("note.add", add_note, confirmation="none"))
        gb.policy.allow(
            id="a",
            principal={"id": alice.id},
            operation=["discover", "execute"],
            resource={"id": "note.add"},
            priority=10,
        )

        view = await gb.project(subject=alice, context={"channel": "webmcp"}, issue_tokens=True)
        opts = WebMcpBridgeOptions(grantbound=gb, subject=alice, context={"channel": "webmcp"})
        tools = project_to_web_mcp_tools(view, opts)
        assert len(tools) == 1
        first = await tools[0].execute({"text": "one"}, None)
        second = await tools[0].execute({"text": "two"}, None)
        assert first.receipt.status == "succeeded"
        assert second.receipt.status == "succeeded"
        assert count == 2

        # bind_web_mcp_context serializes concurrent syncs
        registered: list[str] = []

        class FakeModelContext:
            def register_tool(self, descriptor: Any, *, signal: Any = None) -> None:
                registered.append(descriptor.name)

            def unregister_tool(self, name: str) -> None:
                return None

        binding = await bind_web_mcp_context(
            FakeModelContext(),  # type: ignore[arg-type]
            opts,
        )
        await asyncio.gather(binding.sync(), binding.sync())
        assert len(registered) >= 1
        binding.dispose()

        # mount_mcp().sync() retains previously mounted tools on transient transport error
        fail_list = False

        class FakeClient:
            async def initialize(self) -> dict[str, Any]:
                return {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "serverInfo": {"name": "fake", "version": "1.0"},
                }

            async def list_tools(self) -> list[dict[str, Any]]:
                if fail_list:
                    raise RuntimeError("ECONNRESET")
                return [{"name": "search", "description": "Search", "inputSchema": {"type": "object"}}]

            async def list_resources(self) -> list[dict[str, Any]]:
                return []

            async def read_resource(self, uri: str) -> list[dict[str, Any]]:
                return []

            async def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
                return {"content": [{"type": "text", "text": "{}"}]}

        mounted = mount_mcp(gb, FakeClient(), namespace="remote")  # type: ignore[arg-type]
        await mounted.sync()
        assert any(c.id == "remote.search" for c in gb.list_capabilities())
        fail_list = True
        await mounted.sync()
        assert any(c.id == "remote.search" for c in gb.list_capabilities()), (
            "tool must remain registered after transient transport error"
        )

    asyncio.run(run())


def test_wave1_hydrate_reconciles_deletions_unregister_persists_mcp_resources_prepare_and_cli_context():
    async def run():
        handle = open_sqlite(":memory:")
        try:
            handle.exec(GRANTBOUND_SQLITE_SCHEMA)
            persistence = SqliteGrantboundPersistence(handle.client)
            gb = deny_by_default(persistence=persistence, confirmation_key="k")
            gb.register(make_res("docs.a", lambda _req: [{"id": "1"}]))
            gb.policy.allow(
                id="p-read",
                principal={"id": alice.id},
                operation=["discover", "read"],
                resource={"id": "docs.a"},
                priority=10,
            )
            await gb.flush_persistence(throw_on_error=True)
            await gb.hydrate()

            # Remove policy directly in persistence and re-hydrate -> stale policy removed from memory
            await persistence.delete_policy("p-read")
            await gb.hydrate()
            assert not any(p.id == "p-read" for p in gb.policy.list())

            # unregister removes from persistence
            gb.unregister("docs.a")
            await gb.flush_persistence(throw_on_error=True)
            assert not any(r.id == "docs.a" for r in await persistence.resources())
        finally:
            handle.close()

        # MCP server resources/prepare + on_resource_event + prompts/get receipt
        gb2 = deny_by_default(confirmation_key="mcp-k")
        gb2.register(make_res("feed.items", lambda _req: [{"id": "f1", "secret": "no"}]))
        gb2.policy.allow(
            id="feed-allow",
            principal={"id": alice.id},
            operation=["discover", "read"],
            resource={"id": "feed.items"},
            obligations=[{"type": "require_confirmation", "mode": "explicit"}],
            priority=10,
        )
        events: list[Any] = []
        server = create_mcp_server(
            name="test-mcp",
            grantbound=gb2,
            authenticate=lambda _req: alice,
            on_resource_event=lambda ev: events.append(ev),
            prompts=[
                MCPPrompt(
                    name="brief",
                    description="Brief",
                    get=lambda _args, _subj: {
                        "messages": [{"role": "user", "content": {"type": "text", "text": "hi"}}]
                    },
                )
            ],
        )
        prep_res = await server.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "resources/prepare", "params": {"uri": "grantbound://feed.items"}}
        )
        assert "error" not in prep_res
        prep_payload = prep_res["result"]
        assert prep_payload["inputHash"]
        read_res = await server.handle(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {
                    "uri": "grantbound://feed.items",
                    "requestId": prep_payload["requestId"],
                    "confirmation": {"inputHash": prep_payload["inputHash"], "confirmedBy": alice.id},
                },
            }
        )
        assert "error" not in read_res

        unconfirmed_sub = await server.handle(
            {"jsonrpc": "2.0", "id": 3, "method": "resources/subscribe", "params": {"uri": "grantbound://feed.items"}}
        )
        assert "CONFIRMATION_REQUIRED" in unconfirmed_sub.get("error", {}).get("message", "")
        sub_hash = gb2.confirmation_hash("feed.items", {"events": ["updated"]}, "read", subject_id=alice.id)
        confirmed_sub = await server.handle(
            {
                "jsonrpc": "2.0",
                "id": 30,
                "method": "resources/subscribe",
                "params": {
                    "uri": "grantbound://feed.items",
                    "confirmation": {"inputHash": sub_hash, "confirmedBy": alice.id},
                },
            }
        )
        assert "error" not in confirmed_sub
        gb2.publish(ResourceEvent(resource=ResourceRef(id="feed.items"), type="updated", data={"id": "f2"}))
        assert len(events) == 1

        gb2.policy.allow(
            id="prompt-allow",
            principal={"id": alice.id},
            operation=["discover", "read"],
            resource={"id": "prompt:brief"},
            priority=10,
        )
        prompt_res = await server.handle(
            {"jsonrpc": "2.0", "id": 4, "method": "prompts/get", "params": {"name": "brief"}}
        )
        assert "error" not in prompt_res
        assert any(r.capability == "prompt:brief" for r in gb2.receipts.all())

        # CLI preserves --context into resources/read
        gb_cli = deny_by_default()
        gb_cli.register(make_res("ctx.doc", lambda _req: [{"ok": True}]))
        gb_cli.policy.allow(
            id="ctx-only",
            principal={"id": alice.id},
            operation=["discover", "read"],
            resource={"id": "ctx.doc"},
            conditions=[{"op": "eq", "field": "context.env", "value": "prod"}],
            priority=10,
        )
        cli_ok = await run_grantbound_cli(
            grantbound=gb_cli,
            argv=["--subject", alice.id, "--context", '{"env":"prod"}', "resources", "read", "grantbound://ctx.doc"],
            write=lambda _s: None,
        )
        assert cli_ok.exit_code == 0

        cli_denied = await run_grantbound_cli(
            grantbound=gb_cli,
            argv=["--subject", alice.id, "--context", '{"env":"dev"}', "resources", "read", "grantbound://ctx.doc"],
            write=lambda _s: None,
        )
        assert cli_denied.exit_code != 0

    asyncio.run(run())
