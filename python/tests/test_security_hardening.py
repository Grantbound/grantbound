"""Port of test/security-hardening.test.ts — all security hardening invariants (C1-C5, H1-H8, Medium)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import math
import re
import time
import pytest

from grantbound import (
    GRANTBOUND_SQLITE_SCHEMA,
    UNDEFINED,
    ActorRef,
    AuthorizationRequest,
    BigIntValue,
    Confirmation,
    Decision,
    DelegationGrant,
    MCPPrompt,
    MemoryActionTokenService,
    Policy,
    Receipt,
    Resource,
    ResourceEvent,
    ResourceRef,
    SqliteGrantboundPersistence,
    budget_cap,
    canonical_input_hash,
    conditions,
    create_components,
    create_mcp_server,
    define_capability,
    deny_by_default,
    is_pattern_subset_of,
    matches_resource_pattern,
    mount_mcp_async,
    open_sqlite,
    rate_limit,
    redact,
    require_human_review,
    run_grantbound_cli,
    subject,
    to_iso_ms,
)


def test_agents_cannot_self_confirm_human_review_or_explicit_without_human_approver():
    async def run():
        gb = deny_by_default(confirmation_key="test-key")
        agent = subject("agent:coder", {"role": "coder"}, True)
        human = subject("user:alice", {"role": "owner"}, True)
        calls = 0

        async def deploy(_i, _c):
            nonlocal calls
            calls += 1
            return {"deployed": True}

        gb.register(
            define_capability(
                id="danger.deploy",
                operation="execute",
                version="1.0",
                sensitivity="restricted",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["deploy"],
                risk="critical",
                confirmation="human_review",
                idempotency="none",
                reversibility="irreversible",
                handler=deploy,
            )
        )
        gb.policy.allow(
            id="allow-deploy",
            principal={"id": agent.id},
            operation=["discover", "inspect", "execute"],
            resource={"id": "danger.deploy"},
            obligations=[require_human_review()],
            priority=10,
        )

        prep = await gb.prepare(subject=agent, capability="danger.deploy", input={}, context={})

        self_attempt = await gb.execute_with_result(
            request_id=prep.request.request_id,
            subject=agent,
            capability="danger.deploy",
            input={},
            confirmation=Confirmation(input_hash=prep.input_hash, confirmed_by=agent.id),
            context={},
        )
        assert self_attempt.receipt.status == "denied"
        assert self_attempt.receipt.decision.reason_code == "CONFIRMATION_REQUIRED"
        assert calls == 0

        other_agent = subject("agent:reviewer", {}, True)
        peer_attempt = await gb.execute_with_result(
            request_id=prep.request.request_id,
            subject=agent,
            capability="danger.deploy",
            input={},
            confirmation=Confirmation(input_hash=prep.input_hash, confirmed_by=other_agent.id, approver_subject=other_agent),
            context={},
        )
        assert peer_attempt.receipt.status == "denied"
        assert calls == 0

        human_approved = await gb.execute_with_result(
            request_id=prep.request.request_id,
            subject=agent,
            capability="danger.deploy",
            input={},
            on_behalf_of=ActorRef(id=human.id, type="user"),
            confirmation=Confirmation(input_hash=prep.input_hash, confirmed_by=human.id, approver_subject=human),
            context={},
        )
        assert human_approved.receipt.status == "succeeded"
        assert human_approved.receipt.approved_by == human.id
        assert calls == 1

    asyncio.run(run())


def test_parent_grant_revocation_cascades_to_all_child_grants():
    async def run():
        gb = deny_by_default(strict_delegation=True)
        owner = subject("user:alice", {}, True)
        sub1 = subject("agent:lead", {}, True)
        sub2 = subject("agent:worker", {}, True)

        gb.register(
            define_capability(
                id="repo.read",
                operation="execute",
                version="1.0",
                sensitivity="public",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="reversible",
                handler=lambda _i, _c: {"ok": True},
            )
        )
        gb.policy.allow(id="owner-all", principal={"id": owner.id}, operation=["execute", "delegate"], resource={"id": "repo.read"}, priority=10)

        g1 = await gb.delegate(from_subject=owner, to_subject=sub1, capability="repo.read", operations=["execute"], expires_in_ms=60_000, max_depth=2)
        g2 = await gb.delegate(from_subject=sub1, to_subject=sub2, capability="repo.read", operations=["execute"], expires_in_ms=30_000, parent_grant_id=g1.id, max_depth=0)
        assert len(gb.list_delegations(sub2.id)) == 1

        gb.revoke_grant(g1.id)
        assert len(gb.list_delegations(sub2.id)) == 0

        denied = await gb.execute(subject=sub2, capability="repo.read", input={}, delegation=g2, context={})
        assert denied.status == "denied"
        assert denied.decision.reason_code == "INVALID_DELEGATION"

    asyncio.run(run())


def test_sub_delegation_enforces_wildcard_subset_scope_superset_and_purpose():
    async def run():
        assert is_pattern_subset_of("workspace.*", "workspace.read") is True
        assert is_pattern_subset_of("workspace.*", "workspace.**") is False
        assert is_pattern_subset_of("workspace.read", "workspace.*") is False
        assert is_pattern_subset_of("artifact:file:**", "artifact:file:src/*") is True

        gb = deny_by_default(strict_delegation=True)
        owner = subject("user:alice", {}, True)
        sub1 = subject("agent:lead", {}, True)
        sub2 = subject("agent:worker", {}, True)

        gb.policy.allow(id="owner-star", principal={"id": owner.id}, operation=["execute", "delegate"], resource={"id": "workspace.*"}, priority=10)
        g1 = await gb.delegate(
            from_subject=owner,
            to_subject=sub1,
            capability="workspace.*",
            operations=["execute"],
            scope={"env": "staging"},
            purpose="audit",
            expires_in_ms=60_000,
            max_depth=2,
        )

        with pytest.raises(PermissionError, match="ATTENUATION_VIOLATION"):
            await gb.delegate(
                from_subject=sub1,
                to_subject=sub2,
                capability="workspace.**",
                operations=["execute"],
                scope={"env": "staging"},
                purpose="audit",
                expires_in_ms=30_000,
                parent_grant_id=g1.id,
                max_depth=0,
            )

        with pytest.raises(PermissionError, match="ATTENUATION_VIOLATION"):
            await gb.delegate(
                from_subject=sub1,
                to_subject=sub2,
                capability="workspace.*",
                operations=["execute"],
                purpose="audit",
                expires_in_ms=30_000,
                parent_grant_id=g1.id,
                max_depth=0,
            )

        with pytest.raises(PermissionError, match="ATTENUATION_VIOLATION"):
            await gb.delegate(
                from_subject=sub1,
                to_subject=sub2,
                capability="workspace.*",
                operations=["execute"],
                scope={"env": "staging"},
                expires_in_ms=30_000,
                parent_grant_id=g1.id,
                max_depth=0,
            )

        g2 = await gb.delegate(
            from_subject=sub1,
            to_subject=sub2,
            capability="workspace.*",
            operations=["execute"],
            scope={"env": "staging", "region": "us"},
            purpose="audit",
            expires_in_ms=30_000,
            parent_grant_id=g1.id,
            max_depth=0,
        )
        assert g2.parent_grant_id == g1.id

    asyncio.run(run())


def test_omitting_purpose_cannot_bypass_purpose_restricted_delegations_on_read():
    async def run():
        gb = deny_by_default()
        owner = subject("user:alice", {}, True)
        sub = subject("agent:reader", {}, True)

        gb.register(Resource(id="secret:doc", type="data", version="1.0", sensitivity="confidential", schema={"type": "object"}, read=lambda _r: [{"secret": "top-secret"}]))
        gb.policy.allow(id="o", principal={"id": owner.id}, operation=["read", "delegate"], resource={"id": "secret:doc"}, priority=10)
        await gb.delegate(from_subject=owner, to_subject=sub, capability="secret:doc", operations=["read"], purpose="compliance_only", expires_in_ms=60_000)

        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED"):
            await gb.read(subject=sub, resource="secret:doc", context={})
        ok = await gb.read(subject=sub, resource="secret:doc", purpose="compliance_only", context={})
        assert len(ok.items) == 1

    asyncio.run(run())


def test_negative_budget_units_rejected_and_confirmation_required_does_not_burn_rate_limit():
    async def run():
        gb = deny_by_default()
        user = subject("user:alice", {}, True)
        gb.register(
            define_capability(
                id="api.call",
                operation="execute",
                version="1.0",
                sensitivity="public",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="explicit",
                idempotency="none",
                reversibility="reversible",
                handler=lambda _i, _c: {"ok": True},
            )
        )
        gb.policy.allow(
            id="capped",
            principal={"id": user.id},
            operation="execute",
            resource={"id": "api.call"},
            obligations=[rate_limit(1, 60_000), budget_cap(5)],
            priority=10,
        )

        r_unconfirmed = await gb.execute(subject=user, capability="api.call", input={}, context={})
        assert r_unconfirmed.decision.reason_code == "CONFIRMATION_REQUIRED"

        h = gb.confirmation_hash("api.call", {}, subject_id=user.id)
        r_neg = await gb.execute(
            subject=user,
            capability="api.call",
            input={},
            confirmation=Confirmation(input_hash=h, confirmed_by=user.id),
            context={"budgetUnits": -10},
        )
        assert r_neg.decision.reason_code == "INVALID_BUDGET_UNITS"

        r_ok = await gb.execute(
            subject=user,
            capability="api.call",
            input={},
            confirmation=Confirmation(input_hash=h, confirmed_by=user.id),
            context={"budgetUnits": 3},
        )
        assert r_ok.status == "succeeded"

    asyncio.run(run())


def test_idempotency_respects_policy_revocation_invalid_regex_fails_closed_subject_infers_types():
    async def run():
        assert subject("service:mcp").type == "service"
        assert subject("group:admins").type == "group"
        assert subject("agent:coder").type == "agent"
        assert subject("user:alice").type == "user"

        gb = deny_by_default()
        agent = subject("agent:coder", {}, True)
        gb.register(
            define_capability(
                id="pay.send",
                operation="execute",
                version="1.0",
                sensitivity="restricted",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["payment"],
                risk="high",
                confirmation="none",
                idempotency="supported",
                reversibility="irreversible",
                handler=lambda _i, _c: {"tx": "tx-1"},
            )
        )
        gb.policy.allow(id="a", principal={"id": agent.id}, operation="execute", resource={"id": "pay.send"}, priority=10)
        r1 = await gb.execute(subject=agent, capability="pay.send", input={}, idempotency_key="k1", context={})
        assert r1.status == "succeeded"

        gb.policy.deny(id="d", principal={"id": agent.id}, operation="execute", resource={"id": "pay.send"}, priority=100)
        r2 = await gb.execute(subject=agent, capability="pay.send", input={}, idempotency_key="k1", context={})
        assert r2.status == "denied"
        assert r2.decision.reason_code == "EXPLICIT_DENY"

        gb.policy.allow(
            id="bad-regex",
            principal={"id": agent.id},
            operation="execute",
            resource={"id": "other.cap"},
            conditions=[{"field": "input.x", "op": "regex", "value": "[unclosed"}],
            priority=10,
        )
        dec = await gb.authorize(subject=agent, operation="execute", resource={"id": "other.cap"}, proposed_input={"x": "hi"}, context={})
        assert dec.effect == "deny"

    asyncio.run(run())


def test_sqlite_round_trips_v04_receipt_and_delegation_fields():
    async def run():
        handle = open_sqlite(":memory:")
        try:
            handle.exec(GRANTBOUND_SQLITE_SCHEMA)
            p = SqliteGrantboundPersistence(handle.client)
            now = to_iso_ms(datetime.now(timezone.utc))

            await p.append_receipt(
                Receipt(
                    id="rc-v04",
                    status="succeeded",
                    actor=ActorRef(id="agent:sub:worker", type="agent"),
                    on_behalf_of=ActorRef(id="user:alice", type="user"),
                    delegation_chain=["g1", "g2"],
                    approved_by="user:alice",
                    provenance=["untrusted_external"],
                    capability="workspace.write",
                    operation="execute",
                    resource_refs=[ResourceRef(id="workspace.write")],
                    input_hash="abc",
                    decision=Decision(
                        request_id="req-1",
                        effect="allow",
                        reason_code="DELEGATED_ALLOW",
                        matched_policies=["delegation:g2"],
                        obligations=[],
                        policy_version="policy-1",
                    ),
                    reversible_by="workspace.revert",
                    created_at=now,
                )
            )
            loaded = (await p.receipts())[0]
            assert loaded.reversible_by == "workspace.revert"
            assert loaded.on_behalf_of == ActorRef(id="user:alice", type="user")
            assert loaded.delegation_chain == ["g1", "g2"]
            assert loaded.approved_by == "user:alice"
            assert loaded.provenance == ["untrusted_external"]

            await p.append_delegation(
                DelegationGrant(
                    id="g2",
                    from_subject=subject("agent:coder"),
                    to_subject=subject("agent:sub:worker"),
                    capability="workspace.read",
                    operations=["execute"],
                    expires_at=to_iso_ms(datetime.now(timezone.utc) + timedelta(seconds=60)),
                    parent_grant_id="g1",
                    max_depth=1,
                )
            )
            grant = (await p.delegations("agent:sub:worker"))[0]
            assert grant.parent_grant_id == "g1"
            assert grant.max_depth == 1
            assert grant.from_subject.type == "agent"
        finally:
            handle.close()

    asyncio.run(run())


def test_gb_h1_canonicalize_preserves_special_types_avoids_collisions_and_rejects_circular():
    d1 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    d2 = datetime(2026, 6, 1, tzinfo=timezone.utc)
    assert canonical_input_hash(d1) != canonical_input_hash(d2)
    assert canonical_input_hash(d1) != canonical_input_hash({})
    assert canonical_input_hash(re.compile("abc", re.IGNORECASE)) != canonical_input_hash(re.compile("abc", re.MULTILINE))
    assert canonical_input_hash(bytes([1, 2])) != canonical_input_hash(bytes([1, 3]))
    assert canonical_input_hash({1, 2}) != canonical_input_hash({1, 3})
    assert canonical_input_hash(UNDEFINED) != canonical_input_hash("__undefined__")
    assert canonical_input_hash(BigIntValue(1)) != canonical_input_hash("1n")
    assert canonical_input_hash(UNDEFINED) != canonical_input_hash({"__gb_tag__": "Undefined"})

    circular: dict[str, object] = {}
    circular["self"] = circular
    with pytest.raises(ValueError, match="GB_CIRCULAR_INPUT"):
        canonical_input_hash(circular)


def test_gb_c1_c2_h3_mcp_server_defaults_to_anonymous_strips_wire_approver_and_context_and_sanitizes_errors():
    async def run():
        gb = deny_by_default(clock=lambda: datetime(2030, 1, 1, tzinfo=timezone.utc))
        agent = subject("agent:bot", {"role": "bot"}, True)
        admin = subject("user:admin", {"role": "owner"}, True)
        calls = 0

        async def deploy(_i, _c):
            nonlocal calls
            calls += 1
            return {"ok": True}

        gb.register(
            define_capability(
                id="prod.deploy",
                operation="execute",
                version="1.0",
                sensitivity="restricted",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["deploy"],
                risk="critical",
                confirmation="human_review",
                idempotency="none",
                reversibility="irreversible",
                handler=deploy,
            )
        )
        gb.register(
            define_capability(
                id="internal.crash",
                operation="execute",
                version="1.0",
                sensitivity="public",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="reversible",
                handler=lambda _i, _c: (_ for _ in ()).throw(RuntimeError("postgres://secret@db/prod failed")),
            )
        )
        gb.register(Resource(id="prompt:secret-prompt", type="data", version="1.0", sensitivity="restricted", schema={"type": "object"}))

        gb.policy.allow(
            id="allow-bot-deploy",
            principal={"id": agent.id},
            operation="execute",
            resource={"id": "prod.deploy"},
            conditions=[conditions.mfa_recent(60_000)],
            priority=10,
        )
        gb.policy.allow(
            id="expired-policy",
            principal={"id": agent.id},
            operation="execute",
            resource={"id": "internal.crash"},
            expires_at="2029-12-31T00:00:00Z",
            priority=10,
        )

        anon_server = create_mcp_server(
            name="anon-mcp",
            grantbound=gb,
            prompts=[MCPPrompt(name="secret-prompt", get=lambda _a, _s: {"secret": True})],
        )
        anon_tools = await anon_server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert len(anon_tools["result"]["tools"]) == 0
        anon_prompts = await anon_server.handle({"jsonrpc": "2.0", "id": 2, "method": "prompts/list"})
        assert len(anon_prompts["result"]["prompts"]) == 0
        anon_prompt_get = await anon_server.handle({"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": {"name": "secret-prompt"}})
        assert "GB_NOT_AUTHORIZED" in anon_prompt_get["error"]["message"]

        def crash_prompt(_a, _s):
            raise RuntimeError("db password leak")

        bot_server = create_mcp_server(
            name="bot-mcp",
            grantbound=gb,
            authenticate=lambda _r: agent,
            prompts=[MCPPrompt(name="secret-prompt", get=crash_prompt)],
        )
        expired_call = await bot_server.handle(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "internal.crash", "arguments": {}, "context": {"now": "2025-01-01T00:00:00Z"}},
            }
        )
        assert expired_call["result"]["isError"] is True

        forged_hash = gb.confirmation_hash("prod.deploy", {})
        forged_call = await bot_server.handle(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "prod.deploy",
                    "arguments": {},
                    "context": {"mfaAgeMs": 10},
                    "confirmation": {"inputHash": forged_hash, "confirmedBy": admin.id, "approverSubject": admin.to_dict()},
                },
            }
        )
        assert forged_call["result"]["isError"] is True
        assert calls == 0

        gb.policy.allow(id="allow-bot-no-mfa", principal={"id": agent.id}, operation="execute", resource={"id": "prod.deploy"}, priority=20)
        hash2 = gb.confirmation_hash("prod.deploy", {})
        forged_approver_call = await bot_server.handle(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "prod.deploy",
                    "arguments": {},
                    "confirmation": {"inputHash": hash2, "confirmedBy": admin.id, "approverSubject": admin.to_dict()},
                },
            }
        )
        assert forged_approver_call["result"]["isError"] is True
        assert calls == 0

        denied_prompt = await bot_server.handle({"jsonrpc": "2.0", "id": 7, "method": "prompts/get", "params": {"name": "secret-prompt"}})
        assert "GB_NOT_AUTHORIZED:NO_MATCHING_ALLOW" in denied_prompt["error"]["message"]

        gb.policy.allow(id="allow-prompt", principal={"id": agent.id}, operation=["discover", "read"], resource={"id": "prompt:secret-prompt"}, priority=10)
        leaked_prompt = await bot_server.handle({"jsonrpc": "2.0", "id": 8, "method": "prompts/get", "params": {"name": "secret-prompt"}})
        assert leaked_prompt["error"]["message"] == "Request failed"
        assert "password" not in leaked_prompt["error"]["message"]

    asyncio.run(run())


def test_gb_c3_delegation_inherits_obligations_reevaluates_root_and_defaults_strict():
    async def run():
        gb = deny_by_default()
        owner = subject("user:alice", {"role": "owner"}, True)
        sub = subject("agent:worker", {"role": "worker"}, True)
        exec_calls = 0

        async def wire(_i, _c):
            nonlocal exec_calls
            exec_calls += 1
            return {"ok": True}

        gb.register(Resource(id="crm.records", type="data", version="1.0", sensitivity="confidential", schema={"type": "object"}, read=lambda _r: [{"name": "Acme", "ssn": "123-45-6789"}]))
        gb.register(
            define_capability(
                id="bank.wire",
                operation="execute",
                version="1.0",
                sensitivity="restricted",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["wire"],
                risk="high",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=wire,
            )
        )

        gb.policy.allow(id="only-delegate", principal={"id": owner.id}, operation="delegate", resource={"id": "bank.wire"}, priority=10)
        with pytest.raises(PermissionError, match="ATTENUATION_VIOLATION:execute"):
            await gb.delegate(from_subject=owner, to_subject=sub, capability="bank.wire", operations=["execute"], expires_in_ms=60_000)

        gb.policy.allow(
            id="owner-read",
            principal={"id": owner.id},
            operation=["discover", "read", "delegate"],
            resource={"id": "crm.records"},
            obligations=[redact(["ssn"])],
            priority=10,
        )
        await gb.delegate(from_subject=owner, to_subject=sub, capability="crm.records", operations=["discover", "read"], expires_in_ms=60_000)
        delegated_read = await gb.read(subject=sub, resource="crm.records", context={})
        assert delegated_read.items == [{"name": "Acme"}]
        delegated_view = await gb.project(subject=sub, context={})
        assert any(f.path == "ssn" and f.readable is False for f in (delegated_view.resources[0].fields or []))

        gb.policy.allow(
            id="owner-wire",
            principal={"id": owner.id},
            operation=["execute", "delegate"],
            resource={"id": "bank.wire"},
            obligations=[require_human_review()],
            priority=10,
        )
        with pytest.raises(PermissionError, match="CONFIRMATION_REQUIRED"):
            await gb.delegate(from_subject=owner, to_subject=sub, capability="bank.wire", operations=["execute"], expires_in_ms=60_000)
        del_hash = gb.confirmation_hash(
            "bank.wire",
            {"to": sub.id, "capability": "bank.wire", "operations": ["execute"], "maxDepth": 0},
            "delegate",
            subject_id=owner.id,
        )
        await gb.delegate(
            from_subject=owner,
            to_subject=sub,
            capability="bank.wire",
            operations=["execute"],
            expires_in_ms=60_000,
            confirmation=Confirmation(input_hash=del_hash, confirmed_by=owner.id),
        )
        unconfirmed = await gb.execute(subject=sub, capability="bank.wire", input={}, context={})
        assert unconfirmed.status == "denied"
        assert unconfirmed.decision.reason_code == "CONFIRMATION_REQUIRED"
        assert exec_calls == 0

        gb.policy.deny(id="deny-owner-read", principal={"id": owner.id}, operation="read", resource={"id": "crm.records"}, priority=50)
        with pytest.raises(PermissionError, match="GB_NOT_AUTHORIZED"):
            await gb.read(subject=sub, resource="crm.records", context={})

    asyncio.run(run())


def test_gb_c4_prepared_request_id_is_single_use_and_blocks_concurrent_replay():
    async def run():
        gb = deny_by_default()
        alice = subject("user:alice", {}, True)
        bob = subject("user:bob", {}, True)
        calls = 0

        async def transfer(_i, _c):
            nonlocal calls
            await asyncio.sleep(0.015)
            calls += 1
            return {"ok": True}

        gb.register(
            define_capability(
                id="transfer.send",
                operation="execute",
                version="1.0",
                sensitivity="restricted",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["transfer"],
                risk="high",
                confirmation="explicit",
                idempotency="none",
                reversibility="irreversible",
                handler=transfer,
            )
        )
        gb.policy.allow(id="allow-all", principal={"any": True}, operation="execute", resource={"id": "transfer.send"}, priority=10)

        prep = await gb.prepare(subject=alice, capability="transfer.send", input={"amount": 10}, context={})

        wrong_subject = await gb.execute(
            request_id=prep.request.request_id,
            subject=bob,
            capability="transfer.send",
            input={"amount": 10},
            confirmation=Confirmation(input_hash=prep.input_hash, confirmed_by=bob.id),
            context={},
        )
        assert wrong_subject.decision.reason_code == "PREPARED_DECISION_STALE"

        r1, r2 = await asyncio.gather(
            gb.execute(prep.request, confirmation=Confirmation(input_hash=prep.input_hash, confirmed_by=alice.id)),
            gb.execute(prep.request, confirmation=Confirmation(input_hash=prep.input_hash, confirmed_by=alice.id)),
        )
        assert sorted([r1.status, r2.status]) == ["denied", "succeeded"]
        assert calls == 1

        r3 = await gb.execute(prep.request, confirmation=Confirmation(input_hash=prep.input_hash, confirmed_by=alice.id))
        assert r3.status == "denied"
        assert r3.decision.reason_code == "PREPARED_DECISION_STALE"
        assert calls == 1

    asyncio.run(run())


def test_gb_c5_h4_h5_h8_unauthenticated_dual_control_glob_and_subscribe():
    async def run():
        # GB-C5
        gb = deny_by_default()
        gb.register(Resource(id="vault.secret", type="data", version="1.0", sensitivity="confidential", schema={"type": "object"}, read=lambda _r: [{"secret": "x"}]))
        gb.policy.allow(id="by-id", principal={"id": "user:alice"}, operation="read", resource={"id": "vault.secret"}, priority=10)
        gb.policy.allow(id="by-role", principal={"role": "owner"}, operation="read", resource={"id": "vault.secret"}, priority=10)
        gb.policy.allow(id="by-type", principal={"type": "user"}, operation="read", resource={"id": "vault.secret"}, priority=10)
        gb.policy.allow(id="by-any", principal={"any": True}, operation="read", resource={"id": "vault.secret"}, priority=10)
        spoofed = subject("user:alice", {"role": "owner"}, False)
        d = await gb.authorize(subject=spoofed, operation="read", resource={"id": "vault.secret"}, context={})
        assert d.effect == "deny"
        assert d.reason_code == "NO_ACCOUNT"

        # GB-H4: dual-control
        alice = subject("user:alice", {}, True)
        bob = subject("user:bob", {}, True)
        gb2 = deny_by_default(
            approver_policy=lambda ctx: ctx.approver.authenticated and ctx.approver.type == "user" and ctx.approver.id != ctx.subject.id
        )
        gb2.register(
            define_capability(
                id="vault.rotate",
                operation="execute",
                version="1.0",
                sensitivity="restricted",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=["rotate"],
                risk="critical",
                confirmation="human_review",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"rotated": True},
            )
        )
        gb2.policy.allow(id="alice-rotate", principal={"id": alice.id}, operation="execute", resource={"id": "vault.rotate"}, priority=10)
        h = gb2.confirmation_hash("vault.rotate", {}, subject_id=alice.id)
        self_confirm = await gb2.execute(subject=alice, capability="vault.rotate", input={}, confirmation=Confirmation(input_hash=h, confirmed_by=alice.id), context={})
        assert self_confirm.status == "denied"
        assert self_confirm.decision.reason_code == "CONFIRMATION_REQUIRED"
        dual_confirm = await gb2.execute(
            subject=alice,
            capability="vault.rotate",
            input={},
            confirmation=Confirmation(input_hash=h, confirmed_by=bob.id, approver_subject=bob),
            context={},
        )
        assert dual_confirm.status == "succeeded"

        # GB-H5: glob matcher
        assert matches_resource_pattern("___DOUBLE_STAR___", "anything/else") is False
        assert matches_resource_pattern("workspace.*", "workspace.a/b") is False
        assert is_pattern_subset_of("*", "**") is False
        assert is_pattern_subset_of("workspace.*.read", "workspace.*") is False
        assert is_pattern_subset_of("a*b", "a*b*") is False
        assert is_pattern_subset_of("a*b", "a*b*b") is True
        start = time.monotonic()
        assert matches_resource_pattern("a*a*a*a*a*a*a*a*a*a*a*b", "a" * 50 + "c") is False
        assert (time.monotonic() - start) < 0.5

        # GB-H8: subscribe separates access_removed, redacts, and stops delivery on revocation
        gb3 = deny_by_default()
        gb3.register(Resource(id="doc.live", type="data", version="1.0", sensitivity="confidential", schema={"type": "object"}))
        gb3.policy.allow(id="alice-sub", principal={"id": alice.id}, operation="read", resource={"id": "doc.live"}, obligations=[redact(["secret"])], priority=10)
        sub = await gb3.subscribe(subject=alice, resource="doc.live", events=["updated"], context={})
        received: list[ResourceEvent] = []
        removed: list[ResourceEvent] = []
        sub.on("event", received.append)
        sub.on("access_removed", removed.append)

        gb3.publish(ResourceEvent(resource=ResourceRef(id="doc.live"), type="updated", data={"title": "ok", "secret": "hidden"}))
        assert len(received) == 1
        assert received[0].data == {"title": "ok"}
        assert len(removed) == 0

        gb3.policy.deny(id="alice-deny", principal={"id": alice.id}, operation="read", resource={"id": "doc.live"}, priority=50)
        assert len(removed) == 1
        gb3.publish(ResourceEvent(resource=ResourceRef(id="doc.live"), type="updated", data={"title": "leaked", "secret": "x"}))
        assert len(received) == 1

    asyncio.run(run())


def test_gb_h2_h6_h7_sqlite_persistence_hardening():
    async def run():
        handle = open_sqlite(":memory:")
        try:
            handle.exec(GRANTBOUND_SQLITE_SCHEMA)
            p = SqliteGrantboundPersistence(handle.client)

            with pytest.raises(ValueError, match="GB_UNSERIALIZABLE_POLICY_CONDITION"):
                await p.save_policy(
                    Policy(
                        id="fn-policy",
                        effect="allow",
                        principal={"id": "user:alice"},
                        operation="read",
                        resource=ResourceRef(id="notes"),
                        conditions=[lambda _r: False],
                        priority=10,
                    )
                )

            await p.append_delegation(
                DelegationGrant(
                    id="g-svc",
                    from_subject=subject("service:scheduler"),
                    to_subject=subject("group:ops"),
                    capability="jobs.run",
                    operations=["execute"],
                    expires_at=to_iso_ms(datetime.now(timezone.utc) + timedelta(seconds=60)),
                )
            )
            svc_grant = (await p.delegations("group:ops"))[0]
            assert svc_grant.from_subject.type == "service"
            assert svc_grant.to_subject.type == "group"

            await p.save_prepared_action(
                {
                    "requestId": "req-exp",
                    "subjectId": "user:alice",
                    "capabilityId": "a.b",
                    "inputHash": "h",
                    "input": {},
                    "decision": {"effect": "allow"},
                    "policyVersion": "policy-0",
                    "expiresAt": to_iso_ms(datetime.now(timezone.utc) - timedelta(seconds=10)),
                }
            )
            # H-1: Expired prepared rows remain visible to runtime so stale requestIds fail closed as PREPARED_DECISION_STALE,
            # while consume_prepared_action atomically rejects expired rows.
            exp_row = await p.prepared_action("req-exp")
            assert exp_row is not None
            assert await p.consume_prepared_action("req-exp") is False

            await p.save_prepared_action(
                {
                    "requestId": "req-live",
                    "subjectId": "user:alice",
                    "capabilityId": "a.b",
                    "inputHash": "h",
                    "input": {},
                    "decision": {"effect": "allow"},
                    "policyVersion": "policy-0",
                    "expiresAt": to_iso_ms(datetime.now(timezone.utc) + timedelta(seconds=60)),
                }
            )
            assert await p.consume_prepared_action("req-live") is True
            assert await p.consume_prepared_action("req-live") is False

            await p.append_receipt(
                Receipt(
                    id="rc-scrub",
                    status="succeeded",
                    actor=ActorRef(id="agent:bot", type="agent"),
                    on_behalf_of=ActorRef(id="user:alice", type="user"),
                    delegation_chain=["g1"],
                    approved_by="user:alice",
                    provenance=["untrusted_external"],
                    reversible_by="undo.op",
                    capability="notes.delete",
                    operation="delete",
                    resource_refs=[ResourceRef(id="notes.1")],
                    input_hash="hash",
                    decision=Decision(
                        request_id="r1", effect="allow", reason_code="ALLOWED", matched_policies=[], obligations=[], policy_version="policy-0"
                    ),
                    result_summary={"id": "notes.1"},
                    created_at=to_iso_ms(datetime.now(timezone.utc)),
                )
            )
            await p.scrub_receipts_for_resource("notes.1")
            scrubbed = (await p.receipts({"capability": "notes.delete"}))[0]
            assert scrubbed.approved_by is None
            assert scrubbed.on_behalf_of is None
            assert scrubbed.delegation_chain is None
            assert scrubbed.provenance is None
            assert scrubbed.reversible_by is None

            await handle.client.query(
                "insert into gb_policies (id, policy_key, effect, principal, operation, resource_id, scope, conditions, obligations, priority, active) values (?,?,?,?,?,?,?,?,?,?,1)",
                ["bad-1", "bad-1", "allow", '{"id":"user:alice"}', '"read"', "notes", None, "{corrupt-json", "[]", 10],
            )
            with pytest.raises(ValueError, match="GB_CORRUPT_PERSISTENCE_JSON"):
                await p.policies()
        finally:
            handle.close()

    asyncio.run(run())


def test_medium_hardening_schema_idempotency_reverse_conditions_tokens_components_mount_cli():
    async def run():
        gb = deny_by_default()
        alice = subject("user:alice", {}, True)
        bob = subject("user:bob", {}, True)

        gb.register(
            define_capability(
                id="schema.test",
                operation="execute",
                version="1.0",
                sensitivity="public",
                schema={"type": "object"},
                input_schema={
                    "type": "object",
                    "required": ["toString"],
                    "properties": {"n": {"type": "number"}, "s": {"type": "string", "pattern": "[bad"}},
                },
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="supported",
                reversibility="reversible",
                reverse_capability="schema.undo",
                handler=lambda _i, _c: {"ok": True},
            )
        )
        gb.register(
            define_capability(
                id="schema.undo",
                operation="delete",
                version="1.0",
                sensitivity="public",
                schema={"type": "object"},
                input_schema={"type": "object"},
                output_schema={"type": "object"},
                side_effects=[],
                risk="low",
                confirmation="none",
                idempotency="none",
                reversibility="irreversible",
                handler=lambda _i, _c: {"undone": True},
            )
        )
        gb.policy.allow(id="a", principal={"id": alice.id}, operation=["execute", "delete", "discover"], resource={"id": "schema.*"}, priority=10)
        gb.policy.allow(id="b-undo", principal={"id": bob.id}, operation="delete", resource={"id": "schema.undo"}, priority=10)

        proto_bypass = await gb.execute(subject=alice, capability="schema.test", input={}, context={})
        assert proto_bypass.decision.reason_code == "INVALID_INPUT"
        nan_input = await gb.execute(subject=alice, capability="schema.test", input={"toString": "ok", "n": math.nan}, context={})
        assert nan_input.decision.reason_code == "INVALID_INPUT"
        bad_pat = await gb.execute(subject=alice, capability="schema.test", input={"toString": "ok", "s": "abc"}, context={})
        assert bad_pat.decision.reason_code == "INVALID_INPUT"

        ok1 = await gb.execute(subject=alice, capability="schema.test", input={"toString": "v1"}, idempotency_key="idem-1", context={})
        assert ok1.status == "succeeded"
        conflict = await gb.execute(subject=alice, capability="schema.test", input={"toString": "v2"}, idempotency_key="idem-1", context={})
        assert conflict.status == "denied"
        assert conflict.decision.reason_code == "IDEMPOTENCY_KEY_CONFLICT"

        wrong_cap = await gb.reverse(ok1.id, subject=alice, capability="schema.test", context={})
        assert wrong_cap.decision.reason_code == "REVERSAL_CAPABILITY_MISMATCH"
        third_party = await gb.reverse(ok1.id, subject=bob, context={})
        assert third_party.decision.reason_code == "NOT_AUTHORIZED_TO_REVERSE"
        rev1 = await gb.reverse(ok1.id, subject=alice, context={})
        assert rev1.status == "succeeded"
        rev2 = await gb.reverse(ok1.id, subject=alice, context={})
        assert rev2.decision.reason_code == "RECEIPT_ALREADY_REVERSED"

        req_mfa = AuthorizationRequest(subject=alice, operation="execute", resource=ResourceRef(id="x"), context={"mfaAgeMs": -5})
        assert conditions.mfa_recent(1000)(req_mfa) is False
        req_amt = AuthorizationRequest(subject=alice, operation="execute", resource=ResourceRef(id="x"), proposed_input={"amount": -10}, context={})
        assert conditions.amount_at_most(100)(req_amt) is False
        req_dev = AuthorizationRequest(subject=alice, operation="execute", resource=ResourceRef(id="x"), context={"deviceTrust": math.nan})
        assert conditions.device_trust_at_least(5)(req_dev) is False
        req_sec = AuthorizationRequest(subject=alice, operation="execute", resource=ResourceRef(id="x"), proposed_input={"ok": 1}, context={"header": "my_secret_key"})
        assert conditions.query_contains_no_secrets()(req_sec) is False

        token_svc = MemoryActionTokenService()
        bad_token = token_svc.issue(
            capability_id="c",
            subject_id=alice.id,
            policy_version="p1",
            audience="web",
            issued_at=to_iso_ms(datetime.now(timezone.utc)),
            expires_at="not-a-date",
        )
        with pytest.raises(ValueError, match="INVALID_ACTION_TOKEN"):
            token_svc.verify(bad_token, capability_id="c", subject_id=alice.id, policy_version="p1", audience="web")

        components = create_components(gb)
        assert any(r.id == "schema.test" for r in components.registry.list_discoverable(subject=alice))
        assert len(components.registry.list_discoverable(subject=bob)) == 0

        seen_contexts: list[dict] = []

        class MockRemote:
            async def initialize(self):
                return {}

            async def list_resources(self, context=None):
                return {"resources": []}

            async def read_resource(self, uri, context=None):
                return {}

            async def list_tools(self, goal="", context=None):
                return {
                    "tools": [
                        {"name": "../evil", "inputSchema": {"type": "object"}},
                        {"name": "wild*card", "inputSchema": {"type": "object"}},
                        {"name": "test", "inputSchema": {"type": "object"}},
                        {"name": "safeTool", "inputSchema": {"type": "object", "properties": {"q": {"type": "string", "pattern": "(a+)+$"}}}},
                    ]
                }

            async def call_tool(self, _name, _args=None, ctx=None):
                seen_contexts.append(ctx)
                return {"ok": True}

        mounted = await mount_mcp_async(gb, MockRemote(), namespace="schema", default_confirmation="none")
        assert [c.id for c in mounted.capabilities] == ["schema.safeTool"]
        q_schema = mounted.capabilities[0].input_schema["properties"]["q"]
        assert "pattern" not in q_schema
        await gb.execute(
            subject=alice,
            capability="schema.safeTool",
            input={"q": "hi"},
            context={"purpose": "lookup", "provenance": ["secret"], "actorSecret": "nope"},
        )
        assert seen_contexts == [{"purpose": "lookup"}]

        cli_out: list[str] = []
        cli_res = await run_grantbound_cli(
            grantbound=gb,
            argv=["tools", "call", "schema.test", "--args", '{"toString":"x"}'],
            write=cli_out.append,
        )
        assert cli_res.exit_code == 1
        assert "NO_ACCOUNT" in "".join(cli_out)

    asyncio.run(run())
